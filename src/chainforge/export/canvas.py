"""The attack map: an Obsidian Canvas (JSON Canvas 1.0, jsoncanvas.org).

One view, redrawn after every capture:

    [ Findings and proven access (only when there are any) ]
    [ Step 1 ]  [ Step 5 ]  [ Step 9 ]
    [ Step 2 ]  [ Step 6 ]  ...         4 steps per column, then the next column
    [ Step 3 ]  [ Step 7 ]
    [ Step 4 ]  [ Step 8 ]

Each step card shows the command, which earlier step it built on, and only the
new facts it produced, as coloured callouts. The card colour says what kind of
step it was (recon, creds, access, ...); local commands like whoami get small
cards. Steps with no facts show the first lines the command printed (secrets
masked). Red arrows mark the route that led to access.
Nodes and edges you add by hand in Obsidian (ids not starting with ``cf-``)
are kept when the map is redrawn.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..store import Store

PREFIX = "cf-"

# JSON Canvas preset colours.
RED, ORANGE, YELLOW, GREEN, CYAN, PURPLE = "1", "2", "3", "4", "5", "6"

COL_W = 420        # distance between grid columns
CARD_W = 360
VGAP = 36          # gap between cards in a column
ROWS = 4           # steps per column before wrapping to the next column
LINE_H = 26

WEAK_SETTINGS: dict[str, dict[str, str]] = {
    "smb_signing": {"not_required": "SMB signing not required", "disabled": "SMB signing disabled"},
    "smbv1": {"enabled": "SMBv1 enabled"},
}
_LEVEL_RANK = {"user": 1, "admin": 2, "system": 3}


@dataclass
class _Node:
    id: str
    x: int
    y: int
    width: int
    height: int
    text: str
    color: str | None = None

    def to_json(self) -> dict[str, Any]:
        d: dict[str, Any] = {"id": self.id, "type": "text", "x": self.x, "y": self.y,
                             "width": self.width, "height": self.height, "text": self.text}
        if self.color:
            d["color"] = self.color
        return d


# --- small helpers -------------------------------------------------------------

def _height(text: str, min_h: int = 80, width: int = CARD_W) -> int:
    """Rough rendered height. Headings are bigger, so they wrap sooner and are taller."""
    base = max(20, int((width - 30) / 8.5))
    rows = 0.0
    for line in text.splitlines() or [""]:
        cpl, tall = ((0.55, 1.9) if line.startswith("# ") else (0.7, 1.5) if line.startswith("## ")
                     else (0.75, 1.4) if line.startswith("### ") else (1.0, 1.0))
        rows += max(1, -(-len(line) // max(8, int(base * cpl)))) * tall
    return max(min_h, int(rows * LINE_H + 40))


def _ip_key(ip: str):
    try:
        return (0, ipaddress.ip_address(ip))
    except ValueError:
        return (1, ip)


def _ts(iso: str | None) -> str:
    return iso.replace("T", " ").replace("+00:00", " UTC") if iso else "?"


def weak_flags(svc_props: dict[str, Any]) -> list[str]:
    out = []
    for key, bad in WEAK_SETTINGS.items():
        value = (svc_props.get("props") or {}).get(key)
        if value in bad:
            out.append(bad[value])
    return out


def _ident_label(props: dict[str, Any] | None, key: str) -> str:
    if not props:
        return key
    return f"{props['domain']}\\{props['username']}" if props.get("domain") else props["username"]


# Command-line options whose next argument is a secret. Shown as *** everywhere.
_SECRET_FLAGS = {"-p", "--password", "-H", "--hash", "--hashes", "-k", "--aesKey", "--aes-key"}
# Output flags the capture hooks add (nmap -oX into the workspace): not shown.
_ADDED_OUTPUT_FLAGS = {"-oX", "-oA", "-oJ", "-oN", "-oG"}
_WORKSPACE_MARK = ".chainforge/artifacts"


def _redact_cmd(cmd: str) -> str:
    out, hide_next = [], False
    for part in cmd.split(" "):
        out.append("***" if hide_next else part)
        hide_next = not hide_next and part in _SECRET_FLAGS
    return " ".join(out)


def _strip_added_output(cmd: str) -> str:
    parts, out, skip = cmd.split(" "), [], False
    for i, part in enumerate(parts):
        if skip:
            skip = False
            continue
        if part in _ADDED_OUTPUT_FLAGS and i + 1 < len(parts) and _WORKSPACE_MARK in parts[i + 1]:
            skip = True
            continue
        out.append(part)
    return " ".join(out)


def display_argv(argv: list[str] | None) -> str:
    """Like _display_cmd, but from the argument list, so paths with spaces are handled."""
    argv, out, skip = list(argv or []), [], False
    for i, part in enumerate(argv):
        if skip:
            skip = False
            continue
        if part in _ADDED_OUTPUT_FLAGS and i + 1 < len(argv) and _WORKSPACE_MARK in argv[i + 1]:
            skip = True
            continue
        out.append(part)
    return _redact_cmd(" ".join(out))


def _display_cmd(cmd: str) -> str:
    """The command as typed: hook-added output flags removed, secrets masked."""
    return _redact_cmd(_strip_added_output(cmd))


def unparsed_note(cap, parsed: bool = False) -> str:
    """Why a step produced nothing, in plain words. ``parsed``: a parser read its output."""
    if cap.exit_code == 127:
        return "command not found (is the tool installed?)"
    if parsed:
        if cap.tool == "nmap":
            return "scan finished: 0 hosts up (no reply from the target)"
        return "output read; nothing found"
    if cap.exit_code not in (0, None):
        return f"command exited with code {cap.exit_code}; no output"
    return "finished; printed nothing"


# --- what a command printed (for steps no parser turned into facts) -------------

OUTPUT_LINES = 6        # lines shown on a card
OUTPUT_WIDTH = 90       # characters per line
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\r")
_SECRET_PATTERNS = [
    # key = value / key: value, for names that usually hold a secret
    (re.compile(r"(?i)\b(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|auth|cookie|session|"
                r"private[_-]?key|aeskey|hash(?:es)?|nthash|lmhash)\b(\s*[:=]\s*)(\S+)"), r"\1\2***"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 ***"),
    # NTLM-style hashes (LM:NT), then any long hex / base64 run
    (re.compile(r"\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b"), "***"),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "***"),
    # long base64-ish run with digits (keys, tickets); "/" excluded so paths stay readable
    (re.compile(r"(?<![/\w])(?=[A-Za-z+]*\d)[A-Za-z0-9+]{40,}={0,2}"), "***"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*"), "*** private key ***"),
    # DOMAIN\user:secret (NetExec / impacket style login lines)
    (re.compile(r"([\w.-]+\\[\w.$-]+):(\S+)"), r"\1:***"),
]


def argv_secrets(argv: list[str] | None) -> list[str]:
    """Values typed after -p / -H / ... on the command line."""
    argv = argv or []
    return [argv[i + 1] for i, a in enumerate(argv[:-1]) if a in _SECRET_FLAGS and argv[i + 1]]


def mask_secrets(line: str, known: list[str] | None = None) -> str:
    for secret in sorted(known or [], key=len, reverse=True):
        if len(secret) >= 3:
            line = line.replace(secret, "***")
    for pat, repl in _SECRET_PATTERNS:
        line = pat.sub(repl, line)
    return line


FULL_LINES = 300           # up to this many lines go in the card's folded box
FULL_WIDTH = 240
MAX_READ = 8 * 1024 * 1024


def read_output(path: Path | None, known: list[str] | None = None) -> list[str]:
    """Every non-empty line a command printed, secrets masked, safe inside a code block."""
    if path is None or not path.is_file():
        return []
    try:
        raw = path.open("rb").read(MAX_READ).decode("utf-8", errors="replace")
    except OSError:
        return []
    lines = [ln.rstrip() for ln in _ANSI.sub("", raw).splitlines() if ln.strip()]
    return [mask_secrets(ln, known)[:FULL_WIDTH].replace("```", "` ` `") for ln in lines]


def output_preview(path: Path | None, known: list[str] | None = None) -> list[str]:
    """The first few lines a command printed, secrets masked."""
    lines = read_output(path, known)
    shown = [ln[:OUTPUT_WIDTH] for ln in lines[:OUTPUT_LINES]]
    if len(lines) > OUTPUT_LINES:
        shown.append(f"… {len(lines) - OUTPUT_LINES} more line(s)")
    return shown


def _folded(title: str, lines: list[str]) -> str:
    """A collapsed Obsidian callout holding a code block: click the title to open it."""
    return "\n".join([f"> [!example]- {title}", "> ```", *(f"> {ln}" for ln in lines), "> ```"])


def _visible(text: str) -> str:
    """What a card shows before anything is unfolded (for its height)."""
    out, folded = [], False
    for ln in text.splitlines():
        if ln.startswith("> [!") and "]- " in ln:
            folded = True
            out.append(ln)
            continue
        if folded and ln.startswith(">"):
            continue
        folded = False
        out.append(ln)
    return "\n".join(out)


# --- "builds on": which earlier step a command used -----------------------------

_TOKEN_SPLIT = re.compile(r"[\\=@:,]")


def _candidates(token: str) -> set[str]:
    return {token.lower()} | {p.lower() for p in _TOKEN_SPLIT.split(token) if p}


def _as_network(token: str):
    """A CIDR with more than one address (a scan scope), or None."""
    if "/" not in token:
        return None
    try:
        net = ipaddress.ip_network(token, strict=False)
    except ValueError:
        return None
    return net if net.num_addresses > 1 else None


def _ip_in(ip: str, net) -> bool:
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def _literal_values(data: dict[str, Any]) -> list[str]:
    """Values from an observation that a later command might name."""
    out = [str(data["ip"])] if data.get("ip") else []
    out += [str(h) for h in data.get("hostnames") or []]
    if data.get("username"):
        out.append(str(data["username"]))
    return out


# --- the map ---------------------------------------------------------------------

def build(store: Store) -> dict[str, Any]:
    """Build the map document from the current graph (no file I/O)."""
    return _build(store, None)[0]


def _build(store: Store, out_folder: str | None) -> tuple[dict[str, Any], dict[str, str]]:
    """The map, plus notes holding very long outputs ({vault-relative path: markdown}).
    Without ``out_folder`` long outputs are cut at FULL_LINES instead."""
    notes: dict[str, str] = {}
    from ..rules import evaluate

    captures = store.captures()
    identities = {r["key"]: json.loads(r["props"]) for r in store.nodes("identity")}
    host_props = {r["key"]: json.loads(r["props"]) for r in store.nodes("host")}

    def host_name(ip: str) -> str:
        names = host_props.get(ip, {}).get("hostnames") or []
        return ([n for n in names if "." in n] or names or [ip])[0]

    # Which step first introduced each fact, and which steps re-confirmed it.
    intro: dict[tuple[str, str], int] = {}
    touched: dict[int, set[tuple[str, str]]] = {}
    props_of: dict[tuple[str, str], dict[str, Any]] = {}
    for kind in ("host", "service", "access", "domain", "identity"):
        for r in store.nodes(kind):
            caps = sorted({e["capture_id"] for e in store.evidence_for_node(r["id"])})
            if not caps:
                continue
            key = (kind, r["key"])
            intro[key] = caps[0]
            props_of[key] = json.loads(r["props"])
            for c in caps:
                touched.setdefault(c, set()).add(key)
    new_by_cap: dict[int, list[tuple[str, str]]] = {}
    for key, cap in intro.items():
        new_by_cap.setdefault(cap, []).append(key)

    first_value: dict[str, int] = {}
    first_host: dict[str, int] = {}
    for row in store.observations():
        d = json.loads(row["data"])
        for v in _literal_values(d):
            first_value.setdefault(v.lower(), row["capture_id"])
        if d.get("ip"):
            first_host.setdefault(str(d["ip"]), row["capture_id"])

    order = {cap.id: i for i, cap in enumerate(captures)}
    files_of: dict[int, list[str]] = {}
    parsed_caps: set[int] = set()
    out_file: dict[int, dict[str, Path]] = {}   # capture -> role -> file
    root = Path(store.db_path).parent
    for a in store.artifacts():
        files_of.setdefault(a.capture_id, []).append(a.original_name or a.path)
        out_file.setdefault(a.capture_id, {})[a.role] = root / a.path
        if a.parsed_by:
            parsed_caps.add(a.capture_id)

    def full_output(cap, roles=("stdout", "imported", "stderr")) -> list[str]:
        files, known = out_file.get(cap.id, {}), argv_secrets(cap.argv)
        for role in roles:
            lines = read_output(files.get(role), known)
            if lines:
                return lines
        return []

    def show_more(step_no: int, cmd: str, lines: list[str], title: str) -> str:
        """A folded box with the whole output, or a link to a note when it is very long."""
        label = f"{title} ({_plural(len(lines), 'line')})"
        if len(lines) <= FULL_LINES:
            return _folded(label, lines)
        if out_folder:
            # Obsidian resolves a link with a folder in it from the vault root, which the
            # session folder usually is not. A vault-unique note name resolves from anywhere.
            stem = out_folder.removesuffix(" output")
            name = f"{stem} step-{step_no}"
            notes[f"{out_folder}/{name}.md"] = (
                f"# Step {step_no} · `{cmd}`\n\nSecrets are masked. The raw output is kept in the "
                f"session's `.chainforge` folder.\n\n```\n" + "\n".join(lines) + "\n```\n")
            return f"[[{name}|{label} →]]"
        return _folded(label, lines[:FULL_LINES] + [f"… {len(lines) - FULL_LINES} more line(s) in the evidence"])

    # --- findings card: only when there is something to report ---------------
    access = sorted((json.loads(r["props"]) for r in store.nodes("access")),
                    key=lambda a: (-_LEVEL_RANK.get(a["level"], 0), a["identity"], _ip_key(a["ip"])))
    findings = evaluate(store)
    dups = sum(1 for e in store.edges() if e["kind"] == "possible_same_host")
    blocks: list[str] = []
    if findings:
        worst = "danger" if findings[0].severity in ("critical", "high") else "warning"
        blocks.append(_callout(worst, f"Findings ({len(findings)})",
                               [f"**{f.severity.capitalize()}** · {f.title} ({len(f.affected)})" for f in findings],
                               limit=20))
    if access:
        blocks.append(_callout("success", "Proven access",
                               [f"{_ident_label(identities.get(a['identity']), a['identity'])} → **{a['level']}** on "
                                f"{host_name(a['ip'])} (`{a['ip']}`)" for a in access], limit=20))
    if dups:
        blocks.append(_callout("question", "Check",
                               [f"{dups} pair(s) of addresses may be the same machine — see the report"]))
    summary = [f"# {store.meta('engagement') or 'Engagement'}", "", "\n\n".join(blocks)] if blocks else []
    nodes: list[_Node] = []
    grid_top = 0
    if summary:
        cols = max(1, -(-len(captures) // ROWS))
        summary_w = min(cols, 2) * COL_W - (COL_W - CARD_W)
        summary_text = "\n".join(summary)
        nodes.append(_Node(f"{PREFIX}summary", 0, 0, summary_w,
                           _height(summary_text, width=summary_w) + 18 * summary_text.count("> [!"),
                           summary_text, RED if findings else PURPLE))
        grid_top = nodes[0].height + 60

    # --- step cards ------------------------------------------------------------
    edges: list[dict[str, Any]] = []
    col_y: dict[int, int] = {}
    built_from: dict[int, int] = {}     # step -> the earlier step it built on
    kind_of: dict[int, str] = {}
    for i, cap in enumerate(captures):
        cmd = display_argv(cap.argv) if cap.kind == "run" \
            else "import " + ", ".join(files_of.get(cap.id, []))
        new = new_by_cap.get(cap.id, [])
        kind = _step_kind(cap, new)
        kind_of[cap.id] = kind
        mark = "" if cap.kind != "run" else "✓" if cap.exit_code == 0 else f"✗ {cap.exit_code}"
        if kind == "local":   # noise: one quiet line
            head = f"**Step {i + 1}** · `{cmd}` {mark} #{kind}".replace("  ", " ")
        else:                 # the command is the headline; step, status and tag below it
            head = f"### `{cmd}`\n" + " · ".join(x for x in (f"Step {i + 1}", mark, f"#{kind}") if x)
        width = CARD_W
        if cap.id not in touched:   # no facts: show what the command printed
            full = [] if cap.exit_code == 127 else full_output(cap)
            if kind == "local":     # whoami, pwd, ls ...: a small card with one line
                width = SMALL_W
                body = f"`{full[0][:SMALL_CHARS]}`" if full else f"_{unparsed_note(cap, False)}_"
                text = f"{head}\n{body}"
            elif full:
                shown = [ln[:OUTPUT_WIDTH] for ln in full[:OUTPUT_LINES]]
                text = f"{head}\n```\n" + "\n".join(shown) + "\n```"
                if len(full) > OUTPUT_LINES:
                    text += "\n\n" + show_more(i + 1, cmd, full, "Show full output")
            else:
                text = f"{head}\n_{unparsed_note(cap, cap.id in parsed_caps)}_"
        else:
            lines = [head]
            if cap.note:
                lines.append(f"_{cap.note}_")
            built = _builds_on(cap, order, first_value, first_host)
            if built:
                built_from[cap.id] = built[0]
                lines.append(f"_↳ builds on step {order[built[0]] + 1} ({built[1]})_")
            blocks = _fact_callouts(new, props_of, identities, host_name)
            confirmed = len(touched[cap.id]) - len(new)
            tail = [f"_re-confirmed {confirmed} known fact(s)_"] if confirmed else []
            if not blocks and not tail:
                tail = ["_no new facts_"]
            text = "\n".join(lines + ["", "\n\n".join(blocks)] + ([""] + tail if tail else [])).replace("\n\n\n", "\n\n")
            printed = full_output(cap, ("stdout",)) if cap.kind == "run" else []
            if printed:
                text += "\n\n" + show_more(i + 1, cmd, printed, "Show tool output")
        shown_text = _visible(text)
        h = _height(shown_text, min_h=60 if width == SMALL_W else 80, width=width) + 18 * shown_text.count("> [!")
        col = i // ROWS
        y = col_y.get(col, grid_top)
        nodes.append(_Node(f"{PREFIX}step-{cap.id}", col * COL_W, y, width, h, text, KIND_COLOR[kind]))
        col_y[col] = y + h + VGAP

    # The route to access: from every step that gained access, follow "builds on" back.
    path: set[tuple[int, int]] = set()
    for cap in captures:
        cur = cap.id
        if kind_of[cap.id] != "access":
            continue
        while cur in built_from:
            path.add((built_from[cur], cur))
            cur = built_from[cur]

    # connectors in run order: down a column, then across to the next one
    consecutive = set()
    for i, (a, b) in enumerate(zip(captures, captures[1:])):
        wrap = (i + 1) % ROWS == 0
        consecutive.add((a.id, b.id))
        e = {"id": f"{PREFIX}then-{a.id}-{b.id}", "fromNode": f"{PREFIX}step-{a.id}",
             "fromSide": "right" if wrap else "bottom", "toNode": f"{PREFIX}step-{b.id}",
             "toSide": "left" if wrap else "top", "toEnd": "arrow"}
        if (a.id, b.id) in path:
            e["color"] = RED
        edges.append(e)
    for src, dst in sorted(path - consecutive):
        edges.append({"id": f"{PREFIX}path-{src}-{dst}", "fromNode": f"{PREFIX}step-{src}",
                      "toNode": f"{PREFIX}step-{dst}", "toEnd": "arrow", "color": RED,
                      "label": "led to access"})
    return {"nodes": [n.to_json() for n in nodes], "edges": edges}, notes


# --- what kind of step: decides colour, tag and card size ------------------------

RECON_TOOLS = {
    "nmap", "masscan", "rustscan", "naabu", "ping", "fping", "arp-scan", "netdiscover", "dig",
    "nslookup", "host", "whois", "dnsrecon", "subfinder", "amass", "httpx", "whatweb", "nikto",
    "nuclei", "gobuster", "ffuf", "feroxbuster", "dirb", "dirsearch", "wpscan", "enum4linux",
    "enum4linux-ng", "ldapsearch", "rpcclient", "snmpwalk", "showmount", "smbclient", "curl", "wget",
}
CRED_TOOLS = {
    "nxc", "netexec", "crackmapexec", "cme", "kerbrute", "hydra", "medusa", "smbmap", "evil-winrm",
    "ssh", "psexec.py", "wmiexec.py", "secretsdump.py", "getuserspns.py", "getnpusers.py",
    "impacket-psexec", "impacket-wmiexec", "impacket-secretsdump", "impacket-getuserspns",
    "impacket-getnpusers", "certipy", "bloodhound-python",
}
LOCAL_CMDS = {
    "whoami", "id", "pwd", "ls", "ll", "la", "clear", "cls", "cd", "echo", "hostname", "uname",
    "date", "env", "history", "which", "true", "false", "uptime", "tty",
}
_CRED_FLAGS = {"-u", "--username", "-p", "--password", "-H", "--hashes", "-k"}

KIND_COLOR = {"access": RED, "creds": ORANGE, "recon": CYAN, "found": GREEN, "tool": PURPLE, "local": None}
SMALL_W = 240
SMALL_CHARS = 28


def _tool(cap) -> str:
    name = cap.tool or (os.path.basename(cap.argv[0]) if cap.argv else "")
    return name.lower()


def _step_kind(cap, new_keys) -> str:
    """access > creds > recon > found > tool / local, from the tool and what the step found."""
    if any(k[0] == "access" for k in new_keys):
        return "access"
    tool = _tool(cap)
    if cap.kind == "import":
        return "found" if new_keys else "tool"
    if tool in CRED_TOOLS or ("-u" in (cap.argv or []) and _CRED_FLAGS & set(cap.argv or []) - {"-u"}):
        return "creds"
    if tool in RECON_TOOLS:
        return "recon"
    if new_keys:
        return "found"
    return "local" if tool in LOCAL_CMDS else "tool"


def _builds_on(cap, order, first_value, first_host) -> tuple[int, str] | None:
    """The closest earlier step whose result this command names (an exact IP / hostname /
    username, or a subnet containing a host it found), and what it named."""
    if cap.kind != "run":
        return None
    matched: dict[int, set[str]] = {}
    for token in cap.argv or []:
        for cand in _candidates(token):
            src = first_value.get(cand)
            if src is not None and order[src] < order[cap.id]:
                matched.setdefault(src, set()).add(cand)
        net = _as_network(token)
        if net is not None:
            for ip, src in first_host.items():
                if order[src] < order[cap.id] and _ip_in(ip, net):
                    matched.setdefault(src, set()).add(str(net))
    if not matched:
        return None
    src = max(matched, key=lambda s: order[s])
    vals = sorted(matched[src])
    return src, ", ".join(vals[:2]) + ("…" if len(vals) > 2 else "")


MAX_CALLOUT_LINES = 8


def _callout(kind: str, title: str, body: list[str], limit: int = MAX_CALLOUT_LINES) -> str:
    if len(body) > limit:
        body = body[:limit - 1] + [f"… {len(body) - limit + 1} more (see the report)"]
    return "\n".join([f"> [!{kind}] {title}", *(f"> {b}" for b in body)])


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _fact_callouts(keys, props_of, identities, host_name) -> list[str]:
    """The step's new facts as Obsidian callouts: access, weak settings, then what was found."""
    hosts = {k[1] for k in keys if k[0] == "host"}
    services = sorted((props_of[("service", k[1])] for k in keys if k[0] == "service"),
                      key=lambda p: (_ip_key(p["ip"]), p["proto"], p["port"]))
    domains = sorted(k[1] for k in keys if k[0] == "domain")
    accesses = sorted((props_of[("access", k[1])] for k in keys if k[0] == "access"),
                      key=lambda p: (-_LEVEL_RANK.get(p["level"], 0), p["identity"], _ip_key(p["ip"])))
    out = []
    high = [a for a in accesses if _LEVEL_RANK.get(a["level"], 0) >= 2]
    low = [a for a in accesses if _LEVEL_RANK.get(a["level"], 0) < 2]

    def acc_line(a):
        return f"**{_ident_label(identities.get(a['identity']), a['identity'])}** on " \
               f"{host_name(a['ip'])} (`{a['ip']}`)"
    if high:
        out.append(_callout("danger", "Admin access", [acc_line(a) for a in high]))
    if low:
        out.append(_callout("success", "User access", [acc_line(a) for a in low]))
    weak = [f"{flag} · `{p['ip']}` {p['port']}/{p['proto']}" for p in services for flag in weak_flags(p)]
    if weak:
        out.append(_callout("warning", "Weak settings", weak))

    by_ip: dict[str, list[str]] = {}
    for p in services:
        by_ip.setdefault(p["ip"], []).append(f"{p['port']} {p.get('name') or '?'}")
    lines = []
    for ip in sorted(hosts | set(by_ip), key=_ip_key):
        name = host_name(ip)
        label = f"`{ip}`" + (f" {name}" if name != ip else "") + ("" if ip in hosts else " (known)")
        ports = by_ip.get(ip)
        lines.append(label + (f" · {', '.join(ports)}" if ports else ""))
    lines += [f"domain `{d}`" for d in domains]
    if lines:
        parts = [_plural(len(hosts), "host")] if hosts else []
        parts += [_plural(len(services), "service")] if services else []
        parts += [_plural(len(domains), "domain")] if domains else []
        out.append(_callout("info", "New: " + " · ".join(parts), lines))
    return out


def write(store: Store, path: Path) -> dict[str, int]:
    """Redraw the map at ``path``, keeping nodes and edges you added by hand.
    Very long outputs go to notes in ``<map name> output/`` next to it."""
    doc, notes = _build(store, f"{path.stem} output")
    for rel, content in notes.items():
        note = path.parent / rel
        note.parent.mkdir(parents=True, exist_ok=True)
        if not note.is_file() or note.read_text(encoding="utf-8") != content:
            note.write_text(content, encoding="utf-8")
    try:
        old = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    except (json.JSONDecodeError, UnicodeDecodeError):
        old = {}  # unreadable: replace it rather than fail the capture
    hand_nodes = [n for n in old.get("nodes", []) if not str(n.get("id", "")).startswith(PREFIX)]
    doc["nodes"] += hand_nodes
    ids = {n["id"] for n in doc["nodes"]}
    doc["edges"] += [e for e in old.get("edges", []) if not str(e.get("id", "")).startswith(PREFIX)
                     and e.get("fromNode") in ids and e.get("toNode") in ids]
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".cf-", suffix=".canvas")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent="\t", ensure_ascii=False)
    os.replace(tmp, path)  # atomic: Obsidian never sees a half-written file
    return {"nodes": len(doc["nodes"]), "edges": len(doc["edges"])}
