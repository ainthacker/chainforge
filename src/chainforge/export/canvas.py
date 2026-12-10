"""The attack map: an Obsidian Canvas (JSON Canvas 1.0, jsoncanvas.org).

One view, redrawn after every capture:

    [ Findings and proven access (only when there are any) ]
    [ Step 1 ]  [ Step 5 ]  [ Step 9 ]
    [ Step 2 ]  [ Step 6 ]  ...         4 steps per column, then the next column
    [ Step 3 ]  [ Step 7 ]
    [ Step 4 ]  [ Step 8 ]

Each step card shows the command, which earlier step it built on, and only the
new facts it produced. Steps with no facts show the first lines the command
printed (secrets masked), or why there is nothing to show.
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
        cpl, tall = (0.55, 1.9) if line.startswith("# ") else (0.7, 1.5) if line.startswith("## ") else (1.0, 1.0)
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
    return "output kept as evidence; no parser for this tool yet"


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
]


def mask_secrets(line: str) -> str:
    for pat, repl in _SECRET_PATTERNS:
        line = pat.sub(repl, line)
    return line


def output_preview(path: Path | None) -> list[str]:
    """The first few non-empty lines a command printed, secrets masked."""
    if path is None or not path.is_file():
        return []
    try:
        raw = path.open("rb").read(64 * 1024).decode("utf-8", errors="replace")
    except OSError:
        return []
    lines = [ln.rstrip() for ln in _ANSI.sub("", raw).splitlines() if ln.strip()]
    shown = [mask_secrets(ln)[:OUTPUT_WIDTH] for ln in lines[:OUTPUT_LINES]]
    if len(lines) > OUTPUT_LINES:
        shown.append(f"… {len(lines) - OUTPUT_LINES} more line(s) in the evidence")
    return [ln.replace("```", "` ` `") for ln in shown]  # never close the code block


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

    def preview(cap_id: int) -> list[str]:
        files = out_file.get(cap_id, {})
        return (output_preview(files.get("stdout")) or output_preview(files.get("imported"))
                or output_preview(files.get("stderr")))

    # --- findings card: only when there is something to report ---------------
    access = sorted((json.loads(r["props"]) for r in store.nodes("access")),
                    key=lambda a: (-_LEVEL_RANK.get(a["level"], 0), a["identity"], _ip_key(a["ip"])))
    findings = evaluate(store)
    dups = sum(1 for e in store.edges() if e["kind"] == "possible_same_host")
    summary: list[str] = []
    if findings:
        summary += ["## Findings"]
        summary += [f"- **{f.severity.capitalize()}** · {f.title} ({len(f.affected)})" for f in findings]
    if access:
        summary += ["", "## Proven access"] if summary else ["## Proven access"]
        summary += [f"- {_ident_label(identities.get(a['identity']), a['identity'])} → **{a['level']}** on "
                    f"{host_name(a['ip'])} (`{a['ip']}`)" for a in access]
    if dups:
        summary += ["", f"⚠ {dups} pair(s) of addresses may be the same machine — see the report"]
    nodes: list[_Node] = []
    grid_top = 0
    if summary:
        cols = max(1, -(-len(captures) // ROWS))
        summary_w = min(cols, 2) * COL_W - (COL_W - CARD_W)
        summary_text = "\n".join(summary)
        nodes.append(_Node(f"{PREFIX}summary", 0, 0, summary_w, _height(summary_text, width=summary_w),
                           summary_text, RED if findings else PURPLE))
        grid_top = nodes[0].height + 60

    # --- step cards ------------------------------------------------------------
    edges: list[dict[str, Any]] = []
    col_y: dict[int, int] = {}
    for i, cap in enumerate(captures):
        cmd = _display_cmd(" ".join(cap.argv or [])) if cap.kind == "run" \
            else "import " + ", ".join(files_of.get(cap.id, []))
        head = f"**Step {i + 1}** · `{cmd}`"
        if cap.id not in touched:   # no facts: show what the command printed
            shown = [] if cap.exit_code == 127 else preview(cap.id)
            if shown:
                code = "" if cap.exit_code in (0, None) else f"_exit {cap.exit_code}_\n"
                text = f"{head}\n{code}```\n" + "\n".join(shown) + "\n```"
            else:
                text = f"{head}\n_{unparsed_note(cap, cap.id in parsed_caps)}_"
            color = None
            h = _height(text, min_h=70)
        else:
            lines = [head, f"{_ts(cap.started_at)}" + (f" · exit {cap.exit_code}" if cap.kind == "run" else "")]
            if cap.note:
                lines.append(f"_{cap.note}_")
            built = _builds_on(cap, order, first_value, first_host)
            if built:
                lines.append(f"_{built}_")
            facts, danger = _new_facts(new_by_cap.get(cap.id, []), props_of, identities, host_name)
            confirmed = len(touched[cap.id]) - len(new_by_cap.get(cap.id, []))
            if confirmed:
                facts.append(f"_re-confirmed {confirmed} known fact(s)_")
            text, color = "\n".join(lines + ["", *facts]), RED if danger else None
            h = _height(text, min_h=90)
        col = i // ROWS
        y = col_y.get(col, grid_top)
        nodes.append(_Node(f"{PREFIX}step-{cap.id}", col * COL_W, y, CARD_W, h, text, color))
        col_y[col] = y + h + VGAP

    # thin connectors in run order: down a column, then across to the next one
    for i, (a, b) in enumerate(zip(captures, captures[1:])):
        wrap = (i + 1) % ROWS == 0
        edges.append({"id": f"{PREFIX}then-{a.id}-{b.id}", "fromNode": f"{PREFIX}step-{a.id}",
                      "fromSide": "right" if wrap else "bottom", "toNode": f"{PREFIX}step-{b.id}",
                      "toSide": "left" if wrap else "top", "toEnd": "arrow"})
    return {"nodes": [n.to_json() for n in nodes], "edges": edges}


def _builds_on(cap, order, first_value, first_host) -> str | None:
    """'builds on step N (...)': the closest earlier step whose result this command names
    (an exact IP / hostname / username, or a subnet containing a host it found)."""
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
    shown = ", ".join(vals[:2]) + ("…" if len(vals) > 2 else "")
    return f"↳ builds on step {order[src] + 1} ({shown})"


def _new_facts(keys, props_of, identities, host_name) -> tuple[list[str], bool]:
    hosts = sorted((k[1] for k in keys if k[0] == "host"), key=_ip_key)
    services = sorted((k[1] for k in keys if k[0] == "service"),
                      key=lambda k: (props_of[("service", k)]["proto"], props_of[("service", k)]["port"]))
    domains = sorted(k[1] for k in keys if k[0] == "domain")
    accesses = [k[1] for k in keys if k[0] == "access"]
    facts, danger = [], False
    for ip in hosts:
        name = host_name(ip)
        facts.append(f"+ host `{ip}`" + (f" · {name}" if name != ip else ""))
    for k in services:
        p = props_of[("service", k)]
        flags = weak_flags(p)
        danger = danger or bool(flags)
        facts.append(f"+ {p['port']}/{p['proto']} {p.get('name') or '?'} on `{p['ip']}`"
                     + (f" — ⚠ {flags[0]}" if flags else ""))
    facts += [f"+ domain `{d}`" for d in domains]
    for k in accesses:
        p = props_of[("access", k)]
        danger = danger or _LEVEL_RANK.get(p["level"], 0) >= 2
        facts.append(f"+ **{p['level']}** access: {_ident_label(identities.get(p['identity']), p['identity'])} "
                     f"on `{p['ip']}`")
    if not facts:
        facts.append("_no new facts_")
    return facts, danger


def write(store: Store, path: Path) -> dict[str, int]:
    """Redraw the map at ``path``, keeping nodes and edges you added by hand."""
    doc = build(store)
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
