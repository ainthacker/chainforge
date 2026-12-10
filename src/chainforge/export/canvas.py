"""Export the engagement as an Obsidian Canvas (JSON Canvas 1.0, jsoncanvas.org).

The map reads left to right, the way an attack story does:

    [ Summary          ]
    [ Command timeline ] ──discovered──▶ [ Host group: header + service cards ]

Design rules:
* Every card cites its evidence (capture number, file, locator).
* Node ids are stable (derived from resolution keys, not database ids), so the
  file can be regenerated after every `cf run` without breaking the layout.
* Positions the operator changed in Obsidian are kept, and nodes/edges the
  operator added by hand (ids not starting with ``cf-``) are left untouched.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..model import stronger
from ..store import Store

PREFIX = "cf-"

# JSON Canvas preset colours.
RED, ORANGE, YELLOW, GREEN, CYAN, PURPLE = "1", "2", "3", "4", "5", "6"

TIMELINE_X = 0
TIMELINE_W = 460
HOSTS_X = 700
CARD_W = 300
HEADER_W = 3 * CARD_W + 2 * 20
GAP = 20
GROUP_PAD = 30
GROUP_HEADER = 20  # room for the group label
SVC_COLS = 3
LINE_H = 26
ROW_GAP = 60
IDENT_GAP = 320
IDENT_W = 420

# Service properties worth flagging on the map. Moves to the rule engine in M5.
WEAK_SETTINGS: dict[str, dict[str, str]] = {
    "smb_signing": {
        "not_required": "SMB signing not required",
        "disabled": "SMB signing disabled",
    },
}


@dataclass
class _Node:
    id: str
    type: str
    x: int
    y: int
    width: int
    height: int
    text: str | None = None
    label: str | None = None
    color: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        d: dict[str, Any] = {"id": self.id, "type": self.type, "x": self.x, "y": self.y,
                             "width": self.width, "height": self.height}
        if self.text is not None:
            d["text"] = self.text
        if self.label is not None:
            d["label"] = self.label
        if self.color:
            d["color"] = self.color
        d.update(self.extra)
        return d


def _line_weight(line: str) -> tuple[float, float]:
    """(characters-per-line factor, vertical rows) for one line of markdown.

    Obsidian renders headings larger than body text, so a heading both wraps
    sooner and is taller. Returning both keeps `_height` from underestimating
    cards whose first lines are headings (e.g. the summary card)."""
    if line.startswith("# "):
        return 0.55, 1.9
    if line.startswith("## "):
        return 0.70, 1.5
    if line.startswith("### "):
        return 0.80, 1.3
    return 1.0, 1.0


def _height(text: str, min_h: int = 80, width: int = CARD_W) -> int:
    """Rough rendered height: wrap at ~1 character per 8.5 px of card width."""
    base = max(20, int((width - 30) / 8.5))
    rows = 0.0
    for line in text.splitlines() or [""]:
        cpl_factor, row_factor = _line_weight(line)
        per_line = max(8, int(base * cpl_factor))
        wrapped = max(1, -(-len(line) // per_line))
        rows += wrapped * row_factor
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


VIEWS = ("assets", "chain")


def build(store: Store, view: str = "assets") -> dict[str, Any]:
    """Build a canvas document (no file I/O).

    view="assets": the inventory layout (commands left, hosts/accounts right).
    view="chain":  the attack story, one column per step, with "used" links
                   showing which earlier result each command built on.
    """
    if view == "chain":
        return _build_chain(store)
    return _build_assets(store)


def _build_assets(store: Store) -> dict[str, Any]:
    """Build the canvas document from the current graph (no file I/O)."""
    nodes: list[_Node] = []
    edges: list[dict[str, Any]] = []

    hosts = sorted(store.nodes("host"), key=lambda r: _ip_key(r["key"]))
    host_props = {h["key"]: json.loads(h["props"]) for h in hosts}
    services_by_ip: dict[str, list[dict[str, Any]]] = {}
    for row in store.nodes("service"):
        p = json.loads(row["props"])
        services_by_ip.setdefault(p["ip"], []).append(p)
    identities = {r["key"]: json.loads(r["props"]) for r in store.nodes("identity")}
    access = [json.loads(r["props"]) for r in store.nodes("access")]
    access.sort(key=lambda a: (-_LEVEL_RANK.get(a["level"], 0), a["identity"], _ip_key(a["ip"])))
    access_by_ip: dict[str, list[dict[str, Any]]] = {}
    access_by_ident: dict[str, list[dict[str, Any]]] = {}
    for a in access:
        access_by_ip.setdefault(a["ip"], []).append(a)
        access_by_ident.setdefault(a["identity"], []).append(a)
    domains = sorted(r["key"] for r in store.nodes("domain"))

    host_evidence = {h["key"]: store.evidence_for_node(h["id"]) for h in hosts}

    # What each capture proved about each host, to label the timeline arrows.
    cap_host: dict[tuple[int, str], set[str]] = {}
    cap_conf: dict[tuple[int, str], str] = {}
    ident_evidence: dict[str, list[str]] = {}
    for row in store.observations():
        data = json.loads(row["data"])
        ip = data.get("ip")
        if ip:
            cap_host.setdefault((row["capture_id"], ip), set()).add(row["type"])
            cap_conf[(row["capture_id"], ip)] = stronger(cap_conf.get((row["capture_id"], ip)),
                                                         data.get("confidence") or "parsed")
        if row["type"] == "IdentityFound":
            ikey = _ident_key(data.get("domain"), data["username"])
            ident_evidence.setdefault(ikey, [])
            ref = f"#{row['capture_id']} @ {row['locator']}"
            if ref not in ident_evidence[ikey]:
                ident_evidence[ikey].append(ref)

    def host_name(ip: str) -> str:
        names = host_props.get(ip, {}).get("hostnames") or []
        fq = [n for n in names if "." in n]
        return (fq or names or [ip])[0]

    # --- summary -----------------------------------------------------------
    confirmed = {ip for ip, p in host_props.items() if p.get("confidence") != "mentioned"}
    captures = store.captures()
    summary = [
        f"# {store.meta('engagement') or 'Engagement'}",
        f"**{len(confirmed)}** hosts · **{sum(len(v) for ip, v in services_by_ip.items() if ip in confirmed)}** "
        f"open services · **{len(identities)}** working accounts · **{len(captures)}** commands captured",
    ]
    if len(confirmed) < len(hosts):
        summary.append(f"_+{len(hosts) - len(confirmed)} address(es) only mentioned in command output_")
    if domains:
        summary.append("Domains: " + ", ".join(f"`{d}`" for d in domains))
    if access:
        summary += ["", "## Proven access"]
        for a in access:
            summary.append(f"- {_ident_label(identities.get(a['identity']), a['identity'])} → "
                           f"**{a['level']}** on {host_name(a['ip'])} (`{a['ip']}`)")
    from ..rules import evaluate

    findings = evaluate(store)
    if findings:
        summary += ["", "## Findings"]
        for f in findings:
            summary.append(f"- **{f.severity.capitalize()}** · {f.title} ({len(f.affected)})")
        summary.append("_Details: `cf report`_")
    conflicts = [e for e in store.edges() if e["kind"] == "possible_same_host"]
    if conflicts:
        summary += ["", f"## To review: {len(conflicts)} possible duplicate host(s)"]
    summary_text = "\n".join(summary)
    y = 0
    nodes.append(_Node(f"{PREFIX}summary", "text", TIMELINE_X, y, TIMELINE_W, _height(summary_text, width=TIMELINE_W),
                       text=summary_text, color=PURPLE))
    y += nodes[-1].height + ROW_GAP

    # --- command timeline ----------------------------------------------------
    parsed_caps = {c for c, _ in cap_host}
    artifacts_by_cap: dict[int, list[Any]] = {}
    for a in store.artifacts():
        artifacts_by_cap.setdefault(a.capture_id, []).append(a)
    for cap in captures:
        if cap.kind == "run":
            cmd = " ".join(cap.argv or [])
            title = f"**#{cap.id}** · {cap.tool or 'command'}"
            body = [title, f"`{_display_cmd(cmd)}`", f"{_ts(cap.started_at)} · exit {cap.exit_code}"]
        else:
            names = ", ".join(a.original_name or a.path for a in artifacts_by_cap.get(cap.id, []))
            body = [f"**#{cap.id}** · import", f"`{names}`", _ts(cap.started_at)]
        if cap.note:
            body.append(f"_{cap.note}_")
        if cap.id not in parsed_caps:
            body.append(f"_{unparsed_note(cap)}_")
        text = "\n".join(body)
        nodes.append(_Node(f"{PREFIX}cap-{cap.id}", "text", TIMELINE_X, y, TIMELINE_W, _height(text, width=TIMELINE_W),
                           text=text))
        y += nodes[-1].height + GAP

    # --- hosts ---------------------------------------------------------------
    y = 0
    group_w = HEADER_W + 2 * GROUP_PAD
    for h in hosts:
        p = host_props[h["key"]]
        ip = p["ip"]
        gid = f"{PREFIX}host-{ip}"
        names = p.get("hostnames") or []
        mentioned_only = p.get("confidence") == "mentioned"
        header = [f"## {ip}"]
        if mentioned_only:
            header.append("_Only mentioned in command output; not confirmed by a scan._")
        if names:
            header.append(" · ".join(names))
        details = [x for x in (p.get("os"), p.get("mac") and f"MAC {p['mac']}") if x]
        if details:
            header.append(" · ".join(details))
        for a in access_by_ip.get(ip, []):
            header.append(f"**Access: {_ident_label(identities.get(a['identity']), a['identity'])} "
                          f"({a['level']}, via {', '.join(a['via']) or '?'})**")
        header.append(f"Seen {_ts(p.get('first_seen'))} → {_ts(p.get('last_seen'))}")
        header.append("Evidence: " + "; ".join(
            f"#{e['capture_id']} `{Path(e['path']).name}` @ {e['locator']}" for e in host_evidence[ip]
        ))
        header_text = "\n".join(header)
        hx, hy = HOSTS_X + GROUP_PAD, y + GROUP_PAD + GROUP_HEADER
        has_admin = any(a["level"] in ("admin", "system") for a in access_by_ip.get(ip, []))
        children = [_Node(f"{PREFIX}hosthdr-{ip}", "text", hx, hy, HEADER_W, _height(header_text, 120, width=HEADER_W),
                          text=header_text, color=RED if has_admin else CYAN)]
        cy = hy + children[0].height + GAP

        svcs = sorted(services_by_ip.get(ip, []), key=lambda s: (s["proto"], s["port"]))
        any_flag = False
        for row_start in range(0, len(svcs), SVC_COLS):
            row = svcs[row_start:row_start + SVC_COLS]
            cards = []
            for s in row:
                flags = weak_flags(s)
                any_flag = any_flag or bool(flags)
                lines = [f"**{s['port']}/{s['proto']}** {s.get('name') or '?'}"]
                if s.get("confidence") == "mentioned":
                    lines.append("_mentioned only_")
                prod = " ".join(x for x in (s.get("product"), s.get("version")) if x)
                if prod:
                    lines.append(prod)
                lines += [f"⚠ {f}" for f in flags]
                text = "\n".join(lines)
                cards.append((s, text, RED if flags else None))
            row_h = max(_height(t) for _, t, _ in cards)
            for i, (s, text, color) in enumerate(cards):
                children.append(_Node(
                    f"{PREFIX}svc-{ip}-{s['proto']}-{s['port']}", "text",
                    hx + i * (CARD_W + GAP), cy, CARD_W, row_h, text=text, color=color,
                ))
            cy += row_h + GAP

        gh = cy - y - GAP + GROUP_PAD
        label = ip + (f" · {host_name(ip)}" if names else "")
        if has_admin:
            label += " · ADMIN ACCESS"
        elif mentioned_only:
            label += " · mentioned only"
        nodes.append(_Node(gid, "group", HOSTS_X, y, group_w, gh, label=label,
                           color=RED if (any_flag or has_admin) else None))
        nodes.extend(children)
        y += gh + ROW_GAP

        for (cap_id, cip), types in sorted(cap_host.items()):
            if cip != ip:
                continue
            proved_access = "AccessGained" in types
            edges.append({
                "id": f"{PREFIX}e-cap{cap_id}-{ip}",
                "fromNode": f"{PREFIX}cap-{cap_id}", "fromSide": "right",
                "toNode": gid, "toSide": "left", "toEnd": "arrow",
                "label": "authenticated" if proved_access else
                         ("mentioned" if cap_conf.get((cap_id, ip)) == "mentioned" else "discovered"),
                **({"color": ORANGE} if proved_access else {}),
            })

    # --- identities (right of the hosts) -------------------------------------
    y = 0
    ident_x = HOSTS_X + group_w + IDENT_GAP
    for ikey in sorted(identities, key=lambda k: (-max((_LEVEL_RANK.get(a["level"], 0)
                                                        for a in access_by_ident.get(k, [])), default=0), k)):
        ip_ = identities[ikey]
        lines = [f"### {_ident_label(ip_, ikey)}"]
        kinds = ", ".join(ip_.get("secret_types") or []) or "unknown"
        lines.append(f"Working credential: {kinds}")
        if ip_.get("fingerprints"):
            lines.append("Fingerprint: " + ", ".join(f"`{f}`" for f in ip_["fingerprints"]))
        for a in access_by_ident.get(ikey, []):
            lines.append(f"- **{a['level']}** on {host_name(a['ip'])} (`{a['ip']}`)")
        lines.append(f"First proven {_ts(ip_.get('first_seen'))}")
        if ident_evidence.get(ikey):
            lines.append("Evidence: " + "; ".join(ident_evidence[ikey]))
        text = "\n".join(lines)
        top = max((_LEVEL_RANK.get(a["level"], 0) for a in access_by_ident.get(ikey, [])), default=0)
        nid = f"{PREFIX}ident-{ikey}"
        nodes.append(_Node(nid, "text", ident_x, y, IDENT_W, _height(text, 140, width=IDENT_W), text=text,
                           color=RED if top >= 2 else ORANGE))
        y += nodes[-1].height + GAP
        for a in access_by_ident.get(ikey, []):
            edges.append({
                "id": f"{PREFIX}e-{ikey}@{a['ip']}",
                "fromNode": nid, "fromSide": "left",
                "toNode": f"{PREFIX}host-{a['ip']}", "toSide": "right", "toEnd": "arrow",
                "label": a["level"],
                "color": RED if _LEVEL_RANK.get(a["level"], 0) >= 2 else ORANGE,
            })

    # --- possible duplicates -------------------------------------------------
    by_id = {r["id"]: r["key"] for r in hosts}
    for e in conflicts:
        a, b = by_id.get(e["src"]), by_id.get(e["dst"])
        if a and b:
            reason = json.loads(e["props"] or "{}").get("reason", "same name")
            edges.append({
                "id": f"{PREFIX}e-dup-{a}-{b}",
                "fromNode": f"{PREFIX}host-{a}", "fromSide": "bottom",
                "toNode": f"{PREFIX}host-{b}", "toSide": "top", "toEnd": "none",
                "label": f"same host? {reason} (review)", "color": YELLOW,
            })

    # Groups must come before their children so they render underneath.
    groups = [n for n in nodes if n.type == "group"]
    others = [n for n in nodes if n.type != "group"]
    return {"nodes": [n.to_json() for n in groups + others], "edges": edges}


# --- chain view --------------------------------------------------------------

CHAIN_COL_W = 470   # horizontal distance between a step and the step that built on it
CHAIN_CARD_W = 360
CHAIN_VGAP = 36     # vertical gap between cards stacked in the same column

# Bump when the chain layout algorithm changes, so saved operator positions from
# an older layout are dropped and the canvas re-lays-out cleanly on the next write.
LAYOUT_VERSION = 2

# A value in a command's arguments that an earlier step produced. Tokens are
# split on these so "-u=jdoe" or "DOMAIN\\jdoe" still match a known username.
_TOKEN_SPLIT = re.compile(r"[\\=@:,]")


def _candidates(token: str) -> set[str]:
    out = {token.lower()}
    for part in _TOKEN_SPLIT.split(token):
        if part:
            out.add(part.lower())
    return out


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


def _build_chain(store: Store) -> dict[str, Any]:
    """One column per step: the command, the new facts it produced, and arrows
    from an earlier step's results to the command that used them."""
    nodes: list[_Node] = []
    edges: list[dict[str, Any]] = []
    captures = store.captures()
    if not captures:
        text = f"# {store.meta('engagement') or 'Engagement'}\n\nNo commands captured yet.\n" \
               "Run tools through `cf run` and the chain builds itself."
        nodes.append(_Node(f"{PREFIX}summary", "text", 0, 0, CHAIN_CARD_W, _height(text, width=CHAIN_CARD_W),
                           text=text, color=PURPLE))
        return {"nodes": [n.to_json() for n in nodes], "edges": edges}

    identities = {r["key"]: json.loads(r["props"]) for r in store.nodes("identity")}
    host_props = {r["key"]: json.loads(r["props"]) for r in store.nodes("host")}

    def host_name(ip: str) -> str:
        names = host_props.get(ip, {}).get("hostnames") or []
        fq = [n for n in names if "." in n]
        return (fq or names or [ip])[0]

    # Which step first introduced each node, and which steps later confirmed it.
    intro: dict[tuple[str, str], int] = {}
    touched: dict[int, set[tuple[str, str]]] = {}
    node_props: dict[tuple[str, str], dict[str, Any]] = {}
    for kind in ("host", "service", "access", "domain", "identity"):
        for r in store.nodes(kind):
            caps = sorted({e["capture_id"] for e in store.evidence_for_node(r["id"])})
            if not caps:
                continue
            key = (kind, r["key"])
            intro[key] = caps[0]
            node_props[key] = json.loads(r["props"])
            for c in caps:
                touched.setdefault(c, set()).add(key)

    # First step that mentioned each literal value, for the "used" links.
    first_value: dict[str, int] = {}
    first_host_cap: dict[str, int] = {}   # ip -> first step, for subnet containment
    for row in store.observations():
        d = json.loads(row["data"])
        cap = row["capture_id"]
        for v in _literal_values(d):
            first_value.setdefault(v.lower(), cap)
        if d.get("ip"):
            first_host_cap.setdefault(str(d["ip"]), cap)

    new_by_cap: dict[int, list[tuple[str, str]]] = {}
    for key, cap in intro.items():
        new_by_cap.setdefault(cap, []).append(key)

    artifacts_by_cap: dict[int, list[Any]] = {}
    for a in store.artifacts():
        artifacts_by_cap.setdefault(a.capture_id, []).append(a)

    order = {cap.id: i for i, cap in enumerate(captures)}

    # --- one combined card per step: command on top, new facts below ----------
    text_of: dict[int, str] = {}
    height_of: dict[int, int] = {}
    danger_of: dict[int, bool] = {}
    for cap in captures:
        if cap.kind == "run":
            head = f"**Step {order[cap.id] + 1} · #{cap.id}** · {cap.tool or 'command'}"
            lines = [head, f"`{_display_cmd(' '.join(cap.argv or []))}`",
                     f"{_ts(cap.started_at)} · exit {cap.exit_code}"]
        else:
            names = ", ".join(a.original_name or a.path for a in artifacts_by_cap.get(cap.id, []))
            lines = [f"**Step {order[cap.id] + 1} · #{cap.id}** · import", f"`{names}`", _ts(cap.started_at)]
        if cap.note:
            lines.append(f"_{cap.note}_")
        facts, danger = _found_lines(cap, new_by_cap.get(cap.id, []), node_props,
                                     identities, host_name, cap.id not in touched, header=False)
        confirmed = len(touched.get(cap.id, set())) - len(new_by_cap.get(cap.id, []))
        if confirmed > 0:
            facts.append(f"_confirmed {confirmed} known fact(s)_")
        text_of[cap.id] = "\n".join(lines + ["", *facts])
        height_of[cap.id] = _height(text_of[cap.id], min_h=90, width=CHAIN_CARD_W)
        danger_of[cap.id] = danger

    # --- "used" links: which earlier step each command built on ---------------
    # A command builds on an earlier step when its arguments name something that
    # step produced — an exact IP / hostname / username, or a subnet (CIDR) that
    # contains a host the earlier step discovered. The second case is what turns
    # a flat list of subnet scans into a tree branching off the discovery.
    used_edges: list[tuple[int, int, str]] = []
    parents: dict[int, list[int]] = {}
    for cap in captures:
        if cap.kind != "run":
            continue
        matched: dict[int, set[str]] = {}
        for token in cap.argv or []:
            for cand in _candidates(token):
                src = first_value.get(cand)
                if src is not None and order[src] < order[cap.id]:
                    matched.setdefault(src, set()).add(cand)
            net = _as_network(token)
            if net is not None:
                for ip, src in first_host_cap.items():
                    if order[src] < order[cap.id] and _ip_in(ip, net):
                        matched.setdefault(src, set()).add(str(net))
        for src, values in sorted(matched.items()):
            shown = ", ".join(sorted(values)[:2]) + ("…" if len(values) > 2 else "")
            used_edges.append((src, cap.id, shown))
            parents.setdefault(cap.id, []).append(src)

    # --- branching-tree layout -----------------------------------------------
    # x = how far down the chain a step is (0 for a step that starts a thread);
    # steps that built on an earlier result sit one column to its right, so real
    # attack chains branch out while dead-end attempts stack in the left column.
    depth: dict[int, int] = {}

    def _depth(cid: int) -> int:
        if cid not in depth:
            ps = parents.get(cid)
            depth[cid] = 1 + max(_depth(p) for p in ps) if ps else 0
        return depth[cid]

    for cap in captures:
        _depth(cap.id)
    primary = {cid: max(ps, key=lambda p: (depth[p], order[p])) for cid, ps in parents.items()}

    columns: dict[int, list[int]] = {}
    for cap in captures:
        columns.setdefault(depth[cap.id], []).append(cap.id)
    y_center: dict[int, float] = {}
    for d in sorted(columns):
        ids = columns[d]
        ids.sort(key=lambda c: (y_center.get(primary.get(c, -1), 0.0), order[c]))
        cursor = 0.0
        for c in ids:
            y_center[c] = cursor + height_of[c] / 2
            cursor += height_of[c] + CHAIN_VGAP

    for cap in captures:
        c = cap.id
        nodes.append(_Node(f"{PREFIX}step-{c}", "text", depth[c] * CHAIN_COL_W,
                           int(y_center[c] - height_of[c] / 2), CHAIN_CARD_W, height_of[c],
                           text=text_of[c], color=RED if danger_of[c] else None))

    # tree edges: an earlier result → the command that used it
    for src, dst, label in used_edges:
        edges.append({"id": f"{PREFIX}used-{src}-{dst}", "fromNode": f"{PREFIX}step-{src}",
                      "fromSide": "right", "toNode": f"{PREFIX}step-{dst}", "toSide": "left",
                      "toEnd": "arrow", "color": CYAN, "label": label})
    # faint time thread down the roots (steps that started a thread), so the
    # left column still reads top-to-bottom in the order they were run
    roots = sorted((cap.id for cap in captures if not parents.get(cap.id)), key=lambda c: order[c])
    for a, b in zip(roots, roots[1:]):
        edges.append({"id": f"{PREFIX}then-{a}-{b}", "fromNode": f"{PREFIX}step-{a}",
                      "fromSide": "bottom", "toNode": f"{PREFIX}step-{b}", "toSide": "top", "toEnd": "arrow"})

    return {"nodes": [n.to_json() for n in nodes], "edges": edges}


def _literal_values(data: dict[str, Any]) -> list[str]:
    """Values from an observation that a later command might name on its own line."""
    out: list[str] = []
    if data.get("ip"):
        out.append(str(data["ip"]))
    for h in data.get("hostnames") or []:
        out.append(str(h))
    if data.get("username"):
        out.append(str(data["username"]))
    return out


def _found_lines(cap, new_keys, node_props, identities, host_name, unparsed, header=True) -> tuple[list[str], bool]:
    hosts = sorted((k[1] for k in new_keys if k[0] == "host"), key=_ip_key)
    services = sorted((k[1] for k in new_keys if k[0] == "service"),
                      key=lambda key: (node_props[("service", key)]["proto"],
                                       node_props[("service", key)]["port"]))
    domains = sorted(k[1] for k in new_keys if k[0] == "domain")
    accesses = [k[1] for k in new_keys if k[0] == "access"]
    danger = False
    facts: list[str] = []
    for ip in hosts:
        p = node_props[("host", ip)]
        tag = "" if p.get("confidence") != "mentioned" else " _(mentioned only)_"
        name = host_name(ip)
        facts.append(f"+ host `{ip}`" + (f" · {name}" if name != ip else "") + tag)
    for key in services:
        p = node_props[("service", key)]
        flags = weak_flags(p)
        danger = danger or bool(flags)
        line = f"+ {p['port']}/{p['proto']} {p.get('name') or '?'} on `{p['ip']}`"
        facts.append(line + (f" — ⚠ {flags[0]}" if flags else ""))
    for d in domains:
        facts.append(f"+ domain `{d}`")
    for akey in accesses:
        p = node_props[("access", akey)]
        if p["level"] in ("admin", "system"):
            danger = True
        facts.append(f"+ **{p['level']}** access: {_ident_label(identities.get(p['identity']), p['identity'])} "
                     f"on `{p['ip']}`")
    if not facts:  # nothing new this step
        facts.append(f"_{unparsed_note(cap)}_" if unparsed else "_no new facts (see confirmations)_")
    return ([f"**#{cap.id} found**", *facts] if header else facts), danger


_LEVEL_RANK = {"user": 1, "admin": 2, "system": 3}


def _ident_key(domain: str | None, user: str) -> str:
    return f"{(domain or '.').lower()}\\{user.lower()}"


def _ident_label(props: dict[str, Any] | None, key: str) -> str:
    if not props:
        return key
    return f"{props['domain']}\\{props['username']}" if props.get("domain") else props["username"]


# Command-line options whose next argument is a secret. Shown as *** on the map.
_SECRET_FLAGS = {"-p", "--password", "-H", "--hash", "--hashes", "-k", "--aesKey", "--aes-key"}


def _redact_cmd(cmd: str) -> str:
    parts = cmd.split(" ")
    out = []
    hide_next = False
    for part in parts:
        if hide_next:
            out.append("***")
            hide_next = False
            continue
        out.append(part)
        if part in _SECRET_FLAGS:
            hide_next = True
    return " ".join(out)


# Output flags ChainForge's capture hooks add (e.g. nmap -oX into the workspace).
# They are an implementation detail, so the map and report show the typed command.
_ADDED_OUTPUT_FLAGS = {"-oX", "-oA", "-oJ", "-oN", "-oG"}
_WORKSPACE_MARK = ".chainforge/artifacts"


def _strip_added_output(cmd: str) -> str:
    parts = cmd.split(" ")
    out: list[str] = []
    skip_next = False
    for i, part in enumerate(parts):
        if skip_next:
            skip_next = False
            continue
        if part in _ADDED_OUTPUT_FLAGS and i + 1 < len(parts) and _WORKSPACE_MARK in parts[i + 1]:
            skip_next = True
            continue
        out.append(part)
    return " ".join(out)


def _display_cmd(cmd: str) -> str:
    """What to show for a captured command: hook-added output flags removed, secrets masked."""
    return _redact_cmd(_strip_added_output(cmd))


def unparsed_note(cap) -> str:
    """Why a captured command produced nothing on the map, in plain words."""
    code = cap.exit_code
    if code == 127:
        return "command not found (is the tool installed?)"
    if code not in (0, None):
        return f"command exited with code {code}; no output"
    return "output kept as evidence; no parser for this tool yet"


def _parent(node_id: str) -> str | None:
    """Host group a generated card belongs to, derived from its stable id."""
    if node_id.startswith(f"{PREFIX}hosthdr-"):
        return f"{PREFIX}host-" + node_id[len(f"{PREFIX}hosthdr-"):]
    if node_id.startswith(f"{PREFIX}svc-"):
        ip = node_id[len(f"{PREFIX}svc-"):].rsplit("-", 2)[0]
        return f"{PREFIX}host-{ip}"
    return None


def merge_with_existing(
    new: dict[str, Any], old: dict[str, Any] | None, state: dict[str, Any] | None = None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Combine a fresh layout with the operator's changes to the previous file.

    ``state`` remembers what ChainForge wrote last time (``written``) and which
    generated nodes the operator has placed by hand (``pinned``). A node counts
    as moved by the operator only if its position differs from what we wrote;
    untouched nodes always get the fresh layout, so new cards never land on
    top of stale ones. A card that moved together with its host box is not
    pinned on its own: it follows the box and keeps the fresh inner layout.

    Hand-made nodes and edges (ids without the ``cf-`` prefix) are kept as is,
    except edges whose ends no longer exist.

    Returns (document, new state).
    """
    state = state or {}
    written: dict[str, list[int]] = state.get("written", {})
    pinned: dict[str, list[int]] = dict(state.get("pinned", {}))
    old = old or {"nodes": [], "edges": []}
    old_nodes = {n["id"]: n for n in old.get("nodes", []) if "id" in n}

    def delta(nid: str) -> tuple[int, int] | None:
        o, w = old_nodes.get(nid), written.get(nid)
        if o is None or w is None:
            return None
        return (o["x"] - w[0], o["y"] - w[1])

    # 1. Learn what the operator moved since our last write.
    for nid, o in old_nodes.items():
        if not nid.startswith(PREFIX):
            continue
        d = delta(nid)
        if d is None or d == (0, 0):
            continue
        parent = _parent(nid)
        if parent and delta(parent) == d:
            continue  # dragged along with its host box
        pinned[nid] = [o["x"], o["y"]]

    # 2. Apply pins to the fresh layout.
    shift: dict[str, tuple[int, int]] = {}
    for n in new["nodes"]:
        if n["type"] == "group" and n["id"] in pinned:
            px, py = pinned[n["id"]]
            shift[n["id"]] = (px - n["x"], py - n["y"])

    merged = []
    for n in new["nodes"]:
        n = dict(n)
        prev = old_nodes.get(n["id"])
        if n["id"] in pinned:
            n["x"], n["y"] = pinned[n["id"]]
            if prev and n["type"] == "group":
                n["width"] = max(n["width"], prev.get("width", 0))
                n["height"] = max(n["height"], prev.get("height", 0))
        elif _parent(n["id"]) in shift:
            dx, dy = shift[_parent(n["id"])]
            n["x"] += dx
            n["y"] += dy
        merged.append(n)

    live_ids = {n["id"] for n in merged}
    new_state = {
        "written": {n["id"]: [n["x"], n["y"]] for n in merged},
        "pinned": {k: v for k, v in pinned.items() if k in live_ids},
    }

    hand_nodes = [n for n in old.get("nodes", []) if not str(n.get("id", "")).startswith(PREFIX)]
    nodes = merged + hand_nodes
    ids = {n["id"] for n in nodes}
    hand_edges = [
        e for e in old.get("edges", [])
        if not str(e.get("id", "")).startswith(PREFIX)
        and e.get("fromNode") in ids and e.get("toNode") in ids
    ]
    groups = [n for n in nodes if n.get("type") == "group"]
    rest = [n for n in nodes if n.get("type") != "group"]
    return {"nodes": groups + rest, "edges": new["edges"] + hand_edges}, new_state


def write(store: Store, path: Path, view: str = "assets", relayout: bool = False) -> dict[str, int]:
    old = None
    if path.is_file():
        try:
            old = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            old = None  # unreadable: overwrite rather than fail the capture
    state_key = f"canvas_state:{view}:{path.resolve()}"
    try:
        state = json.loads(store.meta(state_key) or "{}")
    except json.JSONDecodeError:
        state = {}
    # Drop saved operator positions when asked, or when the layout algorithm has
    # changed under them — otherwise stale positions scatter the fresh layout.
    if relayout or (view == "chain" and state.get("layout_version") != LAYOUT_VERSION):
        old, state = None, {}
    doc, state = merge_with_existing(build(store, view), old, state)
    if view == "chain":
        state["layout_version"] = LAYOUT_VERSION
    store.set_meta(state_key, json.dumps(state, sort_keys=True))
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".cf-", suffix=".canvas")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent="\t", ensure_ascii=False)
    os.replace(tmp, path)  # atomic: Obsidian never sees a half-written file
    return {"nodes": len(doc["nodes"]), "edges": len(doc["edges"])}
