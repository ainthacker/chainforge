"""`cf` command-line entry point."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path

from . import __version__
from .export.canvas import _redact_cmd
from .workspace import Workspace, WorkspaceError


def _err(msg: str) -> None:
    print(f"cf: {msg}", file=sys.stderr)


def _analyze(ws: Workspace, force: bool = False) -> None:
    """Parse new artifacts and rebuild the graph; report a one-line summary."""
    from .parsers import parse_pending
    from .resolver import rebuild

    results = parse_pending(ws, force=force)
    for r in results:
        if r.error:
            _err(f"artifact {r.artifact_id}: {r.parser} failed: {r.error}")
    parsed = [r for r in results if not r.error]
    if not parsed and not force:
        return
    stats = rebuild(ws.store)
    obs = sum(r.observations for r in parsed)
    _err(
        f"parsed {len(parsed)} artifact(s), {obs} observation(s) -> "
        f"graph: {stats['hosts']} hosts, {stats['services']} services"
    )


def _canvas_targets(ws: Workspace) -> list[dict]:
    """Live canvas files to refresh: [{path, view}]. Reads legacy single-path too."""
    import json

    raw = ws.store.meta("canvas_targets")
    if raw:
        try:
            return [t for t in json.loads(raw) if t.get("path")]
        except json.JSONDecodeError:
            return []
    legacy = ws.store.meta("canvas_path")
    return [{"path": legacy, "view": "assets"}] if legacy else []


def _refresh_canvas(ws: Workspace) -> None:
    """Re-export every live canvas the operator turned on with `cf canvas`."""
    from .export import canvas

    for t in _canvas_targets(ws):
        try:
            canvas.write(ws.store, Path(t["path"]), t.get("view", "assets"))
        except OSError as e:
            _err(f"could not update canvas {t['path']}: {e}")


def cmd_canvas(args: argparse.Namespace) -> int:
    import json

    from .export import canvas

    ws = Workspace.find()
    try:
        if args.off:
            ws.store.set_meta("canvas_targets", "[]")
            ws.store.set_meta("canvas_path", "")
            print("Live canvas updates turned off.")
            return 0
        view = args.view
        if args.output:
            path = Path(args.output).expanduser().resolve()
        else:
            suffix = "" if view == "assets" else f"-{view}"
            path = (ws.root.parent / f"{ws.engagement}{suffix}.canvas").resolve()
        if path.suffix != ".canvas":
            _err("the output file must end in .canvas")
            return 2
        stats = canvas.write(ws.store, path, view, relayout=args.relayout)
        print(f"Wrote {path} ({view} view, {stats['nodes']} nodes, {stats['edges']} edges)")
        if not args.once:
            targets = [t for t in _canvas_targets(ws) if Path(t["path"]).resolve() != path]
            targets.append({"path": str(path), "view": view})
            ws.store.set_meta("canvas_targets", json.dumps(targets))
            ws.store.set_meta("canvas_path", "")  # migrated into canvas_targets
            print("It updates after every `cf run` / `cf import`. Keep it inside your Obsidian vault to view it.")
    finally:
        ws.close()
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    ws = Workspace.init(Path(args.dir).expanduser(), args.name)
    print(f"Initialized engagement '{args.name}' in {ws.root.resolve()}")
    print("Engagement data stays local. Keep this directory out of version control.")
    ws.close()
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    from .capture import run

    argv = list(args.command)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        _err("usage: cf run [--note TEXT] -- <command> [args...]")
        return 2
    ws = Workspace.find()
    try:
        result = run(ws, argv, note=args.note, announce=lambda m: _err(m))
        _analyze(ws)
        _refresh_canvas(ws)
    finally:
        ws.close()
    _err(f"captured #{result.capture_id} ({len(result.artifact_ids)} artifacts, exit {result.exit_code})")
    return result.exit_code


def cmd_import(args: argparse.Namespace) -> int:
    ws = Workspace.find()
    try:
        for f in args.files:
            capture_id, artifact_id = ws.import_file(Path(f), note=args.note)
            print(f"imported {f} as capture #{capture_id} (artifact {artifact_id})")
        _analyze(ws)
        _refresh_canvas(ws)
    finally:
        ws.close()
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    ws = Workspace.find()
    try:
        c = ws.store.counts()
        print(f"Engagement : {ws.engagement}")
        print(f"Workspace  : {ws.root}")
        print(f"Captures   : {c['captures']}   Artifacts: {c['artifacts']}")
        print(f"Observations: {c['observations']}   Nodes: {c['nodes']}   Edges: {c['edges']}")
        if c["open_conflicts"]:
            print(f"Open conflicts: {c['open_conflicts']} (review with `cf conflicts`)")
    finally:
        ws.close()
    return 0


def cmd_log(args: argparse.Namespace) -> int:
    ws = Workspace.find()
    try:
        for cap in ws.store.captures():
            what = _redact_cmd(" ".join(cap.argv)) if cap.argv else (cap.note or "")
            if cap.kind == "import":
                names = ", ".join(a.original_name or a.path for a in ws.store.artifacts(cap.id))
                what = f"import {names}"
            code = "" if cap.exit_code is None else f" [exit {cap.exit_code}]"
            tool = f"{cap.tool}: " if cap.tool else ""
            print(f"#{cap.id:<4} {cap.started_at}  {tool}{what}{code}")
    finally:
        ws.close()
    return 0


def cmd_parse(args: argparse.Namespace) -> int:
    ws = Workspace.find()
    try:
        _analyze(ws, force=args.force)
        _refresh_canvas(ws)
    finally:
        ws.close()
    return 0


def cmd_hosts(args: argparse.Namespace) -> int:
    ws = Workspace.find()
    try:
        services: dict[str, list] = {}
        for svc in ws.store.nodes("service"):
            props = json.loads(svc["props"])
            services.setdefault(props["ip"], []).append(props)
        hosts = sorted(ws.store.nodes("host"), key=lambda h: _ip_sort_key(json.loads(h["props"])["ip"]))
        access_by_ip: dict[str, list] = {}
        for row in ws.store.nodes("access"):
            a = json.loads(row["props"])
            access_by_ip.setdefault(a["ip"], []).append(a)
        if not hosts:
            print("No hosts yet. Capture a scan with `cf run -- nmap ...` or `cf import scan.xml`.")
        for h in hosts:
            props = json.loads(h["props"])
            names = ", ".join(props.get("hostnames") or [])
            os_ = f"  [{props['os']}]" if props.get("os") else ""
            print(f"{props['ip']}{'  ' + names if names else ''}{os_}")
            for s in sorted(services.get(props["ip"], []), key=lambda s: (s["proto"], s["port"])):
                desc = " ".join(x for x in (s.get("product"), s.get("version")) if x)
                flags = " ".join(f"{k}={v}" for k, v in sorted(s["props"].items()))
                line = f"    {s['port']:>5}/{s['proto']:<3} {s.get('name') or '?':<14} {desc}"
                print(line.rstrip() + (f"  ({flags})" if flags else ""))
            for a in access_by_ip.get(props["ip"], []):
                print(f"    access: {a['identity']} ({a['level']}, via {', '.join(a['via'])})")
            if args.evidence:
                for ev in ws.store.evidence_for_node(h["id"]):
                    print(f"    evidence: capture #{ev['capture_id']} {ev['path']} @ {ev['locator']}")
    finally:
        ws.close()
    return 0


def cmd_access(args: argparse.Namespace) -> int:
    ws = Workspace.find()
    try:
        rows = [json.loads(r["props"]) for r in ws.store.nodes("access")]
        if not rows:
            print("No proven access yet.")
        rank = {"user": 1, "admin": 2, "system": 3}
        for a in sorted(rows, key=lambda a: (-rank.get(a["level"], 0), a["identity"], _ip_sort_key(a["ip"]))):
            print(f"{a['level']:<6} {a['identity']:<30} {a['ip']:<16} via {', '.join(a['via'])}  "
                  f"(first {a.get('first_seen') or '?'})")
    finally:
        ws.close()
    return 0


def cmd_conflicts(args: argparse.Namespace) -> int:
    ws = Workspace.find()
    try:
        keys = {r["id"]: r["key"] for r in ws.store.nodes("host")}
        found = [e for e in ws.store.edges() if e["kind"] == "possible_same_host"]
        if not found:
            print("No possible duplicate hosts.")
        for e in found:
            reason = json.loads(e["props"] or "{}").get("reason", "")
            print(f"{keys[e['src']]}  <->  {keys[e['dst']]}   {reason}")
        if found:
            print("These were NOT merged. Check whether they are one machine with two addresses.")
    finally:
        ws.close()
    return 0


def cmd_findings(args: argparse.Namespace) -> int:
    from .rules import evaluate

    ws = Workspace.find()
    try:
        findings = evaluate(ws.store)
        if not findings:
            print("No findings yet.")
        for f in findings:
            print(f"[{f.severity.upper():<8}] {f.title}")
            for a in f.affected:
                print(f"             {a}")
    finally:
        ws.close()
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from .export import report

    ws = Workspace.find()
    try:
        path = Path(args.output).expanduser().resolve() if args.output else \
            (ws.root.parent / f"{ws.engagement}-report.md").resolve()
        report.write(ws.store, path)
        print(f"Wrote {path}")
    finally:
        ws.close()
    return 0


def cmd_mappings(args: argparse.Namespace) -> int:
    from .parsers import generic, mapping, pick_parser, registry

    try:
        ws = Workspace.find()
    except WorkspaceError:
        ws = None  # listing and testing work outside a workspace too
    try:
        parsers, errors = registry(ws)
        if args.test:
            sample = Path(args.test).expanduser()
            if not sample.is_file():
                _err(f"not a file: {sample}")
                return 2
            p = pick_parser(sample, parsers)
            if p is None:
                p = generic if generic.detect(sample) else None
            if p is None:
                print("No parser recognises this file.")
                return 1
            obs = list(p.parse(sample))
            print(f"Recognised by {p.NAME}@{p.VERSION}: {len(obs)} observation(s)")
            for o in obs[: args.limit]:
                fields = ", ".join(f"{k}={v}" for k, v in o.data().items() if v not in (None, "", [], {}))
                print(f"  {o.TYPE:<12} {o.locator:<12} {fields}")
            if len(obs) > args.limit:
                print(f"  ... {len(obs) - args.limit} more")
            return 0
        print("Parsers, in the order they are tried:")
        for p in parsers:
            if isinstance(p, mapping.Mapping):
                print(f"  {p.NAME:<22} mapping  {p.source}")
            else:
                print(f"  {p.NAME:<22} built-in")
        print(f"  {'generic':<22} fallback (addresses mentioned in text)")
        print(f"\nAdd your own: {mapping.user_dir()}/<tool>.toml (all engagements)")
        if ws is not None:
            print(f"           or {ws.root / 'mappings'}/<tool>.toml (this engagement)")
        print(f"Template:     {mapping.builtin_dir() / 'TEMPLATE.toml.example'}")
        for e in errors:
            _err(f"mapping skipped: {e}")
    finally:
        if ws is not None:
            ws.close()
    return 0


def _ip_sort_key(ip: str):
    try:
        return (0, ipaddress.ip_address(ip))
    except ValueError:
        return (1, ip)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cf", description="ChainForge: evidence-first attack-chain recorder."
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create an engagement workspace in a directory")
    s.add_argument("name", help="engagement name")
    s.add_argument("--dir", default=".", help="parent directory (default: current)")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("run", help="run a tool and capture its output")
    s.add_argument("--note", help="free-text note attached to the capture")
    s.add_argument("command", nargs=argparse.REMAINDER, help="-- <command> [args...]")
    s.set_defaults(func=cmd_run)

    s = sub.add_parser("import", help="import output files produced elsewhere")
    s.add_argument("files", nargs="+")
    s.add_argument("--note")
    s.set_defaults(func=cmd_import)

    s = sub.add_parser("status", help="show workspace summary")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("log", help="list captures in order")
    s.set_defaults(func=cmd_log)

    s = sub.add_parser("parse", help="parse captured artifacts and rebuild the graph")
    s.add_argument("--force", action="store_true", help="re-parse everything")
    s.set_defaults(func=cmd_parse)

    s = sub.add_parser("canvas", help="export the attack map as an Obsidian Canvas, kept up to date")
    s.add_argument("-o", "--output", help="path of the .canvas file (default: <engagement>[-<view>].canvas)")
    s.add_argument("--view", choices=("assets", "chain"), default="assets",
                   help="assets: inventory layout (default). chain: one column per step, with 'used' links")
    s.add_argument("--once", action="store_true", help="write once; do not keep it updated")
    s.add_argument("--off", action="store_true", help="stop updating every live canvas")
    s.add_argument("--relayout", action="store_true",
                   help="re-lay-out from scratch, discarding any positions you moved in Obsidian")
    s.set_defaults(func=cmd_canvas)

    s = sub.add_parser("findings", help="list findings proven by the captured evidence")
    s.set_defaults(func=cmd_findings)

    s = sub.add_parser("report", help="write a Markdown report (summary, chain, findings, evidence)")
    s.add_argument("-o", "--output", help="path of the .md file (default: <engagement>-report.md)")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("mappings", help="list parsers and mapping files; test one on a sample")
    s.add_argument("--test", metavar="FILE", help="show what would be parsed from FILE (nothing is imported)")
    s.add_argument("--limit", type=int, default=20, help="observations to show with --test")
    s.set_defaults(func=cmd_mappings)

    s = sub.add_parser("access", help="list proven access (account -> host, level)")
    s.set_defaults(func=cmd_access)

    s = sub.add_parser("conflicts", help="hosts that might be the same machine (never auto-merged)")
    s.set_defaults(func=cmd_conflicts)

    s = sub.add_parser("hosts", help="list discovered hosts and services")
    s.add_argument("--evidence", action="store_true", help="show where each host came from")
    s.set_defaults(func=cmd_hosts)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except WorkspaceError as e:
        _err(str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
