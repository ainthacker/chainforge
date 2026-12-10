"""`cf` command-line entry point.

All a pentester needs:

    cf <tool> [args]          run a tool, keep its output, update the attack map
    cf import <file>...       add output produced elsewhere, update the map
    cf report                 write the Markdown report

`cf <tool>` is short for `cf run -- <tool>` (the long form still works, and is
needed only for a tool literally named "import", "report" or "run"). The first
capture in a folder starts the engagement there; the map (`<engagement>.canvas`)
is rewritten after every capture.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .workspace import Workspace, WorkspaceError

# Optional: where maps and reports go (e.g. a folder inside your Obsidian vault).
# Without it they are written into the engagement folder.
OUT_ENV = "CHAINFORGE_MAP_DIR"


def _err(msg: str) -> None:
    print(f"cf: {msg}", file=sys.stderr)


def _open_or_start() -> Workspace:
    """The engagement for this folder; started here on first use."""
    try:
        return Workspace.find()
    except WorkspaceError:
        pass
    here = Path.cwd().resolve()
    if here in (Path.home().resolve(), Path(here.anchor)):
        raise WorkspaceError(
            "run cf inside a folder for this engagement, e.g.  mkdir acme && cd acme"
        )
    ws = Workspace.init(here, here.name)
    _err(f"new engagement '{here.name}' in {here}")
    return ws


def _out_dir(ws: Workspace) -> Path:
    custom = os.environ.get(OUT_ENV)
    d = Path(custom).expanduser() if custom else ws.root.parent
    d.mkdir(parents=True, exist_ok=True)
    return d.resolve()


def _update(ws: Workspace) -> None:
    """Parse new output, rebuild the graph and redraw the map."""
    from .export import canvas
    from .parsers import parse_pending, registry
    from .resolver import rebuild

    for e in registry(ws)[1]:
        _err(f"mapping skipped: {e}")
    for r in parse_pending(ws):
        if r.error:
            _err(f"could not read artifact {r.artifact_id} ({r.parser}): {r.error}")
    rebuild(ws.store)
    path = _out_dir(ws) / f"{ws.engagement}.canvas"
    try:
        canvas.write(ws.store, path)
    except OSError as e:
        _err(f"could not write the map {path}: {e}")
        return
    _err(f"map: {path}")


def cmd_run(args: argparse.Namespace) -> int:
    from .capture import run

    argv = list(args.command)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        _err("usage: cf <command> [args...]   (or: cf run --note TEXT -- <command> ...)")
        return 2
    ws = _open_or_start()
    try:
        result = run(ws, argv, note=args.note, announce=_err)
        _update(ws)
    finally:
        ws.close()
    return result.exit_code


def cmd_import(args: argparse.Namespace) -> int:
    ws = _open_or_start()
    try:
        for f in args.files:
            ws.import_file(Path(f), note=args.note)
            _err(f"imported {f}")
        _update(ws)
    finally:
        ws.close()
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from .export import report

    ws = Workspace.find()
    try:
        path = _out_dir(ws) / f"{ws.engagement}-report.md"
        report.write(ws.store, path)
        print(f"Wrote {path}")
    finally:
        ws.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cf", description="ChainForge: see your attack chain and findings.",
        usage="cf <tool> [args...]  |  cf import FILE...  |  cf report",
        epilog="Example: cf nmap -sV 10.10.10.0/24")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("run", help="run a tool, keep its output, update the attack map")
    s.add_argument("--note", help="your own note for this step")
    s.add_argument("command", nargs=argparse.REMAINDER, help="-- <command> [args...]")
    s.set_defaults(func=cmd_run)

    s = sub.add_parser("import", help="add output files produced elsewhere")
    s.add_argument("files", nargs="+")
    s.add_argument("--note")
    s.set_defaults(func=cmd_import)

    s = sub.add_parser("report", help="write the Markdown report")
    s.set_defaults(func=cmd_report)
    return p


COMMANDS = {"run", "import", "report"}


def _expand(argv: list[str]) -> list[str]:
    """`cf nmap -sV x` -> `cf run -- nmap -sV x`. cf's own commands and options pass through."""
    if not argv or argv[0] in COMMANDS or argv[0] in ("-h", "--help", "--version"):
        return argv
    if argv[0] == "--":
        argv = argv[1:]
    return ["run", "--", *argv]


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(_expand(list(sys.argv[1:] if argv is None else argv)))
    try:
        return args.func(args)
    except WorkspaceError as e:
        _err(str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
