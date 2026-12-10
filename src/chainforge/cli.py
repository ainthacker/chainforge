"""`cf` command-line entry point.

All a pentester needs:

    cf <tool> [args]          run a tool, keep its output, update the attack map
    cf import <file>...       add output produced elsewhere, update the map
    cf report                 write the Markdown report
    cf new [label]            start a new session (folder named after the time)
    cf sessions               list sessions;  cf use <n|name>  switches

Every terminal writes to the same current session, whatever directory it is in.
The first `cf <tool>` starts a session if there is none. Sessions live in
~/chainforge/ (or $CHAINFORGE_HOME); each holds its map, report and evidence.

`cf <tool>` becomes `cf run -- <tool>` internally (`run` still works but is not
shown in the help). `cf --note TEXT <tool>` adds a note; `cf -- <tool>` runs a
tool named like a cf command.
"""

from __future__ import annotations

import argparse
import contextlib
import sys
from pathlib import Path

from . import __version__
from .workspace import (Workspace, WorkspaceError, current_session, list_sessions, new_session,
                        sessions_home, set_current)


def _err(msg: str) -> None:
    print(f"cf: {msg}", file=sys.stderr)


def _open_or_start() -> Workspace:
    """The current session; a new one if there is none yet."""
    try:
        return Workspace.find()
    except WorkspaceError:
        pass
    ws = new_session()
    _err(f"new session {ws.engagement}  ({ws.folder})")
    return ws


@contextlib.contextmanager
def _locked(ws: Workspace):
    """One terminal at a time rebuilds the map (others wait a moment)."""
    try:
        import fcntl
    except ImportError:      # not POSIX: no locking
        yield
        return
    with open(ws.root / "lock", "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _update(ws: Workspace) -> None:
    """Parse new output, rebuild the graph and redraw the map."""
    from .export import canvas
    from .parsers import parse_pending, registry
    from .resolver import rebuild

    for e in registry(ws)[1]:
        _err(f"mapping skipped: {e}")
    path = ws.folder / f"{ws.engagement}.canvas"
    with _locked(ws):
        for r in parse_pending(ws):
            if r.error:
                _err(f"could not read artifact {r.artifact_id} ({r.parser}): {r.error}")
        rebuild(ws.store)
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
        _err("usage: cf <tool> [args...]   (or: cf --note TEXT <tool> ...)")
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
        path = ws.folder / f"{ws.engagement}-report.md"
        report.write(ws.store, path)
        print(f"Wrote {path}")
    finally:
        ws.close()
    return 0


def cmd_new(args: argparse.Namespace) -> int:
    ws = new_session(args.label)
    try:
        print(f"New session {ws.engagement}: every terminal now writes here.")
        print(f"Map: {ws.folder / (ws.engagement + '.canvas')}")
    finally:
        ws.close()
    return 0


def _step_count(folder: Path) -> int:
    try:
        ws = Workspace.open(folder)
    except WorkspaceError:
        return 0
    try:
        return len(ws.store.captures())
    finally:
        ws.close()


def cmd_sessions(args: argparse.Namespace) -> int:
    found, current = list_sessions(), current_session()
    if not found:
        print(f"No sessions yet in {sessions_home()}. `cf <tool>` or `cf new` starts one.")
        return 0
    for i, folder in enumerate(found, 1):
        mark = "*" if current and folder.resolve() == current.resolve() else " "
        n = _step_count(folder)
        print(f"{mark} {i:>2}  {folder.name:<34} {n:>3} step{'' if n == 1 else 's'}")
    if current and all(current.resolve() != f.resolve() for f in found):
        print(f"* current: {current}")
    print(f"\nIn {sessions_home()}. Switch with `cf use <number or name>`.")
    return 0


def cmd_use(args: argparse.Namespace) -> int:
    found = list_sessions()
    want = args.session
    if want.isdigit() and 1 <= int(want) <= len(found):
        match = [found[int(want) - 1]]
    else:
        exact = [f for f in found if f.name == want]
        match = exact or [f for f in found if want.lower() in f.name.lower()]
        if not match and Path(want).expanduser().is_dir():
            match = [Path(want).expanduser()]
    if len(match) != 1:
        _err(f"{'several sessions match' if match else 'no session matches'} '{want}'; see `cf sessions`")
        return 1
    ws = Workspace.open(match[0])
    ws.close()
    set_current(match[0])
    print(f"Now using {match[0].name}: every terminal writes here.")
    return 0


HELP = f"""\
ChainForge {__version__}: see your attack chain and findings.

  cf <tool> [args...]        run a tool, keep its output, update the map
  cf --note TEXT <tool> ...  the same, with your own note on the step
  cf import FILE...          add output files produced elsewhere
  cf report                  write the Markdown report

  cf new [label]             start a new session
  cf sessions                list sessions (* = current)
  cf use <n|name>            switch every terminal to another session

  cf -- <tool> ...           run a tool whose name is a cf command (e.g. one called "report")
  cf --version               show the version

Example:  cf nmap -sV 10.10.10.0/24
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cf", description="ChainForge: see your attack chain and findings.",
        usage="cf <tool> [args...]  |  cf import FILE...  |  cf report  |  cf new [label]  |  "
              "cf sessions  |  cf use <n|name>",
        epilog="Example: cf nmap -sV 10.10.10.0/24")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("run")   # internal: `cf <tool>` becomes `cf run -- <tool>`
    s.add_argument("--note", help="your own note for this step")
    s.add_argument("command", nargs=argparse.REMAINDER, help="-- <command> [args...]")
    s.set_defaults(func=cmd_run)

    s = sub.add_parser("import", help="add output files produced elsewhere")
    s.add_argument("files", nargs="+")
    s.add_argument("--note")
    s.set_defaults(func=cmd_import)

    s = sub.add_parser("report", help="write the Markdown report")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("new", help="start a new session (folder named after the time)")
    s.add_argument("label", nargs="?", help="optional name added after the time, e.g. forest")
    s.set_defaults(func=cmd_new)

    s = sub.add_parser("sessions", help="list sessions (* = current)")
    s.set_defaults(func=cmd_sessions)

    s = sub.add_parser("use", help="switch every terminal to another session")
    s.add_argument("session", help="number from `cf sessions`, or (part of) its name")
    s.set_defaults(func=cmd_use)
    return p


COMMANDS = {"run", "import", "report", "new", "sessions", "use"}


def _expand(argv: list[str]) -> list[str]:
    """`cf nmap -sV x` -> `cf run -- nmap -sV x`. cf's own commands and options pass through."""
    note: list[str] = []
    if argv and argv[0].startswith("--note="):
        note, argv = ["--note", argv[0].split("=", 1)[1]], argv[1:]
    elif argv and argv[0] == "--note" and len(argv) >= 2:
        note, argv = ["--note", argv[1]], argv[2:]
    if not note and (not argv or argv[0] in COMMANDS or argv[0] in ("-h", "--help", "--version")):
        return argv
    if argv and argv[0] == "--":
        argv = argv[1:]
    return ["run", *note, "--", *argv]


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw or raw[0] in ("-h", "--help", "help"):
        print(HELP, end="")
        return 0 if raw else 2
    args = build_parser().parse_args(_expand(raw))
    try:
        return args.func(args)
    except WorkspaceError as e:
        _err(str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
