"""Per-tool capture hooks.

A hook may rewrite the command line before it runs so the tool also writes a
machine-readable file into the capture directory (parsers prefer that over
scraping terminal text). Hooks must be transparent: the operator still sees
the normal terminal output, and every rewrite is announced.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable


@dataclass
class Prepared:
    argv: list[str]
    tool: str | None
    expected_files: list[Path] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


Hook = Callable[[list[str], Path], Prepared]


def tool_name(argv: list[str]) -> str:
    """Name of the executable, skipping common prefixes like sudo/proxychains."""
    skip = {"sudo", "proxychains", "proxychains4", "env", "time", "nice"}
    for arg in argv:
        base = os.path.basename(arg)
        if base in skip or "=" in arg or arg.startswith("-"):
            continue
        return base
    return os.path.basename(argv[0]) if argv else ""


def _nmap(argv: list[str], outdir: Path) -> Prepared:
    # Respect any output option the operator already chose.
    has_xml = any(a in ("-oX", "-oA") or a.startswith(("-oX", "-oA")) for a in argv)
    if has_xml:
        return Prepared(
            argv,
            "nmap",
            notes=["nmap already writes XML; import that file with `cf import` if it is outside the workspace"],
        )
    xml = outdir / "nmap.xml"
    return Prepared(
        [*argv, "-oX", str(xml)],
        "nmap",
        expected_files=[xml],
        notes=[f"added `-oX {xml}` so the scan can be parsed"],
    )


HOOKS: dict[str, Hook] = {
    "nmap": _nmap,
}


def prepare(argv: list[str], outdir: Path) -> Prepared:
    name = tool_name(argv)
    hook = HOOKS.get(name)
    if hook is None:
        return Prepared(list(argv), name or None)
    return hook(list(argv), outdir)
