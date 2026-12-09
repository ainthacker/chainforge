"""Parser registry.

A parser module exposes ``NAME``, ``VERSION``, ``detect(path) -> bool`` and
``parse(path) -> Iterable[Observation]``. Parsers read one artifact and emit
observations; they never touch the graph.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

from ..store import Artifact
from ..workspace import Workspace
from . import netexec, nmap_xml
from .base import ParseError

PARSERS: list[ModuleType] = [nmap_xml, netexec]

__all__ = ["ParseError", "PARSERS", "parse_artifact", "parse_pending", "pick_parser"]


@dataclass
class ParseResult:
    artifact_id: int
    parser: str | None
    observations: int
    error: str | None = None


def pick_parser(path: Path) -> ModuleType | None:
    for p in PARSERS:
        try:
            if p.detect(path):
                return p
        except OSError:
            return None
    return None


def parse_artifact(ws: Workspace, artifact: Artifact) -> ParseResult:
    path = ws.root / artifact.path
    parser = pick_parser(path)
    if parser is None:
        return ParseResult(artifact.id, None, 0)
    tag = f"{parser.NAME}@{parser.VERSION}"
    try:
        observations = list(parser.parse(path))
    except ParseError as e:
        return ParseResult(artifact.id, tag, 0, str(e))
    # Console output has no per-line timestamps: fall back to when the command ran.
    started = {c.id: c.started_at for c in ws.store.captures()}.get(artifact.capture_id)
    for o in observations:
        if o.observed_at is None:
            o.observed_at = started
    ws.store.replace_observations(artifact.id, observations, parsed_by=tag)
    return ParseResult(artifact.id, tag, len(observations))


def parse_pending(ws: Workspace, force: bool = False) -> list[ParseResult]:
    """Parse artifacts not yet parsed by the current parser version (or all, with force)."""
    results = []
    for art in ws.store.artifacts():
        if art.role == "stderr":
            continue
        parser = pick_parser(ws.root / art.path)
        if parser is None:
            continue
        if not force and art.parsed_by == f"{parser.NAME}@{parser.VERSION}":
            continue
        results.append(parse_artifact(ws, art))
    return results
