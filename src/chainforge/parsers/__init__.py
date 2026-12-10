"""Parser registry.

Three kinds of parser, tried in this order for every artifact:

1. Hand-written parsers (``nmap_xml``, ``netexec``): exact, for the core tools.
2. Mapping files (TOML, see ``mapping.py``): declarative, for tools with
   JSON / JSONL / CSV output. Built-in, per user, or per engagement.
3. The generic extractor: a fallback that only records addresses *mentioned*
   in text output. It runs only for captures no other parser understood.

A parser exposes ``NAME``, ``VERSION``, ``detect(path) -> bool`` and
``parse(path) -> Iterable[Observation]``. Parsers read one artifact and emit
observations; they never touch the graph.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..store import Artifact
from ..workspace import Workspace
from . import generic, mapping, netexec, nmap_xml
from .base import ParseError

BUILTIN: list[Any] = [nmap_xml, netexec]

__all__ = ["ParseError", "ParseResult", "parse_artifact", "parse_pending", "pick_parser", "registry"]


@dataclass
class ParseResult:
    artifact_id: int
    parser: str | None
    observations: int
    error: str | None = None


def registry(ws: Workspace | None = None) -> tuple[list[Any], list[str]]:
    """Specific parsers in priority order, plus any mapping-file load errors."""
    extra = [ws.root / "mappings"] if ws is not None else []
    maps, errors = mapping.discover(extra)
    return [*BUILTIN, *maps], errors


def pick_parser(path: Path, parsers: list[Any] | None = None) -> Any | None:
    """The first specific parser that recognises the file (never the generic one)."""
    for p in parsers if parsers is not None else registry()[0]:
        try:
            if p.detect(path):
                return p
        except OSError:
            return None
    return None


def _tag(parser: Any) -> str:
    return f"{parser.NAME}@{parser.VERSION}"


def parse_artifact(ws: Workspace, artifact: Artifact, parser: Any) -> ParseResult:
    path = ws.root / artifact.path
    tag = _tag(parser)
    try:
        observations = list(parser.parse(path))
    except (ParseError, ValueError, UnicodeDecodeError) as e:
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
    parsers, _errors = registry(ws)
    arts = [a for a in ws.store.artifacts() if a.role != "stderr"]

    chosen: dict[int, Any] = {}
    understood: set[int] = set()  # captures with at least one specific parser
    for art in arts:
        p = pick_parser(ws.root / art.path, parsers)
        if p is not None:
            chosen[art.id] = p
            understood.add(art.capture_id)
    for art in arts:
        if art.id not in chosen and art.capture_id not in understood \
                and art.role in ("stdout", "imported") and generic.detect(ws.root / art.path):
            chosen[art.id] = generic

    results = []
    for art in arts:
        p = chosen.get(art.id)
        if p is None:
            if art.parsed_by:  # its parser went away (e.g. a mapping was removed)
                ws.store.replace_observations(art.id, [], parsed_by="")
            continue
        if not force and art.parsed_by == _tag(p):
            continue
        results.append(parse_artifact(ws, art, p))
    return results
