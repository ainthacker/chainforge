"""Declarative parsers: a TOML file maps a tool's structured output to observations.

A mapping is data, not code, so it is safe to load mappings written by anyone.
Example (masscan ``-oJ``)::

    name = "masscan-json"
    version = "1"
    description = "masscan JSON output (-oJ)"
    format = "json"                 # json | jsonl | csv
    records = ""                    # dotted path to the list of records ("" = document itself)
    detect = ["ip", "ports.0.port"] # paths that must exist in the first record

    [[emit]]
    type = "HostSeen"
    ip = "ip"

    [[emit]]
    type = "ServiceSeen"
    each = "ports"                  # optional: emit once per item of this list
    ip = "ip"
    port = "@.port"                 # "@." = the current item of `each`
    proto = "@.proto"
    state = { const = "open" }

Field values are dotted paths into the record (list indexes allowed, e.g.
``ports.0.port``), ``{ const = ... }`` for fixed values. For csv, paths are
column names. Mappings may emit HostSeen, ServiceSeen and DomainInfo only:
inventory facts, always recorded with confidence "parsed".
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from ..model import DomainInfo, HostSeen, Observation, ServiceSeen

FORMATS = ("json", "jsonl", "csv")
ALLOWED = {"HostSeen": HostSeen, "ServiceSeen": ServiceSeen, "DomainInfo": DomainInfo}
REQUIRED = {"HostSeen": ("ip",), "ServiceSeen": ("ip", "port"), "DomainInfo": ("domain",)}
LIST_FIELDS = {"hostnames"}
INT_FIELDS = {"port"}
MAX_BYTES = 64 * 1024 * 1024
_MISSING = object()


class MappingError(Exception):
    pass


@dataclass
class Mapping:
    NAME: str
    VERSION: str
    description: str
    format: str
    records: str
    detect_paths: list[str]
    emits: list[dict[str, Any]]
    source: Path
    errors: list[str] = field(default_factory=list)

    # --- parser interface (same shape as the hand-written parser modules) ----
    def detect(self, path: Path) -> bool:
        try:
            first = next(self._records(path, limit=1), None)
        except (OSError, ValueError, UnicodeDecodeError):
            return False
        if first is None or not isinstance(first[1], (dict, list)):
            return False
        return all(_get(first[1], p) is not _MISSING for p in self.detect_paths)

    def parse(self, path: Path) -> Iterator[Observation]:
        for locator, record in self._records(path):
            for spec in self.emits:
                items = [None]
                if spec.get("each"):
                    got = _get(record, spec["each"])
                    items = got if isinstance(got, list) else []
                for item in items:
                    obs = self._emit(spec, record, item, locator)
                    if obs is not None:
                        yield obs

    # --- internals -------------------------------------------------------------
    def _records(self, path: Path, limit: int | None = None) -> Iterator[tuple[str, Any]]:
        if path.stat().st_size > MAX_BYTES:
            return
        text = path.read_text(encoding="utf-8")
        count = 0
        if self.format == "jsonl":
            for no, line in enumerate(text.splitlines(), 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    if limit:
                        raise ValueError("not jsonl")
                    continue
                yield f"line {no}", rec
                count += 1
                if limit and count >= limit:
                    return
        elif self.format == "json":
            try:
                doc = json.loads(text)
            except json.JSONDecodeError:
                # Some tools leave a trailing comma before the closing bracket.
                doc = json.loads(re.sub(r",\s*\]\s*$", "]", text.strip()))
            rows = _get(doc, self.records) if self.records else doc
            if not isinstance(rows, list):
                raise ValueError("records is not a list")
            for i, rec in enumerate(rows):
                yield f"record {i}", rec
                if limit and i + 1 >= limit:
                    return
        else:  # csv
            reader = csv.DictReader(text.splitlines())
            for no, rec in enumerate(reader, 2):  # line 1 is the header
                yield f"line {no}", rec
                if limit and no - 1 >= limit:
                    return

    def _emit(self, spec: dict[str, Any], record: Any, item: Any, locator: str) -> Observation | None:
        kind = spec["type"]
        values: dict[str, Any] = {}
        for key, ref in spec.items():
            if key in ("type", "each"):
                continue
            v = _value(ref, record, item)
            if v is _MISSING or v in (None, ""):
                continue
            values[key] = v
        if any(k not in values for k in REQUIRED[kind]):
            return None
        try:
            for k in list(values):
                if k in INT_FIELDS:
                    values[k] = int(values[k])
                elif k in LIST_FIELDS:
                    v = values[k]
                    values[k] = [str(x).lower() for x in (v if isinstance(v, list) else [v])]
                elif isinstance(values[k], (str, int, float)):
                    values[k] = str(values[k])
            if "ip" in values:
                values["ip"] = str(ipaddress.ip_address(values["ip"]))
        except ValueError:
            return None  # bad port or not an IP: skip, never guess
        if kind == "ServiceSeen":
            values.setdefault("proto", "tcp")
            values["proto"] = values["proto"].lower()
        if kind == "DomainInfo":
            values["domain"] = values["domain"].lower()
        for reserved in ("locator", "observed_at", "confidence"):
            values.pop(reserved, None)  # a mapping cannot set these
        known = ALLOWED[kind].__dataclass_fields__
        values = {k: v for k, v in values.items() if k in known}
        return ALLOWED[kind](locator=locator, confidence="parsed", **values)


def _get(obj: Any, path: str) -> Any:
    if path == "":
        return obj
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            if part not in cur:
                return _MISSING
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            if idx >= len(cur):
                return _MISSING
            cur = cur[idx]
        else:
            return _MISSING
    return cur


def _value(ref: Any, record: Any, item: Any) -> Any:
    if isinstance(ref, dict):
        if "const" in ref:
            return ref["const"]
        return _MISSING
    if not isinstance(ref, str):
        return _MISSING
    if ref == "@":
        return item if item is not None else _MISSING
    if ref.startswith("@."):
        return _get(item, ref[2:]) if item is not None else _MISSING
    return _get(record, ref)


def load(path: Path) -> Mapping:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise MappingError(f"{path.name}: not valid TOML ({e})") from e
    name = raw.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name):
        raise MappingError(f"{path.name}: 'name' must be a short identifier")
    fmt = raw.get("format")
    if fmt not in FORMATS:
        raise MappingError(f"{path.name}: 'format' must be one of {', '.join(FORMATS)}")
    detect = raw.get("detect") or []
    if not detect or not all(isinstance(d, str) for d in detect):
        raise MappingError(f"{path.name}: 'detect' must list at least one field path")
    emits = raw.get("emit") or []
    if not emits:
        raise MappingError(f"{path.name}: needs at least one [[emit]] block")
    for i, e in enumerate(emits, 1):
        if e.get("type") not in ALLOWED:
            raise MappingError(f"{path.name}: emit #{i} type must be one of {', '.join(ALLOWED)}")
        missing = [r for r in REQUIRED[e["type"]] if r not in e]
        if missing:
            raise MappingError(f"{path.name}: emit #{i} ({e['type']}) needs {', '.join(missing)}")
    return Mapping(
        NAME=f"map:{name}", VERSION=str(raw.get("version", "1")),
        description=str(raw.get("description", "")), format=fmt,
        records=str(raw.get("records", "")), detect_paths=detect, emits=emits, source=path,
    )


def builtin_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "mappings"


def user_dir() -> Path:
    return Path.home() / ".config" / "chainforge" / "mappings"


def discover(extra_dirs: list[Path] | None = None) -> tuple[list[Mapping], list[str]]:
    """Load mappings: built-in, then user, then workspace. A later file with the
    same name replaces an earlier one, so you can override a built-in mapping."""
    found: dict[str, Mapping] = {}
    errors: list[str] = []
    for d in [builtin_dir(), user_dir(), *(extra_dirs or [])]:
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.toml")):
            try:
                m = load(f)
            except MappingError as e:
                errors.append(str(e))
                continue
            found[m.NAME] = m
    return list(found.values()), errors
