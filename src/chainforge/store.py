"""SQLite persistence for an engagement.

The database is the single source of derived state. Raw captured output lives
on disk under ``artifacts/`` and is never modified; everything in the
observation / graph tables can be rebuilt from those artifacts by re-running
the parsers.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- One row per thing the operator ran (`cf <tool>`) or brought in (`cf import`).
CREATE TABLE IF NOT EXISTS captures (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('run', 'import')),
    tool        TEXT,                 -- best guess at the tool name, e.g. 'nmap'
    argv        TEXT,                 -- JSON list, as actually executed (run only)
    cwd         TEXT,
    started_at  TEXT NOT NULL,
    ended_at    TEXT,
    exit_code   INTEGER,
    note        TEXT
);

-- Immutable raw files. `path` is relative to the workspace directory.
CREATE TABLE IF NOT EXISTS artifacts (
    id            INTEGER PRIMARY KEY,
    capture_id    INTEGER NOT NULL REFERENCES captures(id),
    role          TEXT NOT NULL,      -- 'stdout' | 'stderr' | 'output-file' | 'imported'
    path          TEXT NOT NULL,
    original_name TEXT,
    sha256        TEXT NOT NULL,
    size          INTEGER NOT NULL,
    parsed_by     TEXT,               -- parser name@version once parsed
    created_at    TEXT NOT NULL
);

-- Normalized facts emitted by parsers. Parsers never write the graph directly.
CREATE TABLE IF NOT EXISTS observations (
    id           INTEGER PRIMARY KEY,
    artifact_id  INTEGER NOT NULL REFERENCES artifacts(id),
    type         TEXT NOT NULL,       -- HostSeen, ServiceSeen, IdentityFound, AccessGained, DomainInfo
    data         TEXT NOT NULL,       -- JSON
    locator      TEXT,                -- where in the artifact (line no, xpath, ...)
    observed_at  TEXT
);

-- Canonical graph, produced by the resolver.
CREATE TABLE IF NOT EXISTS nodes (
    id     INTEGER PRIMARY KEY,
    kind   TEXT NOT NULL,             -- host | service | identity | domain | access
    key    TEXT NOT NULL,             -- strong key used for resolution
    label  TEXT NOT NULL,
    props  TEXT NOT NULL DEFAULT '{}',
    UNIQUE (kind, key)
);

CREATE TABLE IF NOT EXISTS edges (
    id           INTEGER PRIMARY KEY,
    src          INTEGER NOT NULL REFERENCES nodes(id),
    dst          INTEGER NOT NULL REFERENCES nodes(id),
    kind         TEXT NOT NULL,       -- runs | authenticates_to | member_of | has_access | pivots_to
    first_seen   TEXT,
    props        TEXT NOT NULL DEFAULT '{}',
    UNIQUE (src, dst, kind)
);

CREATE TABLE IF NOT EXISTS node_evidence (
    node_id        INTEGER NOT NULL REFERENCES nodes(id),
    observation_id INTEGER NOT NULL REFERENCES observations(id),
    PRIMARY KEY (node_id, observation_id)
);

CREATE TABLE IF NOT EXISTS edge_evidence (
    edge_id        INTEGER NOT NULL REFERENCES edges(id),
    observation_id INTEGER NOT NULL REFERENCES observations(id),
    PRIMARY KEY (edge_id, observation_id)
);

-- Weak-signal merges the resolver refused to make on its own.
CREATE TABLE IF NOT EXISTS conflicts (
    id          INTEGER PRIMARY KEY,
    node_a      INTEGER NOT NULL REFERENCES nodes(id),
    node_b      INTEGER NOT NULL REFERENCES nodes(id),
    reason      TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'merged', 'rejected')),
    created_at  TEXT NOT NULL
);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class Capture:
    id: int
    kind: str
    tool: str | None
    argv: list[str] | None
    cwd: str | None
    started_at: str
    ended_at: str | None
    exit_code: int | None
    note: str | None


@dataclass(frozen=True)
class Artifact:
    id: int
    capture_id: int
    role: str
    path: str
    original_name: str | None
    sha256: str
    size: int
    parsed_by: str | None
    created_at: str


class Store:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")

    # -- lifecycle ---------------------------------------------------------
    def create_schema(self, engagement: str) -> None:
        with self.conn:
            self.conn.executescript(SCHEMA)
            self.conn.executemany(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                [
                    ("schema_version", str(SCHEMA_VERSION)),
                    ("engagement", engagement),
                    ("created_at", utcnow()),
                ],
            )

    def check_schema(self) -> None:
        version = self.meta("schema_version")
        if version == "1":
            # v1 only had an extra, nullable edges.technique_id column; v2 never
            # reads or writes it, so a v1 workspace is used as is.
            self.set_meta("schema_version", str(SCHEMA_VERSION))
            version = str(SCHEMA_VERSION)
        if version != str(SCHEMA_VERSION):
            raise RuntimeError(
                f"workspace schema version {version!r} is not supported "
                f"(expected {SCHEMA_VERSION})"
            )

    def close(self) -> None:
        self.conn.close()

    def meta(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        """Set a metadata value; an empty string means "unset"."""
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, value)
            )

    # -- captures ----------------------------------------------------------
    def start_capture(
        self,
        kind: str,
        *,
        tool: str | None = None,
        argv: list[str] | None = None,
        cwd: str | None = None,
        note: str | None = None,
    ) -> int:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO captures (kind, tool, argv, cwd, started_at, note) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (kind, tool, json.dumps(argv) if argv is not None else None, cwd, utcnow(), note),
            )
        return int(cur.lastrowid)

    def finish_capture(self, capture_id: int, exit_code: int | None) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE captures SET ended_at = ?, exit_code = ? WHERE id = ?",
                (utcnow(), exit_code, capture_id),
            )

    def captures(self) -> list[Capture]:
        rows = self.conn.execute("SELECT * FROM captures ORDER BY id").fetchall()
        return [_capture(r) for r in rows]

    # -- artifacts ---------------------------------------------------------
    def add_artifact(
        self,
        capture_id: int,
        role: str,
        path: str,
        sha256: str,
        size: int,
        original_name: str | None = None,
    ) -> int:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO artifacts (capture_id, role, path, original_name, sha256, size, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (capture_id, role, path, original_name, sha256, size, utcnow()),
            )
        return int(cur.lastrowid)

    def artifacts(self, capture_id: int | None = None) -> list[Artifact]:
        if capture_id is None:
            rows = self.conn.execute("SELECT * FROM artifacts ORDER BY id").fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM artifacts WHERE capture_id = ? ORDER BY id", (capture_id,)
            ).fetchall()
        return [Artifact(**dict(r)) for r in rows]

    # -- observations ------------------------------------------------------
    def replace_observations(self, artifact_id: int, observations, parsed_by: str) -> None:
        """Atomically swap an artifact's observations (re-parsing is idempotent)."""
        with self.conn:
            ids = [r[0] for r in self.conn.execute(
                "SELECT id FROM observations WHERE artifact_id = ?", (artifact_id,)
            )]
            if ids:
                marks = ",".join("?" * len(ids))
                self.conn.execute(f"DELETE FROM node_evidence WHERE observation_id IN ({marks})", ids)
                self.conn.execute(f"DELETE FROM edge_evidence WHERE observation_id IN ({marks})", ids)
                self.conn.execute(f"DELETE FROM observations WHERE id IN ({marks})", ids)
            self.conn.executemany(
                "INSERT INTO observations (artifact_id, type, data, locator, observed_at) "
                "VALUES (?, ?, ?, ?, ?)",
                [
                    (artifact_id, o.TYPE, json.dumps(o.data(), sort_keys=True), o.locator, o.observed_at)
                    for o in observations
                ],
            )
            self.conn.execute(
                "UPDATE artifacts SET parsed_by = ? WHERE id = ?", (parsed_by, artifact_id)
            )

    def observations(self) -> list[sqlite3.Row]:
        """All observations in a stable order: capture time, then insertion order."""
        return self.conn.execute(
            "SELECT o.*, a.capture_id FROM observations o "
            "JOIN artifacts a ON a.id = o.artifact_id ORDER BY a.capture_id, o.id"
        ).fetchall()

    # -- graph -------------------------------------------------------------
    def clear_graph(self) -> None:
        for table in ("node_evidence", "edge_evidence", "edges", "nodes"):
            self.conn.execute(f"DELETE FROM {table}")

    def upsert_node(self, kind: str, key: str, label: str, props: dict) -> int:
        row = self.conn.execute(
            "SELECT id FROM nodes WHERE kind = ? AND key = ?", (kind, key)
        ).fetchone()
        if row:
            self.conn.execute(
                "UPDATE nodes SET label = ?, props = ? WHERE id = ?",
                (label, json.dumps(props, sort_keys=True), row[0]),
            )
            return int(row[0])
        cur = self.conn.execute(
            "INSERT INTO nodes (kind, key, label, props) VALUES (?, ?, ?, ?)",
            (kind, key, label, json.dumps(props, sort_keys=True)),
        )
        return int(cur.lastrowid)

    def upsert_edge(
        self, src: int, dst: int, kind: str, first_seen: str | None
    ) -> int:
        row = self.conn.execute(
            "SELECT id, first_seen FROM edges WHERE src = ? AND dst = ? AND kind = ?",
            (src, dst, kind),
        ).fetchone()
        if row:
            if first_seen and (row["first_seen"] is None or first_seen < row["first_seen"]):
                self.conn.execute("UPDATE edges SET first_seen = ? WHERE id = ?", (first_seen, row[0]))
            return int(row[0])
        cur = self.conn.execute(
            "INSERT INTO edges (src, dst, kind, first_seen) VALUES (?, ?, ?, ?)",
            (src, dst, kind, first_seen),
        )
        return int(cur.lastrowid)

    def link_node_evidence(self, node_id: int, observation_id: int) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO node_evidence (node_id, observation_id) VALUES (?, ?)",
            (node_id, observation_id),
        )

    def link_edge_evidence(self, edge_id: int, observation_id: int) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO edge_evidence (edge_id, observation_id) VALUES (?, ?)",
            (edge_id, observation_id),
        )

    def nodes(self, kind: str | None = None) -> list[sqlite3.Row]:
        if kind:
            return self.conn.execute(
                "SELECT * FROM nodes WHERE kind = ? ORDER BY id", (kind,)
            ).fetchall()
        return self.conn.execute("SELECT * FROM nodes ORDER BY id").fetchall()

    def edges(self) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM edges ORDER BY id").fetchall()

    def evidence_for_node(self, node_id: int) -> list[sqlite3.Row]:
        """Where a node came from: observation locator plus the artifact file."""
        return self.conn.execute(
            "SELECT o.id, o.locator, o.observed_at, a.path, a.capture_id FROM node_evidence ne "
            "JOIN observations o ON o.id = ne.observation_id "
            "JOIN artifacts a ON a.id = o.artifact_id WHERE ne.node_id = ? ORDER BY o.id",
            (node_id,),
        ).fetchall()

    # -- stats -------------------------------------------------------------
    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for table in ("captures", "artifacts", "observations", "nodes", "edges"):
            out[table] = self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        out["open_conflicts"] = self.conn.execute(
            "SELECT COUNT(*) FROM edges WHERE kind = 'possible_same_host'"
        ).fetchone()[0]
        return out


def _capture(row: sqlite3.Row) -> Capture:
    d: dict[str, Any] = dict(row)
    d["argv"] = json.loads(d["argv"]) if d["argv"] else None
    return Capture(**d)


def iter_rows(conn: sqlite3.Connection, sql: str, *params: Any) -> Iterator[sqlite3.Row]:
    yield from conn.execute(sql, params)
