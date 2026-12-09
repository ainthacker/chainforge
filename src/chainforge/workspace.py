"""Engagement workspace: a `.chainforge/` directory, found like `.git/`.

Layout::

    .chainforge/
        engagement.db       SQLite (derived state + capture log)
        artifacts/<capture_id>/...   raw, immutable captured files
"""

from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

from .store import Store

DIRNAME = ".chainforge"
DB_NAME = "engagement.db"
ENV_VAR = "CHAINFORGE_WORKSPACE"


class WorkspaceError(Exception):
    pass


class Workspace:
    def __init__(self, root: Path):
        self.root = root  # the `.chainforge` directory itself
        self.store = Store(root / DB_NAME)

    # -- discovery ---------------------------------------------------------
    @classmethod
    def init(cls, parent: Path, engagement: str) -> "Workspace":
        root = parent / DIRNAME
        if root.exists():
            raise WorkspaceError(f"a workspace already exists at {root}")
        (root / "artifacts").mkdir(parents=True)
        # Client data: keep it private to the operator.
        os.chmod(root, 0o700)
        ws = cls(root)
        ws.store.create_schema(engagement)
        return ws

    @classmethod
    def find(cls, start: Path | None = None) -> "Workspace":
        env = os.environ.get(ENV_VAR)
        if env:
            root = Path(env).expanduser()
            if root.name != DIRNAME:
                root = root / DIRNAME
            if not (root / DB_NAME).is_file():
                raise WorkspaceError(f"{ENV_VAR} points at {root}, which is not a workspace")
            return cls._open(root)

        here = (start or Path.cwd()).resolve()
        for candidate in (here, *here.parents):
            root = candidate / DIRNAME
            if (root / DB_NAME).is_file():
                return cls._open(root)
        raise WorkspaceError("no ChainForge workspace found here or in any parent; run `cf init <name>`")

    @classmethod
    def _open(cls, root: Path) -> "Workspace":
        ws = cls(root)
        ws.store.check_schema()
        return ws

    @property
    def engagement(self) -> str:
        return self.store.meta("engagement") or "?"

    def close(self) -> None:
        self.store.close()

    # -- artifacts ---------------------------------------------------------
    def capture_dir(self, capture_id: int) -> Path:
        d = self.root / "artifacts" / str(capture_id)
        d.mkdir(parents=True, exist_ok=True)
        return d

    def register_file(
        self, capture_id: int, path: Path, role: str, original_name: str | None = None
    ) -> int:
        """Record a file that already sits inside the capture directory."""
        path = path.resolve()
        rel = path.relative_to(self.root.resolve())
        digest, size = sha256_file(path)
        _make_read_only(path)
        return self.store.add_artifact(
            capture_id, role, rel.as_posix(), digest, size, original_name or path.name
        )

    def import_file(self, source: Path, note: str | None = None) -> tuple[int, int]:
        """Copy an external file into the workspace. Returns (capture_id, artifact_id)."""
        source = source.expanduser()
        if not source.is_file():
            raise WorkspaceError(f"not a file: {source}")
        capture_id = self.store.start_capture(
            "import", tool=guess_tool_from_file(source), cwd=str(Path.cwd()), note=note
        )
        dest = self.capture_dir(capture_id) / _safe_name(source.name)
        shutil.copy2(source, dest)
        artifact_id = self.register_file(capture_id, dest, "imported", source.name)
        self.store.finish_capture(capture_id, None)
        return capture_id, artifact_id


def sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def guess_tool_from_file(path: Path) -> str | None:
    """Cheap sniff so `cf status` can say what was imported. Parsers do the real detection."""
    try:
        head = path.open("rb").read(4096)
    except OSError:
        return None
    if b"<nmaprun" in head:
        return "nmap"
    return None


def _safe_name(name: str) -> str:
    cleaned = "".join(c if c.isalnum() or c in "._-" else "_" for c in name).lstrip(".")
    return cleaned or "file"


def _make_read_only(path: Path) -> None:
    try:
        os.chmod(path, 0o400)
    except OSError:
        pass
