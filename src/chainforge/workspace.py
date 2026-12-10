"""Sessions: every terminal writes to the same current session, wherever you are.

Layout::

    ~/chainforge/                       (or $CHAINFORGE_HOME)
        .current                        path of the current session
        2026-12-10_22-55/               one folder per session, named when created
            2026-12-10_22-55.canvas     the attack map
            2026-12-10_22-55-report.md
            .chainforge/
                engagement.db           SQLite (derived state + capture log)
                artifacts/<capture_id>/ raw, immutable captured files
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
from datetime import datetime
from pathlib import Path

from .store import Store

DIRNAME = ".chainforge"
DB_NAME = "engagement.db"
HOME_ENV = "CHAINFORGE_HOME"
CURRENT = ".current"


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
    def find(cls) -> "Workspace":
        """The current session, the same for every terminal and directory."""
        folder = current_session()
        if folder is None:
            raise WorkspaceError("no session yet: run a tool with `cf <tool> ...` or start one with `cf new`")
        return cls.open(folder)

    @classmethod
    def open(cls, folder: Path) -> "Workspace":
        """The session stored in ``folder``."""
        root = Path(folder) / DIRNAME
        if not (root / DB_NAME).is_file():
            raise WorkspaceError(f"no session in {folder}")
        return cls._open(root)

    @classmethod
    def _open(cls, root: Path) -> "Workspace":
        ws = cls(root)
        ws.store.check_schema()
        return ws

    @property
    def engagement(self) -> str:
        return self.store.meta("engagement") or "?"

    @property
    def folder(self) -> Path:
        """The session folder: map, report and evidence live here."""
        return self.root.parent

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
    """Cheap sniff to label imported files. Parsers do the real detection."""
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


# -- sessions ----------------------------------------------------------------

def sessions_home() -> Path:
    return Path(os.environ.get(HOME_ENV) or "~/chainforge").expanduser()


def _home(create: bool = False) -> Path:
    home = sessions_home()
    if create and not home.is_dir():
        home.mkdir(parents=True)
        os.chmod(home, 0o700)   # client data: private to the operator
    return home


def is_session(folder: Path) -> bool:
    return (folder / DIRNAME / DB_NAME).is_file()


def list_sessions() -> list[Path]:
    """Session folders in the sessions home, oldest first (names start with the time)."""
    home = sessions_home()
    if not home.is_dir():
        return []
    return sorted(p for p in home.iterdir() if p.is_dir() and is_session(p))


def current_session() -> Path | None:
    marker = sessions_home() / CURRENT
    try:
        folder = Path(marker.read_text(encoding="utf-8").strip())
    except OSError:
        return None
    return folder if is_session(folder) else None


def set_current(folder: Path) -> None:
    marker = _home(create=True) / CURRENT
    tmp = marker.with_name(CURRENT + ".tmp")
    tmp.write_text(str(Path(folder).resolve()) + "\n", encoding="utf-8")
    os.replace(tmp, marker)   # atomic: other terminals never read half a path


def _slug(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", label).strip("-.")[:40]


def new_session(label: str | None = None, now: datetime | None = None) -> Workspace:
    """Create a session folder named after the time (plus an optional label) and make it current."""
    home = _home(create=True)
    name = (now or datetime.now()).strftime("%Y-%m-%d_%H-%M")
    if label and _slug(label):
        name += "_" + _slug(label)
    folder, n = home / name, 2
    while folder.exists():
        folder, n = home / f"{name}-{n}", n + 1
    folder.mkdir()
    ws = Workspace.init(folder, folder.name)
    set_current(folder)
    return ws

