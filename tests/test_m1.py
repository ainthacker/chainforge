import json
import os
import stat
import sys
from pathlib import Path

import pytest

from chainforge.capture import run
from chainforge.capture.hooks import prepare, tool_name
from chainforge.cli import main
from chainforge.workspace import DIRNAME, Workspace, WorkspaceError, sha256_file


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    w = Workspace.init(tmp_path, "acme-internal")
    yield w
    w.close()


def test_init_creates_private_workspace(ws, tmp_path):
    root = tmp_path / DIRNAME
    assert (root / "engagement.db").is_file()
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    assert ws.engagement == "acme-internal"


def test_init_refuses_existing(ws, tmp_path):
    with pytest.raises(WorkspaceError):
        Workspace.init(tmp_path, "again")


def test_find_walks_up(ws, tmp_path):
    sub = tmp_path / "a" / "b"
    sub.mkdir(parents=True)
    found = Workspace.find(sub)
    assert found.root.resolve() == (tmp_path / DIRNAME).resolve()
    found.close()


def test_find_fails_outside(tmp_path, monkeypatch):
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    with pytest.raises(WorkspaceError):
        Workspace.find(tmp_path)


def test_run_captures_stdout_stderr_and_exit(ws, capfd):
    code = "import sys; print('hello'); print('oops', file=sys.stderr); sys.exit(3)"
    result = run(ws, [sys.executable, "-c", code], note="smoke")
    assert result.exit_code == 3

    out, err = capfd.readouterr()
    assert "hello" in out and "oops" in err  # passed through to the terminal

    arts = {a.role: a for a in ws.store.artifacts(result.capture_id)}
    stdout = ws.root / arts["stdout"].path
    assert stdout.read_text() == "hello\n"
    assert (ws.root / arts["stderr"].path).read_text() == "oops\n"
    assert arts["stdout"].sha256 == sha256_file(stdout)[0]
    assert not os.access(stdout, os.W_OK)  # artifacts are read-only

    cap = ws.store.captures()[0]
    assert cap.kind == "run" and cap.exit_code == 3 and cap.note == "smoke"
    assert cap.ended_at is not None


def test_run_missing_command(ws):
    result = run(ws, ["definitely-not-a-real-tool-xyz"], echo=False)
    assert result.exit_code == 127
    err = [a for a in ws.store.artifacts(result.capture_id) if a.role == "stderr"][0]
    assert "command not found" in (ws.root / err.path).read_text()


def test_nmap_hook_adds_xml_output(tmp_path):
    p = prepare(["sudo", "nmap", "-sV", "10.0.0.0/24"], tmp_path)
    assert p.tool == "nmap"
    assert p.argv[-2:] == ["-oX", str(tmp_path / "nmap.xml")]
    assert p.expected_files == [tmp_path / "nmap.xml"]


def test_nmap_hook_respects_existing_output(tmp_path):
    argv = ["nmap", "-oA", "scan", "10.0.0.1"]
    p = prepare(argv, tmp_path)
    assert p.argv == argv and p.expected_files == []


def test_tool_name_skips_prefixes():
    assert tool_name(["proxychains4", "-q", "nxc", "smb", "x"]) == "nxc"
    assert tool_name(["env", "FOO=1", "nmap"]) == "nmap"


def test_import_copies_and_sniffs(ws, tmp_path):
    src = tmp_path / "scan.xml"
    src.write_text('<?xml version="1.0"?><nmaprun scanner="nmap"></nmaprun>')
    capture_id, artifact_id = ws.import_file(src)
    art = ws.store.artifacts(capture_id)[0]
    assert art.id == artifact_id and art.role == "imported"
    assert (ws.root / art.path).read_text() == src.read_text()
    assert ws.store.captures()[0].tool == "nmap"


def test_cli_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    assert main(["init", "demo"]) == 0
    assert main(["run", "--", sys.executable, "-c", "print('x')"]) == 0
    f = tmp_path / "notes.txt"
    f.write_text("free text")
    assert main(["import", str(f)]) == 0
    capsys.readouterr()
    assert main(["status"]) == 0
    out = capsys.readouterr().out
    assert "Captures   : 2" in out and "Artifacts: 3" in out
    assert main(["log"]) == 0
    log = capsys.readouterr().out
    assert "#1" in log and "import notes.txt" in log


def test_cli_without_workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    assert main(["status"]) == 1
