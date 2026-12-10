import os
import stat
import sys

import pytest

from chainforge.capture import run
from chainforge.capture.hooks import prepare, tool_name
from chainforge.cli import main
from chainforge.workspace import set_current, DIRNAME, Workspace, WorkspaceError, sha256_file


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    w = Workspace.init(tmp_path, "acme-internal")
    set_current(tmp_path)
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


def test_find_uses_the_current_session_from_any_directory(ws, tmp_path, monkeypatch):
    elsewhere = tmp_path.parent
    monkeypatch.chdir(elsewhere)
    found = Workspace.find()
    assert found.root.resolve() == (tmp_path / DIRNAME).resolve()
    found.close()


def test_find_fails_without_a_session():
    with pytest.raises(WorkspaceError):
        Workspace.find()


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
    assert main(["run", "--", sys.executable, "-c", "print('x')"]) == 0   # starts a session
    f = tmp_path / "notes.txt"
    f.write_text("free text")
    assert main(["import", str(f)]) == 0
    ws = Workspace.find()
    try:
        c = ws.store.counts()
        assert c["captures"] == 2 and c["artifacts"] == 3
        assert (ws.folder / f"{ws.engagement}.canvas").is_file()
    finally:
        ws.close()
    assert not (tmp_path / ".chainforge").exists()        # nothing written where you stand


def test_cli_without_workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["report"]) == 1


def test_short_form_runs_the_tool(tmp_path, monkeypatch, capfd):
    from chainforge.cli import _expand
    assert _expand(["nmap", "-sV", "10.0.0.1"]) == ["run", "--", "nmap", "-sV", "10.0.0.1"]
    assert _expand(["--", "report"]) == ["run", "--", "report"]          # a tool named "report"
    assert _expand(["report"]) == ["report"]
    assert _expand(["import", "a.xml"]) == ["import", "a.xml"]
    assert _expand(["run", "--note", "x", "--", "id"]) == ["run", "--note", "x", "--", "id"]
    assert _expand(["--version"]) == ["--version"]
    assert _expand(["--note", "via spray", "nxc", "smb", "x"]) == ["run", "--note", "via spray", "--", "nxc", "smb", "x"]
    assert _expand(["--note=hi", "--", "report"]) == ["run", "--note", "hi", "--", "report"]
    monkeypatch.chdir(tmp_path)
    assert main([sys.executable, "-c", "print('hello'); raise SystemExit(3)"]) == 3   # exit code passes through
    assert "hello" in capfd.readouterr().out
    ws = Workspace.find()
    try:
        assert ws.store.captures()[0].argv[0] == sys.executable
    finally:
        ws.close()


def test_help_does_not_list_run_and_notes_work(tmp_path, monkeypatch, capsys):
    assert main(["--help"]) == 0
    out = capsys.readouterr().out
    assert "cf <tool>" in out and "cf --note TEXT" in out and "cf run" not in out
    monkeypatch.chdir(tmp_path)
    assert main(["--note", "first look", sys.executable, "-c", "print(1)"]) == 0
    ws = Workspace.find()
    try:
        assert ws.store.captures()[0].note == "first look"
    finally:
        ws.close()
