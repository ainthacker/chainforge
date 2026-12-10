import json
import re
from pathlib import Path

import pytest

from chainforge.cli import main
from chainforge.export import canvas, report
from chainforge.parsers import parse_pending
from chainforge.resolver import rebuild
from chainforge.workspace import set_current, Workspace

FIX = Path(__file__).parent / "fixtures"
NXC = FIX / "netexec_smb.txt"
SECRET = "Placeholder-Pass-1"
HASH = "11111111111111111111111111111111"


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    w = Workspace.init(tmp_path, "lab")
    set_current(tmp_path)
    yield w
    w.close()


def _build(ws, *files):
    for f in files:
        ws.import_file(f)
    parse_pending(ws)
    rebuild(ws.store)


def test_no_mitre_or_findings_anywhere(ws):
    _build(ws, FIX / "nmap_basic.xml", NXC)
    blob = report.build(ws.store) + json.dumps(canvas.build(ws.store))
    assert not re.search(r"\bT1\d{3}\b|ATT&CK|MITRE", blob)
    assert "Finding" not in blob and "Severity" not in blob


# -- report -----------------------------------------------------------------

def test_report_structure_and_content(ws):
    _build(ws, FIX / "nmap_basic.xml", NXC)
    md = report.build(ws.store, now="2026-12-10T00:00:00+00:00")
    for heading in ("# lab — Test Report", "## Summary", "## Attack chain",
                    "## Assets", "## Accounts", "## Open questions", "## Appendix: evidence"):
        assert heading in md, heading
    assert "**3** hosts" in md and "**2** host(s) reached with administrative rights" in md
    # the chain lists what each step proved, admin access first
    chain = md.split("## Attack chain")[1].split("## Assets")[0]
    assert chain.index("imported `nmap_basic.xml`") < chain.index("imported `netexec_smb.txt`")
    assert "Authenticated as **lab.local\\jdoe** on 10.10.10.20 (ws01.lab.local) — **admin** access." in chain
    assert "| 10.10.10.20 | ws01.lab.local, ws01 |" in md
    assert "10.10.10.20 and 10.10.10.21 may be the same machine" in md
    # evidence hashes match the stored artifacts
    for a in ws.store.artifacts():
        if a.size:
            assert a.sha256 in md


def test_report_never_contains_secrets(ws, tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "nxc"
    fake.write_text(f'#!/bin/sh\ncat "{NXC}"\n')
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    main(["run", "--", "nxc", "smb", "10.10.10.0/24", "-u", "jdoe", "-p", SECRET])
    md = report.build(ws.store)
    assert SECRET not in md and HASH not in md
    assert "-p ***" in md


def test_report_with_unparsed_command(ws):
    from chainforge.capture import run
    import sys

    run(ws, [sys.executable, "-c", "print(1)"], echo=False)
    md = report.build(ws.store)
    assert "Output kept as evidence (not turned into facts)." in md


# -- cli & schema -------------------------------------------------------------

def test_cli_findings_and_report(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    main(["import", str(FIX / "nmap_basic.xml"), str(NXC)])
    assert main(["report"]) == 0
    from chainforge.workspace import current_session
    folder = current_session()
    path = folder / f"{folder.name}-report.md"
    text = path.read_text()
    assert "## Attack chain" in text and "**admin** access" in text


def test_v1_workspace_still_opens(ws, tmp_path):
    ws.store.set_meta("schema_version", "1")
    ws.close()
    again = Workspace.open(tmp_path)
    assert again.store.meta("schema_version") == "2"
    again.close()
