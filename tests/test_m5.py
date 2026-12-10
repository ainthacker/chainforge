import json
import re
from pathlib import Path

import pytest

from chainforge.cli import main
from chainforge.export import canvas, report
from chainforge.parsers import parse_pending
from chainforge.resolver import rebuild
from chainforge.rules import evaluate
from chainforge.workspace import Workspace

FIX = Path(__file__).parent / "fixtures"
NXC = FIX / "netexec_smb.txt"
SECRET = "Placeholder-Pass-1"
HASH = "11111111111111111111111111111111"


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    w = Workspace.init(tmp_path, "lab")
    yield w
    w.close()


def _build(ws, *files):
    for f in files:
        ws.import_file(f)
    parse_pending(ws)
    rebuild(ws.store)


def _by_rule(ws):
    return {f.rule: f for f in evaluate(ws.store)}


# -- rules ------------------------------------------------------------------

def test_findings_from_lab_data(ws):
    _build(ws, FIX / "nmap_basic.xml", NXC)
    f = _by_rule(ws)
    assert set(f) == {"admin-access", "smb-signing-not-required", "smbv1-enabled", "rdp-exposed"}
    assert [x.severity for x in evaluate(ws.store)] == ["high", "medium", "medium", "low"]

    admin = f["admin-access"]
    assert admin.affected == ["lab.local\\jdoe → 10.10.10.20 (ws01.lab.local)",
                              "ws01\\localadmin → 10.10.10.21 (ws01.lab.local)"]
    assert "#2 netexec_smb.txt @ line 7" in admin.evidence
    assert f["smb-signing-not-required"].affected == [
        "10.10.10.20 (ws01.lab.local) 445/tcp", "10.10.10.21 (ws01.lab.local) 445/tcp"]
    assert f["smbv1-enabled"].affected == ["10.10.10.21 (ws01.lab.local) 445/tcp"]
    assert all(x.remediation for x in f.values())


def test_no_mitre_references_anywhere(ws):
    _build(ws, FIX / "nmap_basic.xml", NXC)
    blob = json.dumps([vars(x) for x in evaluate(ws.store)]) + report.build(ws.store) \
        + json.dumps(canvas.build(ws.store))
    assert not re.search(r"\bT1\d{3}\b|ATT&CK|MITRE", blob)


def test_domain_account_on_many_hosts_is_not_reuse(ws):
    _build(ws, NXC)  # lab.local\jdoe works on .5 and .20: normal for a domain account
    assert "shared-credential" not in _by_rule(ws)


def test_local_credential_reuse_is_flagged(ws, tmp_path):
    reuse = tmp_path / "reuse.txt"
    reuse.write_text(
        f"SMB  10.10.10.30  445  WS02  [+] WS02\\localadmin:{HASH} (Pwn3d!)\n"
        f"SMB  10.10.10.31  445  WS03  [+] WS03\\localadmin:{HASH} (Pwn3d!)\n"
    )
    _build(ws, NXC, reuse)
    f = _by_rule(ws)["shared-credential"]
    assert f.severity == "high"
    assert f.title == "Same local credential accepted on multiple hosts"
    assert len(f.affected) == 3  # ws01, ws02, ws03 local admins share one hash
    assert HASH not in json.dumps(vars(f))


def test_no_evidence_no_findings(ws):
    assert evaluate(ws.store) == []


# -- report -----------------------------------------------------------------

def test_report_structure_and_content(ws):
    _build(ws, FIX / "nmap_basic.xml", NXC)
    md = report.build(ws.store, now="2026-12-10T00:00:00+00:00")
    for heading in ("# lab — Test Report", "## Summary", "## Attack chain", "## Findings",
                    "## Assets", "## Accounts", "## Open questions", "## Appendix: evidence"):
        assert heading in md, heading
    assert "**3** hosts" in md and "**2** host(s) reached with administrative rights" in md
    assert "**1** high, **2** medium, **1** low" in md
    # the chain lists what each step proved, admin access first
    chain = md.split("## Attack chain")[1].split("## Findings")[0]
    assert chain.index("imported `nmap_basic.xml`") < chain.index("imported `netexec_smb.txt`")
    assert "Authenticated as **lab.local\\jdoe** on 10.10.10.20 (ws01.lab.local) — **admin** access." in chain
    assert "### 1. Administrative access obtained with valid credentials" in md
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
    assert "Output kept as evidence; no parser for this tool yet." in md
    assert "No findings were derived" in md


# -- cli & schema -------------------------------------------------------------

def test_cli_findings_and_report(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    main(["init", "lab"])
    main(["import", str(FIX / "nmap_basic.xml"), str(NXC)])
    capsys.readouterr()
    assert main(["findings"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("[HIGH    ] Administrative access")
    assert main(["report"]) == 0
    path = tmp_path / "lab-report.md"
    assert path.is_file() and "## Findings" in path.read_text()
    assert main(["report", "-o", str(tmp_path / "out" / "r.md")]) == 0
    assert (tmp_path / "out" / "r.md").is_file()


def test_v1_workspace_still_opens(ws, tmp_path):
    ws.store.set_meta("schema_version", "1")
    ws.close()
    again = Workspace.find(tmp_path)
    assert again.store.meta("schema_version") == "2"
    again.close()
