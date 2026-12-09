import json
import shutil
from pathlib import Path

import pytest

from chainforge.cli import main
from chainforge.model import HostSeen, ServiceSeen
from chainforge.parsers import ParseError, nmap_xml, parse_pending
from chainforge.resolver import rebuild
from chainforge.workspace import Workspace

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    w = Workspace.init(tmp_path, "lab")
    yield w
    w.close()


def _parse(name):
    return list(nmap_xml.parse(FIX / name))


# -- parser -----------------------------------------------------------------

def test_detect():
    assert nmap_xml.detect(FIX / "nmap_basic.xml")
    assert nmap_xml.detect(FIX / "nmap_followup.xml")
    assert not nmap_xml.detect(Path(__file__))  # mentions <nmaprun but is not nmap XML


def test_detect_rejects_stdout_mentioning_nmaprun(tmp_path):
    p = tmp_path / "stdout.txt"
    p.write_text("Starting Nmap 7.95\nsome tool printed <nmaprun> here\n")
    assert not nmap_xml.detect(p)


def test_parses_live_hosts_and_open_ports_only():
    obs = _parse("nmap_basic.xml")
    hosts = [o for o in obs if isinstance(o, HostSeen)]
    services = [o for o in obs if isinstance(o, ServiceSeen)]
    assert [h.ip for h in hosts] == ["10.10.10.5", "10.10.10.20"]  # down host skipped
    assert {(s.ip, s.port) for s in services} == {
        ("10.10.10.5", 53), ("10.10.10.5", 88), ("10.10.10.5", 445),
        ("10.10.10.20", 445), ("10.10.10.20", 3389),
    }  # closed 8080 skipped


def test_host_details_and_names():
    dc = _parse("nmap_basic.xml")[0]
    assert dc.mac == "00:0C:29:AA:BB:01"
    assert dc.os == "Microsoft Windows Server 2019"
    # PTR name lower-cased, plus names from smb-os-discovery, deduplicated
    assert dc.hostnames == ["dc01.lab.local", "dc01"]
    assert dc.observed_at == "2025-12-10T00:01:00+00:00"
    assert dc.locator == "host[10.10.10.5]"


def test_smb_signing_normalized_onto_smb_service():
    svc = {(s.ip, s.port): s for s in _parse("nmap_basic.xml") if isinstance(s, ServiceSeen)}
    assert svc[("10.10.10.5", 445)].props == {"smb_signing": "required"}
    assert svc[("10.10.10.20", 445)].props == {"smb_signing": "not_required"}
    assert "smb2-security-mode" in svc[("10.10.10.20", 445)].scripts
    assert svc[("10.10.10.20", 3389)].scripts["rdp-ntlm-info"].strip().startswith("DNS_Computer_Name")
    assert svc[("10.10.10.20", 445)].locator == "host[10.10.10.20]/port[tcp/445]"


def test_truncated_scan_keeps_complete_hosts(tmp_path):
    text = (FIX / "nmap_basic.xml").read_text()
    cut = text.index('<host starttime="1765324800" endtime="1765324900">') + 120
    p = tmp_path / "partial.xml"
    p.write_text(text[:cut])
    ips = {o.ip for o in nmap_xml.parse(p)}
    assert ips == {"10.10.10.5"}


def test_refuses_entity_expansion(tmp_path):
    p = tmp_path / "evil.xml"
    p.write_text(
        '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]>'
        '<nmaprun><host><status state="up"/><address addr="&a;" addrtype="ipv4"/></host></nmaprun>'
    )
    with pytest.raises(ParseError):
        list(nmap_xml.parse(p))


def test_garbage_raises(tmp_path):
    p = tmp_path / "bad.xml"
    p.write_text("<nmaprun><host><<<")
    with pytest.raises(ParseError):
        list(nmap_xml.parse(p))


# -- pipeline ---------------------------------------------------------------

def _graph(ws):
    hosts = {json.loads(n["props"])["ip"]: n for n in ws.store.nodes("host")}
    services = {n["key"]: json.loads(n["props"]) for n in ws.store.nodes("service")}
    return hosts, services


def test_import_parse_resolve(ws):
    ws.import_file(FIX / "nmap_basic.xml")
    results = parse_pending(ws)
    assert len(results) == 1 and results[0].parser == "nmap-xml@1" and results[0].observations == 7
    stats = rebuild(ws.store)
    assert {k: stats[k] for k in ("hosts", "services", "edges")} == {"hosts": 2, "services": 5, "edges": 5}
    assert stats["identities"] == stats["access"] == stats["conflicts"] == 0

    hosts, services = _graph(ws)
    assert hosts["10.10.10.5"]["label"] == "dc01.lab.local"
    assert services["10.10.10.20/tcp/445"]["props"] == {"smb_signing": "not_required"}
    edge = ws.store.edges()[0]
    assert edge["kind"] == "runs"

    ev = ws.store.evidence_for_node(hosts["10.10.10.5"]["id"])
    assert [e["locator"] for e in ev] == ["host[10.10.10.5]"]
    assert ev[0]["path"].endswith("nmap_basic.xml")


def test_second_scan_merges_on_ip(ws):
    ws.import_file(FIX / "nmap_basic.xml")
    ws.import_file(FIX / "nmap_followup.xml")
    parse_pending(ws)
    stats = rebuild(ws.store)
    assert stats["hosts"] == 2 and stats["services"] == 6  # +80/tcp

    hosts, services = _graph(ws)
    ws01 = json.loads(hosts["10.10.10.20"]["props"])
    assert ws01["hostnames"] == ["ws01.lab.local"]
    assert ws01["first_seen"] < ws01["last_seen"]
    smb = services["10.10.10.20/tcp/445"]
    assert smb["props"] == {"smb_signing": "not_required"}  # kept from first scan
    assert smb["product"].startswith("Microsoft Windows")    # filled in by second scan
    assert len(ws.store.evidence_for_node(hosts["10.10.10.20"]["id"])) == 2


def test_reparse_and_rebuild_are_idempotent(ws):
    ws.import_file(FIX / "nmap_basic.xml")
    parse_pending(ws)
    first = rebuild(ws.store)
    assert parse_pending(ws) == []          # already parsed by this parser version
    parse_pending(ws, force=True)
    assert rebuild(ws.store) == first
    assert ws.store.counts()["observations"] == 7


def test_cli_import_autoparses_and_lists(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    assert main(["init", "lab"]) == 0
    assert main(["import", str(FIX / "nmap_basic.xml")]) == 0
    err = capsys.readouterr().err
    assert "2 hosts, 5 services" in err
    assert main(["hosts", "--evidence"]) == 0
    out = capsys.readouterr().out
    assert "10.10.10.5  dc01.lab.local, dc01  [Microsoft Windows Server 2019]" in out
    assert "smb_signing=not_required" in out
    assert "evidence: capture #1" in out


def test_cf_run_parses_nmap_output_file(ws, tmp_path, monkeypatch):
    """Fake `nmap` that honours -oX, to exercise the capture hook end to end."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "nmap"
    fake.write_text(
        "#!/bin/sh\n"
        'while [ "$#" -gt 0 ]; do if [ "$1" = "-oX" ]; then out="$2"; fi; shift; done\n'
        f'cp "{FIX / "nmap_basic.xml"}" "$out"\n'
        "echo 'Nmap done'\n"
    )
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    assert main(["run", "--", "nmap", "-sV", "10.10.10.0/24"]) == 0
    roles = [a.role for a in ws.store.artifacts()]
    assert roles == ["stdout", "stderr", "output-file"]
    hosts, services = _graph(ws)
    assert set(hosts) == {"10.10.10.5", "10.10.10.20"}
