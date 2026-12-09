import json
from pathlib import Path

import pytest

from chainforge.cli import main
from chainforge.export import canvas
from chainforge.model import AccessGained, DomainInfo, HostSeen, IdentityFound, ServiceSeen
from chainforge.parsers import netexec, parse_pending, pick_parser
from chainforge.resolver import rebuild
from chainforge.workspace import Workspace

FIX = Path(__file__).parent / "fixtures"
NXC = FIX / "netexec_smb.txt"
SECRET = "Placeholder-Pass-1"


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    w = Workspace.init(tmp_path, "lab")
    yield w
    w.close()


def _obs(kind):
    return [o for o in netexec.parse(NXC) if isinstance(o, kind)]


# -- parser -----------------------------------------------------------------

def test_detect_and_routing():
    assert netexec.detect(NXC)
    assert pick_parser(NXC) is netexec
    assert pick_parser(FIX / "nmap_basic.xml").NAME == "nmap-xml"
    assert not netexec.detect(FIX / "nmap_basic.xml")


def test_banners_give_hosts_services_domains():
    hosts = {h.ip: h for h in _obs(HostSeen)}
    assert hosts["10.10.10.5"].hostnames == ["dc01", "dc01.lab.local"]  # ANSI colours stripped
    svc = {s.ip: s for s in _obs(ServiceSeen)}
    assert svc["10.10.10.5"].props == {"smb_signing": "required"}
    assert svc["10.10.10.20"].props == {"smb_signing": "not_required"}
    assert svc["10.10.10.21"].props == {"smb_signing": "not_required", "smbv1": "enabled"}
    assert {d.domain for d in _obs(DomainInfo)} == {"lab.local"}


def test_only_proven_logins_count():
    acc = {(a.username, a.ip): a for a in _obs(AccessGained)}
    assert set(acc) == {("jdoe", "10.10.10.5"), ("jdoe", "10.10.10.20"), ("localadmin", "10.10.10.21")}
    assert acc[("jdoe", "10.10.10.5")].level == "user"
    assert acc[("jdoe", "10.10.10.20")].level == "admin"
    assert acc[("jdoe", "10.10.10.20")].via == "smb"
    assert acc[("jdoe", "10.10.10.5")].locator == "line 6"


def test_secrets_never_leave_the_raw_artifact():
    idents = _obs(IdentityFound)
    assert {i.secret_type for i in idents} == {"password", "hash"}
    blob = json.dumps([i.data() for i in netexec.parse(NXC)])
    assert SECRET not in blob and "1111111111111111" not in blob
    assert idents[0].secret_ref == netexec.fingerprint(SECRET)
    assert idents[0].secret_ref.startswith("sha256:") and len(idents[0].secret_ref) == 19


# -- resolver ---------------------------------------------------------------

def _build(ws, *files):
    for f in files:
        ws.import_file(f)
    parse_pending(ws)
    return rebuild(ws.store)


def test_resolver_identities_access_and_merge_with_nmap(ws):
    stats = _build(ws, FIX / "nmap_basic.xml", NXC)
    assert stats["hosts"] == 3             # .5 and .20 merged with nmap by IP, plus .21
    assert stats["domains"] == 1
    assert stats["identities"] == 2         # lab.local\jdoe (seen twice) + ws01\localadmin
    assert stats["access"] == 3
    hosts = {r["key"]: json.loads(r["props"]) for r in ws.store.nodes("host")}
    assert hosts["10.10.10.5"]["os"]        # from nmap and NetExec together
    assert "dc01.lab.local" in hosts["10.10.10.5"]["hostnames"]
    svc = {r["key"]: json.loads(r["props"]) for r in ws.store.nodes("service")}
    assert svc["10.10.10.20/tcp/445"]["props"]["smb_signing"] == "not_required"
    acc = {r["key"]: json.loads(r["props"]) for r in ws.store.nodes("access")}
    assert acc["lab.local\\jdoe@10.10.10.20"]["level"] == "admin"
    kinds = {e["kind"] for e in ws.store.edges()}
    assert {"runs", "member_of", "has_access", "on"} <= kinds


def test_same_fqdn_on_two_ips_is_flagged_not_merged(ws):
    stats = _build(ws, NXC)
    assert stats["conflicts"] == 1
    keys = {r["id"]: r["key"] for r in ws.store.nodes("host")}
    dup = [e for e in ws.store.edges() if e["kind"] == "possible_same_host"][0]
    assert {keys[dup["src"]], keys[dup["dst"]]} == {"10.10.10.20", "10.10.10.21"}
    assert "ws01.lab.local" in json.loads(dup["props"])["reason"]
    assert ws.store.counts()["open_conflicts"] == 1


def test_access_level_only_goes_up(ws, tmp_path):
    later = tmp_path / "later.txt"
    later.write_text("SMB  10.10.10.20  445  WS01  [+] lab.local\\jdoe:Placeholder-Pass-1\n")
    _build(ws, NXC, later)
    acc = {r["key"]: json.loads(r["props"]) for r in ws.store.nodes("access")}
    assert acc["lab.local\\jdoe@10.10.10.20"]["level"] == "admin"


# -- canvas -----------------------------------------------------------------

def test_canvas_shows_access_story_without_secrets(ws):
    _build(ws, FIX / "nmap_basic.xml", NXC)
    doc = canvas.build(ws.store)
    text = json.dumps(doc)
    assert SECRET not in text and "1111111111111111" not in text
    nodes = {n["id"]: n for n in doc["nodes"]}

    jdoe = nodes["cf-ident-lab.local\\jdoe"]
    assert jdoe["color"] == canvas.RED
    assert "**admin** on ws01.lab.local (`10.10.10.20`)" in jdoe["text"]
    assert "Working credential: password" in jdoe["text"]
    assert "#2 @ line 6" in jdoe["text"]

    assert nodes["cf-host-10.10.10.20"]["label"].endswith("ADMIN ACCESS")
    assert "Access: lab.local\\jdoe (admin, via smb)" in nodes["cf-hosthdr-10.10.10.20"]["text"]
    assert "## Proven access" in nodes["cf-summary"]["text"]
    assert "possible duplicate" in nodes["cf-summary"]["text"]

    edges = {e["id"]: e for e in doc["edges"]}
    assert edges["cf-e-lab.local\\jdoe@10.10.10.20"]["label"] == "admin"
    assert edges["cf-e-cap2-10.10.10.20"]["label"] == "authenticated"
    assert edges["cf-e-cap1-10.10.10.20"]["label"] == "discovered"
    assert any(e["label"].startswith("same host?") for e in doc["edges"])
    for e in doc["edges"]:
        assert e["fromNode"] in nodes and e["toNode"] in nodes


def test_canvas_identities_do_not_overlap_hosts(ws):
    _build(ws, FIX / "nmap_basic.xml", NXC)
    doc = canvas.build(ws.store)
    idents = [n for n in doc["nodes"] if n["id"].startswith("cf-ident-")]
    groups = [n for n in doc["nodes"] if n["type"] == "group"]
    right_edge = max(g["x"] + g["width"] for g in groups)
    assert all(i["x"] > right_edge for i in idents)


def test_redact_cmd():
    assert canvas._redact_cmd("nxc smb 10.0.0.1 -u jdoe -p S3cret --shares") == \
        "nxc smb 10.0.0.1 -u jdoe -p *** --shares"
    assert canvas._redact_cmd("nxc smb x -u a -H aad3:31d6") == "nxc smb x -u a -H ***"


def test_cli_access_conflicts_and_log(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    main(["init", "lab"])
    main(["import", str(NXC)])
    capsys.readouterr()
    assert main(["access"]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0].startswith("admin") and "lab.local\\jdoe" in out
    assert main(["conflicts"]) == 0
    assert "10.10.10.20  <->  10.10.10.21" in capsys.readouterr().out
    assert main(["hosts"]) == 0
    assert "access: lab.local\\jdoe (admin, via smb)" in capsys.readouterr().out


def test_cf_run_netexec_end_to_end(ws, tmp_path, monkeypatch):
    """Fake `nxc` that prints the fixture; the password on the command line is hidden on the map."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    fake = bindir / "nxc"
    fake.write_text(f'#!/bin/sh\ncat "{NXC}"\n')
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    assert main(["run", "--", "nxc", "smb", "10.10.10.0/24", "-u", "jdoe", "-p", SECRET]) == 0
    assert {r["key"] for r in ws.store.nodes("identity")} == {"lab.local\\jdoe", "ws01\\localadmin"}
    doc = canvas.build(ws.store)
    cap = {n["id"]: n for n in doc["nodes"]}["cf-cap-1"]["text"]
    assert "-p ***" in cap and SECRET not in json.dumps(doc)
