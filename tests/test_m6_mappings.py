import json
import sys
from pathlib import Path

import pytest

from chainforge.capture import run
from chainforge.cli import main
from chainforge.export import canvas, report
from chainforge.model import HostSeen, ServiceSeen
from chainforge.parsers import generic, mapping, parse_pending, pick_parser, registry
from chainforge.resolver import rebuild
from chainforge.rules import evaluate
from chainforge.workspace import Workspace

FIX = Path(__file__).parent / "fixtures"

JSONL_MAP = """
name = "webprobe"
version = "1"
format = "jsonl"
detect = ["addr", "port"]

[[emit]]
type = "HostSeen"
ip = "addr"
hostnames = "vhost"

[[emit]]
type = "ServiceSeen"
ip = "addr"
port = "port"
name = { const = "http" }
product = "server"
confidence = { const = "proven" }   # must be ignored: mappings cannot raise confidence
"""

CSV_MAP = """
name = "inventory-csv"
format = "csv"
detect = ["Address", "Port"]

[[emit]]
type = "ServiceSeen"
ip = "Address"
port = "Port"
proto = "Protocol"
name = "Service"
"""


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    w = Workspace.init(tmp_path, "lab")
    yield w
    w.close()


def _add_map(ws, name, text):
    d = ws.root / "mappings"
    d.mkdir(exist_ok=True)
    (d / name).write_text(text)


def _build(ws, *files):
    for f in files:
        ws.import_file(f)
    parse_pending(ws)
    return rebuild(ws.store)


def _hosts(ws):
    return {r["key"]: json.loads(r["props"]) for r in ws.store.nodes("host")}


def _services(ws):
    return {r["key"]: json.loads(r["props"]) for r in ws.store.nodes("service")}


# -- mapping engine -------------------------------------------------------------

def test_builtin_masscan_mapping_tolerates_trailing_comma(ws):
    parsers, errors = registry(ws)
    assert errors == []
    m = pick_parser(FIX / "masscan.json", parsers)
    assert m.NAME == "map:masscan-json"
    obs = list(m.parse(FIX / "masscan.json"))
    assert {(o.ip, o.port) for o in obs if isinstance(o, ServiceSeen)} == {
        ("10.10.10.5", 445), ("10.10.10.40", 80), ("10.10.10.40", 443)}
    assert all(o.confidence == "parsed" for o in obs)
    assert obs[0].locator == "record 0"


def test_masscan_merges_with_nmap_by_ip(ws):
    _build(ws, FIX / "nmap_basic.xml", FIX / "masscan.json")
    assert set(_hosts(ws)) == {"10.10.10.5", "10.10.10.20", "10.10.10.40"}
    assert _services(ws)["10.10.10.40/tcp/443"]["state"] == "open"


def test_workspace_jsonl_mapping(ws, tmp_path):
    _add_map(ws, "webprobe.toml", JSONL_MAP)
    out = tmp_path / "probe.jsonl"
    out.write_text(
        '{"addr": "10.10.10.50", "port": 8080, "vhost": "App.Lab.Local", "server": "nginx"}\n'
        '{"addr": "not-an-ip", "port": 80}\n'
        '{"addr": "10.10.10.51", "port": "notaport"}\n'
    )
    _build(ws, out)
    svc = _services(ws)
    assert list(svc) == ["10.10.10.50/tcp/8080"]          # bad rows skipped, never guessed
    assert svc["10.10.10.50/tcp/8080"]["product"] == "nginx"
    assert svc["10.10.10.50/tcp/8080"]["confidence"] == "parsed"  # not "proven"
    assert _hosts(ws)["10.10.10.50"]["hostnames"] == ["app.lab.local"]
    assert ws.store.artifacts()[0].parsed_by == "map:webprobe@1"


def test_user_dir_csv_mapping(ws, tmp_path, isolated_home):
    d = isolated_home / ".config" / "chainforge" / "mappings"
    d.mkdir(parents=True)
    (d / "inv.toml").write_text(CSV_MAP)
    out = tmp_path / "inventory.csv"
    out.write_text("Address,Port,Protocol,Service\n10.10.10.60,22,TCP,ssh\n10.10.10.60,53,UDP,dns\n")
    _build(ws, out)
    assert set(_services(ws)) == {"10.10.10.60/tcp/22", "10.10.10.60/udp/53"}
    ev = ws.store.evidence_for_node(ws.store.nodes("service")[0]["id"])
    assert ev[0]["locator"] == "line 2"


@pytest.mark.parametrize("text,msg", [
    ('name = "x"\nformat = "xml"\ndetect=["a"]\n[[emit]]\ntype="HostSeen"\nip="a"', "format"),
    ('name = "x"\nformat = "json"\n[[emit]]\ntype="HostSeen"\nip="a"', "detect"),
    ('name = "x"\nformat = "json"\ndetect=["a"]\n[[emit]]\ntype="AccessGained"\nip="a"', "type must be"),
    ('name = "x"\nformat = "json"\ndetect=["a"]\n[[emit]]\ntype="ServiceSeen"\nip="a"', "needs port"),
    ('name = "bad name!"\nformat = "json"\ndetect=["a"]\n[[emit]]\ntype="HostSeen"\nip="a"', "identifier"),
    ("this is = not [toml", "TOML"),
])
def test_invalid_mappings_are_reported_not_loaded(ws, text, msg):
    _add_map(ws, "bad.toml", text)
    parsers, errors = registry(ws)
    assert len(errors) == 1 and msg in errors[0]
    assert all(getattr(p, "source", None) is None or p.source.name != "bad.toml" for p in parsers)


def test_workspace_mapping_overrides_builtin(ws):
    _add_map(ws, "masscan.toml", (mapping.builtin_dir() / "masscan.toml").read_text()
             .replace('version = "1"', 'version = "9"'))
    m = pick_parser(FIX / "masscan.json", registry(ws)[0])
    assert m.VERSION == "9" and m.source.parent == ws.root / "mappings"


def test_version_bump_reparses_and_removed_mapping_clears(ws, tmp_path):
    _add_map(ws, "webprobe.toml", JSONL_MAP)
    out = tmp_path / "probe.jsonl"
    out.write_text('{"addr": "10.10.10.50", "port": 8080}\n')
    _build(ws, out)
    assert parse_pending(ws) == []
    _add_map(ws, "webprobe.toml", JSONL_MAP.replace('version = "1"', 'version = "2"'))
    assert [r.parser for r in parse_pending(ws)] == ["map:webprobe@2"]
    (ws.root / "mappings" / "webprobe.toml").unlink()
    parse_pending(ws)
    rebuild(ws.store)
    # with the mapping gone the file falls back to the generic extractor
    assert _hosts(ws)["10.10.10.50"]["confidence"] == "mentioned"


# -- generic extractor --------------------------------------------------------------

def test_generic_extracts_mentions(tmp_path):
    f = tmp_path / "out.txt"
    f.write_text(
        "target 10.10.10.70 is up\n"
        "found service at 10.10.10.70:8443 and 10.10.10.71:22\n"
        "ignore 127.0.0.1, 0.0.0.0, 224.0.0.1, 169.254.1.1 and 999.1.1.1\n"
    )
    obs = list(generic.parse(f))
    assert {o.ip for o in obs if isinstance(o, HostSeen)} == {"10.10.10.70", "10.10.10.71"}
    assert {(o.ip, o.port) for o in obs if isinstance(o, ServiceSeen)} == {
        ("10.10.10.70", 8443), ("10.10.10.71", 22)}
    assert all(o.confidence == "mentioned" for o in obs)


def test_generic_only_runs_when_nothing_else_understood_the_capture(ws, tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "nmap").write_text(
        "#!/bin/sh\n"
        'while [ "$#" -gt 0 ]; do if [ "$1" = "-oX" ]; then out="$2"; fi; shift; done\n'
        f'cp "{FIX / "nmap_basic.xml"}" "$out"\n'
        "echo 'Nmap scan report for 10.10.10.99'\n"   # stdout mentions an extra address
    )
    (bindir / "nmap").chmod(0o755)
    (bindir / "sometool").write_text("#!/bin/sh\necho 'reachable: 10.10.10.80:9000'\n")
    (bindir / "sometool").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    main(["run", "--", "nmap", "-sV", "10.10.10.0/24"])
    main(["run", "--", "sometool"])
    hosts = _hosts(ws)
    assert "10.10.10.99" not in hosts                  # nmap capture: XML parser wins
    assert hosts["10.10.10.80"]["confidence"] == "mentioned"
    tags = {a.capture_id: a.parsed_by for a in ws.store.artifacts() if a.parsed_by}
    assert tags == {1: "nmap-xml@1", 2: "generic@1"}


def test_mentioned_facts_never_downgrade_or_create_findings(ws, tmp_path):
    note = tmp_path / "notes.txt"
    note.write_text("remember 10.10.10.20:445 and 10.10.10.90:3389\n")
    _build(ws, FIX / "nmap_basic.xml", note)
    svc = _services(ws)
    assert svc["10.10.10.20/tcp/445"]["state"] == "open"         # not overwritten by "mentioned"
    assert svc["10.10.10.20/tcp/445"]["confidence"] == "parsed"
    assert svc["10.10.10.90/tcp/3389"]["confidence"] == "mentioned"
    rdp = {f.rule: f for f in evaluate(ws.store)}["rdp-exposed"]
    assert all("10.10.10.90" not in a for a in rdp.affected)


def test_map_and_report_show_mentioned_hosts_faintly(ws, tmp_path):
    note = tmp_path / "notes.txt"
    note.write_text("check 10.10.10.90 later\n")
    _build(ws, FIX / "nmap_basic.xml", note)
    nodes = {n["id"]: n for n in canvas.build(ws.store)["nodes"]}
    assert nodes["cf-host-10.10.10.90"]["label"].endswith("mentioned only")
    assert "color" not in nodes["cf-host-10.10.10.90"]
    assert "not confirmed by a scan" in nodes["cf-hosthdr-10.10.10.90"]["text"]
    assert "**2** hosts" in nodes["cf-summary"]["text"] and "+1 address(es)" in nodes["cf-summary"]["text"]
    edges = {e["id"]: e for e in canvas.build(ws.store)["edges"]}
    assert edges["cf-e-cap2-10.10.10.90"]["label"] == "mentioned"

    md = report.build(ws.store)
    assert "Only mentioned in command output (not confirmed by a scan): `10.10.10.90`." in md
    assert "| 10.10.10.90 |" not in md
    assert "Output mentions 1 address(es); not confirmed" in md


def test_unparsed_text_without_addresses_is_still_not_mapped(ws):
    run(ws, [sys.executable, "-c", "print('hello')"], echo=False)
    parse_pending(ws)
    rebuild(ws.store)
    text = {n["id"]: n for n in canvas.build(ws.store)["nodes"]}["cf-cap-1"]["text"]
    assert "no parser for this tool yet" in text


# -- cli -----------------------------------------------------------------------------

def test_cli_mappings_list_and_test(ws, capsys, tmp_path):
    _add_map(ws, "broken.toml", "nope = [")
    assert main(["mappings"]) == 0
    out, err = capsys.readouterr()
    assert "map:masscan-json" in out and "generic" in out
    assert "mapping skipped: broken.toml" in err
    assert main(["mappings", "--test", str(FIX / "masscan.json")]) == 0
    out = capsys.readouterr().out
    assert out.startswith("Recognised by map:masscan-json@1: 6 observation(s)")
    assert ws.store.counts()["captures"] == 0  # --test imports nothing


def test_cli_mappings_works_outside_a_workspace(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    assert main(["mappings"]) == 0
    assert "built-in" in capsys.readouterr().out
