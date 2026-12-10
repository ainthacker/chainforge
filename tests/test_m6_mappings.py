import json
from pathlib import Path

import pytest

from chainforge.model import ServiceSeen
from chainforge.parsers import mapping, parse_pending, pick_parser, registry
from chainforge.resolver import rebuild
from chainforge.workspace import set_current, Workspace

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
    w = Workspace.init(tmp_path, "lab")
    set_current(tmp_path)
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
    # with the mapping gone its facts disappear
    assert "10.10.10.50" not in _hosts(ws)
