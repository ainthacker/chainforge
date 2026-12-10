import json
import sys
from pathlib import Path

import pytest

from chainforge.cli import main
from chainforge.export import canvas
from chainforge.parsers import parse_pending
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


def _load(ws, *names):
    for n in names:
        ws.import_file(FIX / n)
    parse_pending(ws)
    rebuild(ws.store)
    return canvas.build(ws.store)


def _by_id(doc):
    return {n["id"]: n for n in doc["nodes"]}


def _inside(child, group):
    return (group["x"] <= child["x"] and child["x"] + child["width"] <= group["x"] + group["width"]
            and group["y"] <= child["y"] and child["y"] + child["height"] <= group["y"] + group["height"])


def _overlap(a, b):
    return not (a["x"] + a["width"] <= b["x"] or b["x"] + b["width"] <= a["x"]
                or a["y"] + a["height"] <= b["y"] or b["y"] + b["height"] <= a["y"])


def test_document_is_valid_json_canvas(ws):
    doc = _load(ws, "nmap_basic.xml")
    ids = [n["id"] for n in doc["nodes"]]
    assert len(ids) == len(set(ids))
    for n in doc["nodes"]:
        assert n["type"] in ("text", "group")
        assert all(isinstance(n[k], int) for k in ("x", "y", "width", "height"))
    for e in doc["edges"]:
        assert e["fromNode"] in ids and e["toNode"] in ids
    types = [n["type"] for n in doc["nodes"]]
    assert types == sorted(types, key=lambda t: t != "group")  # groups first (drawn underneath)


def test_layout_hosts_contain_their_cards_and_nothing_overlaps(ws):
    doc = _load(ws, "nmap_basic.xml", "nmap_followup.xml")
    nodes = _by_id(doc)
    for ip in ("10.10.10.5", "10.10.10.20"):
        group = nodes[f"cf-host-{ip}"]
        assert _inside(nodes[f"cf-hosthdr-{ip}"], group)
        for nid, n in nodes.items():
            if nid.startswith(f"cf-svc-{ip}-"):
                assert _inside(n, group)
    cards = [n for n in doc["nodes"] if n["type"] == "text"]
    for i, a in enumerate(cards):
        for b in cards[i + 1:]:
            assert not _overlap(a, b), (a["id"], b["id"])
    groups = [n for n in doc["nodes"] if n["type"] == "group"]
    assert not _overlap(groups[0], groups[1])


def test_findings_are_visible(ws):
    doc = _load(ws, "nmap_basic.xml")
    nodes = _by_id(doc)
    weak = nodes["cf-svc-10.10.10.20-tcp-445"]
    assert weak["color"] == canvas.RED and "SMB signing not required" in weak["text"]
    assert "color" not in nodes["cf-svc-10.10.10.5-tcp-445"]  # signing required: not flagged
    assert nodes["cf-host-10.10.10.20"]["color"] == canvas.RED
    summary = nodes["cf-summary"]["text"]
    assert "**2** hosts" in summary and "**Medium** · SMB signing not required (1)" in summary


def test_every_host_cites_evidence_and_is_linked_to_its_command(ws):
    doc = _load(ws, "nmap_basic.xml", "nmap_followup.xml")
    nodes = _by_id(doc)
    hdr = nodes["cf-hosthdr-10.10.10.20"]["text"]
    assert "#1 `nmap_basic.xml` @ host[10.10.10.20]" in hdr
    assert "#2 `nmap_followup.xml` @ host[10.10.10.20]" in hdr
    links = {(e["fromNode"], e["toNode"]) for e in doc["edges"]}
    assert links == {
        ("cf-cap-1", "cf-host-10.10.10.5"),
        ("cf-cap-1", "cf-host-10.10.10.20"),
        ("cf-cap-2", "cf-host-10.10.10.20"),
    }


def test_unparsed_commands_still_appear_on_the_timeline(ws):
    from chainforge.capture import run

    run(ws, [sys.executable, "-c", "print('whoami-ish')"], echo=False)
    doc = _load(ws, "nmap_basic.xml")
    text = _by_id(doc)["cf-cap-1"]["text"]
    assert "no parser for this tool yet" in text and "exit 0" in text


def test_regeneration_keeps_operator_layout_and_hand_made_notes(ws, tmp_path):
    out = tmp_path / "map.canvas"
    _load(ws, "nmap_basic.xml")
    canvas.write(ws.store, out)

    # Operator drags a host box (Obsidian moves its children with it) and adds a note.
    doc = json.loads(out.read_text())
    for n in doc["nodes"]:
        if n["id"] == "cf-host-10.10.10.20" or n["id"].startswith(("cf-hosthdr-10.10.10.20", "cf-svc-10.10.10.20-")):
            n["x"] += 1000
            n["y"] += 500
    doc["nodes"].append({"id": "mynote", "type": "text", "x": -500, "y": 0, "width": 200, "height": 80,
                         "text": "check this box later"})
    doc["edges"].append({"id": "myedge", "fromNode": "mynote", "toNode": "cf-host-10.10.10.20"})
    out.write_text(json.dumps(doc))

    # A follow-up scan adds 80/tcp to the moved host.
    ws.import_file(FIX / "nmap_followup.xml")
    parse_pending(ws)
    rebuild(ws.store)
    canvas.write(ws.store, out)

    new = json.loads(out.read_text())
    nodes = _by_id(new)
    moved = nodes["cf-host-10.10.10.20"]
    old_group = _by_id(doc)["cf-host-10.10.10.20"]
    assert (moved["x"], moved["y"]) == (old_group["x"], old_group["y"])
    assert _inside(nodes["cf-svc-10.10.10.20-tcp-80"], moved)  # new card follows the moved box
    assert "mynote" in nodes and any(e["id"] == "myedge" for e in new["edges"])


def _cards_overlap(doc):
    cards = [n for n in doc["nodes"] if n["type"] == "text"]
    return [(a["id"], b["id"]) for i, a in enumerate(cards) for b in cards[i + 1:] if _overlap(a, b)]


def test_live_update_without_operator_moves_never_overlaps(ws, tmp_path):
    """Regression: a later scan grows a host box; stale positions must not be reused."""
    out = tmp_path / "map.canvas"
    _load(ws, "nmap_basic.xml")
    canvas.write(ws.store, out)
    ws.import_file(FIX / "nmap_followup.xml")
    parse_pending(ws)
    rebuild(ws.store)
    canvas.write(ws.store, out)
    doc = json.loads(out.read_text())
    assert _cards_overlap(doc) == []
    nodes = _by_id(doc)
    for nid, n in nodes.items():
        if nid.startswith("cf-svc-10.10.10.20-") or nid == "cf-hosthdr-10.10.10.20":
            assert _inside(n, nodes["cf-host-10.10.10.20"]), nid


def test_single_card_moved_by_operator_stays_put(ws, tmp_path):
    out = tmp_path / "map.canvas"
    _load(ws, "nmap_basic.xml")
    canvas.write(ws.store, out)
    doc = json.loads(out.read_text())
    for n in doc["nodes"]:
        if n["id"] == "cf-summary":
            n["x"], n["y"] = -900, -900
    out.write_text(json.dumps(doc))
    for _ in range(2):  # stays pinned across several regenerations
        canvas.write(ws.store, out)
        s = _by_id(json.loads(out.read_text()))["cf-summary"]
        assert (s["x"], s["y"]) == (-900, -900)


def test_hand_edge_to_vanished_node_is_dropped(ws, tmp_path):
    out = tmp_path / "map.canvas"
    out.write_text(json.dumps({"nodes": [{"id": "n", "type": "text", "x": 0, "y": 0, "width": 1, "height": 1, "text": ""}],
                               "edges": [{"id": "x", "fromNode": "n", "toNode": "cf-host-9.9.9.9"}]}))
    _load(ws, "nmap_basic.xml")
    canvas.write(ws.store, out)
    new = json.loads(out.read_text())
    assert all(e["id"] != "x" for e in new["edges"])


def test_corrupt_existing_file_is_replaced(ws, tmp_path):
    out = tmp_path / "map.canvas"
    out.write_text("{not json")
    _load(ws, "nmap_basic.xml")
    canvas.write(ws.store, out)
    assert json.loads(out.read_text())["nodes"]


def test_cli_live_canvas_updates_after_each_capture(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    out = tmp_path / "vault" / "lab.canvas"
    assert main(["init", "lab"]) == 0
    assert main(["canvas", "-o", str(out)]) == 0
    assert len(json.loads(out.read_text())["nodes"]) == 1  # just the summary so far

    assert main(["import", str(FIX / "nmap_basic.xml")]) == 0
    assert "cf-host-10.10.10.5" in _by_id(json.loads(out.read_text()))

    assert main(["canvas", "--off"]) == 0
    assert main(["import", str(FIX / "nmap_followup.xml")]) == 0
    assert "cf-svc-10.10.10.20-tcp-80" not in _by_id(json.loads(out.read_text()))


def test_cli_rejects_wrong_extension(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    main(["init", "lab"])
    assert main(["canvas", "-o", str(tmp_path / "map.json")]) == 2
