import json
from pathlib import Path

import pytest

from chainforge.capture import run
from chainforge.cli import main
from chainforge.export import canvas
from chainforge.parsers import parse_pending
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


@pytest.fixture
def fake_tools(tmp_path, monkeypatch):
    """A fake nmap (writes nmap_basic.xml via -oX) and nxc (prints the NetExec fixture)."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    nmap = bindir / "nmap"
    nmap.write_text(
        "#!/bin/sh\n"
        'while [ "$#" -gt 0 ]; do if [ "$1" = "-oX" ]; then out="$2"; fi; shift; done\n'
        f'cp "{FIX / "nmap_basic.xml"}" "$out"\n'
        "echo 'Nmap done'\n"
    )
    nxc = bindir / "nxc"
    nxc.write_text(f'#!/bin/sh\ncat "{NXC}"\n')
    for f in (nmap, nxc):
        f.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    return bindir


def _chain(ws):
    return canvas.build(ws.store, "chain")


def _ids(doc):
    return {n["id"]: n for n in doc["nodes"]}


def _edges(doc):
    return {e["id"]: e for e in doc["edges"]}


# -- pure helpers ---------------------------------------------------------------

def test_strip_added_output_and_display():
    cmd = "nmap -sV 10.0.0.1 -oX /home/u/.chainforge/artifacts/3/nmap.xml"
    assert canvas._strip_added_output(cmd) == "nmap -sV 10.0.0.1"
    # a user's own -oX (not in the workspace) is left alone
    assert canvas._strip_added_output("nmap -oX myscan.xml 10.0.0.1") == "nmap -oX myscan.xml 10.0.0.1"
    assert canvas._display_cmd("nxc smb x -u a -p s3cret -oX /x/.chainforge/artifacts/1/n.xml") == \
        "nxc smb x -u a -p ***"


def test_unparsed_note_wording():
    class C:
        def __init__(self, code):
            self.exit_code = code
    assert "not found" in canvas.unparsed_note(C(127))
    assert "code 2" in canvas.unparsed_note(C(2))
    assert "interrupt" not in canvas.unparsed_note(C(0))
    assert "no parser" in canvas.unparsed_note(C(0))


def test_height_accounts_for_headings():
    plain = "line one\nline two\nline three"
    heading = "# Big title\n## Section\nline"
    assert canvas._height(heading, width=400) > canvas._height(plain, width=400)


def test_candidates_split_tokens():
    assert "jdoe" in canvas._candidates("LAB\\jdoe")
    assert "jdoe" in canvas._candidates("-u=jdoe")
    assert "10.10.10.5" in canvas._candidates("10.10.10.5")


# -- chain structure ------------------------------------------------------------

def test_empty_chain_has_just_a_summary(ws):
    doc = _chain(ws)
    assert len(doc["nodes"]) == 1 and doc["nodes"][0]["id"] == "cf-summary"
    assert doc["edges"] == []


def test_chain_has_a_column_per_step(ws):
    ws.import_file(FIX / "nmap_basic.xml")
    ws.import_file(NXC)
    parse_pending(ws)
    rebuild(ws.store)
    doc = _chain(ws)
    nodes = _ids(doc)
    assert {"cf-step-1", "cf-found-1", "cf-step-2", "cf-found-2"} <= set(nodes)
    # steps left-to-right, found cards below their command, aligned on one row
    assert nodes["cf-step-1"]["x"] < nodes["cf-step-2"]["x"]
    assert nodes["cf-found-1"]["y"] == nodes["cf-found-2"]["y"] > nodes["cf-step-1"]["y"]
    edges = _edges(doc)
    assert edges["cf-seq-1-2"]["fromNode"] == "cf-step-1" and edges["cf-seq-1-2"]["toNode"] == "cf-step-2"
    assert edges["cf-cf-found-1"]["label"] == "found"


def test_found_card_lists_only_new_facts_and_counts_confirmations(ws):
    ws.import_file(FIX / "nmap_basic.xml")       # step 1: hosts .5 and .20
    ws.import_file(FIX / "nmap_followup.xml")    # step 2: .20 again + new 80/tcp
    parse_pending(ws)
    rebuild(ws.store)
    nodes = _ids(_chain(ws))
    f1 = nodes["cf-found-1"]["text"]
    assert "+ host `10.10.10.5`" in f1 and "+ host `10.10.10.20`" in f1
    f2 = nodes["cf-found-2"]["text"]
    assert "+ 80/tcp http on `10.10.10.20`" in f2       # the one new service
    assert "10.10.10.5" not in f2                        # already known, not repeated
    assert "confirmed" in f2                             # .20 and its 445 were re-seen


def test_found_card_shows_access_and_turns_red(ws):
    ws.import_file(FIX / "nmap_basic.xml")
    ws.import_file(NXC)
    parse_pending(ws)
    rebuild(ws.store)
    nodes = _ids(_chain(ws))
    f2 = nodes["cf-found-2"]["text"]
    assert "+ domain `lab.local`" in f2
    assert "+ **admin** access: lab.local\\jdoe on `10.10.10.20`" in f2
    assert nodes["cf-found-2"]["color"] == canvas.RED   # admin access + weak SMB


# -- the chain: automatic "used" links -----------------------------------------

def test_used_links_follow_the_operators_path(ws, fake_tools):
    main(["run", "--", "nmap", "-sV", "10.10.10.0/24"])          # finds .20, jdoe not yet
    main(["run", "--", "nxc", "smb", "10.10.10.20"])             # uses .20 from step 1
    main(["run", "--", "nxc", "smb", "10.10.10.0/24", "-u", "jdoe", "-p", SECRET])  # uses jdoe from step 2
    doc = _chain(ws)
    edges = _edges(doc)
    assert edges["cf-used-1-2"]["fromNode"] == "cf-found-1"
    assert edges["cf-used-1-2"]["toNode"] == "cf-step-2"
    assert "10.10.10.20" in edges["cf-used-1-2"]["label"]
    assert edges["cf-used-2-3"]["fromNode"] == "cf-found-2" and "jdoe" in edges["cf-used-2-3"]["label"]
    # no backward or self links
    assert not any(e["fromNode"] == "cf-found-2" and e["toNode"] == "cf-step-1" for e in doc["edges"])
    assert "cf-used-1-1" not in edges


def test_chain_command_card_hides_added_oX_and_masks_secrets(ws, fake_tools):
    main(["run", "--", "nmap", "-sV", "10.10.10.0/24"])
    main(["run", "--", "nxc", "smb", "10.10.10.5", "-u", "jdoe", "-p", SECRET])
    nodes = _ids(_chain(ws))
    assert ".chainforge/artifacts" not in nodes["cf-step-1"]["text"]
    assert "-oX" not in nodes["cf-step-1"]["text"]
    assert "-p ***" in nodes["cf-step-2"]["text"] and SECRET not in json.dumps(_chain(ws))


def test_command_not_found_is_explained(ws, monkeypatch, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    main(["run", "--", "definitely-missing-tool"])
    nodes = _ids(_chain(ws))
    assert "command not found" in nodes["cf-found-1"]["text"]


def test_interrupted_scan_is_explained(ws):
    # exit code 2, no output: the found card should say the command failed, not "no parser"
    cap = ws.store.start_capture("run", argv=["nmap", "-sV", "x"], cwd=".")
    ws.store.finish_capture(cap, 2)
    rebuild(ws.store)
    nodes = _ids(_chain(ws))
    assert "code 2" in nodes[f"cf-found-{cap}"]["text"]


# -- CLI ------------------------------------------------------------------------

def test_cli_canvas_view_chain_and_live_refresh(ws, tmp_path, monkeypatch, capsys):
    out = tmp_path / "vault" / "lab-chain.canvas"
    assert main(["canvas", "--view", "chain", "-o", str(out)]) == 0
    assert "chain view" in capsys.readouterr().out
    ws2 = Workspace.find(tmp_path)        # a capture refreshes the live chain canvas
    try:
        ws2.import_file(FIX / "nmap_basic.xml")
        from chainforge.cli import _analyze, _refresh_canvas
        _analyze(ws2)
        _refresh_canvas(ws2)
    finally:
        ws2.close()
    doc = json.loads(out.read_text())
    assert any(n["id"] == "cf-step-1" for n in doc["nodes"])


def test_cli_two_live_canvases_assets_and_chain(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    main(["init", "lab"])
    assets = tmp_path / "a.canvas"
    chain = tmp_path / "c.canvas"
    main(["canvas", "-o", str(assets)])
    main(["canvas", "--view", "chain", "-o", str(chain)])
    main(["import", str(FIX / "nmap_basic.xml")])
    adoc, cdoc = json.loads(assets.read_text()), json.loads(chain.read_text())
    assert any(n["id"] == "cf-host-10.10.10.5" for n in adoc["nodes"])   # assets layout
    assert any(n["id"] == "cf-step-1" for n in cdoc["nodes"])            # chain layout
    before_a = assets.read_text()
    before_c = chain.read_text()
    assert main(["canvas", "--off"]) == 0
    main(["import", str(FIX / "nmap_followup.xml")])
    # both stopped updating: files on disk are untouched
    assert assets.read_text() == before_a and chain.read_text() == before_c


def test_default_filenames_differ_by_view(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHAINFORGE_WORKSPACE", raising=False)
    main(["init", "lab"])
    main(["canvas"])
    main(["canvas", "--view", "chain"])
    out = capsys.readouterr().out
    assert "lab.canvas" in out and "lab-chain.canvas" in out
