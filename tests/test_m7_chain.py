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


def test_each_step_is_one_combined_card(ws):
    ws.import_file(FIX / "nmap_basic.xml")
    ws.import_file(NXC)
    parse_pending(ws)
    rebuild(ws.store)
    doc = _chain(ws)
    nodes = _ids(doc)
    # one card per step holds both the command and its facts; no separate found card
    assert {"cf-step-1", "cf-step-2"} <= set(nodes)
    assert not any(n["id"].startswith("cf-found-") for n in doc["nodes"])
    assert "nmap" in nodes["cf-step-1"]["text"] and "+ host `10.10.10.5`" in nodes["cf-step-1"]["text"]
    # imports share no used-link, so they are roots stacked in the left column, oldest on top
    assert nodes["cf-step-1"]["x"] == nodes["cf-step-2"]["x"] == 0
    assert nodes["cf-step-2"]["y"] > nodes["cf-step-1"]["y"]
    assert _edges(doc)["cf-then-1-2"]["fromNode"] == "cf-step-1"   # faint time thread


def test_card_lists_only_new_facts_and_counts_confirmations(ws):
    ws.import_file(FIX / "nmap_basic.xml")       # step 1: hosts .5 and .20
    ws.import_file(FIX / "nmap_followup.xml")    # step 2: .20 again + new 80/tcp
    parse_pending(ws)
    rebuild(ws.store)
    nodes = _ids(_chain(ws))
    s1 = nodes["cf-step-1"]["text"]
    assert "+ host `10.10.10.5`" in s1 and "+ host `10.10.10.20`" in s1
    s2 = nodes["cf-step-2"]["text"]
    assert "+ 80/tcp http on `10.10.10.20`" in s2       # the one new service
    assert "+ host `10.10.10.5`" not in s2              # already known, not repeated
    assert "confirmed" in s2                            # .20 and its 445 were re-seen
    assert "found**" not in s2                          # no redundant "#N found" header


def test_card_shows_access_and_turns_red(ws):
    ws.import_file(FIX / "nmap_basic.xml")
    ws.import_file(NXC)
    parse_pending(ws)
    rebuild(ws.store)
    nodes = _ids(_chain(ws))
    s2 = nodes["cf-step-2"]["text"]
    assert "+ domain `lab.local`" in s2
    assert "+ **admin** access: lab.local\\jdoe on `10.10.10.20`" in s2
    assert nodes["cf-step-2"]["color"] == canvas.RED   # admin access + weak SMB


# -- the chain: automatic "used" links and branching tree ----------------------

def test_used_links_build_a_branching_tree(ws, fake_tools):
    main(["run", "--", "nmap", "-sV", "10.10.10.0/24"])          # 1: root, finds .5 and .20
    main(["run", "--", "nxc", "smb", "10.10.10.20"])             # 2: uses .20 from step 1
    main(["run", "--", "nxc", "smb", "10.10.10.0/24", "-u", "jdoe", "-p", SECRET])  # 3: uses jdoe (step 2)
    main(["run", "--", "nxc", "smb", "10.10.10.5"])              # 4: also uses .5 from step 1 -> branch
    doc = _chain(ws)
    edges = _edges(doc)
    assert edges["cf-used-1-2"]["fromNode"] == "cf-step-1" and edges["cf-used-1-2"]["toNode"] == "cf-step-2"
    assert "10.10.10.20" in edges["cf-used-1-2"]["label"]
    assert "jdoe" in edges["cf-used-2-3"]["label"]
    nodes = _ids(doc)
    # depth grows along the chain: step 1 at column 0, 2 and 4 branch to column 1, 3 to column 2
    assert nodes["cf-step-1"]["x"] == 0
    assert nodes["cf-step-2"]["x"] == nodes["cf-step-4"]["x"] == canvas.CHAIN_COL_W
    assert nodes["cf-step-3"]["x"] == 2 * canvas.CHAIN_COL_W
    # two children of step 1 do not overlap vertically
    assert nodes["cf-step-2"]["y"] != nodes["cf-step-4"]["y"]
    # no backward or self links
    assert "cf-used-1-1" not in edges
    assert all(int(e["id"].split("-")[2]) < int(e["id"].split("-")[3])
               for e in doc["edges"] if e["id"].startswith("cf-used-"))


def test_dead_end_steps_stack_in_the_left_column(ws, fake_tools):
    main(["run", "--", "nmap", "-sV", "10.10.10.0/24"])     # 1: root with findings
    main(["run", "--", "nxc", "smb", "192.168.9.9"])        # 2: references nothing found -> dead end
    main(["run", "--", "nxc", "smb", "192.168.9.10"])       # 3: dead end
    nodes = _ids(_chain(ws))
    # all three start their own thread: same column, stacked by time
    assert nodes["cf-step-1"]["x"] == nodes["cf-step-2"]["x"] == nodes["cf-step-3"]["x"] == 0
    assert nodes["cf-step-1"]["y"] < nodes["cf-step-2"]["y"] < nodes["cf-step-3"]["y"]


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
    assert "command not found" in nodes["cf-step-1"]["text"]


def test_interrupted_scan_is_explained(ws):
    # exit code 2, no output: the card should say the command failed, not "no parser"
    cap = ws.store.start_capture("run", argv=["nmap", "-sV", "x"], cwd=".")
    ws.store.finish_capture(cap, 2)
    rebuild(ws.store)
    nodes = _ids(_chain(ws))
    assert "code 2" in nodes[f"cf-step-{cap}"]["text"]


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


def test_subnet_scan_branches_off_the_discovery(ws, fake_tools, monkeypatch, tmp_path):
    # a command that only fails (finds nothing) still attaches to the discovery of
    # the subnet it targets, instead of starting its own thread
    main(["run", "--", "nmap", "-sV", "10.10.10.0/24"])     # 1: finds .5 and .20
    bindir = tmp_path / "bin2"
    bindir.mkdir()
    (bindir / "nxcfail").write_text("#!/bin/sh\nexit 127\n")
    (bindir / "nxcfail").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    main(["run", "--", "nxcfail", "smb", "10.10.10.0/24"])  # 2: re-scans the subnet, finds nothing
    main(["run", "--", "nxcfail", "smb", "10.10.10.0/24"])  # 3: re-scans the subnet, finds nothing
    doc = _chain(ws)
    edges = _edges(doc)
    assert edges["cf-used-1-2"]["label"] == "10.10.10.0/24"   # branches off the discovery
    assert edges["cf-used-1-3"]["label"] == "10.10.10.0/24"
    nodes = _ids(doc)
    assert nodes["cf-step-1"]["x"] == 0
    assert nodes["cf-step-2"]["x"] == nodes["cf-step-3"]["x"] == canvas.CHAIN_COL_W  # children of step 1
    assert nodes["cf-step-2"]["y"] != nodes["cf-step-3"]["y"]


def test_relayout_discards_moved_positions_and_version_bump_heals(ws, tmp_path):
    out = tmp_path / "c.canvas"
    ws.import_file(FIX / "nmap_basic.xml")
    parse_pending(ws)
    rebuild(ws.store)
    canvas.write(ws.store, out, "chain")
    # operator drags a card far away
    doc = json.loads(out.read_text())
    for n in doc["nodes"]:
        if n["id"] == "cf-step-1":
            n["x"], n["y"] = 9999, 9999
    out.write_text(json.dumps(doc))
    # a normal refresh keeps the moved position...
    canvas.write(ws.store, out, "chain")
    assert any(n["id"] == "cf-step-1" and n["x"] == 9999 for n in json.loads(out.read_text())["nodes"])
    # ...but --relayout snaps it back to the computed layout
    canvas.write(ws.store, out, "chain", relayout=True)
    assert all(n["x"] != 9999 for n in json.loads(out.read_text())["nodes"])

    # a layout-version change also drops stale positions on the next write
    out.write_text(json.dumps({"nodes": [{"id": "cf-step-1", "type": "text", "x": 8888,
                                          "y": 8888, "width": 360, "height": 100, "text": "x"}], "edges": []}))
    key = f"canvas_state:chain:{out.resolve()}"
    import json as _j
    st = _j.loads(ws.store.meta(key)); st["layout_version"] = 0; ws.store.set_meta(key, _j.dumps(st))
    canvas.write(ws.store, out, "chain")
    assert all(n["x"] != 8888 for n in json.loads(out.read_text())["nodes"])
