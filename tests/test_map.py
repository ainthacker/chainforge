"""The attack map: one chain view with a summary card, redrawn after every capture."""

import json
import re
from pathlib import Path

import pytest

from chainforge.cli import main
from chainforge.export import canvas
from chainforge.parsers import parse_pending
from chainforge.resolver import rebuild
from chainforge.workspace import set_current, Workspace

FIX = Path(__file__).parent / "fixtures"
NXC = FIX / "netexec_smb.txt"
SECRET = "Placeholder-Pass-1"


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    w = Workspace.init(tmp_path, "lab")
    set_current(tmp_path)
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


def _import(ws, *files):
    for f in files:
        ws.import_file(f)
    parse_pending(ws)
    rebuild(ws.store)


def _doc(ws):
    return canvas.build(ws.store)


def _ids(doc):
    return {n["id"]: n for n in doc["nodes"]}


def _edges(doc):
    return {e["id"]: e for e in doc["edges"]}


def _overlap(a, b):
    return not (a["x"] + a["width"] <= b["x"] or b["x"] + b["width"] <= a["x"]
                or a["y"] + a["height"] <= b["y"] or b["y"] + b["height"] <= a["y"])


# -- helpers ----------------------------------------------------------------------

def test_strip_added_output_and_display():
    cmd = "nmap -sV 10.0.0.1 -oX /home/u/.chainforge/artifacts/3/nmap.xml"
    assert canvas._strip_added_output(cmd) == "nmap -sV 10.0.0.1"
    assert canvas._strip_added_output("nmap -oX myscan.xml 10.0.0.1") == "nmap -oX myscan.xml 10.0.0.1"
    assert canvas.display_argv(["nmap", "-sV", "x", "-oX", "/a b/My Eng/.chainforge/artifacts/1/nmap.xml"]) \
        == "nmap -sV x"
    assert canvas._display_cmd("nxc smb x -u a -p s3cret -oX /x/.chainforge/artifacts/1/n.xml") == \
        "nxc smb x -u a -p ***"
    assert canvas._redact_cmd("nxc smb x -u a -H aad3:31d6") == "nxc smb x -u a -H ***"


def test_unparsed_note_wording():
    class C:
        def __init__(self, code):
            self.exit_code = code
    assert "not found" in canvas.unparsed_note(C(127))
    assert "code 2" in canvas.unparsed_note(C(2))
    assert "printed nothing" in canvas.unparsed_note(C(0))


def test_height_accounts_for_headings():
    assert canvas._height("# Big title\n## Section\nline", width=400) > \
        canvas._height("line one\nline two\nline three", width=400)


def test_candidates_split_tokens():
    assert "jdoe" in canvas._candidates("LAB\\jdoe")
    assert "jdoe" in canvas._candidates("-u=jdoe")


# -- summary card -----------------------------------------------------------------

def test_no_summary_card_without_findings_or_access(ws, monkeypatch, tmp_path):
    assert _doc(ws) == {"nodes": [], "edges": []}
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    main(["run", "--", "whoami-missing"])
    nodes = _ids(_doc(ws))
    assert set(nodes) == {"cf-step-1"} and nodes["cf-step-1"]["y"] == 0


def test_summary_shows_findings_access_and_duplicates(ws):
    _import(ws, FIX / "nmap_basic.xml", NXC)
    s = _ids(_doc(ws))["cf-summary"]
    assert s["color"] == canvas.RED
    assert "> [!danger] Findings (" in s["text"] and "Administrative access" in s["text"]
    assert "> [!success] Proven access" in s["text"]
    assert "lab.local\\jdoe → **admin** on ws01.lab.local (`10.10.10.20`)" in s["text"]
    assert "may be the same machine" in s["text"]


# -- step cards -------------------------------------------------------------------

def test_card_lists_only_new_facts_and_counts_confirmations(ws):
    _import(ws, FIX / "nmap_basic.xml", FIX / "nmap_followup.xml")
    nodes = _ids(_doc(ws))
    s1, s2 = nodes["cf-step-1"]["text"], nodes["cf-step-2"]["text"]
    assert "> [!info] New: 2 hosts · 5 services" in s1
    assert "`10.10.10.5` dc01.lab.local · 53 domain, 88 kerberos-sec, 445 microsoft-ds" in s1
    assert "> [!warning] Weak settings\n> SMB signing not required · `10.10.10.20` 445/tcp" in s1
    assert "`10.10.10.20` ws01.lab.local (known) · 80 http" in s2
    assert "10.10.10.5" not in s2
    assert "re-confirmed" in s2
    assert "#found" in s1 and nodes["cf-step-1"]["color"] == canvas.GREEN


def test_card_shows_access_and_turns_red(ws):
    _import(ws, FIX / "nmap_basic.xml", NXC)
    s2 = _ids(_doc(ws))["cf-step-2"]
    assert "domain `lab.local`" in s2["text"] and "#access" in s2["text"]
    assert "> [!danger] Admin access\n> **lab.local\\jdoe** on ws01.lab.local (`10.10.10.20`)" in s2["text"]
    assert "> [!success] User access" in s2["text"]
    assert s2["color"] == canvas.RED


def test_steps_without_facts_show_what_the_command_printed(ws, tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "whoami").write_text("#!/bin/sh\necho tural\n")
    (bindir / "many").write_text("#!/bin/sh\nfor i in 1 2 3 4 5 6 7 8 9; do echo line$i; done\n")
    for f in bindir.iterdir():
        f.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    main(["run", "--", "whoami"])
    main(["run", "--", "many"])
    main(["run", "--", "definitely-missing-tool"])
    cap = ws.store.start_capture("run", argv=["nmap", "-sV", "x"], cwd=".")
    ws.store.finish_capture(cap, 2)
    nodes = _ids(_doc(ws))
    assert nodes["cf-step-1"]["text"] == "**Step 1** · `whoami` ✓ #local\n`tural`"
    assert nodes["cf-step-1"]["width"] == canvas.SMALL_W and "color" not in nodes["cf-step-1"]
    assert nodes["cf-step-2"]["width"] == canvas.CARD_W and nodes["cf-step-2"]["color"] == canvas.PURPLE
    many = nodes["cf-step-2"]["text"]
    preview, folded = many.split("> [!example]- ")
    assert "line6" in preview and "line7" not in preview
    assert folded.startswith("Show full output (9 lines)") and "> line9" in folded
    assert "command not found" in nodes["cf-step-3"]["text"]
    assert "code 2" in nodes[f"cf-step-{cap}"]["text"]          # no output at all: say why


def test_shown_output_masks_secrets(ws, tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "leaky").write_text(
        "#!/bin/sh\n"
        "echo 'password=Summer2024!'\n"
        "echo 'Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::'\n"
        "echo 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdefgh'\n"
        "echo 'api_key: sk-live-123456'\n"
        "echo 'ticket doIFmjCCBZagAwIBBaEDAgEWooIEozCCBJ9hggSbMIIEl6ADAgEFoQwbCkxBQi5MT0NBTA=='\n"
        "echo '/Users/someone/Desktop/Projects/a-rather-long-engagement-folder-name'\n"
    )
    (bindir / "leaky").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    (bindir / "nxctry").write_text(
        "#!/bin/sh\necho 'SMB 10.0.0.5 445 DC01 [-] lab.local\\\\svc:Winter2025! STATUS_LOGON_FAILURE'\n"
        "echo 'tried Hunter-77 again'\n")
    (bindir / "nxctry").chmod(0o755)
    main(["run", "--", "nxctry", "smb", "10.0.0.5", "-u", "svc", "-p", "Hunter-77"])
    tried = _ids(_doc(ws))["cf-step-1"]["text"]
    assert "Winter2025" not in tried and "Hunter-77" not in tried and "lab.local\\svc:***" in tried
    main(["run", "--", "leaky"])
    text = _ids(_doc(ws))["cf-step-2"]["text"]
    assert "/Users/someone/Desktop/Projects/a-rather-long-engagement-folder-name" in text  # paths stay
    for secret in ("Summer2024", "31d6cfe0d16ae931b73c59d7e0c089c0", "eyJhbGci", "sk-live", "doIFmjCC"):
        assert secret not in text
    assert "password=***" in text and "Administrator:500:***" in text


def test_causal_link_is_shown_inside_the_card(ws, fake_tools):
    main(["run", "--", "nmap", "-sV", "10.10.10.0/24"])                               # 1
    main(["run", "--", "nxc", "smb", "10.10.10.20"])                                  # 2: uses .20
    main(["run", "--", "nxc", "smb", "10.10.10.0/24", "-u", "jdoe", "-p", SECRET])    # 3: uses jdoe
    nodes = _ids(_doc(ws))
    assert "↳ builds on step 1 (10.10.10.20)" in nodes["cf-step-2"]["text"]
    assert "builds on step 2" in nodes["cf-step-3"]["text"] and "jdoe" in nodes["cf-step-3"]["text"]
    assert "builds on" not in nodes["cf-step-1"]["text"]


def test_subnet_link_even_when_the_command_finds_nothing(ws, fake_tools, monkeypatch, tmp_path):
    main(["run", "--", "nmap", "-sV", "10.10.10.0/24"])
    (fake_tools / "nxcfail").write_text("#!/bin/sh\necho nope\n")
    (fake_tools / "nxcfail").chmod(0o755)
    main(["run", "--", "nxcfail", "smb", "10.10.10.0/24"])
    # no facts: the card shows the output; the link only shows on cards with results
    assert "nope" in _ids(_doc(ws))["cf-step-2"]["text"]
    main(["run", "--", "nxc", "smb", "10.10.10.0/24"])
    assert "↳ builds on step 1 (10.10.10.0/24)" in _ids(_doc(ws))["cf-step-3"]["text"]


def test_commands_hide_added_oX_and_mask_secrets(ws, fake_tools):
    main(["run", "--", "nmap", "-sV", "10.10.10.0/24"])
    main(["run", "--", "nxc", "smb", "10.10.10.5", "-u", "jdoe", "-p", SECRET])
    doc = _doc(ws)
    nodes = _ids(doc)
    assert "-oX" not in nodes["cf-step-1"]["text"] and ".chainforge" not in nodes["cf-step-1"]["text"]
    assert "-p ***" in nodes["cf-step-2"]["text"] and SECRET not in json.dumps(doc)


# -- layout ---------------------------------------------------------------------------

def test_grid_wraps_four_down_then_right_and_nothing_overlaps(ws, fake_tools):
    for i in range(5):
        main(["run", "--", "nmap", "-sV", f"10.0.{i}.0/24"])
    doc = _doc(ws)
    nodes = _ids(doc)
    assert nodes["cf-step-1"]["x"] == nodes["cf-step-4"]["x"] == 0
    assert nodes["cf-step-1"]["y"] < nodes["cf-step-2"]["y"] < nodes["cf-step-3"]["y"] < nodes["cf-step-4"]["y"]
    assert nodes["cf-step-5"]["x"] == canvas.COL_W and nodes["cf-step-5"]["y"] == nodes["cf-step-1"]["y"]
    assert nodes["cf-step-1"]["y"] > nodes["cf-summary"]["height"]          # grid sits below the summary
    edges = _edges(doc)
    assert edges["cf-then-4-5"]["fromSide"] == "right"
    assert edges["cf-then-1-2"]["fromSide"] == "bottom"
    cards = doc["nodes"]
    assert not any(_overlap(a, b) for i, a in enumerate(cards) for b in cards[i + 1:])
    for e in doc["edges"]:
        assert e["fromNode"] in nodes and e["toNode"] in nodes


def test_redraw_keeps_hand_made_notes_only(ws, tmp_path):
    out = tmp_path / "lab.canvas"
    _import(ws, FIX / "nmap_basic.xml")
    canvas.write(ws.store, out)
    doc = json.loads(out.read_text())
    for n in doc["nodes"]:
        if n["id"] == "cf-step-1":
            n["x"] = 9999                                                    # moved by hand
    doc["nodes"].append({"id": "mine", "type": "text", "x": 0, "y": -500, "width": 200, "height": 60,
                         "text": "my note"})
    doc["edges"] += [{"id": "e1", "fromNode": "mine", "toNode": "cf-step-1"},
                     {"id": "e2", "fromNode": "mine", "toNode": "cf-gone"}]
    out.write_text(json.dumps(doc))
    canvas.write(ws.store, out)
    again = json.loads(out.read_text())
    nodes = _ids(again)
    assert nodes["mine"]["text"] == "my note"
    assert nodes["cf-step-1"]["x"] == 0                                      # simply redrawn
    assert {e["id"] for e in again["edges"]} >= {"e1"} and "e2" not in {e["id"] for e in again["edges"]}


def test_corrupt_existing_file_is_replaced(ws, tmp_path):
    out = tmp_path / "lab.canvas"
    out.write_text("{not json")
    canvas.write(ws.store, out)
    assert json.loads(out.read_text()) == {"nodes": [], "edges": []}


# -- CLI: sessions -------------------------------------------------------------------

def _session_cli(tmp_path, monkeypatch):
    home = tmp_path / "cfhome"
    monkeypatch.setenv("CHAINFORGE_HOME", str(home))
    return home


def test_first_command_starts_a_time_named_session(tmp_path, monkeypatch, capsys, fake_tools):
    home = _session_cli(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    assert main(["nmap", "-sV", "10.10.10.0/24"]) == 0
    err = capsys.readouterr().err
    (folder,) = [p for p in home.iterdir() if p.is_dir()]
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}", folder.name)
    assert f"new session {folder.name}" in err and f"map: {folder / folder.name}.canvas" in err
    assert oct(home.stat().st_mode)[-3:] == "700"
    # a second terminal, somewhere else entirely, adds to the same map
    other = tmp_path / "Downloads"
    other.mkdir()
    monkeypatch.chdir(other)
    main(["nxc", "smb", "10.10.10.0/24", "-u", "jdoe", "-p", SECRET])
    assert "new session" not in capsys.readouterr().err
    nodes = _ids(json.loads((folder / f"{folder.name}.canvas").read_text()))
    assert {"cf-summary", "cf-step-1", "cf-step-2"} <= set(nodes)
    assert not (other / ".chainforge").exists() and not list(other.iterdir())


def test_new_sessions_use_and_report(tmp_path, monkeypatch, capsys):
    home = _session_cli(tmp_path, monkeypatch)
    assert main(["new", "forest"]) == 0
    first = [p for p in home.iterdir() if p.is_dir()][0]
    assert first.name.endswith("_forest")
    assert main(["import", str(FIX / "nmap_basic.xml")]) == 0
    assert main(["new", "forest"]) == 0                     # same minute: gets a -2 suffix
    second = sorted(p for p in home.iterdir() if p.is_dir())[1]
    assert second.name == first.name + "-2"
    capsys.readouterr()
    assert main(["sessions"]) == 0
    out = capsys.readouterr().out
    assert f"   1  {first.name}" in out and "1 step" in out and f"*  2  {second.name}" in out
    assert main(["use", "1"]) == 0
    assert main(["report"]) == 0
    assert (first / f"{first.name}-report.md").is_file()
    assert main(["use", "nope"]) == 1
    assert main(["use", "forest"]) == 1                     # matches both: be specific
    assert main(["use", second.name]) == 0


def test_new_session_names_are_safe():
    from datetime import datetime
    from chainforge.workspace import new_session
    ws = new_session("HTB / Forest box!", now=datetime(2026, 12, 10, 22, 55))
    try:
        assert ws.folder.name == "2026-12-10_22-55_HTB-Forest-box"
    finally:
        ws.close()


def test_scan_with_no_live_hosts_shows_nmaps_own_words(ws, tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "nmap").write_text(
        "#!/bin/sh\n"
        'while [ "$#" -gt 0 ]; do if [ "$1" = "-oX" ]; then out="$2"; fi; shift; done\n'
        "cat > \"$out\" <<'X'\n"
        '<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap"><runstats>'
        '<hosts up="0" down="1" total="1"/></runstats></nmaprun>\n'
        "X\n"
        "echo 'Note: Host seems down.'\n"
    )
    (bindir / "nmap").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    main(["run", "--", "nmap", "-sV", "10.10.10.161"])
    text = _ids(_doc(ws))["cf-step-1"]["text"]
    assert "Host seems down" in text and "no parser" not in text


def test_step_kinds_and_colours(ws, fake_tools):
    main(["run", "--", "nmap", "-sV", "10.10.10.0/24"])                        # recon
    main(["run", "--", "nxc", "smb", "10.10.10.20", "-u", "jdoe", "-p", SECRET])  # access
    (fake_tools / "nxcnone").write_text("#!/bin/sh\necho '[-] login failed'\n")
    (fake_tools / "nxcnone").chmod(0o755)
    main(["run", "--", "nxcnone", "smb", "10.10.10.5", "-u", "bob", "-p", SECRET])   # creds tried
    nodes = _ids(_doc(ws))
    assert "#recon" in nodes["cf-step-1"]["text"] and nodes["cf-step-1"]["color"] == canvas.CYAN
    assert "#access" in nodes["cf-step-2"]["text"] and nodes["cf-step-2"]["color"] == canvas.RED
    assert "#creds" in nodes["cf-step-3"]["text"] and nodes["cf-step-3"]["color"] == canvas.ORANGE
    assert nodes["cf-step-1"]["text"].startswith("### `nmap -sV 10.10.10.0/24`\nStep 1 · ✓ · #recon")


def test_route_to_access_is_red(ws, fake_tools):
    main(["run", "--", "nmap", "-sV", "10.10.10.0/24"])            # 1 finds .20
    main(["run", "--", "whoami"])                                  # 2 noise in between
    main(["run", "--", "nxc", "smb", "10.10.10.20", "-u", "jdoe", "-p", SECRET])  # 3 access, builds on 1
    edges = _edges(_doc(ws))
    path = edges["cf-path-1-3"]
    assert path["color"] == canvas.RED and path["label"] == "led to access"
    assert "color" not in edges["cf-then-1-2"] and "color" not in edges["cf-then-2-3"]


def test_failed_command_shows_a_cross(ws, tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "boom").write_text("#!/bin/sh\necho bad >&2\nexit 3\n")
    (bindir / "boom").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    main(["run", "--", "boom"])
    text = _ids(_doc(ws))["cf-step-1"]["text"]
    assert text.startswith("### `boom`\nStep 1 · ✗ 3 · #tool") and "bad" in text


def test_very_long_output_goes_to_a_linked_note(ws, tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "bigscan").write_text(
        "#!/bin/sh\ni=1; while [ $i -le 500 ]; do echo \"/path$i [Status: 200]\"; i=$((i+1)); done\n"
        "echo 'password=Hunter-99'\n")
    (bindir / "bigscan").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    main(["run", "--", "bigscan", "-p", "Hunter-99"])
    out = tmp_path / "lab.canvas"
    canvas.write(ws.store, out)
    card = _ids(json.loads(out.read_text()))["cf-step-1"]
    assert "[[lab step-1|Show full output (501 lines) →]]" in card["text"]   # no folder: resolves anywhere
    assert len(card["text"]) < 2000                         # the canvas stays light
    note = (tmp_path / "lab output" / "lab step-1.md").read_text()
    assert "/path500 [Status: 200]" in note and "Hunter-99" not in note
    # without a file (build only) it is cut inside the folded box instead
    text = _ids(_doc(ws))["cf-step-1"]["text"]
    assert "> [!example]- Show full output (501 lines)" in text and "201 more line(s) in the evidence" in text


def test_folded_box_does_not_inflate_the_card(ws, tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "many").write_text("#!/bin/sh\ni=1; while [ $i -le 250 ]; do echo line$i; i=$((i+1)); done\n")
    (bindir / "many").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    main(["run", "--", "many"])
    card = _ids(_doc(ws))["cf-step-1"]
    assert "> line250" in card["text"] and card["height"] < 500


def test_fact_cards_offer_the_tool_output_too(ws, fake_tools):
    main(["run", "--", "nxc", "smb", "10.10.10.0/24", "-u", "jdoe", "-p", SECRET])
    text = _ids(_doc(ws))["cf-step-1"]["text"]
    assert "> [!example]- Show tool output (" in text and SECRET not in text
