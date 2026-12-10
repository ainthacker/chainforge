# ChainForge

See your attack chain and findings while you work.

Put `cf` in front of your commands. ChainForge keeps each tool's output as
evidence, reads the facts out of it, and redraws one attack map in Obsidian after
every command: what each step found, which earlier step it built on, and what it proves.

## Install

ChainForge needs Python 3.11 or newer. It is installed with **pipx**, which gives
command-line tools their own private Python environment and puts the command on
your PATH, so `cf` works in every terminal.

**1. Install pipx** (once per machine), then open a new terminal:

```bash
brew install pipx && pipx ensurepath          # macOS
sudo apt install pipx && pipx ensurepath      # Kali, Debian, Ubuntu
```

**2. Install ChainForge:**

```bash
pipx install git+https://github.com/ainthacker/chainforge.git
```

That's it: `cf --version` should print the version. The repository is private, so
your GitHub account needs access to it.

**Update** to the latest version: `pipx reinstall chainforge`.
**Remove:** `pipx uninstall chainforge` (your sessions are not touched).

<details>
<summary>Working on ChainForge's own code?</summary>

Clone it and install from your copy in *editable* mode (`-e`): `cf` then runs
your copy directly, so code changes take effect without reinstalling.

```bash
git clone https://github.com/ainthacker/chainforge.git
cd chainforge
pipx install -e .
```
</details>

## Use

```bash
cf nmap -sV 10.10.10.0/24                     # first command starts a session
cf nxc smb 10.10.10.0/24 -u jdoe -p '...'     # proven logins show up as access
cf import scan-from-elsewhere.xml             # output you produced without cf
cf report                                     # Markdown report
```

`cf <tool> …` runs the tool exactly as typed: you see its output live and get its
exit code. The map is redrawn after every command.

### Sessions

Run `cf` from **any terminal, in any directory**: everything goes into the same
**current session** and the same map. Nothing is written where you are standing.

```bash
cf new                 # start a new session      -> ~/chainforge/2026-12-10_22-55/
cf new forest          # ... with a label         -> ~/chainforge/2026-12-10_23-10_forest/
cf sessions            # list them (* = current)
cf use 1               # switch every terminal back to session 1 (or: cf use forest)
```

If there is no session yet, your first `cf <tool>` starts one. Each session folder
holds everything for that session:

```
~/chainforge/
  2026-12-10_23-10_forest/
    2026-12-10_23-10_forest.canvas       the attack map (open it in Obsidian)
    2026-12-10_23-10_forest-report.md    after `cf report`
    2026-12-10_23-10_forest output/      notes with very long tool outputs
    .chainforge/                         the evidence: database and raw outputs
```

**Keep sessions in your Obsidian vault:** set the sessions folder once in your
shell profile (`~/.zshrc` or `~/.bashrc`), and every map and report is in the vault
(Obsidian does not show the hidden `.chainforge/` evidence folders):

```bash
export CHAINFORGE_HOME=~/Documents/vault/pentest
```

To attach your own note to a step: `cf --note "found via spray" nxc smb …`.
To run a tool whose name is also a cf command (`import`, `report`, `new`,
`sessions`, `use`), put `--` first: `cf -- report …`. `cf --help` lists everything.

## The map

- **Top (only once there are any):** a red box with the **findings**, a green box
  with the **proven access** (account → level on host).
- **Below:** one card per step, 4 per column, then the next column. The card
  colour and tag say what kind of step it was:

  | Colour | Tag | Step |
  |---|---|---|
  | cyan | `#recon` | scans and enumeration (nmap, ffuf, nuclei, …) |
  | orange | `#creds` | a login was tried (nxc / kerbrute / hydra, or `-u` with `-p`/`-H`) |
  | red | `#access` | a login worked: user or admin access |
  | green | `#found` | anything else that produced new facts (e.g. an import) |
  | purple | `#tool` | another tool; the card shows what it printed |
  | grey, small | `#local` | `whoami`, `pwd`, `ls`, … on your own machine |

- Each card: the command with ✓ or ✗ exit code, `↳ builds on step N (…)` when it
  used something an earlier step found, then the new facts as coloured boxes:
  **Admin access** (red), **User access** (green), **Weak settings** (orange) and
  **New** hosts/services (blue).
- **Red arrows** mark the route that led to access: from the access step back
  through the steps it built on.
- Steps without facts show the first 6 lines the command printed. Click
  **▶ Show full output** on the card to unfold the rest (up to 300 lines); longer
  output gets a **Show full output →** link to a note in `<map name> output/`
  next to the map. Cards with facts offer **Show tool output** the same way. Passwords,
  hashes, tokens and keys are masked as `***`, including any value you typed after
  `-p` / `-H` and `DOMAIN\user:password` lines. The full output stays in the evidence.

Notes and arrows you add yourself in Obsidian are kept when the map is redrawn.

**Secrets:** the map, the report and the database never contain passwords or
hashes. Secrets typed on the command line (`-p`, `-H`, …) appear as `***`, and only
a one-way fingerprint is kept to recognise the same credential across hosts. The
**raw evidence files** in `.chainforge/` are exact copies of what each tool printed,
so they can contain secrets the tool printed: that folder is private to your user
account; never share or commit it.

## Findings

| Rule | Severity |
|---|---|
| Administrative access obtained with valid credentials | High |
| Same local credential accepted on multiple hosts (by fingerprint) | High / Medium |
| SMB signing not required | Medium |
| SMBv1 protocol enabled | Medium |
| Remote Desktop exposed | Low |

Each finding in the report lists affected hosts, the exact evidence (step, file,
line) and a remediation. Findings describe what the evidence proves; they do not
suggest attack steps.

## Supported tools

nmap (XML, added automatically by `cf`), NetExec, and masscan (`-oJ`). Any
other command is still a step on the map, showing what it printed.

Tools with JSON / JSONL / CSV output can be added with a few lines of TOML, no
code: copy `src/chainforge/mappings/TEMPLATE.toml.example` to
`~/.config/chainforge/mappings/<tool>.toml`.

## How it works

```
cf <tool> -> output kept read-only (.chainforge/, SHA-256) -> parsers -> facts -> graph -> map + report
```

Session data stays on your machine: the sessions folder is private to your user
account. Do not commit or share the `.chainforge/` folders.

## Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]' && .venv/bin/pytest
```
