# ChainForge

See your attack chain and findings while you work.

Run your tools through `cf run`. ChainForge keeps each tool's output as evidence,
reads the facts out of it, and redraws one attack map in Obsidian after every
command: what each step found, which earlier step it built on, and what it proves.

## Install (once)

```bash
pipx install -e ~/Desktop/Projects/chainforge   # `cf` now works in every terminal
```

(No pipx? `brew install pipx`.)

## Use

```bash
mkdir acme && cd acme
cf run -- nmap -sV 10.10.10.0/24                  # first run starts the engagement "acme"
cf run -- nxc smb 10.10.10.0/24 -u jdoe -p '...'  # proven logins show up as access
cf import scan-from-elsewhere.xml                 # output you produced without cf run
cf report                                         # Markdown report
```

That's all of it. The map `acme.canvas` is redrawn after every `cf run` / `cf import`.
To have the map and report land in your Obsidian vault, set once in your shell profile:

```bash
export CHAINFORGE_MAP_DIR=~/Documents/vault/pentest
```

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

**Secrets:** passwords and hashes are never stored or shown. Secrets typed on the
command line (`-p`, `-H`, …) appear as `***`; only a one-way fingerprint is kept
to recognise the same credential across hosts.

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

nmap (XML, added automatically by `cf run`), NetExec, and masscan (`-oJ`). Any
other command is still a step on the map, showing what it printed.

Tools with JSON / JSONL / CSV output can be added with a few lines of TOML, no
code: copy `src/chainforge/mappings/TEMPLATE.toml.example` to
`~/.config/chainforge/mappings/<tool>.toml`.

## How it works

```
cf run -> output kept read-only (.chainforge/, SHA-256) -> parsers -> facts -> graph -> map + report
```

Engagement data stays on your machine in the hidden `.chainforge/` folder. Do not
commit it.

## Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]' && .venv/bin/pytest
```
