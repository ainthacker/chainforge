# ChainForge

Evidence-first attack-chain recorder for penetration testers.

You run your normal tools; ChainForge captures their output, keeps the raw
evidence immutable, and (in upcoming milestones) parses it into an attack-chain
graph of hosts, services, identities and access states, each step traceable
to the exact output that proves it.

> Status: **M7** — nmap + NetExec parsing, mapping files + generic extractor, two live
> Obsidian Canvas views (inventory + attack chain), findings and a Markdown report.

## Install (dev)

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

## Usage

```bash
cf init acme-internal          # creates ./.chainforge/ (private, mode 700)
cf run -- nmap -sV 10.0.0.0/24 # runs as usual; output is also captured
cf import burp-export.xml      # bring in files produced elsewhere
cf canvas -o ~/vault/acme.canvas              # live inventory map (updates after every cf run)
cf canvas --view chain -o ~/vault/acme-chain.canvas  # live attack-chain story, one column per step
cf run -- nxc smb 10.10.10.0/24 -u jdoe -p '...'  # proven logins become access on the map
cf hosts --evidence            # hosts, services, and where each came from
cf access                      # account -> host, level (user/admin)
cf findings                    # weaknesses the evidence proves
cf report                      # Markdown report: summary, chain, findings, assets, evidence
cf conflicts                   # hosts that may be one machine (never auto-merged)
cf parse --force               # re-parse all artifacts and rebuild the graph
cf status                      # summary
cf log                         # every capture, in order
```

`cf run` passes output straight through to your terminal. For tools it knows,
it asks for a machine-readable copy as well (for nmap it appends `-oX` into the
capture directory) and tells you that it did. Commands are found like git: the
nearest `.chainforge/` above the current directory, or `$CHAINFORGE_WORKSPACE`.

Engagement data never leaves the machine. Do not commit `.chainforge/`.

## The attack map

`cf canvas` writes an [Obsidian Canvas](https://jsoncanvas.org) file and keeps it
up to date after every `cf run` / `cf import`. Run every command through
`cf run` and the map builds itself:

- **left:** a summary card (counts, notable weak settings) and the command timeline;
  commands without a parser yet still appear, with their output kept as evidence
- **right:** one box per host (header with names, OS, first/last seen, evidence)
  holding a card per open service; weak settings are red
- **far right:** one card per working account, with arrows to every host it can
  access (orange = user, red = admin); hosts with admin access are
  marked `ADMIN ACCESS`
- **arrows:** which command discovered or authenticated to which host
- **yellow line:** two addresses that report the same name; review with `cf conflicts`

**Secrets:** passwords and hashes are never copied into the database or the map.
Only a short one-way fingerprint is kept so the same credential is recognised
across runs, and secrets typed on the command line (`-p`, `-H`, ...) are shown as
`***`. The raw tool output stays in the private, read-only workspace as evidence.

Move boxes around or add your own notes and arrows in Obsidian: ChainForge only
re-lays-out cards you have not moved, and never touches nodes it did not create.
`cf canvas --off` stops the live updates.

### Two views

`--view assets` (the default) is the inventory above. `--view chain` tells the
story instead, laid out as a **column grid**: steps fill a column top to bottom,
then wrap to the next column (4 per column), so it never stretches into one
endless row or a web of crossing lines.

- Each step is a single card: the command on top, and below it only the **new**
  facts that step produced (new hosts, services, domains, access), with a count
  of the already-known facts it confirmed.
- **Causality is shown inside each card**, not as crossing arrows: a line like
  `↳ builds on step 1 (10.10.10.0/24)` appears when a command's arguments contain
  something an earlier step found — an exact IP, hostname or username, or a
  subnet (CIDR) that contains a host an earlier step discovered. So you can still
  read "nmap found the subnet → every follow-up scan builds on it" without a web
  of lines. Matching is exact, so it is deterministic.
- Thin connectors follow the run order along the grid: down a column, then across
  to the top of the next.
- A step that found nothing says why: no parser yet, `command not found`
  (exit 127), or `command exited with code N` for an interrupted run.

Keep both canvases in your vault to have the inventory and the chain side by side.
`cf canvas --off` stops updating every live canvas.

Moved cards and want a clean tree again? `cf canvas --view chain --relayout` re-lays it out from scratch.

## Findings and report

Findings are derived from the same graph as the map, so they always agree with it.
Each one lists severity, affected hosts, the exact evidence (capture, file, line)
and a remediation. They describe weaknesses the evidence already proves; they do
not suggest attack steps.

| Rule | Severity |
|---|---|
| Administrative access obtained with valid credentials | High |
| Same local credential accepted on multiple hosts (by fingerprint) | High / Medium |
| SMB signing not required | Medium |
| SMBv1 protocol enabled | Medium |
| Remote Desktop exposed | Low |

`cf report` writes the Markdown report: summary, attack chain (what each command
proved, in order), findings, asset and account tables (no secrets), open questions
such as possible duplicate hosts, and the SHA-256 of every raw artifact.

## Supporting more tools

Parsers are tried in this order for every captured output:

1. **Built-in parsers** for the core tools: nmap (XML) and NetExec.
2. **Mapping files**: a few lines of TOML map a tool's JSON / JSONL / CSV output
   to hosts, services and domains. No code, so anyone can write one safely.
   masscan (`-oJ`) ships built in. Put your own in
   `~/.config/chainforge/mappings/` (all engagements) or
   `.chainforge/mappings/` (one engagement); a file with the same name
   overrides a built-in one.
3. **Generic extractor**: for any other text output, IP addresses and
   `ip:port` pairs are recorded as *mentioned*: drawn faintly on the map,
   listed separately in the report, and never used for findings.

```bash
cf mappings                          # what is loaded, and from where
cf mappings --test sample.json       # dry run: what would be parsed (imports nothing)
```

Start from `src/chainforge/mappings/TEMPLATE.toml.example`.

Every fact carries a confidence level: **proven** (a login succeeded),
**parsed** (structured output) or **mentioned** (free text). A weaker fact never
overwrites a stronger one.

## Architecture

```
capture -> artifacts (immutable) -> parsers -> observations -> resolver -> graph (SQLite)
                                                                         -> rules / exporters
```

Parsers never write the graph; they emit normalized observations with an
evidence pointer, and a single resolver merges entities on strong keys only.

## Roadmap

- [x] M1 workspace, `cf run`, `cf import`, schema
- [x] M2 nmap XML parser -> observations -> graph
- [x] M3 live Obsidian Canvas attack map (`cf canvas`)
- [x] M4 NetExec parser, identities and proven access, duplicate-host review
- [x] M5 evidence-backed findings, `cf findings`, `cf report` (Markdown)
- [x] M6 mapping-file parsers (TOML), generic extractor, confidence levels
- [x] M7 attack-chain canvas view (`cf canvas --view chain`): column grid with in-card causal links

## Tests

```bash
.venv/bin/pytest
```
