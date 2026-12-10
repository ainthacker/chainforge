"""Findings: weaknesses that the captured evidence already proves.

Each rule looks at the resolved graph and returns findings with severity,
affected assets, the evidence behind it and a remediation. Rules describe what *is*; they do not suggest attack steps.
Everything is computed from the graph, so findings are deterministic and
always match the map.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from typing import Any, Callable

from .store import Store

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    description: str
    remediation: str
    affected: list[str] = field(default_factory=list)   # "10.10.10.20 (ws01.lab.local)"
    evidence: list[str] = field(default_factory=list)   # "#3 netexec_smb.txt @ line 7"


@dataclass
class _Graph:
    hosts: dict[str, dict[str, Any]]
    services: list[dict[str, Any]]
    identities: dict[str, dict[str, Any]]
    access: list[dict[str, Any]]
    service_evidence: dict[str, list[str]]
    access_evidence: dict[str, list[str]]

    def host_label(self, ip: str) -> str:
        names = self.hosts.get(ip, {}).get("hostnames") or []
        fq = [n for n in names if "." in n]
        name = (fq or names or [None])[0]
        return f"{ip} ({name})" if name else ip


def _ip_key(ip: str):
    try:
        return (0, ipaddress.ip_address(ip))
    except ValueError:
        return (1, ip)


def _evidence(store: Store, node_id: int) -> list[str]:
    out = []
    for e in store.evidence_for_node(node_id):
        ref = f"#{e['capture_id']} {e['path'].rsplit('/', 1)[-1]} @ {e['locator']}"
        if ref not in out:
            out.append(ref)
    return out


def _load(store: Store) -> _Graph:
    hosts = {r["key"]: json.loads(r["props"]) for r in store.nodes("host")}
    services, service_ev = [], {}
    for r in store.nodes("service"):
        p = json.loads(r["props"])
        if p.get("confidence") == "mentioned":
            continue  # only appeared in free text: not enough for a finding
        services.append(p)
        service_ev[r["key"]] = _evidence(store, r["id"])
    identities = {r["key"]: json.loads(r["props"]) for r in store.nodes("identity")}
    access, access_ev = [], {}
    for r in store.nodes("access"):
        access.append(json.loads(r["props"]))
        access_ev[r["key"]] = _evidence(store, r["id"])
    return _Graph(hosts, services, identities, access, service_ev, access_ev)


def _svc_key(s: dict[str, Any]) -> str:
    return f"{s['ip']}/{s['proto']}/{s['port']}"


def _ident_label(g: _Graph, key: str) -> str:
    p = g.identities.get(key) or {}
    if p.get("domain"):
        return f"{p['domain']}\\{p['username']}"
    return p.get("username") or key


# --- rules -----------------------------------------------------------------

def rule_admin_access(g: _Graph) -> list[Finding]:
    rows = [a for a in g.access if a["level"] in ("admin", "system")]
    if not rows:
        return []
    rows.sort(key=lambda a: (a["identity"], _ip_key(a["ip"])))
    return [Finding(
        rule="admin-access",
        title="Administrative access obtained with valid credentials",
        severity="high",
        description=(f"{len(rows)} account/host pair(s) gave administrative access during testing. "
                     "An attacker with the same credentials would fully control these hosts."),
        remediation=("Review why these accounts hold local administrator rights; apply least "
                     "privilege, use tiered admin accounts, and monitor administrative logons."),
        affected=[f"{_ident_label(g, a['identity'])} → {g.host_label(a['ip'])}" for a in rows],
        evidence=[e for a in rows for e in g.access_evidence.get(f"{a['identity']}@{a['ip']}", [])],
    )]


def rule_shared_credential(g: _Graph) -> list[Finding]:
    """The same secret (by fingerprint) works for several accounts or hosts."""
    by_fp: dict[str, set[str]] = {}
    for key, p in g.identities.items():
        for fp in p.get("fingerprints") or []:
            by_fp.setdefault(fp, set()).add(key)
    findings = []
    for fp, keys in sorted(by_fp.items()):
        hosts = sorted({a["ip"] for a in g.access if a["identity"] in keys}, key=_ip_key)
        # Local account = no DNS domain (NetExec shows the host name, e.g. "WS01").
        local = all("." not in (g.identities[k].get("domain") or "") for k in keys)
        # A domain account working on many hosts is expected; reuse means one secret
        # behind different accounts, or one local account accepted on several hosts.
        if not (len(keys) >= 2 or (local and len(hosts) >= 2)):
            continue
        rows = [a for a in g.access if a["identity"] in keys]
        findings.append(Finding(
            rule="shared-credential",
            title=("Same local credential accepted on multiple hosts" if local
                   else "Same credential accepted for multiple accounts or hosts"),
            severity="high" if any(a["level"] != "user" for a in rows) else "medium",
            description=(f"One credential (fingerprint `{fp}`) worked for {len(keys)} account(s) "
                         f"across {len(hosts)} host(s). Compromise of one system exposes the others."),
            remediation=("Use unique local administrator passwords per host (for example Windows LAPS) "
                         "and avoid password reuse between accounts."),
            affected=sorted({f"{_ident_label(g, a['identity'])} → {g.host_label(a['ip'])}" for a in rows}),
            evidence=[e for a in rows for e in g.access_evidence.get(f"{a['identity']}@{a['ip']}", [])],
        ))
    return findings


def _service_rule(rule: str, title: str, severity: str,
                  description: str, remediation: str, match: Callable[[dict[str, Any]], bool]):
    def run(g: _Graph) -> list[Finding]:
        hits = sorted((s for s in g.services if match(s)), key=lambda s: _ip_key(s["ip"]))
        if not hits:
            return []
        return [Finding(
            rule=rule, title=title, severity=severity,
            description=description.format(n=len(hits)), remediation=remediation,
            affected=[f"{g.host_label(s['ip'])} {s['port']}/{s['proto']}" for s in hits],
            evidence=[e for s in hits for e in g.service_evidence.get(_svc_key(s), [])],
        )]
    return run


rule_smb_signing = _service_rule(
    "smb-signing-not-required", "SMB signing not required", "medium",
    "{n} SMB service(s) accept unsigned sessions, so SMB traffic to them can be tampered with in transit.",
    "Require SMB signing on all hosts (Group Policy: 'Microsoft network server: Digitally sign "
    "communications (always)').",
    lambda s: (s.get("props") or {}).get("smb_signing") in ("not_required", "disabled"),
)

rule_smbv1 = _service_rule(
    "smbv1-enabled", "SMBv1 protocol enabled", "medium",
    "{n} host(s) still accept the obsolete SMBv1 protocol, which lacks modern security protections.",
    "Disable SMBv1 on servers and clients; it is not needed on supported Windows versions.",
    lambda s: (s.get("props") or {}).get("smbv1") == "enabled",
)

rule_rdp_exposed = _service_rule(
    "rdp-exposed", "Remote Desktop exposed", "low",
    "{n} host(s) expose Remote Desktop to the tested network segment.",
    "Restrict RDP to administrative jump hosts, require Network Level Authentication and MFA.",
    lambda s: s.get("port") == 3389 or s.get("name") == "ms-wbt-server",
)

RULES: list[Callable[[_Graph], list[Finding]]] = [
    rule_admin_access,
    rule_shared_credential,
    rule_smb_signing,
    rule_smbv1,
    rule_rdp_exposed,
]


def evaluate(store: Store) -> list[Finding]:
    g = _load(store)
    findings = [f for rule in RULES for f in rule(g)]
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule))
    return findings
