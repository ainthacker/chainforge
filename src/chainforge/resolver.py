"""Resolver: observations -> canonical graph.

The graph is always rebuilt from scratch from the stored observations, so the
same evidence always yields the same graph (no hidden state from past runs).

Resolution keys:
  host      -> IP address
  service   -> "<ip>/<proto>/<port>"
  domain    -> lower-cased DNS domain name
  identity  -> "<domain>\\<user>" (lower-cased; "." when no domain is known)
  access    -> "<identity key>@<ip>"

Strong-key rule: two hosts are merged only when the key (IP) is equal. When
two *different* IPs report the same fully-qualified name, the resolver does
not guess; it records a ``possible_same_host`` edge for the operator to review.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .model import CONFIDENCE_RANK, stronger
from .store import Store

LEVELS = {"user": 1, "admin": 2, "system": 3}


@dataclass
class _Acc:
    kind: str
    key: str
    props: dict[str, Any] = field(default_factory=dict)
    evidence: list[int] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None

    def seen(self, when: str | None, obs_id: int) -> None:
        self.evidence.append(obs_id)
        if when:
            if self.first_seen is None or when < self.first_seen:
                self.first_seen = when
            if self.last_seen is None or when > self.last_seen:
                self.last_seen = when


def _set_if(props: dict, key: str, value: Any) -> None:
    """Later observations win, but never overwrite a value with nothing."""
    if value not in (None, "", [], {}):
        props[key] = value


def _add_unique(lst: list, value: Any) -> None:
    if value and value not in lst:
        lst.append(value)


def identity_key(domain: str | None, user: str) -> str:
    return f"{(domain or '.').lower()}\\{user.lower()}"


def rebuild(store: Store) -> dict[str, int]:
    hosts: dict[str, _Acc] = {}
    services: dict[str, _Acc] = {}
    domains: dict[str, _Acc] = {}
    identities: dict[str, _Acc] = {}
    access: dict[str, _Acc] = {}
    # (src kind, src key, dst kind, dst key, edge kind, when, obs id)
    links: list[tuple[str, str, str, str, str, str | None, int]] = []

    def host(ip: str, conf: str) -> _Acc:
        h = hosts.setdefault(ip, _Acc("host", ip, {"ip": ip, "hostnames": [], "confidence": "mentioned"}))
        h.props["confidence"] = stronger(h.props["confidence"], conf)
        return h

    for row in store.observations():
        data = json.loads(row["data"])
        when = row["observed_at"]
        oid = row["id"]
        t = row["type"]
        conf = data.pop("confidence", None) or "parsed"

        if t == "HostSeen":
            h = host(data["ip"], conf)
            h.seen(when, oid)
            for name in data.get("hostnames") or []:
                _add_unique(h.props["hostnames"], name)
            _set_if(h.props, "mac", data.get("mac"))
            _set_if(h.props, "os", data.get("os"))

        elif t == "ServiceSeen":
            ip = data["ip"]
            host(ip, conf)
            key = f"{ip}/{data['proto']}/{data['port']}"
            s = services.setdefault(
                key,
                _Acc("service", key, {"ip": ip, "port": data["port"], "proto": data["proto"],
                                      "props": {}, "scripts": {}, "confidence": "mentioned"}),
            )
            s.seen(when, oid)
            # A weaker observation never overwrites what a stronger one said.
            if CONFIDENCE_RANK.get(conf, 0) >= CONFIDENCE_RANK.get(s.props["confidence"], 0):
                for k in ("state", "name", "product", "version", "extrainfo"):
                    _set_if(s.props, k, data.get(k))
            s.props["confidence"] = stronger(s.props["confidence"], conf)
            s.props["props"].update(data.get("props") or {})
            s.props["scripts"].update(data.get("scripts") or {})
            links.append(("host", ip, "service", key, "runs", when, oid))

        elif t == "DomainInfo":
            name = data["domain"].lower()
            d = domains.setdefault(name, _Acc("domain", name, {"domain": name}))
            d.seen(when, oid)
            if data.get("ip"):
                host(data["ip"], conf)
                links.append(("host", data["ip"], "domain", name, "member_of", when, oid))

        elif t == "IdentityFound":
            key = identity_key(data.get("domain"), data["username"])
            i = identities.setdefault(key, _Acc("identity", key, {
                "domain": (data.get("domain") or "").lower() or None,
                "username": data["username"], "secret_types": [], "fingerprints": [],
            }))
            i.seen(when, oid)
            _add_unique(i.props["secret_types"], data.get("secret_type"))
            _add_unique(i.props["fingerprints"], data.get("secret_ref"))

        elif t == "AccessGained":
            ikey = identity_key(data.get("domain"), data["username"])
            identities.setdefault(ikey, _Acc("identity", ikey, {
                "domain": (data.get("domain") or "").lower() or None,
                "username": data["username"], "secret_types": [], "fingerprints": [],
            }))
            ip = data["ip"]
            host(ip, conf)
            akey = f"{ikey}@{ip}"
            a = access.setdefault(akey, _Acc("access", akey, {
                "identity": ikey, "ip": ip, "level": "user", "via": [],
            }))
            a.seen(when, oid)
            if LEVELS.get(data.get("level"), 0) > LEVELS[a.props["level"]]:
                a.props["level"] = data["level"]
            _add_unique(a.props["via"], data.get("via"))
            links.append(("identity", ikey, "access", akey, "has_access", when, oid))
            links.append(("access", akey, "host", ip, "on", when, oid))

    # Same FQDN on different IPs: flag, never merge.
    by_fqdn: dict[str, list[str]] = {}
    for ip, h in hosts.items():
        for name in h.props["hostnames"]:
            if "." in name:
                by_fqdn.setdefault(name, []).append(ip)
    conflicts = []
    for name, ips in sorted(by_fqdn.items()):
        ips = sorted(set(ips))
        for i in range(len(ips) - 1):
            conflicts.append((ips[i], ips[i + 1], name))

    with store.conn:
        store.clear_graph()
        ids: dict[tuple[str, str], int] = {}
        for acc in (*hosts.values(), *services.values(), *domains.values(),
                    *identities.values(), *access.values()):
            props = dict(acc.props, first_seen=acc.first_seen, last_seen=acc.last_seen)
            node_id = store.upsert_node(acc.kind, acc.key, _label(acc), props)
            ids[(acc.kind, acc.key)] = node_id
            for obs_id in acc.evidence:
                store.link_node_evidence(node_id, obs_id)
        for sk, skey, dk, dkey, kind, when, oid in links:
            edge_id = store.upsert_edge(ids[(sk, skey)], ids[(dk, dkey)], kind, when)
            store.link_edge_evidence(edge_id, oid)
        for a, b, name in conflicts:
            edge_id = store.upsert_edge(ids[("host", a)], ids[("host", b)], "possible_same_host", None)
            store.conn.execute("UPDATE edges SET props = ? WHERE id = ?",
                               (json.dumps({"reason": f"both report {name}"}), edge_id))

    return {
        "hosts": len(hosts), "services": len(services), "domains": len(domains),
        "identities": len(identities), "access": len(access), "conflicts": len(conflicts),
        "edges": len(store.edges()),
    }


def _label(acc: _Acc) -> str:
    p = acc.props
    if acc.kind == "host":
        fq = [n for n in p.get("hostnames", []) if "." in n]
        return (fq or p.get("hostnames") or [p["ip"]])[0]
    if acc.kind == "service":
        return f"{p['port']}/{p['proto']} {p.get('name') or '?'}"
    if acc.kind == "identity":
        return f"{p['domain']}\\{p['username']}" if p.get("domain") else p["username"]
    if acc.kind == "access":
        return f"{p['identity']} {p['level']} on {p['ip']}"
    return acc.key
