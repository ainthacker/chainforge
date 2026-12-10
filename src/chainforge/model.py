"""Normalized observations: the only thing parsers are allowed to produce.

An observation is a single fact read from one artifact, together with a
locator that points back to where in that artifact the fact came from. The
resolver turns observations into graph nodes and edges.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, ClassVar


@dataclass
class Observation:
    TYPE: ClassVar[str] = "Observation"

    locator: str = ""            # e.g. "host[10.0.0.5]/port[tcp/445]" or "line 42"
    observed_at: str | None = None
    # How sure we are, strongest first:
    #   proven    - a login or action succeeded
    #   parsed    - read from a tool's structured / known output format
    #   mentioned - only appeared somewhere in free text (generic extractor)
    confidence: str = "parsed"

    def data(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("locator")
        d.pop("observed_at")
        return d


@dataclass
class HostSeen(Observation):
    TYPE: ClassVar[str] = "HostSeen"

    ip: str = ""
    hostnames: list[str] = field(default_factory=list)
    mac: str | None = None
    os: str | None = None


@dataclass
class ServiceSeen(Observation):
    TYPE: ClassVar[str] = "ServiceSeen"

    ip: str = ""
    port: int = 0
    proto: str = "tcp"
    state: str = "open"
    name: str | None = None
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    # Normalized security-relevant properties, e.g. {"smb_signing": "not_required"}
    props: dict[str, Any] = field(default_factory=dict)
    # Raw script output keyed by script id, kept for the report.
    scripts: dict[str, str] = field(default_factory=dict)


@dataclass
class DomainInfo(Observation):
    """A Windows/AD domain learned from a host, used to strengthen host identity."""

    TYPE: ClassVar[str] = "DomainInfo"

    domain: str = ""            # e.g. "lab.local"
    ip: str | None = None       # a host that belongs to / reported the domain


@dataclass
class IdentityFound(Observation):
    """A credential that was proven to work (not a guess, not a failed attempt)."""

    TYPE: ClassVar[str] = "IdentityFound"

    domain: str | None = None   # "lab.local", "WORKGROUP", or None for local
    username: str = ""
    secret_type: str | None = None  # password | hash | key | ticket
    # Never the secret itself: a one-way fingerprint so the same cred de-dupes.
    secret_ref: str | None = None


@dataclass
class AccessGained(Observation):
    """Proof that an identity can access a host, at some privilege level."""

    TYPE: ClassVar[str] = "AccessGained"

    domain: str | None = None
    username: str = ""
    ip: str = ""
    level: str = "user"         # user | admin | system
    via: str | None = None      # protocol, e.g. "smb"


TYPES: dict[str, type[Observation]] = {
    c.TYPE: c for c in (HostSeen, ServiceSeen, DomainInfo, IdentityFound, AccessGained)
}


CONFIDENCE_RANK = {"mentioned": 0, "parsed": 1, "proven": 2}


def stronger(a: str | None, b: str | None) -> str:
    """The higher of two confidence levels."""
    a, b = a or "mentioned", b or "mentioned"
    return a if CONFIDENCE_RANK.get(a, 0) >= CONFIDENCE_RANK.get(b, 0) else b


def from_row(type_: str, data: dict[str, Any], locator: str, observed_at: str | None) -> Observation:
    cls = TYPES[type_]
    return cls(locator=locator or "", observed_at=observed_at, **data)
