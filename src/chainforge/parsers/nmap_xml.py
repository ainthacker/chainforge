"""nmap XML (`-oX`) parser.

Emits a HostSeen per live host and a ServiceSeen per open port. Interrupted
scans leave truncated XML; every host that was fully written before the cut
is still returned.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET  # only for the Element type and ParseError
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import iterparse

from ..model import HostSeen, Observation, ServiceSeen
from .base import ParseError

NAME = "nmap-xml"
VERSION = "1"

SCRIPT_OUTPUT_LIMIT = 4000
SMB_PORTS = (("tcp", 445), ("tcp", 139))


# The document must *start* with <nmaprun>, allowing only the XML prolog nmap
# writes before it (declaration, DOCTYPE, stylesheet PI, comments).
_ROOT = re.compile(
    rb"^(?:\xef\xbb\xbf)?\s*(?:<\?xml[^>]*\?>\s*)?"
    rb"(?:(?:<!DOCTYPE[^>]*>|<\?xml-stylesheet[^>]*\?>|<!--.*?-->)\s*)*<nmaprun\b",
    re.S,
)


def detect(path: Path) -> bool:
    with path.open("rb") as f:
        head = f.read(4096)
    return _ROOT.match(head) is not None


def parse(path: Path) -> Iterator[Observation]:
    hosts_seen = 0
    try:
        for _event, elem in iterparse(
            # Real nmap output carries `<!DOCTYPE nmaprun>`, so a bare DTD is
            # allowed; entity declarations and external references are not.
            str(path), events=("end",),
            forbid_dtd=False, forbid_entities=True, forbid_external=True,
        ):
            if elem.tag != "host":
                continue
            hosts_seen += 1
            yield from _host(elem)
            elem.clear()
    except ET.ParseError as e:
        # Truncated file from an interrupted scan: keep what we already have.
        if hosts_seen == 0 and "no element found" not in str(e):
            raise ParseError(f"invalid nmap XML: {e}") from e
    except DefusedXmlException as e:  # DTDs / entity tricks are refused outright
        raise ParseError(f"refused nmap XML: {e.__class__.__name__}: {e}") from e


def _epoch(value: str | None) -> str | None:
    if not value or not value.isdigit():
        return None
    return datetime.fromtimestamp(int(value), timezone.utc).isoformat(timespec="seconds")


def _host(host: ET.Element) -> Iterator[Observation]:
    status = host.find("status")
    if status is not None and status.get("state") != "up":
        return

    ip = mac = None
    for addr in host.findall("address"):
        kind = addr.get("addrtype")
        if kind in ("ipv4", "ipv6") and ip is None:
            ip = addr.get("addr")
        elif kind == "mac":
            mac = addr.get("addr")
    if not ip:
        return

    when = _epoch(host.get("endtime")) or _epoch(host.get("starttime"))
    loc = f"host[{ip}]"

    hostnames: list[str] = []
    for hn in host.findall("hostnames/hostname"):
        name = (hn.get("name") or "").strip().lower()
        if name and name not in hostnames:
            hostnames.append(name)

    host_scripts = {s.get("id", ""): s.get("output", "") for s in host.findall("hostscript/script")}
    for name in _names_from_smb_os_discovery(host_scripts.get("smb-os-discovery", "")):
        if name not in hostnames:
            hostnames.append(name)

    os_name = None
    best = host.find("os/osmatch")
    if best is not None:
        os_name = best.get("name")

    yield HostSeen(locator=loc, observed_at=when, ip=ip, hostnames=hostnames, mac=mac, os=os_name)

    signing = _smb_signing(host_scripts)
    services: list[ServiceSeen] = []
    for port in host.findall("ports/port"):
        state_el = port.find("state")
        state = state_el.get("state", "") if state_el is not None else ""
        if not state.startswith("open"):
            continue
        proto = port.get("protocol", "tcp")
        portid = int(port.get("portid", "0"))
        svc = port.find("service")
        scripts = {
            s.get("id", ""): (s.get("output", "") or "")[:SCRIPT_OUTPUT_LIMIT]
            for s in port.findall("script")
        }
        services.append(
            ServiceSeen(
                locator=f"{loc}/port[{proto}/{portid}]",
                observed_at=when,
                ip=ip,
                port=portid,
                proto=proto,
                state=state,
                name=svc.get("name") if svc is not None else None,
                product=svc.get("product") if svc is not None else None,
                version=svc.get("version") if svc is not None else None,
                extrainfo=svc.get("extrainfo") if svc is not None else None,
                scripts=scripts,
            )
        )

    # Host scripts about SMB describe the SMB service, not the host.
    if signing or any(k.startswith("smb") for k in host_scripts):
        smb = next((s for key in SMB_PORTS for s in services if (s.proto, s.port) == key), None)
        if smb is not None:
            if signing:
                smb.props["smb_signing"] = signing
            for k, v in host_scripts.items():
                if k.startswith("smb"):
                    smb.scripts[k] = v[:SCRIPT_OUTPUT_LIMIT]

    yield from services


_SIGNING_PATTERNS = (
    (re.compile(r"signing enabled and required|message_signing:\s*required", re.I), "required"),
    (re.compile(r"signing enabled but not required|message_signing:\s*supported", re.I), "not_required"),
    (re.compile(r"message_signing:\s*disabled|signing disabled", re.I), "disabled"),
)


def _smb_signing(host_scripts: dict[str, str]) -> str | None:
    text = " ".join(host_scripts.get(k, "") for k in ("smb2-security-mode", "smb-security-mode"))
    for pattern, value in _SIGNING_PATTERNS:
        if pattern.search(text):
            return value
    return None


def _names_from_smb_os_discovery(output: str) -> list[str]:
    names = []
    for key in ("FQDN", "Computer name"):
        m = re.search(rf"^\s*{key}:\s*(\S+)\s*$", output, re.M)
        if m:
            name = m.group(1).strip().lower()
            if name not in names:
                names.append(name)
    return names
