"""NetExec (nxc / crackmapexec) console-output parser.

Reads the standard line format NetExec prints, e.g.::

    SMB  10.10.10.5  445  DC01  [*] Windows Server 2019 ... (name:DC01) (domain:lab.local) (signing:True) (SMBv1:False)
    SMB  10.10.10.20 445  WS01  [+] lab.local\\jdoe:<secret> (Pwn3d!)

Only *proven* facts become observations:
  [*] banner lines -> HostSeen, ServiceSeen, DomainInfo
  [+] success lines -> IdentityFound + AccessGained (admin if marked Pwn3d!)
  [-] failures, errors and anything else are ignored.

Secrets are never copied into observations: only a one-way fingerprint is
kept so the same credential is recognised across runs. The raw output stays
in the (private, read-only) artifact as evidence.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Iterator

from ..model import AccessGained, DomainInfo, HostSeen, IdentityFound, Observation, ServiceSeen

NAME = "netexec"
VERSION = "1"

PROTOCOLS = ("SMB", "WINRM", "LDAP", "LDAPS", "MSSQL", "RDP", "SSH", "WMI", "FTP", "VNC", "NFS")

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_LINE = re.compile(
    r"^(?P<proto>" + "|".join(PROTOCOLS) + r")\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(?P<port>\d{1,5})\s+"
    r"(?P<host>\S+)\s+"
    r"\[(?P<mark>[*+-])\]\s?(?P<rest>.*)$"
)
_PAREN = re.compile(r"\((\w+):([^)]*)\)")
# "DOMAIN\user:secret" with an optional trailing "(Pwn3d!)" / "(admin)" marker.
_CRED = re.compile(r"^(?:(?P<domain>[^\\\s]+)\\)?(?P<user>[^:\s]+):(?P<secret>\S*)(?P<tail>.*)$")
_NT_HASH = re.compile(r"^(?:[0-9a-fA-F]{32}:)?[0-9a-fA-F]{32}$")

_SERVICE_NAMES = {"SMB": "microsoft-ds", "WINRM": "winrm", "LDAP": "ldap", "LDAPS": "ldaps",
                  "MSSQL": "ms-sql-s", "RDP": "ms-wbt-server", "SSH": "ssh", "WMI": "msrpc",
                  "FTP": "ftp", "VNC": "vnc", "NFS": "nfs"}


def _lines(path: Path) -> Iterator[tuple[int, str]]:
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for no, raw in enumerate(f, 1):
            yield no, _ANSI.sub("", raw).rstrip("\n")


def detect(path: Path) -> bool:
    for no, line in _lines(path):
        if _LINE.match(line):
            return True
        if no >= 200:
            break
    return False


def fingerprint(secret: str) -> str:
    """Short one-way id for a secret. Not reversible; only used for de-duplication."""
    return "sha256:" + hashlib.sha256(secret.encode()).hexdigest()[:12]


def parse(path: Path) -> Iterator[Observation]:
    for no, line in _lines(path):
        m = _LINE.match(line)
        if not m:
            continue
        proto, ip, port, host = m["proto"], m["ip"], int(m["port"]), m["host"]
        loc = f"line {no}"
        if m["mark"] == "*":
            yield from _banner(proto, ip, port, host, m["rest"], loc)
        elif m["mark"] == "+":
            yield from _success(proto, ip, host, m["rest"], loc)


def _banner(proto: str, ip: str, port: int, host: str, rest: str, loc: str) -> Iterator[Observation]:
    fields = {k.lower(): v.strip() for k, v in _PAREN.findall(rest)}
    name = (fields.get("name") or host).lower()
    domain = (fields.get("domain") or "").lower()
    names = [name] if name and name != "none" else []
    is_domain = bool(domain) and domain != name and "." in domain
    if is_domain:
        names.append(f"{name}.{domain}")

    os_text = rest.split("(")[0].strip() or None
    yield HostSeen(locator=loc, ip=ip, hostnames=names, os=os_text if proto == "SMB" else None)

    props = {}
    if proto == "SMB" and "signing" in fields:
        props["smb_signing"] = "required" if fields["signing"].lower() == "true" else "not_required"
    if proto == "SMB" and fields.get("smbv1", "").lower() == "true":
        props["smbv1"] = "enabled"
    yield ServiceSeen(locator=loc, ip=ip, port=port, proto="tcp",
                      name=_SERVICE_NAMES.get(proto, proto.lower()), props=props)
    if is_domain:
        yield DomainInfo(locator=loc, domain=domain, ip=ip)


def _success(proto: str, ip: str, host: str, rest: str, loc: str) -> Iterator[Observation]:
    m = _CRED.match(rest.strip())
    if not m:
        return  # a [+] line that is not a login result (e.g. a module message)
    domain = (m["domain"] or "").lower() or None
    user = m["user"]
    secret = m["secret"]
    tail = m["tail"] or ""
    if not user or user.lower() in ("guest", "anonymous") and not secret:
        return  # null/guest sessions prove nothing about an account
    secret_type = "hash" if _NT_HASH.match(secret) else "password"
    yield IdentityFound(locator=loc, domain=domain, username=user, secret_type=secret_type,
                        secret_ref=fingerprint(secret) if secret else None, confidence="proven")
    level = "admin" if re.search(r"\((Pwn3d!|admin)\)", tail, re.I) else "user"
    yield AccessGained(locator=loc, domain=domain, username=user, ip=ip, level=level,
                       via=proto.lower(), confidence="proven")
