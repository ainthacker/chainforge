"""Generic extractor: the fallback for output no other parser understands.

Picks IP addresses and ``ip:port`` pairs out of free text. Everything it
finds is recorded with confidence "mentioned": the address appeared in the
output, nothing more. Mentioned facts are drawn faintly on the map and never
produce findings on their own.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Iterator

from ..model import HostSeen, Observation, ServiceSeen

NAME = "generic"
VERSION = "1"

MAX_BYTES = 16 * 1024 * 1024
_IP_PORT = re.compile(r"(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?(?![\w.]*\d)")


def _usable(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return not (addr.is_unspecified or addr.is_loopback or addr.is_multicast
                or addr.is_link_local or addr.is_reserved or ip == "255.255.255.255")


def is_text(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            head = f.read(4096)
    except OSError:
        return False
    return b"\x00" not in head


def detect(path: Path) -> bool:
    return is_text(path) and path.stat().st_size <= MAX_BYTES


def parse(path: Path) -> Iterator[Observation]:
    hosts: set[str] = set()
    services: set[tuple[str, int]] = set()
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for no, line in enumerate(f, 1):
            for m in _IP_PORT.finditer(line):
                ip, port = m.group(1), m.group(2)
                if not _usable(ip):
                    continue
                if ip not in hosts:
                    hosts.add(ip)
                    yield HostSeen(locator=f"line {no}", ip=ip, confidence="mentioned")
                if port and 0 < int(port) < 65536 and (ip, int(port)) not in services:
                    services.add((ip, int(port)))
                    yield ServiceSeen(locator=f"line {no}", ip=ip, port=int(port), proto="tcp",
                                      state="mentioned", confidence="mentioned")
