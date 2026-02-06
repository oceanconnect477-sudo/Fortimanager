from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

FM_PREFIX = "FM_"


class Status:
    READY = "READY"
    BLOCKED = "BLOCKED"
    POSTPONED = "POSTPONED"
    FAILED = "FAILED"
    SUCCESS = "SUCCESS"


@dataclass
class MappingResult:
    srcintf: Optional[str]
    dstintf: Optional[str]
    srcaddr: Optional[str]
    status: str
    reason: Optional[str]


INTERNAL_SUBNETS = [
    ipaddress.ip_network("192.168.1.0/24"),
    ipaddress.ip_network("192.168.8.0/24"),
]


SUBNET_TO_SRCADDR = {
    "192.168.1.0/24": "FM_SRC_LAN_1_GRP",
    "192.168.8.0/24": "FM_SRC_LAN_8_GRP",
}


def apply_fm_prefix(name: str) -> str:
    if name.startswith(FM_PREFIX):
        return name
    return f"{FM_PREFIX}{name}"


def parse_ipmask(value: str) -> Optional[ipaddress.IPv4Network]:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def ip_in_subnets(ip: str, subnets: Iterable[ipaddress.IPv4Network]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in subnet for subnet in subnets)


def extract_interface_candidates(interfaces: List[dict]) -> List[str]:
    candidates = []
    for iface in interfaces:
        ip = iface.get("ip") or iface.get("ip6") or ""
        if not ip or ip == "0.0.0.0":
            continue
        if ip_in_subnets(ip, INTERNAL_SUBNETS):
            candidates.append(iface.get("name"))
    return [c for c in candidates if c]


def determine_srcintf(interfaces: List[dict]) -> Tuple[Optional[str], Optional[str]]:
    candidates = extract_interface_candidates(interfaces)
    if len(candidates) == 1:
        return candidates[0], None
    if len(candidates) == 0:
        return None, "BLOCKED: no internal subnet interface found"
    return None, f"BLOCKED: LAN candidates={len(candidates)} ({', '.join(candidates)}) -> override required"


def determine_dstintf(routes: List[dict]) -> Tuple[Optional[str], Optional[str]]:
    defaults = [route for route in routes if route.get("dst") == "0.0.0.0/0"]
    if len(defaults) == 1:
        return defaults[0].get("device"), None
    if len(defaults) == 0:
        return None, "BLOCKED: default route not found"
    return None, f"BLOCKED: multiple default routes ({len(defaults)})"


def determine_srcaddr_for_interface(interfaces: List[dict], selected: str) -> Optional[str]:
    for iface in interfaces:
        if iface.get("name") != selected:
            continue
        ip = iface.get("ip") or ""
        for subnet in INTERNAL_SUBNETS:
            if ip_in_subnets(ip, [subnet]):
                return SUBNET_TO_SRCADDR.get(str(subnet))
    return None
