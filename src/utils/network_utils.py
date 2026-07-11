"""Network IP classification helpers for IDS filtering."""

from __future__ import annotations

import ipaddress
from typing import Iterable, Set

_LOCAL_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]

# Attack types that indicate a real threat pattern (not generic ML noise)
CONFIRMED_ATTACK_TYPES = frozenset({
    "Port Scan",
    "SYN Flood",
    "SSH Brute Force",
    "Web Attack",
    "ICMP Tunneling",
    "DoS",
})


def is_private_ip(ip_address: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_address)
        return any(addr in network for network in _LOCAL_NETWORKS)
    except ValueError:
        return False


def is_outbound_flow(src_ip: str, dst_ip: str) -> bool:
    return is_private_ip(src_ip) and not is_private_ip(dst_ip)


def is_inbound_flow(src_ip: str, dst_ip: str) -> bool:
    return is_private_ip(dst_ip) and not is_private_ip(src_ip)


def is_whitelisted(ip_address: str, whitelist: Iterable[str] | None = None) -> bool:
    if is_private_ip(ip_address):
        return True
    if whitelist and ip_address in whitelist:
        return True
    return False


def is_likely_server_response(
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    packet_count: int,
    ack_count: int = 0,
    syn_count: int = 0,
) -> bool:
    """
  Inbound traffic to ephemeral ports is usually a server replying to your browsing,
  not an attack. Example: 3.89.171.123 -> 192.168.0.102:52341
    """
    if not is_inbound_flow(src_ip, dst_ip):
        return False

    # Inbound to ephemeral ports is almost always a reply to your outbound browsing/apps
    if dst_port >= 1024:
        return True

    # Few ACK-heavy packets from web servers on well-known ports (rare inbound edge case)
    if packet_count <= 15 and ack_count >= max(1, packet_count // 2) and syn_count == 0:
        return True

    return False


def get_local_ips() -> Set[str]:
    ips: Set[str] = {"127.0.0.1", "::1"}
    try:
        from scapy.all import get_if_addr, get_if_list

        for iface in get_if_list() or []:
            addr = get_if_addr(iface)
            if addr and addr != "0.0.0.0":
                ips.add(addr)
    except Exception:
        pass
    return ips


def should_ignore_flow(
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    packet_count: int,
    whitelist: Iterable[str] | None = None,
    ack_count: int = 0,
    syn_count: int = 0,
) -> bool:
    if is_whitelisted(src_ip, whitelist):
        return True

    if is_outbound_flow(src_ip, dst_ip):
        return True

    if is_likely_server_response(src_ip, dst_ip, dst_port, packet_count, ack_count, syn_count):
        return True

    return False


def get_block_target(src_ip: str, dst_ip: str, whitelist: Iterable[str] | None = None) -> str | None:
    if is_whitelisted(src_ip, whitelist):
        return None
    if is_private_ip(src_ip):
        return None
    if not is_private_ip(src_ip):
        return src_ip
    return None
