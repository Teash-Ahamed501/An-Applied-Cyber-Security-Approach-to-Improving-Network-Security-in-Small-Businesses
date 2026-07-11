"""Scapy-based live packet capture with thread-safe buffering."""

from __future__ import annotations

import platform
import threading
import time
from queue import Empty, Queue
from typing import Any, Dict, List, Optional

from scapy.all import IP, TCP, UDP, ICMP, sniff  # type: ignore

from src.utils.logger import setup_logger

logger = setup_logger(__name__)

TCP_FLAG_MAP = {
    "SYN": 0x02,
    "ACK": 0x10,
    "FIN": 0x01,
    "RST": 0x04,
    "PSH": 0x08,
    "URG": 0x20,
}


def _get_iface_addr(iface: str) -> str:
    try:
        from scapy.all import get_if_addr

        return get_if_addr(iface) or ""
    except Exception:
        return ""


def resolve_interface(interface: Optional[str] = None) -> Optional[str]:
    """Resolve friendly names (e.g. Wi-Fi) to Scapy/Npcap device names."""
    try:
        from scapy.all import get_if_list
    except Exception as exc:
        logger.warning("Unable to load Scapy interfaces: %s", exc)
        return interface

    ifaces = get_if_list() or []
    if not ifaces:
        logger.warning(
            "No capture interfaces found. Install Npcap (https://nmap.org/npcap/) "
            "and run as Administrator."
        )
        return interface

    if interface and interface.lower() not in ("auto", "default", "any", ""):
        if interface in ifaces:
            return interface

        for iface in ifaces:
            if _get_iface_addr(iface) == interface:
                return iface

        try:
            from scapy.interfaces import ifaces as scapy_ifaces

            needle = interface.lower()
            for dev, data in scapy_ifaces.data.items():
                name = str(getattr(data, "name", "") or "").lower()
                desc = str(getattr(data, "description", "") or "").lower()
                if needle in name or needle in desc:
                    logger.info("Resolved '%s' -> %s", interface, dev)
                    return dev
        except Exception:
            pass

        logger.warning("Interface '%s' not found. Auto-selecting best available.", interface)

    candidates: list[tuple[int, str, str]] = []
    for iface in ifaces:
        addr = _get_iface_addr(iface)
        if not addr or addr.startswith("127.") or addr.startswith("169.254.") or addr == "0.0.0.0":
            continue
        priority = 3 if addr.startswith("192.168.") else 2 if addr.startswith("10.") else 1
        candidates.append((priority, iface, addr))

    if candidates:
        candidates.sort(reverse=True)
        chosen, addr = candidates[0][1], candidates[0][2]
        logger.info("Auto-selected interface %s (%s)", chosen, addr)
        return chosen

    return ifaces[0]


def list_interfaces() -> List[str]:
    """Return available capture interfaces."""
    try:
        from scapy.all import get_if_list

        interfaces = get_if_list() or []
        return sorted(set(interfaces))
    except Exception as exc:
        logger.warning("Unable to enumerate interfaces: %s", exc)
        return []


def list_interface_choices() -> List[Dict[str, str]]:
    """Return interface options with human-readable labels for the dashboard."""
    choices: List[Dict[str, str]] = []
    for iface in list_interfaces():
        addr = _get_iface_addr(iface)
        if "NPF_" in iface:
            short_id = iface.split("{")[-1].rstrip("}")[:8]
            label = f"{addr} [{short_id}...]" if addr and addr != "0.0.0.0" else iface
        else:
            label = f"{iface} ({addr})" if addr else iface
        choices.append({"value": iface, "label": label})
    return choices


def _has_tcp_flag(tcp_layer: Any, flag_name: str) -> bool:
    flags = int(getattr(tcp_layer, "flags", 0))
    return bool(flags & TCP_FLAG_MAP[flag_name])


def _extract_packet_record(packet: Any) -> Optional[Dict[str, Any]]:
    if not packet.haslayer(IP):
        return None

    ip_layer = packet[IP]
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst
    protocol = "OTHER"
    src_port = 0
    dst_port = 0
    syn = ack = fin = rst = psh = urg = 0

    if packet.haslayer(TCP):
        protocol = "TCP"
        tcp_layer = packet[TCP]
        src_port = int(tcp_layer.sport)
        dst_port = int(tcp_layer.dport)
        syn = int(_has_tcp_flag(tcp_layer, "SYN"))
        ack = int(_has_tcp_flag(tcp_layer, "ACK"))
        fin = int(_has_tcp_flag(tcp_layer, "FIN"))
        rst = int(_has_tcp_flag(tcp_layer, "RST"))
        psh = int(_has_tcp_flag(tcp_layer, "PSH"))
        urg = int(_has_tcp_flag(tcp_layer, "URG"))
    elif packet.haslayer(UDP):
        protocol = "UDP"
        udp_layer = packet[UDP]
        src_port = int(udp_layer.sport)
        dst_port = int(udp_layer.dport)
    elif packet.haslayer(ICMP):
        protocol = "ICMP"

    packet_size = len(packet)
    timestamp = float(packet.time) if hasattr(packet, "time") else time.time()

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "packet_size": packet_size,
        "timestamp": timestamp,
        "SYN": syn,
        "ACK": ack,
        "FIN": fin,
        "RST": rst,
        "PSH": psh,
        "URG": urg,
    }


class PacketCapture:
    """Thread-safe packet sniffer with graceful shutdown."""

    def __init__(
        self,
        interface: Optional[str] = None,
        queue_size: int = 10000,
        stop_event: Optional[threading.Event] = None,
    ) -> None:
        self.interface = interface
        self.queue: Queue = Queue(maxsize=queue_size)
        self.stop_event = stop_event or threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._packet_count = 0

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def packet_count(self) -> int:
        return self._packet_count

    def _packet_handler(self, packet: Any) -> None:
        if self.stop_event.is_set():
            return

        record = _extract_packet_record(packet)
        if record is None:
            return

        self._packet_count += 1
        try:
            self.queue.put_nowait(record)
        except Exception:
            try:
                self.queue.get_nowait()
            except Empty:
                pass
            self.queue.put_nowait(record)

    def _sniff_loop(self, duration: Optional[int]) -> None:
        filter_expr = "ip"
        kwargs = {
            "prn": self._packet_handler,
            "store": False,
            "filter": filter_expr,
            "stop_filter": lambda _: self.stop_event.is_set(),
        }

        if self.interface:
            kwargs["iface"] = self.interface

        try:
            if duration and duration > 0:
                sniff(timeout=duration, **kwargs)
            else:
                sniff(**kwargs)
        except PermissionError:
            logger.error(
                "Permission denied for packet capture. Run as Administrator (Windows) "
                "or with sudo (Linux), and ensure Npcap is installed on Windows."
            )
        except OSError as exc:
            logger.error("Capture failed on interface '%s': %s", self.interface, exc)
        except Exception as exc:
            logger.exception("Unexpected capture error: %s", exc)
        finally:
            self._running = False
            logger.info("Packet capture stopped.")

    def start(self, duration: Optional[int] = None) -> None:
        """Start capture in a background thread."""
        if self._running:
            logger.warning("Capture already running.")
            return

        self.stop_event.clear()
        self._running = True
        self.interface = resolve_interface(self.interface)
        self._thread = threading.Thread(
            target=self._sniff_loop,
            args=(duration,),
            name="PacketCaptureThread",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Started packet capture on interface '%s' (%s).",
            self.interface or "default",
            platform.system(),
        )

    def stop(self) -> None:
        """Signal capture thread to stop."""
        self.stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        self._running = False

    def drain(self, max_packets: int = 5000) -> List[Dict[str, Any]]:
        """Drain up to max_packets from the buffer queue."""
        packets: List[Dict[str, Any]] = []
        for _ in range(max_packets):
            try:
                packets.append(self.queue.get_nowait())
            except Empty:
                break
        return packets

    def get_batch(self, timeout: float = 1.0, max_packets: int = 5000) -> List[Dict[str, Any]]:
        """Collect packets until timeout or max_packets reached."""
        deadline = time.time() + timeout
        packets: List[Dict[str, Any]] = []

        while time.time() < deadline and len(packets) < max_packets:
            remaining = max(0.0, deadline - time.time())
            try:
                packet = self.queue.get(timeout=min(0.25, remaining))
                packets.append(packet)
            except Empty:
                if self.stop_event.is_set() and self.queue.empty():
                    break
        return packets
