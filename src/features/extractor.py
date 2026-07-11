"""Flow-based feature extraction from captured packets."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd

# 41 features aligned with trained XGBoost model (n_features_in_=41)
FEATURE_COLUMNS: List[str] = [
    "packet_count",
    "byte_count",
    "avg_size",
    "max_size",
    "min_size",
    "std_size",
    "duration",
    "packet_rate",
    "byte_rate",
    "SYN_count",
    "ACK_count",
    "FIN_count",
    "RST_count",
    "PSH_count",
    "URG_count",
    "syn_ratio",
    "ack_ratio",
    "fin_ratio",
    "rst_ratio",
    "tcp_count",
    "udp_count",
    "icmp_count",
    "other_proto_count",
    "src_port",
    "dst_port",
    "fwd_packets",
    "bwd_packets",
    "fwd_bytes",
    "bwd_bytes",
    "avg_fwd_size",
    "avg_bwd_size",
    "max_fwd_size",
    "max_bwd_size",
    "min_fwd_size",
    "min_bwd_size",
    "flow_iat_mean",
    "flow_iat_std",
    "flow_iat_max",
    "flow_iat_min",
    "unique_dst_ports",
    "unique_src_ports",
]


def _flow_key(packet: Dict[str, Any]) -> Tuple[str, str, int, int, str]:
    return (
        str(packet.get("src_ip", "")),
        str(packet.get("dst_ip", "")),
        int(packet.get("src_port", 0)),
        int(packet.get("dst_port", 0)),
        str(packet.get("protocol", "OTHER")),
    )


def _safe_stats(values: List[float]) -> Dict[str, float]:
    if not values:
        return {"mean": 0.0, "std": 0.0, "max": 0.0, "min": 0.0}
    arr = np.array(values, dtype=float)
    return {
        "mean": float(np.mean(arr)),
        "std": float(np.std(arr)),
        "max": float(np.max(arr)),
        "min": float(np.min(arr)),
    }


def extract_features(packets: List[Dict[str, Any]]) -> pd.DataFrame:
    """Group packets by 5-tuple and compute flow-level ML features."""
    if not packets:
        return pd.DataFrame(columns=FEATURE_COLUMNS)

    flows: Dict[Tuple[str, str, int, int, str], List[Dict[str, Any]]] = {}
    for packet in packets:
        flows.setdefault(_flow_key(packet), []).append(packet)

    rows: List[Dict[str, Any]] = []
    for (src_ip, dst_ip, src_port, dst_port, protocol), flow_packets in flows.items():
        sizes = [float(p.get("packet_size", 0)) for p in flow_packets]
        timestamps = sorted(float(p.get("timestamp", 0.0)) for p in flow_packets)

        duration = max(timestamps) - min(timestamps) if len(timestamps) > 1 else 0.0
        duration = max(duration, 1e-6)

        packet_count = len(flow_packets)
        byte_count = float(sum(sizes))
        size_stats = _safe_stats(sizes)

        syn_count = sum(int(p.get("SYN", 0)) for p in flow_packets)
        ack_count = sum(int(p.get("ACK", 0)) for p in flow_packets)
        fin_count = sum(int(p.get("FIN", 0)) for p in flow_packets)
        rst_count = sum(int(p.get("RST", 0)) for p in flow_packets)
        psh_count = sum(int(p.get("PSH", 0)) for p in flow_packets)
        urg_count = sum(int(p.get("URG", 0)) for p in flow_packets)

        tcp_count = sum(1 for p in flow_packets if p.get("protocol") == "TCP")
        udp_count = sum(1 for p in flow_packets if p.get("protocol") == "UDP")
        icmp_count = sum(1 for p in flow_packets if p.get("protocol") == "ICMP")
        other_proto_count = packet_count - tcp_count - udp_count - icmp_count

        if len(timestamps) > 1:
            iats = np.diff(np.array(timestamps, dtype=float))
            iat_stats = _safe_stats(iats.tolist())
        else:
            iat_stats = {"mean": 0.0, "std": 0.0, "max": 0.0, "min": 0.0}

        fwd_packets = packet_count
        bwd_packets = 0
        fwd_bytes = byte_count
        bwd_bytes = 0.0

        row = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "packet_count": packet_count,
            "byte_count": byte_count,
            "avg_size": size_stats["mean"],
            "max_size": size_stats["max"],
            "min_size": size_stats["min"],
            "std_size": size_stats["std"],
            "duration": duration,
            "packet_rate": packet_count / duration,
            "byte_rate": byte_count / duration,
            "SYN_count": syn_count,
            "ACK_count": ack_count,
            "FIN_count": fin_count,
            "RST_count": rst_count,
            "PSH_count": psh_count,
            "URG_count": urg_count,
            "syn_ratio": syn_count / max(packet_count, 1),
            "ack_ratio": ack_count / max(packet_count, 1),
            "fin_ratio": fin_count / max(packet_count, 1),
            "rst_ratio": rst_count / max(packet_count, 1),
            "tcp_count": tcp_count,
            "udp_count": udp_count,
            "icmp_count": icmp_count,
            "other_proto_count": other_proto_count,
            "fwd_packets": fwd_packets,
            "bwd_packets": bwd_packets,
            "fwd_bytes": fwd_bytes,
            "bwd_bytes": bwd_bytes,
            "avg_fwd_size": fwd_bytes / max(fwd_packets, 1),
            "avg_bwd_size": 0.0,
            "max_fwd_size": size_stats["max"],
            "max_bwd_size": 0.0,
            "min_fwd_size": size_stats["min"],
            "min_bwd_size": 0.0,
            "flow_iat_mean": iat_stats["mean"],
            "flow_iat_std": iat_stats["std"],
            "flow_iat_max": iat_stats["max"],
            "flow_iat_min": iat_stats["min"],
            "unique_dst_ports": 1,
            "unique_src_ports": 1,
        }
        rows.append(row)

    df = pd.DataFrame(rows)
    for col in FEATURE_COLUMNS:
        if col not in df.columns:
            df[col] = 0.0
    return df
