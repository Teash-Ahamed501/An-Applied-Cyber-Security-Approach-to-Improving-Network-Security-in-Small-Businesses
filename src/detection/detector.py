"""End-to-end intrusion detection pipeline."""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

import pandas as pd

from src.detection.blocker import IPBlocker
from src.detection.storage import AlertStore
from src.features.extractor import extract_features
from src.features.preprocessor import FeaturePreprocessor
from src.models.predict import ModelPredictor
from src.utils.logger import setup_logger
from src.utils.network_utils import (
    CONFIRMED_ATTACK_TYPES,
    get_block_target,
    get_local_ips,
    is_inbound_flow,
    should_ignore_flow,
)

logger = setup_logger(__name__)


def classify_severity(confidence: float) -> str:
    if confidence > 0.90:
        return "Critical"
    if confidence > 0.80:
        return "High"
    if confidence > 0.70:
        return "Medium"
    if confidence > 0.60:
        return "Low"
    return "Info"


def infer_attack_type(
    row: pd.Series,
    confidence: float,
    src_ip: str = "",
    dst_ip: str = "",
) -> Optional[str]:
    """Return a specific attack label, or None if traffic looks benign."""
    dst_port = int(row.get("dst_port", 0))
    syn_count = int(row.get("SYN_count", 0))
    ack_count = int(row.get("ACK_count", 0))
    packet_count = int(row.get("packet_count", 0))
    icmp_count = int(row.get("icmp_count", 0))
    packet_rate = float(row.get("packet_rate", 0))
    inbound = is_inbound_flow(src_ip, dst_ip)

    if not inbound:
        return None

    if icmp_count > 0 and packet_count >= 8:
        return "ICMP Tunneling"

    if packet_count >= 50:
        return "DoS"

    if syn_count >= 20 and packet_count >= 20 and packet_rate > 50:
        return "SYN Flood"

    if packet_rate > 100 and packet_count >= 25:
        return "DoS"

    web_ports = {80, 443, 8080, 8443}

    # Port scan — many SYN probes to your machine (not ephemeral response ports)
    if packet_count <= 5 and syn_count >= 1 and ack_count == 0 and dst_port < 1024 and dst_port not in {0, 22}:
        return "Port Scan"

    if packet_count >= 12 and syn_count >= packet_count * 0.6 and dst_port < 1024 and dst_port not in web_ports and dst_port != 22:
        return "Port Scan"

    if dst_port == 22 and packet_count >= 8 and syn_count >= 5:
        return "SSH Brute Force"

    if dst_port in web_ports and packet_count >= 15 and syn_count >= packet_count * 0.4:
        return "Web Attack"

    return None


class DetectionEngine:
    """Process packets through feature extraction, ML inference, alerting, and blocking."""

    def __init__(
        self,
        predictor: ModelPredictor,
        preprocessor: FeaturePreprocessor,
        blocker: IPBlocker,
        alert_store: AlertStore,
        confidence_threshold: float = 0.7,
        whitelist_ips: Optional[Set[str]] = None,
        live_capture: bool = True,
        alert_cooldown_sec: int = 120,
        allow_ml_alerts: bool = False,
    ) -> None:
        self.predictor = predictor
        self.preprocessor = preprocessor
        self.blocker = blocker
        self.alert_store = alert_store
        self.confidence_threshold = confidence_threshold
        self.whitelist_ips: Set[str] = set(whitelist_ips or set()) | get_local_ips()
        self.live_capture = live_capture
        self.alert_cooldown_sec = alert_cooldown_sec
        self.allow_ml_alerts = allow_ml_alerts
        self._alert_cooldown: Dict[Tuple[str, str], float] = {}

    def _on_cooldown(self, src_ip: str, attack_type: str) -> bool:
        key = (src_ip, attack_type)
        now = time.time()
        last = self._alert_cooldown.get(key, 0)
        if now - last < self.alert_cooldown_sec:
            return True
        self._alert_cooldown[key] = now
        return False

    def process_packets(self, packets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not packets:
            return []

        features_df = extract_features(packets)
        if features_df.empty:
            return []

        use_ml = not (self.live_capture and not self.allow_ml_alerts)
        if use_ml:
            processed = self.preprocessor.transform(features_df, self.predictor.feature_columns)
            predictions, confidences = self.predictor.predict_from_matrix(processed)
        else:
            predictions = [0] * len(features_df)
            confidences = [0.0] * len(features_df)

        alerts: List[Dict[str, Any]] = []
        for idx, (_, row) in enumerate(features_df.iterrows()):
            src_ip = str(row.get("src_ip", "unknown"))
            dst_ip = str(row.get("dst_ip", "unknown"))
            dst_port = int(row.get("dst_port", 0))
            packet_count = int(row.get("packet_count", 0))
            syn_count = int(row.get("SYN_count", 0))
            ack_count = int(row.get("ACK_count", 0))
            confidence = float(confidences[idx]) if len(confidences) > idx else 0.0
            prediction = int(predictions[idx]) if len(predictions) > idx else 0

            if should_ignore_flow(
                src_ip, dst_ip, dst_port, packet_count, self.whitelist_ips, ack_count, syn_count
            ):
                continue

            attack_type = infer_attack_type(row, confidence, src_ip, dst_ip)

            # Live capture: ONLY confirmed heuristic attacks (never ML / Suspicious Traffic)
            if self.live_capture:
                if attack_type is None or attack_type not in CONFIRMED_ATTACK_TYPES:
                    continue
            else:
                # Simulation / lab mode: allow ML + heuristics
                if attack_type is None:
                    if not self.allow_ml_alerts:
                        continue
                    if prediction != 1 and confidence < self.confidence_threshold:
                        continue
                    attack_type = "Suspicious Traffic"
                elif prediction != 1 and confidence < self.confidence_threshold:
                    if attack_type not in CONFIRMED_ATTACK_TYPES:
                        continue

            if self._on_cooldown(src_ip, attack_type):
                continue

            severity = classify_severity(confidence)

            # Never block generic suspicious traffic or during live capture unless explicit
            block_target = None
            blocked = False
            blockable_types = CONFIRMED_ATTACK_TYPES
            if (
                attack_type in blockable_types
                and self.blocker.enabled
                and not self.live_capture
            ):
                block_target = get_block_target(src_ip, dst_ip, self.whitelist_ips)
                if block_target:
                    if self.blocker.should_auto_block(severity):
                        blocked = self.blocker.block_ip(block_target, reason=attack_type)
                    elif severity in {"Critical", "High"}:
                        blocked = self.blocker.block_ip(block_target, reason=attack_type)

            alert = {
                "timestamp": datetime.utcnow().isoformat(),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "attack_type": attack_type,
                "severity": severity,
                "confidence": round(confidence, 4),
                "blocked": blocked,
                "details": {
                    "protocol": row.get("protocol"),
                    "dst_port": dst_port,
                    "packet_count": packet_count,
                    "prediction": prediction,
                    "mode": "live" if self.live_capture else "simulation",
                },
            }
            self.alert_store.add_alert(alert)
            alerts.append(alert)
            logger.warning(
                "ALERT | %s | %s -> %s | %s | %s | confidence=%.2f",
                alert["timestamp"],
                src_ip,
                dst_ip,
                attack_type,
                severity,
                confidence,
            )

        return alerts
