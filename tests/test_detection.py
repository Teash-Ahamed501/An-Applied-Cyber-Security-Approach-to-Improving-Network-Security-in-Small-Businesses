"""Unit tests for AI IDS detection pipeline."""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.detection.detector import DetectionEngine, classify_severity, infer_attack_type
from src.features.extractor import FEATURE_COLUMNS, extract_features
from src.features.preprocessor import FeaturePreprocessor
from src.models.predict import ModelPredictor
from src.utils.bootstrap import bootstrap_artifacts
from src.utils.packet_capture import PacketCapture, _extract_packet_record


@pytest.fixture(scope="module")
def artifacts():
    models_dir = PROJECT_ROOT / "models"
    bootstrap_artifacts(models_dir)
    return {
        "model": models_dir / "model.pkl",
        "preprocessor": models_dir / "preprocessor.pkl",
        "feature_columns": models_dir / "feature_columns.pkl",
    }


def test_model_loading(artifacts):
    predictor = ModelPredictor(artifacts["model"], artifacts["feature_columns"])
    assert predictor.model is not None
    assert len(predictor.feature_columns) == 41


def test_prediction_on_sample_data(artifacts):
    predictor = ModelPredictor(artifacts["model"], artifacts["feature_columns"])
    preprocessor = FeaturePreprocessor(artifacts["preprocessor"])

    sample = pd.DataFrame(
        np.random.RandomState(0).rand(5, len(FEATURE_COLUMNS)),
        columns=FEATURE_COLUMNS,
    )
    processed = preprocessor.transform(sample, predictor.feature_columns)
    predictions, confidences = predictor.predict_from_matrix(processed)

    assert len(predictions) == 5
    assert len(confidences) == 5
    assert all(0.0 <= c <= 1.0 for c in confidences)


def test_packet_capture_initialization():
    capture = PacketCapture(interface=None)
    assert capture.is_running is False
    capture.stop()


def test_feature_extraction():
    packets = [
        {
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 12345,
            "dst_port": 80,
            "protocol": "TCP",
            "packet_size": 100,
            "timestamp": 1.0,
            "SYN": 1,
            "ACK": 0,
            "FIN": 0,
            "RST": 0,
            "PSH": 0,
            "URG": 0,
        },
        {
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 12345,
            "dst_port": 80,
            "protocol": "TCP",
            "packet_size": 120,
            "timestamp": 1.5,
            "SYN": 0,
            "ACK": 1,
            "FIN": 0,
            "RST": 0,
            "PSH": 0,
            "URG": 0,
        },
    ]
    features = extract_features(packets)
    assert not features.empty
    assert features.iloc[0]["packet_count"] == 2
    assert features.iloc[0]["byte_count"] == 220
    assert "SYN_count" in features.columns


def test_alert_generation_logic():
    row = pd.Series(
        {
            "protocol": "TCP",
            "dst_port": 22,
            "SYN_count": 12,
            "ACK_count": 0,
            "packet_count": 15,
            "icmp_count": 0,
            "packet_rate": 20,
        }
    )
    attack_type = infer_attack_type(row, confidence=0.85, src_ip="203.0.113.50", dst_ip="192.168.0.102")
    severity = classify_severity(0.85)
    assert attack_type == "SSH Brute Force"
    assert severity == "High"


def test_live_mode_ignores_normal_browsing(artifacts):
    from src.detection.blocker import IPBlocker
    from src.detection.storage import AlertStore
    import time

    predictor = ModelPredictor(artifacts["model"], artifacts["feature_columns"])
    preprocessor = FeaturePreprocessor(artifacts["preprocessor"])
    blocker = IPBlocker(PROJECT_ROOT / "blocklist" / "blocked_ips.txt", enabled=False)
    store = AlertStore(PROJECT_ROOT / "data" / "alerts.db")
    engine = DetectionEngine(
        predictor,
        preprocessor,
        blocker,
        store,
        live_capture=True,
        allow_ml_alerts=False,
        alert_cooldown_sec=0,
    )

    ts = time.time()
    packets = []
    for src, dst_port in [
        ("3.89.171.123", 52341),
        ("104.18.19.125", 52342),
        ("98.87.72.239", 52343),
    ]:
        for i in range(8):
            packets.append(
                {
                    "src_ip": src,
                    "dst_ip": "192.168.0.102",
                    "src_port": 443,
                    "dst_port": dst_port,
                    "protocol": "TCP",
                    "packet_size": 1200,
                    "timestamp": ts + i * 0.01,
                    "SYN": 0,
                    "ACK": 1,
                    "FIN": 0,
                    "RST": 0,
                    "PSH": 1,
                    "URG": 0,
                }
            )

    alerts = engine.process_packets(packets)
    assert alerts == []


def test_packet_record_extraction_without_scapy_packet():
    # Validate helper handles missing IP layer gracefully via None return path
    class Dummy:
        def haslayer(self, _):
            return False

    assert _extract_packet_record(Dummy()) is None
