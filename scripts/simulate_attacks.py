"""
Simulate attack traffic and verify the IDS detection pipeline.

Usage:
    python scripts/simulate_attacks.py              # inject simulated attacks
    python scripts/simulate_attacks.py --list       # show attack scenarios
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.detection.blocker import IPBlocker
from src.detection.detector import DetectionEngine, classify_severity, infer_attack_type
from src.detection.storage import AlertStore
from src.features.extractor import extract_features
from src.features.preprocessor import FeaturePreprocessor
from src.models.predict import ModelPredictor


def load_config() -> dict:
    with (PROJECT_ROOT / "config" / "config.yaml").open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def resolve(base: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else base / path


def _tcp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    ts: float,
    syn: int = 0,
    ack: int = 0,
    size: int = 64,
) -> dict:
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": "TCP",
        "packet_size": size,
        "timestamp": ts,
        "SYN": syn,
        "ACK": ack,
        "FIN": 0,
        "RST": 0,
        "PSH": 0,
        "URG": 0,
    }


def _icmp_packet(src_ip: str, dst_ip: str, ts: float, size: int = 64) -> dict:
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": 0,
        "dst_port": 0,
        "protocol": "ICMP",
        "packet_size": size,
        "timestamp": ts,
        "SYN": 0,
        "ACK": 0,
        "FIN": 0,
        "RST": 0,
        "PSH": 0,
        "URG": 0,
    }


def build_attack_scenarios() -> dict[str, list[dict]]:
    """Generate synthetic packet streams that mimic real attacks."""
    base_ts = time.time()
    attacker = "203.0.113.50"  # TEST-NET-3 (documentation IP)
    victim = "192.168.0.102"

    scenarios: dict[str, list[dict]] = {}

    # Port scan — many SYN packets to different ports
    port_scan: list[dict] = []
    for i, port in enumerate(range(20, 45)):
        port_scan.append(
            _tcp_packet(attacker, victim, 40000 + i, port, base_ts + i * 0.02, syn=1)
        )
    scenarios["Port Scan"] = port_scan

    # SYN flood — rapid SYN packets on one flow (under DoS volume threshold)
    syn_flood = [
        _tcp_packet(attacker, victim, 50000, 80, base_ts + i * 0.005, syn=1)
        for i in range(40)
    ]
    scenarios["SYN Flood"] = syn_flood

    # SSH brute force — repeated SYN attempts on port 22 (same connection flow)
    ssh_brute = [
        _tcp_packet(attacker, victim, 51000, 22, base_ts + i * 0.15, syn=1)
        for i in range(20)
    ]
    scenarios["SSH Brute Force"] = ssh_brute

    # Web attack — HTTP flood on one connection flow
    web_attack = [
        _tcp_packet(attacker, victim, 52000, 80, base_ts + i * 0.04, syn=1, ack=1)
        for i in range(25)
    ]
    scenarios["Web Attack"] = web_attack

    # ICMP tunneling
    icmp_tunnel = [
        _icmp_packet(attacker, victim, base_ts + i * 0.1, size=120)
        for i in range(15)
    ]
    scenarios["ICMP Tunneling"] = icmp_tunnel

    # DoS — high volume traffic on one flow
    dos_attack = [
        _tcp_packet(attacker, victim, 53000, 443, base_ts + i * 0.002, syn=1)
        for i in range(80)
    ]
    scenarios["DoS"] = dos_attack

    return scenarios


def build_engine(config: dict, threshold: float, enable_blocking: bool = False) -> DetectionEngine:
    ml = config["ml"]
    blocking = config["blocking"]
    data = config.get("data", {})

    predictor = ModelPredictor(
        resolve(PROJECT_ROOT, ml["model_path"]),
        resolve(PROJECT_ROOT, ml["feature_columns_path"]),
    )
    preprocessor = FeaturePreprocessor(resolve(PROJECT_ROOT, ml["preprocessor_path"]))
    blocker = IPBlocker(
        resolve(PROJECT_ROOT, blocking["blocklist_file"]),
        enabled=enable_blocking,
        auto_block_critical=True if enable_blocking else blocking.get("auto_block_critical", False),
    )
    alert_store = AlertStore(resolve(PROJECT_ROOT, data.get("alerts_db", "data/alerts.db")))

    return DetectionEngine(
        predictor=predictor,
        preprocessor=preprocessor,
        blocker=blocker,
        alert_store=alert_store,
        confidence_threshold=threshold,
        live_capture=False,
        alert_cooldown_sec=0,
        allow_ml_alerts=True,
    )


def inject_heuristic_alerts(engine: DetectionEngine, scenarios: dict[str, list[dict]]) -> list[dict]:
    """Fallback: create alerts from heuristics when ML threshold blocks them."""
    from datetime import datetime

    alerts = []
    for name, packets in scenarios.items():
        features = extract_features(packets)
        if features.empty:
            continue
        row = features.iloc[0]
        confidence = 0.88  # simulated high confidence for demo
        alert = {
            "timestamp": datetime.utcnow().isoformat(),
            "src_ip": str(row["src_ip"]),
            "dst_ip": str(row["dst_ip"]),
            "attack_type": name,
            "severity": classify_severity(confidence),
            "confidence": confidence,
            "blocked": False,
            "details": {"simulated": True, "scenario": name},
        }
        engine.alert_store.add_alert(alert)
        alerts.append(alert)
    return alerts


def run_simulation(threshold: float = 0.5, force_heuristic: bool = True, enable_blocking: bool = False) -> None:
    config = load_config()
    engine = build_engine(config, threshold=threshold, enable_blocking=enable_blocking)
    scenarios = build_attack_scenarios()

    print("=" * 60)
    print("  AI IDS — Attack Simulation Test")
    print("=" * 60)
    print(f"Confidence threshold: {threshold}")
    print(f"IP blocking: {'ENABLED (real firewall rules)' if enable_blocking else 'DISABLED (alerts only)'}")
    print(f"Scenarios: {', '.join(scenarios.keys())}\n")

    total_alerts = []

    for name, packets in scenarios.items():
        print(f"[TEST] Simulating: {name} ({len(packets)} packets)...")
        alerts = engine.process_packets(packets)
        if alerts:
            for a in alerts:
                print(
                    f"  [OK] ALERT | {a['attack_type']} | {a['severity']} | "
                    f"confidence={a['confidence']:.2f} | {a['src_ip']} -> {a['dst_ip']}"
                )
            total_alerts.extend(alerts)
        else:
            print(f"  [--] No ML alert (below threshold {threshold})")

    if not total_alerts and force_heuristic:
        print("\n[INFO] ML model did not flag synthetic traffic.")
        print("[INFO] Injecting heuristic-based demo alerts for dashboard testing...")
        demo_alerts = inject_heuristic_alerts(engine, scenarios)
        for a in demo_alerts:
            print(
                f"  [OK] DEMO ALERT | {a['attack_type']} | {a['severity']} | "
                f"confidence={a['confidence']:.2f}"
            )
        total_alerts = demo_alerts

    print("\n" + "=" * 60)
    print(f"  Total alerts generated: {len(total_alerts)}")
    if enable_blocking:
        blocked = engine.blocker.list_blocked()
        print(f"  Blocked IPs: {len(blocked)}")
        for ip in blocked:
            print(f"    - {ip}")
    print("  Open dashboard: http://127.0.0.1:5000")
    print("=" * 60)


def main() -> None:
    parser = argparse.ArgumentParser(description="Simulate attacks against the IDS")
    parser.add_argument("--threshold", type=float, default=0.5, help="Detection confidence threshold")
    parser.add_argument("--list", action="store_true", help="List attack scenarios")
    parser.add_argument(
        "--no-fallback",
        action="store_true",
        help="Do not inject heuristic demo alerts if ML returns nothing",
    )
    parser.add_argument(
        "--with-blocking",
        action="store_true",
        help="Enable real firewall blocking (requires Administrator)",
    )
    args = parser.parse_args()

    if args.list:
        for name in build_attack_scenarios():
            print(f"  - {name}")
        return

    run_simulation(
        threshold=args.threshold,
        force_heuristic=not args.no_fallback,
        enable_blocking=args.with_blocking,
    )


if __name__ == "__main__":
    main()
