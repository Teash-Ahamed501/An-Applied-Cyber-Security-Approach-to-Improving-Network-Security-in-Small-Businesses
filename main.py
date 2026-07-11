"""AI-Powered Intrusion Detection System - main entry point."""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.detection.blocker import IPBlocker
from src.detection.detector import DetectionEngine
from src.detection.storage import AlertStore, ControlStore
from src.features.preprocessor import FeaturePreprocessor
from src.models.predict import ModelPredictor
from src.utils.bootstrap import bootstrap_artifacts
from src.utils.logger import setup_logger
from src.utils.packet_capture import PacketCapture, list_interface_choices, resolve_interface


def load_config(config_path: Path) -> dict:
    with config_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def resolve_path(base: Path, value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else base / path


def check_model_files(config: dict, base: Path) -> None:
    ml = config["ml"]
    paths = [
        resolve_path(base, ml["model_path"]),
        resolve_path(base, ml["preprocessor_path"]),
        resolve_path(base, ml["feature_columns_path"]),
    ]
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        bootstrap_artifacts(base / "models")
        missing = [str(p) for p in paths if not p.exists()]
    if missing:
        raise FileNotFoundError(f"Missing required model files: {', '.join(missing)}")


def launch_dashboard(config: dict, base: Path) -> None:
    dashboard_cfg = config["dashboard"]
    app_path = base / "dashboard" / "app.py"
    env = {**dict(os.environ), "FLASK_RUN_HOST": str(dashboard_cfg.get("host", "0.0.0.0"))}
    command = [sys.executable, str(app_path)]
    subprocess.Popen(command, cwd=str(base), env=env)


def run_detection_loop(
    config: dict,
    base: Path,
    interface: str | None,
    duration: int | None,
    continuous: bool,
) -> None:
    logger = setup_logger(
        "ids.main",
        level=config.get("logging", {}).get("level", "INFO"),
        log_file=str(resolve_path(base, config["logging"]["file"])),
    )

    ml_cfg = config["ml"]
    blocking_cfg = config["blocking"]
    data_cfg = config.get("data", {})

    predictor = ModelPredictor(
        resolve_path(base, ml_cfg["model_path"]),
        resolve_path(base, ml_cfg["feature_columns_path"]),
    )
    preprocessor = FeaturePreprocessor(resolve_path(base, ml_cfg["preprocessor_path"]))
    blocker = IPBlocker(
        resolve_path(base, blocking_cfg["blocklist_file"]),
        enabled=blocking_cfg.get("enabled", True),
        auto_block_critical=blocking_cfg.get("auto_block_critical", True),
    )
    alert_store = AlertStore(resolve_path(base, data_cfg.get("alerts_db", "data/alerts.db")))
    control_store = ControlStore(
        resolve_path(base, data_cfg.get("control_file", "data/control.json")),
        resolve_path(base, data_cfg.get("engine_state_file", "data/engine_state.json")),
    )

    detection_cfg = config.get("detection", {})
    live_heuristic_only = bool(detection_cfg.get("live_heuristic_only", True))
    blocking_enabled = bool(blocking_cfg.get("enabled", False))
    engine = DetectionEngine(
        predictor=predictor,
        preprocessor=preprocessor,
        blocker=blocker,
        alert_store=alert_store,
        confidence_threshold=float(ml_cfg.get("confidence_threshold", 0.7)),
        whitelist_ips=set(blocking_cfg.get("whitelist_ips", [])),
        live_capture=True,
        alert_cooldown_sec=int(detection_cfg.get("alert_cooldown_sec", 120)),
        allow_ml_alerts=not live_heuristic_only,
    )
    logger.info(
        "Live IDS mode: heuristic-only=%s | ML alerts=%s | blocking=%s | "
        "Use scripts/simulate_attacks.py --with-blocking to test attacks.",
        live_heuristic_only,
        not live_heuristic_only,
        blocking_enabled,
    )

    stop_requested = False

    def _handle_signal(signum, frame):  # noqa: ARG001
        nonlocal stop_requested
        stop_requested = True
        logger.info("Shutdown signal received (%s).", signum)

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    capture = PacketCapture(interface=interface)
    capture.start(duration=None if continuous else duration)

    control_store.write_engine_state(
        {
            "running": True,
            "interface": interface,
            "packets": 0,
            "mode": "continuous" if continuous else "timed",
        }
    )
    logger.info("Detection engine started.")

    try:
        while not stop_requested:
            control = control_store.read_control()
            command = control.get("command")
            if command == "stop":
                logger.info("Stop command received from dashboard.")
                stop_requested = True
                control_store.clear_control()
                break
            if command == "start":
                new_iface = control.get("interface", interface)
                if new_iface != interface:
                    interface = new_iface
                    capture.stop()
                    capture = PacketCapture(interface=interface)
                    capture.start(duration=None if continuous else duration)
                control_store.clear_control()

            packets = capture.get_batch(timeout=2.0)
            if packets:
                engine.process_packets(packets)

            control_store.write_engine_state(
                {
                    "running": True,
                    "interface": interface,
                    "packets": capture.packet_count,
                    "last_batch": len(packets),
                }
            )

            if not continuous and duration:
                if capture.packet_count > 0 and not capture.is_running:
                    break
                if not capture.is_running:
                    time.sleep(0.5)
                    if capture.queue.empty():
                        break

            time.sleep(0.1)
    except Exception as exc:
        logger.exception("Detection loop error: %s", exc)
        raise
    finally:
        capture.stop()
        control_store.write_engine_state(
            {
                "running": False,
                "interface": interface,
                "packets": capture.packet_count,
            }
        )
        logger.info("Detection engine stopped gracefully.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AI-Powered Intrusion Detection System")
    parser.add_argument("--interface", "-i", help="Network interface for capture")
    parser.add_argument("--duration", "-d", type=int, help="Capture duration in seconds")
    parser.add_argument("--continuous", "-c", action="store_true", help="Run continuously")
    parser.add_argument(
        "--config",
        default="config/config.yaml",
        help="Path to configuration YAML file",
    )
    parser.add_argument(
        "--dashboard",
        action="store_true",
        help="Launch Flask dashboard alongside detection",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    base = PROJECT_ROOT
    config_path = resolve_path(base, args.config)
    config = load_config(config_path)
    check_model_files(config, base)

    interface = resolve_interface(args.interface or config.get("network", {}).get("interface"))
    duration = args.duration or config.get("network", {}).get("capture_duration", 30)
    continuous = args.continuous

    if args.dashboard:
        launch_dashboard(config, base)

    run_detection_loop(
        config=config,
        base=base,
        interface=interface,
        duration=duration,
        continuous=continuous,
    )


if __name__ == "__main__":
    main()
