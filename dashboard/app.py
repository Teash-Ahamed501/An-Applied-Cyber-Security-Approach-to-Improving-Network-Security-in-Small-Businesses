"""Flask dashboard for real-time IDS monitoring."""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import yaml
from flask import Flask, jsonify, render_template, request
from flask_cors import CORS

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.detection.blocker import IPBlocker
from src.detection.storage import AlertStore, ControlStore
from src.utils.packet_capture import list_interface_choices, resolve_interface

BASE = PROJECT_ROOT
CONFIG: dict = {}


def resolve_path(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else BASE / path


def load_config() -> dict:
    config_path = BASE / "config" / "config.yaml"
    with config_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def get_services():
    data_cfg = CONFIG.get("data", {})
    blocking_cfg = CONFIG.get("blocking", {})
    return {
        "alerts": AlertStore(resolve_path(data_cfg.get("alerts_db", "data/alerts.db"))),
        "control": ControlStore(
            resolve_path(data_cfg.get("control_file", "data/control.json")),
            resolve_path(data_cfg.get("engine_state_file", "data/engine_state.json")),
        ),
        "blocker": IPBlocker(
            resolve_path(blocking_cfg["blocklist_file"]),
            enabled=blocking_cfg.get("enabled", True),
        ),
    }


def _parse_timestamp(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def _build_chart_data(alerts: list[dict]) -> dict:
    attack_counts = Counter(a.get("attack_type", "Unknown") for a in alerts)
    severity_counts = Counter(a.get("severity", "Info") for a in alerts)
    source_counts = Counter(a.get("src_ip", "unknown") for a in alerts)

    confidence_bins = [0] * 10
    timeline: dict[str, int] = defaultdict(int)

    for alert in alerts:
        confidence = float(alert.get("confidence", 0))
        bin_idx = min(int(confidence * 10), 9)
        confidence_bins[bin_idx] += 1

        ts = _parse_timestamp(alert.get("timestamp", ""))
        if ts:
            key = ts.strftime("%H:%M")
            timeline[key] += 1

    timeline_sorted = sorted(timeline.items())[-20:]

    return {
        "attacks": {
            "labels": list(attack_counts.keys()),
            "values": list(attack_counts.values()),
        },
        "severity": {
            "labels": list(severity_counts.keys()),
            "values": list(severity_counts.values()),
        },
        "sources": {
            "labels": [k for k, _ in source_counts.most_common(10)],
            "values": [v for _, v in source_counts.most_common(10)],
        },
        "confidence": {
            "labels": [f"{i*10}-{(i+1)*10}%" for i in range(10)],
            "values": confidence_bins,
        },
        "timeline": {
            "labels": [k for k, _ in timeline_sorted],
            "values": [v for _, v in timeline_sorted],
        },
    }


def create_app() -> Flask:
    global CONFIG
    CONFIG = load_config()

    app = Flask(
        __name__,
        template_folder=str(Path(__file__).parent / "templates"),
        static_folder=str(Path(__file__).parent / "static"),
    )
    CORS(app)
    app.config["SECRET_KEY"] = "ids-dashboard-secret"

    @app.route("/")
    def index():
        refresh = CONFIG.get("dashboard", {}).get("refresh_interval", 5)
        return render_template("index.html", refresh_interval=refresh)

    @app.route("/api/stats")
    def api_stats():
        services = get_services()
        stats = services["alerts"].get_stats()
        blocked = services["blocker"].list_blocked()
        engine = services["control"].read_engine_state()
        return jsonify(
            {
                "total_alerts": stats["total"],
                "critical": stats["critical"],
                "high": stats["high"],
                "blocked_ips": len(blocked),
                "engine_running": bool(engine.get("running", False)),
                "packets_captured": engine.get("packets", 0),
                "interface": engine.get("interface"),
            }
        )

    @app.route("/api/alerts")
    def api_alerts():
        limit = request.args.get("limit", 100, type=int)
        services = get_services()
        alerts = services["alerts"].get_alerts(limit=limit)
        return jsonify({"alerts": alerts})

    @app.route("/api/charts")
    def api_charts():
        services = get_services()
        alerts = services["alerts"].get_alerts(limit=1000)
        return jsonify(_build_chart_data(alerts))

    @app.route("/api/engine")
    def api_engine():
        services = get_services()
        return jsonify(services["control"].read_engine_state())

    @app.route("/api/interfaces")
    def api_interfaces():
        choices = list_interface_choices()
        default = resolve_interface(CONFIG.get("network", {}).get("interface", "auto"))
        return jsonify({"interfaces": choices, "default": default})

    @app.route("/api/blocked")
    def api_blocked():
        services = get_services()
        return jsonify({"blocked_ips": services["blocker"].list_blocked()})

    @app.route("/api/control/start", methods=["POST"])
    def api_start():
        services = get_services()
        payload = request.get_json(silent=True) or {}
        interface = payload.get("interface") or CONFIG.get("network", {}).get("interface")
        services["control"].write_control({"command": "start", "interface": interface})
        return jsonify({"status": "ok", "message": "Start command sent", "interface": interface})

    @app.route("/api/control/stop", methods=["POST"])
    def api_stop():
        services = get_services()
        services["control"].write_control({"command": "stop"})
        return jsonify({"status": "ok", "message": "Stop command sent"})

    @app.route("/api/blocked/unblock", methods=["POST"])
    def api_unblock():
        services = get_services()
        payload = request.get_json(silent=True) or {}
        ip_address = payload.get("ip")
        if not ip_address:
            return jsonify({"status": "error", "message": "IP address required"}), 400
        success = services["blocker"].unblock_ip(ip_address)
        return jsonify({"status": "ok" if success else "error", "ip": ip_address})

    @app.route("/api/clear", methods=["POST"])
    def api_clear():
        """Clear dashboard data: alerts, blocked IPs, or everything."""
        services = get_services()
        payload = request.get_json(silent=True) or {}
        clear_alerts = payload.get("alerts", True)
        clear_blocked = payload.get("blocked", True)

        removed_alerts = 0
        removed_blocked: list[str] = []

        if clear_alerts:
            removed_alerts = services["alerts"].clear_all()
        if clear_blocked:
            removed_blocked = services["blocker"].clear_all()

        return jsonify(
            {
                "status": "ok",
                "message": "Dashboard cleared successfully",
                "alerts_removed": removed_alerts,
                "blocked_removed": len(removed_blocked),
            }
        )

    return app


def run_dashboard():
    config = load_config()
    dashboard_cfg = config.get("dashboard", {})
    host = dashboard_cfg.get("host", "0.0.0.0")
    port = int(dashboard_cfg.get("port", 5000))
    app = create_app()
    app.run(host=host, port=port, debug=False, use_reloader=False)


if __name__ == "__main__":
    run_dashboard()
