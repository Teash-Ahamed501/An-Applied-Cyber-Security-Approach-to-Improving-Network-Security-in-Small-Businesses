"""Clear all dashboard data (alerts and blocked IPs)."""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from src.detection.blocker import IPBlocker
from src.detection.storage import AlertStore


def main() -> None:
    config_path = PROJECT_ROOT / "config" / "config.yaml"
    with config_path.open("r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    data_cfg = config.get("data", {})
    blocking_cfg = config["blocking"]

    db_path = PROJECT_ROOT / data_cfg.get("alerts_db", "data/alerts.db")
    blocklist = PROJECT_ROOT / blocking_cfg["blocklist_file"]

    alerts = AlertStore(db_path)
    blocker = IPBlocker(blocklist, enabled=blocking_cfg.get("enabled", True))

    removed_alerts = alerts.clear_all()
    removed_blocked = blocker.clear_all()

    print(f"Cleared {removed_alerts} alert(s) and {len(removed_blocked)} blocked IP(s).")
    print("Dashboard is now empty. Refresh http://127.0.0.1:5000")


if __name__ == "__main__":
    main()
