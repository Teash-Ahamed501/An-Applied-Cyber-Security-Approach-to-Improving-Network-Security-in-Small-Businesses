"""SQLite-backed alert storage shared by engine and dashboard."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


class AlertStore:
    """Persist and query intrusion alerts."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    blocked INTEGER DEFAULT 0,
                    details TEXT
                )
                """
            )
            conn.commit()

    def add_alert(self, alert: Dict[str, Any]) -> int:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO alerts (timestamp, src_ip, dst_ip, attack_type, severity, confidence, blocked, details)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.get("timestamp", datetime.utcnow().isoformat()),
                    alert["src_ip"],
                    alert["dst_ip"],
                    alert["attack_type"],
                    alert["severity"],
                    float(alert["confidence"]),
                    int(bool(alert.get("blocked", False))),
                    json.dumps(alert.get("details", {})),
                ),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def get_alerts(self, limit: int = 500) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_stats(self) -> Dict[str, int]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            critical = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE severity = 'Critical'"
            ).fetchone()[0]
            high = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE severity = 'High'"
            ).fetchone()[0]
        return {"total": total, "critical": critical, "high": high}

    def clear_all(self) -> int:
        """Delete all alerts and return count removed."""
        with self._connect() as conn:
            count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            conn.execute("DELETE FROM alerts")
            conn.commit()
        return int(count)


class ControlStore:
    """Simple JSON-based control channel for dashboard <-> engine."""

    def __init__(self, control_file: str | Path, engine_state_file: str | Path) -> None:
        self.control_file = Path(control_file)
        self.engine_state_file = Path(engine_state_file)
        self.control_file.parent.mkdir(parents=True, exist_ok=True)
        if not self.control_file.exists():
            self.control_file.write_text("{}", encoding="utf-8")
        if not self.engine_state_file.exists():
            self.write_engine_state({"running": False, "interface": None, "packets": 0})

    def read_control(self) -> Dict[str, Any]:
        try:
            return json.loads(self.control_file.read_text(encoding="utf-8") or "{}")
        except json.JSONDecodeError:
            return {}

    def write_control(self, payload: Dict[str, Any]) -> None:
        self.control_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def clear_control(self) -> None:
        self.write_control({})

    def write_engine_state(self, state: Dict[str, Any]) -> None:
        self.engine_state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")

    def read_engine_state(self) -> Dict[str, Any]:
        try:
            return json.loads(self.engine_state_file.read_text(encoding="utf-8") or "{}")
        except json.JSONDecodeError:
            return {"running": False}
