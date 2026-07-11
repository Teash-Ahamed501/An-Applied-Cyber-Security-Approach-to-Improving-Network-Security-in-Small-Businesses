"""IP blocking via OS firewall rules and blocklist management."""

from __future__ import annotations

import platform
import subprocess
from pathlib import Path
from typing import Set

from src.utils.logger import setup_logger

logger = setup_logger(__name__)


class IPBlocker:
    """Manage blocked IPs using platform-specific firewall commands."""

    RULE_PREFIX = "AI_IDS_BLOCK"

    def __init__(
        self,
        blocklist_file: str | Path,
        enabled: bool = True,
        auto_block_critical: bool = True,
    ) -> None:
        self.blocklist_file = Path(blocklist_file)
        self.enabled = enabled
        self.auto_block_critical = auto_block_critical
        self.system = platform.system().lower()
        self.blocklist_file.parent.mkdir(parents=True, exist_ok=True)
        if not self.blocklist_file.exists():
            self.blocklist_file.write_text("", encoding="utf-8")

    def _read_blocklist(self) -> Set[str]:
        lines = self.blocklist_file.read_text(encoding="utf-8").splitlines()
        return {line.strip() for line in lines if line.strip() and not line.startswith("#")}

    def _write_blocklist(self, blocked_ips: Set[str]) -> None:
        content = "\n".join(sorted(blocked_ips))
        self.blocklist_file.write_text(content + ("\n" if content else ""), encoding="utf-8")

    def is_blocked(self, ip_address: str) -> bool:
        return ip_address in self._read_blocklist()

    def list_blocked(self) -> list[str]:
        return sorted(self._read_blocklist())

    def _windows_block(self, ip_address: str) -> bool:
        rule_name = f"{self.RULE_PREFIX}_{ip_address.replace('.', '_')}"
        command = [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={rule_name}",
            "dir=in",
            "action=block",
            f"remoteip={ip_address}",
            "enable=yes",
        ]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            logger.warning("Failed to block %s on Windows: %s", ip_address, result.stderr.strip())
            return False
        return True

    def _windows_unblock(self, ip_address: str) -> bool:
        rule_name = f"{self.RULE_PREFIX}_{ip_address.replace('.', '_')}"
        command = [
            "netsh",
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            f"name={rule_name}",
        ]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        return result.returncode == 0

    def _linux_block(self, ip_address: str) -> bool:
        command = ["iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP"]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            logger.warning("Failed to block %s on Linux: %s", ip_address, result.stderr.strip())
            return False
        return True

    def _linux_unblock(self, ip_address: str) -> bool:
        command = ["iptables", "-D", "INPUT", "-s", ip_address, "-j", "DROP"]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        return result.returncode == 0

    def block_ip(self, ip_address: str, reason: str = "") -> bool:
        """Block an IP and persist it to the blocklist file."""
        if not self.enabled:
            logger.info("Blocking disabled. Skipping %s", ip_address)
            return False

        from src.utils.network_utils import is_private_ip

        if is_private_ip(ip_address):
            logger.info("Skipping block for private/local IP %s (would break your network)", ip_address)
            return False

        if self.is_blocked(ip_address):
            return True

        success = False
        if self.system == "windows":
            success = self._windows_block(ip_address)
        elif self.system == "linux":
            success = self._linux_block(ip_address)
        else:
            logger.warning("Blocking not supported on %s; recording in blocklist only.", self.system)
            success = True

        if success:
            blocked = self._read_blocklist()
            blocked.add(ip_address)
            self._write_blocklist(blocked)
            logger.warning("Blocked IP %s (%s)", ip_address, reason or "manual")
        return success

    def unblock_ip(self, ip_address: str) -> bool:
        """Remove IP from firewall and blocklist."""
        if self.system == "windows":
            self._windows_unblock(ip_address)
        elif self.system == "linux":
            self._linux_unblock(ip_address)

        blocked = self._read_blocklist()
        if ip_address in blocked:
            blocked.remove(ip_address)
            self._write_blocklist(blocked)
            logger.info("Unblocked IP %s", ip_address)
            return True
        return False

    def clear_all(self) -> list[str]:
        """Unblock all IPs and clear the blocklist file."""
        blocked = self.list_blocked()
        for ip_address in blocked:
            if self.system == "windows":
                self._windows_unblock(ip_address)
            elif self.system == "linux":
                self._linux_unblock(ip_address)
        self._write_blocklist(set())
        if blocked:
            logger.info("Cleared %d blocked IP(s).", len(blocked))
        return blocked

    def should_auto_block(self, severity: str) -> bool:
        return self.enabled and self.auto_block_critical and severity.lower() == "critical"
