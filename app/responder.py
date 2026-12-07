import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from app.config import settings
from app.models import IncidentAction

BLOCKLIST_FILE = Path("blocked_ips.json")
AUDIT_LOG_FILE = Path("incident_audit.jsonl")


class IncidentResponder:
    def __init__(self):
        self.blocked_ips: set[str] = self._load_blocklist()

    def _load_blocklist(self) -> set[str]:
        if BLOCKLIST_FILE.exists():
            return set(json.loads(BLOCKLIST_FILE.read_text()))
        return set()

    def _save_blocklist(self) -> None:
        BLOCKLIST_FILE.write_text(json.dumps(sorted(self.blocked_ips), indent=2))

    def block_ip(self, ip: str) -> str:
        if ip in self.blocked_ips:
            return "ALREADY_BLOCKED"

        self.blocked_ips.add(ip)
        self._save_blocklist()

        if settings.enable_system_firewall:
            # Applies a Linux netfilter DROP rule (requires CAP_NET_ADMIN / sudo)
            subprocess.run(
                ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
                check=False,
            )
            return "BLOCKED_IPTABLES_AND_STATE"

        return "BLOCKED_VIRTUAL_FIREWALL"

    def unblock_ip(self, ip: str) -> bool:
        if ip not in self.blocked_ips:
            return False
        self.blocked_ips.remove(ip)
        self._save_blocklist()

        if settings.enable_system_firewall:
            subprocess.run(
                ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                check=False,
            )
        return True

    def record_incident(self, action: IncidentAction) -> None:
        with AUDIT_LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(action.model_dump_json() + "\n")