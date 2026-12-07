from datetime import datetime, timezone
from typing import Optional
from pydantic import BaseModel, Field, IPvAnyAddress


class LogEvent(BaseModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_ip: IPvAnyAddress
    event_type: str  # e.g., "AUTH_FAILED", "PORT_SCAN", "WEB_401", "AUTH_SUCCESS"
    endpoint: Optional[str] = None
    user_agent: Optional[str] = None
    payload_size: int = 0


class ThreatIntelReport(BaseModel):
    ip: str
    vt_malicious_votes: int = 0
    vt_suspicious_votes: int = 0
    abuse_confidence_score: int = 0
    abuse_total_reports: int = 0
    isp: Optional[str] = None
    country_code: Optional[str] = None


class IncidentAction(BaseModel):
    incident_id: str
    timestamp: datetime
    source_ip: str
    anomaly_reason: str
    threat_intel: ThreatIntelReport
    action_taken: str  # "BLOCKED", "MONITORED", "IGNORED_PRIVATE_IP"