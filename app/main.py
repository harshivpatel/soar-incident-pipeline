import ipaddress
import uuid
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException
from app.config import settings
from app.detector import AnomalyDetector
from app.enrichment import enrich_ip
from app.models import IncidentAction, LogEvent
from app.responder import IncidentResponder

app = FastAPI(
    title="Automated SOAR Log Analysis & Incident Response Pipeline",
    version="1.0.0",
)

detector = AnomalyDetector()
responder = IncidentResponder()


@app.get("/health")
async def health_check():
    return {"status": "operational", "blocked_ip_count": len(responder.blocked_ips)}


@app.post("/api/v1/logs/ingest")
async def ingest_log(event: LogEvent):
    ip_obj = ipaddress.ip_address(str(event.source_ip))
    ip_str = str(ip_obj)

    if ip_str in responder.blocked_ips:
        return {"status": "dropped", "reason": "IP already quarantined", "ip": ip_str}

    is_anomalous, reason = detector.evaluate(event)
    if not is_anomalous:
        return {"status": "processed", "anomaly": False, "ip": ip_str}

    # Prevent external OSINT lookups on RFC1918 / loopback addresses
    if ip_obj.is_private or ip_obj.is_loopback:
        return {
            "status": "alert",
            "anomaly": True,
            "reason": reason,
            "action": "SKIPPED_PRIVATE_IP",
        }

    # Enrich IP asynchronously via VirusTotal & AbuseIPDB
    intel = await enrich_ip(ip_str)

    # Decision matrix: block if confirmed malicious by OSINT OR high behavioral severity
    is_malicious_intel = (
        intel.abuse_confidence_score >= settings.abuse_confidence_threshold
        or intel.vt_malicious_votes >= settings.vt_malicious_threshold
    )

    if is_malicious_intel or "High-severity" in reason:
        action_status = responder.block_ip(ip_str)
    else:
        action_status = "FLAGGED_FOR_SOC_REVIEW"

    incident = IncidentAction(
        incident_id=f"INC-{uuid.uuid4().hex[:8].upper()}",
        timestamp=datetime.now(timezone.utc),
        source_ip=ip_str,
        anomaly_reason=reason,
        threat_intel=intel,
        action_taken=action_status,
    )
    responder.record_incident(incident)

    return {"status": "incident_triggered", "incident": incident}


@app.get("/api/v1/firewall/blocked")
async def list_blocked_ips():
    return {"blocked_ips": sorted(responder.blocked_ips)}


@app.delete("/api/v1/firewall/blocked/{ip}")
async def revoke_block(ip: str):
    if not responder.unblock_ip(ip):
        raise HTTPException(status_code=404, detail="IP not found in blocklist")
    return {"status": "unblocked", "ip": ip}