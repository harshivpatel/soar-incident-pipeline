import asyncio
import httpx
from app.config import settings
from app.models import ThreatIntelReport


async def query_virustotal(client: httpx.AsyncClient, ip: str) -> dict:
    if not settings.virustotal_api_key:
        return {}
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": settings.virustotal_api_key}
    try:
        resp = await client.get(url, headers=headers, timeout=8.0)
        if resp.status_code == 200:
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "vt_malicious_votes": stats.get("malicious", 0),
                "vt_suspicious_votes": stats.get("suspicious", 0),
            }
    except httpx.HTTPError:
        pass
    return {}


async def query_abuseipdb(client: httpx.AsyncClient, ip: str) -> dict:
    if not settings.abuseipdb_api_key:
        return {}
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": settings.abuseipdb_api_key, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": "90"}
    try:
        resp = await client.get(url, headers=headers, params=params, timeout=8.0)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "abuse_total_reports": data.get("totalReports", 0),
                "isp": data.get("isp"),
                "country_code": data.get("countryCode"),
            }
    except httpx.HTTPError:
        pass
    return {}


async def enrich_ip(ip: str) -> ThreatIntelReport:
    """Concurrently enriches an IP against VirusTotal v3 and AbuseIPDB v2."""
    async with httpx.AsyncClient() as client:
        vt_data, abuse_data = await asyncio.gather(
            query_virustotal(client, ip),
            query_abuseipdb(client, ip),
        )
    merged = {"ip": ip, **vt_data, **abuse_data}
    return ThreatIntelReport(**merged)