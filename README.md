# Automated Incident Response & Log Analysis Pipeline (SOAR)

An asynchronous Python Security Orchestration, Automation, and Response (SOAR) microservice built with **FastAPI**. It ingests real-time security logs, detects behavioral anomalies via sliding-window analysis, enriches suspicious indicators using **VirusTotal** and **AbuseIPDB** REST APIs, and executes automated IP containment.

## Architecture

```text
[ Log Sources ] ──POST /logs/ingest──▶ [ FastAPI Ingestion ]
                                                │
                                                ▼
                                    [ Sliding-Window Detector ]
                                       (Brute-Force / Signatures)
                                                │ (Anomaly Detected)
                                                ▼
                                  [ Async Threat Intel Enrichment ]
                                    ├── VirusTotal API v3
                                    └── AbuseIPDB API v2
                                                │
                                                ▼
                                  [ Automated Containment Engine ]
                                    ├── Virtual Blocklist / iptables DROP
                                    └── JSONL Incident Audit Trail