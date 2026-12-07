import httpx

API_URL = "http://127.0.0.1:8000/api/v1/logs/ingest"


def run_simulation():
    with httpx.Client() as client:
        # 1. Normal login event
        r = client.post(API_URL, json={"source_ip": "8.8.8.8", "event_type": "AUTH_SUCCESS"})
        print("Normal Traffic:", r.json())

        # 2. Simulate brute-force attack from a known test/malicious IP
        attacker_ip = "118.25.6.39"
        for attempt in range(1, 6):
            r = client.post(
                API_URL,
                json={
                    "source_ip": attacker_ip,
                    "event_type": "AUTH_FAILED",
                    "endpoint": "/api/login",
                },
            )
            print(f"Brute Force Attempt {attempt}:", r.json())


if __name__ == "__main__":
    run_simulation()