from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    failed_login_threshold: int = 5
    time_window_seconds: int = 60
    abuse_confidence_threshold: int = 75
    vt_malicious_threshold: int = 3
    enable_system_firewall: bool = False

    class Config:
        env_file = ".env"


settings = Settings()