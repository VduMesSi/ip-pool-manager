import os
from pathlib import Path

DATA_DIR = Path(os.getenv("DATA_DIR", "/data"))
BIN_DIR = Path(os.getenv("BIN_DIR", "/opt/ip-pool/bin"))
API_TOKEN = os.getenv("API_TOKEN", "")
SCAN_WORKERS = int(os.getenv("SCAN_WORKERS", "4"))
HTTPS_TEST_HOSTS = {
    "ipv60": tuple(x.strip().lower() for x in os.getenv("HTTPS_TEST_HOSTS_IPV60", os.getenv("HTTPS_TEST_HOSTS", "")).split(",") if x.strip()),
    "ipv6": tuple(x.strip().lower() for x in os.getenv("HTTPS_TEST_HOSTS_IPV6", os.getenv("HTTPS_TEST_HOSTS", "")).split(",") if x.strip()),
}
HTTPS_TEST_PATHS = {
    "ipv60": os.getenv("HTTPS_TEST_PATH_IPV60", "/cdn-cgi/trace"),
    "ipv6": os.getenv("HTTPS_TEST_PATH_IPV6", "/"),
}
HTTPS_TIMEOUT = float(os.getenv("HTTPS_TIMEOUT", "5"))
HTTPS_ATTEMPTS = int(os.getenv("HTTPS_ATTEMPTS", "4"))
HTTPS_CONCURRENCY = int(os.getenv("HTTPS_CONCURRENCY", "20"))

POOL_MAX = int(os.getenv("POOL_MAX", "30"))
POOL_MIN = int(os.getenv("POOL_MIN", "12"))
ADD_PER_REFRESH = int(os.getenv("ADD_PER_REFRESH", "5"))
FRESH_TOP = int(os.getenv("FRESH_TOP", "60"))
SAMPLE_RATIO = float(os.getenv("SAMPLE_RATIO", "0.5"))
IPV6_SCAN_TARGET = int(os.getenv("IPV6_SCAN_TARGET", "1500"))
COOLDOWN_MIN = int(os.getenv("COOLDOWN_MIN", str(6 * 3600)))
COOLDOWN_MAX = int(os.getenv("COOLDOWN_MAX", str(24 * 3600)))
BURN_SECONDS = int(os.getenv("BURN_SECONDS", str(3 * 86400)))

SCHEDULER_ENABLED = os.getenv("SCHEDULER_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")
