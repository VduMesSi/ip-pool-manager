import os
from pathlib import Path

DATA_DIR = Path(os.getenv("DATA_DIR", "/data"))
API_TOKEN = os.getenv("API_TOKEN", "")

TCP_TIMEOUT = float(os.getenv("TCP_TIMEOUT", "3"))
TCP_ATTEMPTS = int(os.getenv("TCP_ATTEMPTS", "4"))
TCP_CONCURRENCY = int(os.getenv("TCP_CONCURRENCY", "20"))

POOL_MAX = int(os.getenv("POOL_MAX", "30"))
POOL_MIN = int(os.getenv("POOL_MIN", "12"))
ADD_PER_REFRESH = int(os.getenv("ADD_PER_REFRESH", "5"))
FRESH_TOP = int(os.getenv("FRESH_TOP", "60"))
IPV6_SCAN_TARGET = int(os.getenv("IPV6_SCAN_TARGET", "1500"))
COOLDOWN_MIN = int(os.getenv("COOLDOWN_MIN", str(6 * 3600)))
COOLDOWN_MAX = int(os.getenv("COOLDOWN_MAX", str(24 * 3600)))
BURN_SECONDS = int(os.getenv("BURN_SECONDS", str(3 * 86400)))

# Independent switches: disabling random scans must not disable permanent-IP rechecks.
SCHEDULER_ENABLED = os.getenv("SCHEDULER_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")
PERMANENT_RECHECK_ENABLED = os.getenv(
    "PERMANENT_RECHECK_ENABLED", "true"
).strip().lower() in ("1", "true", "yes", "on")
