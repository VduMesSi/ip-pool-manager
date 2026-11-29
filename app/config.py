import os
import re
from pathlib import Path

import yaml

DATA_DIR = Path(os.getenv("DATA_DIR", "/data"))
API_TOKEN = os.getenv("API_TOKEN", "")

SETTINGS_FILE = Path(os.getenv(
    "XMAN_SETTINGS_FILE",
    os.getenv("XMAN_SETTINGS", "/config/settings.yaml"),
))
SETTINGS_ERROR = None

G_TEST_HOSTS = (
    "ix.ausie.de5.net",
    "idy.tasentry.de5.net",
    "dx.fruyo.dpdns.org",
)


def _valid_hosts(values):
    output = []
    for value in values:
        if not isinstance(value, str):
            continue
        host = value.strip().lower().rstrip(".")
        if (host and len(host) <= 253
                and re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}", host)
                and host not in output):
            output.append(host)
    return tuple(output)


def _load_cf_hosts():
    global SETTINGS_ERROR
    if not SETTINGS_FILE.is_file():
        SETTINGS_ERROR = f"settings file not found: {SETTINGS_FILE}"
        return ()
    try:
        settings = yaml.safe_load(SETTINGS_FILE.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        SETTINGS_ERROR = f"cannot read settings.yaml: {exc}"
        return ()
    if not isinstance(settings, dict):
        SETTINGS_ERROR = "settings.yaml root must be a YAML mapping"
        return ()
    hosts = []
    for key in ("cf1", "cf2"):
        section = settings.get(key, {})
        if not isinstance(section, dict):
            continue
        domains = section.get("domains", [])
        if isinstance(domains, list):
            hosts.extend(domains)
    valid = _valid_hosts(hosts)
    if len(valid) < 3:
        SETTINGS_ERROR = f"cf1.domains + cf2.domains require at least 3 valid hosts; found {len(valid)}"
    else:
        SETTINGS_ERROR = None
    return valid


HTTPS_TEST_HOSTS = {
    "ipv60": _load_cf_hosts(),
    "ipv6": _valid_hosts(G_TEST_HOSTS),
}
HTTPS_TEST_PATHS = {
    "ipv60": os.getenv("HTTPS_TEST_PATH_IPV60", "/cdn-cgi/trace"),
    "ipv6": os.getenv("HTTPS_TEST_PATH_IPV6", "/"),
}
HTTPS_TIMEOUT = float(os.getenv("HTTPS_TIMEOUT", "3"))
HTTPS_ATTEMPTS = int(os.getenv("HTTPS_ATTEMPTS", "4"))
HTTPS_CONCURRENCY = int(os.getenv("HTTPS_CONCURRENCY", "20"))

POOL_MAX = int(os.getenv("POOL_MAX", "30"))
POOL_MIN = int(os.getenv("POOL_MIN", "12"))
ADD_PER_REFRESH = int(os.getenv("ADD_PER_REFRESH", "5"))
FRESH_TOP = int(os.getenv("FRESH_TOP", "60"))
IPV6_SCAN_TARGET = int(os.getenv("IPV6_SCAN_TARGET", "1500"))
COOLDOWN_MIN = int(os.getenv("COOLDOWN_MIN", str(6 * 3600)))
COOLDOWN_MAX = int(os.getenv("COOLDOWN_MAX", str(24 * 3600)))
BURN_SECONDS = int(os.getenv("BURN_SECONDS", str(3 * 86400)))

SCHEDULER_ENABLED = os.getenv("SCHEDULER_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")
