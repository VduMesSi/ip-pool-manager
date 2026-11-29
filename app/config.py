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

def test_hosts_error(family, hosts):
    """Validate the configured HTTPS test-host count for one pool."""
    if family == "ipv60":
        return None if len(hosts) >= 3 else (
            f"ipv60 requires at least 3 valid CF test hosts; found {len(hosts)}"
        )
    if family == "ipv6":
        return None if len(hosts) == 1 else (
            f"ipv6 requires exactly 1 valid G1 test host; found {len(hosts)}"
        )
    return f"unknown IP pool family: {family}"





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


def _load_settings_domains():
    global SETTINGS_ERROR
    if not SETTINGS_FILE.is_file():
        SETTINGS_ERROR = f"settings file not found: {SETTINGS_FILE}"
        return {"ipv60": (), "ipv6": ()}
    try:
        settings = yaml.safe_load(SETTINGS_FILE.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        SETTINGS_ERROR = f"cannot read settings.yaml: {exc}"
        return {"ipv60": (), "ipv6": ()}
    if not isinstance(settings, dict):
        SETTINGS_ERROR = "settings.yaml root must be a YAML mapping"
        return {"ipv60": (), "ipv6": ()}

    def collect(keys):
        hosts = []
        for key in keys:
            section = settings.get(key, {})
            if isinstance(section, dict):
                domains = section.get("domains", [])
                if isinstance(domains, list):
                    hosts.extend(domains)
        return _valid_hosts(hosts)

    cf_hosts = collect(("cf1", "cf2"))
    g_hosts = collect(("g1",))
    errors = []
    if len(cf_hosts) < 3:
        errors.append(
            f"cf1.domains + cf2.domains require at least 3 valid hosts; found {len(cf_hosts)}"
        )
    if len(g_hosts) != 1:
        errors.append(
            f"g1.domains requires exactly 1 valid host for ipv6 scanning; found {len(g_hosts)}"
        )
    SETTINGS_ERROR = "; ".join(errors) if errors else None
    return {"ipv60": cf_hosts, "ipv6": g_hosts}


HTTPS_TEST_HOSTS = {
    **_load_settings_domains(),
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
