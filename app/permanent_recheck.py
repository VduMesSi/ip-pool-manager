import asyncio
import logging
import socket
import time
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from .config import DATA_DIR, TCP_TIMEOUT, TCP_ATTEMPTS, TCP_CONCURRENCY
from .quality import QualityStore
from .scanner import scan_batch

log = logging.getLogger("ip-pool.permanent-recheck")
TZ = ZoneInfo("Asia/Taipei")
RUN_TIMES = ((10, 0), (19, 0))
FAMILY_ORDER = ("lax", "jpn", "fra")
QUALIFICATION_LATENCY = {"lax": 165, "jpn": 50, "fra": 185}
STABILITY_ATTEMPTS = 5
MAX_SPREAD_MS = 25
MAX_PERMANENT_IPS = 100
RECHECK_LOCK = asyncio.Lock()


class ConnectivityUnavailable(RuntimeError):
    pass


def _internet_ok():
    """Require IPv6 TCP/443 reachability to at least two independent targets."""
    hosts = ("www.baidu.com", "www.microsoft.com", "www.qq.com")
    successes = 0
    for host in hosts:
        started = time.monotonic()
        try:
            addresses = socket.getaddrinfo(
                host, 443, socket.AF_INET6, socket.SOCK_STREAM
            )
            if not addresses:
                raise OSError("no IPv6 address returned")
            last_error = None
            for family, socktype, proto, _, sockaddr in addresses:
                try:
                    with socket.socket(family, socktype, proto) as conn:
                        conn.settimeout(2.0)
                        conn.connect(sockaddr)
                    last_error = None
                    break
                except OSError as exc:
                    last_error = exc
            if last_error is not None:
                raise last_error
            successes += 1
            log.info(
                "WAN guard: %s:443 reachable (%.2fs)",
                host, time.monotonic() - started,
            )
        except OSError as exc:
            log.warning(
                "WAN guard: %s:443 failed after %.2fs: %s",
                host, time.monotonic() - started, exc,
            )
    log.info("WAN guard summary: %d/3 targets reachable", successes)
    return successes >= 2


def _run_permanent_recheck():
    started = time.monotonic()
    stores = {
        family: QualityStore(DATA_DIR / "quality" / f"{family}.sqlite3")
        for family in FAMILY_ORDER
    }
    targets = {
        family: sorted(stores[family].known(family))
        for family in FAMILY_ORDER
    }
    total = sum(len(ips) for ips in targets.values())
    if total > MAX_PERMANENT_IPS:
        log.error(
            "permanent recheck skipped: %d records exceed safety limit %d",
            total, MAX_PERMANENT_IPS,
        )
        return {"ok": False, "reason": "permanent_ip_limit_exceeded", "total": total}
    if total == 0:
        log.info("permanent recheck skipped: no permanent IP records")
        return {"ok": True, "total": 0, "families": {}}

    day = datetime.now(TZ).date()
    if not _internet_ok():
        raise ConnectivityUnavailable("WAN preflight failed; no quality records written")

    family_results = {}
    for family in FAMILY_ORDER:
        ips = targets[family]
        if not ips:
            family_results[family] = {"targets": 0, "recorded": 0}
            continue

        latency_limit = QUALIFICATION_LATENCY[family]
        log.info(
            "%s permanent recheck started: targets=%d qualification_limit=%dms",
            family, len(ips), latency_limit,
        )
        try:
            attempts = STABILITY_ATTEMPTS if family in ("lax", "fra") else TCP_ATTEMPTS
            max_spread = MAX_SPREAD_MS if family in ("lax", "fra") else None
            results = scan_batch(
                ips, attempts, TCP_CONCURRENCY, TCP_TIMEOUT, latency_limit, max_spread,
            )
            if len(results) != len(ips):
                raise RuntimeError(
                    f"incomplete scan result: expected {len(ips)}, got {len(results)}"
                )
        except Exception:
            log.exception("%s permanent recheck scan failed; no results recorded", family)
            if not _internet_ok():
                raise ConnectivityUnavailable(
                    f"WAN lost during {family} scan; remaining families skipped"
                )
            family_results[family] = {
                "targets": len(ips), "recorded": 0, "ok": False,
                "reason": "scan_failed",
            }
            continue

        # Discard this family's results if external connectivity disappeared
        # during the batch. Uncompleted/unreliable runs must not poison history.
        if not _internet_ok():
            raise ConnectivityUnavailable(
                f"WAN postflight failed after {family} scan; its results were discarded"
            )

        # Commit this family's observations as one SQLite transaction. If any
        # write/qualification step fails, none of the family batch is persisted.
        records = []
        for item in results:
            latency = item.get("latency")
            if latency is None:
                latency = latency_limit + 1.0
            records.append((
                item["ip"], family, day, latency, item.get("loss", 100.0),
                item.get("latency_spread"),
            ))
        stores[family].record_many(records)
        recorded = len(records)

        passed = sum(1 for item in results if item.get("qualified"))
        family_results[family] = {
            "targets": len(ips), "recorded": recorded, "passed": passed,
            "failed": len(results) - passed, "ok": True,
        }
        log.info(
            "%s permanent recheck completed: targets=%d passed=%d failed=%d",
            family, len(ips), passed, len(results) - passed,
        )

    failed_families = [
        family for family, result in family_results.items()
        if result.get("ok") is False
    ]
    summary = {
        "ok": not failed_families,
        "total": total,
        "families": family_results,
        "failed_families": failed_families,
        "duration_seconds": round(time.monotonic() - started, 1),
    }
    log.info("permanent recheck cycle completed: %s", summary)
    return summary


async def run_permanent_recheck():
    if RECHECK_LOCK.locked():
        return {"ok": False, "reason": "permanent_recheck_already_running"}
    async with RECHECK_LOCK:
        try:
            return await asyncio.to_thread(_run_permanent_recheck)
        except ConnectivityUnavailable as exc:
            log.error("permanent recheck aborted safely: %s", exc)
            return {"ok": False, "reason": "connectivity_unavailable", "detail": str(exc)}
        except Exception:
            log.exception("permanent recheck cycle failed")
            return {"ok": False, "reason": "permanent_recheck_failed"}


def _next_run(now):
    for hour, minute in RUN_TIMES:
        candidate = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if candidate > now:
            return candidate
    tomorrow = now + timedelta(days=1)
    hour, minute = RUN_TIMES[0]
    return tomorrow.replace(hour=hour, minute=minute, second=0, microsecond=0)


async def _permanent_recheck_loop():
    while True:
        now = datetime.now(TZ)
        nxt = _next_run(now)
        log.info(
            "next permanent IP recheck at %s Asia/Taipei",
            nxt.isoformat(timespec="minutes"),
        )
        await asyncio.sleep(max(1, (nxt - now).total_seconds()))
        await run_permanent_recheck()


def start_permanent_recheck_scheduler():
    return asyncio.create_task(
        _permanent_recheck_loop(), name="ip-pool-permanent-recheck-scheduler",
    )
