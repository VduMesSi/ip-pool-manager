import csv, ipaddress, json, logging, random, threading, time
from bisect import bisect_right
from pathlib import Path

from .config import (
    HTTPS_TEST_HOSTS, HTTPS_TEST_PATHS, HTTPS_TIMEOUT,
    HTTPS_ATTEMPTS, HTTPS_CONCURRENCY, POOL_MAX, POOL_MIN,
    ADD_PER_REFRESH, FRESH_TOP, IPV6_SCAN_TARGET, COOLDOWN_MIN,
    COOLDOWN_MAX, BURN_SECONDS, test_hosts_error
)
from .store import JsonStore
from .scanner import scan_batch, CSV_HEADER

log = logging.getLogger("ip-pool")

FAMILIES = {
    "ipv60": {"source": "ipv60.txt", "result": "result_ipv60.csv", "state": "pool_state_ipv60.json"},
    "ipv6": {"source": "ipv6.txt", "result": "result_ipv6.csv", "state": "pool_state_ipv6.json"},
}

def valid_ip(value, version):
    try:
        return ipaddress.ip_address(value).version == version
    except ValueError:
        return False

def ip_weight(m):
    # Keep original scoring formula as baseline; missing latency receives a conservative penalty.
    lat = m.get("lat")
    if lat is None:
        lat = 100.0
    ok, fail = int(m.get("ok", 0)), int(m.get("fail", 0))
    return ((ok + 1) / (ok + fail + 2)) / (float(lat) + 30.0)

class PoolEngine:
    def __init__(self, family: str, data_dir: Path, fault_store=None):
        if family not in FAMILIES:
            raise ValueError("unknown pool family")
        self.family = family
        self.fault_store = fault_store
        self.version = 4 if family == "ipv4" else 6
        self.paths = FAMILIES[family]
        self.base = data_dir / family
        self.base.mkdir(parents=True, exist_ok=True)
        self.source = self.base / self.paths["source"]
        self.source.touch(exist_ok=True)
        self.result = self.base / self.paths["result"]
        self.store = JsonStore(self.base / self.paths["state"])
        self.lock = threading.RLock()
        self.state = self.store.load()
        self.scan_lock = threading.Lock()

    def status(self):
        now = time.time()
        with self.lock:
            ips = self.state["ips"]
            active = [ip for ip, m in ips.items() if float(m.get("cool_until", 0)) <= now]
            cooling = [ip for ip, m in ips.items() if float(m.get("cool_until", 0)) > now]
            return {
                "family": self.family,
                "total": len(ips),
                "active": len(active),
                "cooling": len(cooling),
                "burned": len(self.state["burned"]),
                "pool": [
                    {"ip": ip, "latency_ms": m.get("lat"), "ok": m.get("ok", 0),
                     "fail": m.get("fail", 0), "cool_until": m.get("cool_until", 0),
                     "last_test": m.get("last_test", 0), "weight": round(ip_weight(m), 8)}
                    for ip, m in sorted(ips.items(), key=lambda kv: ip_weight(kv[1]), reverse=True)
                ],
            }

    def _read_candidates(self, result_path=None):
        """Read successful native HTTPS scan results from the compatible CSV."""
        rows_out = []
        path = Path(result_path) if result_path else self.result
        if not path.exists():
            return rows_out
        try:
            with path.open("r", encoding="utf-8-sig", newline="") as f:
                rows = list(csv.reader(f))
        except Exception:
            log.exception("%s result CSV read failed: %s", self.family, path)
            return rows_out
        if not rows or len(rows[0]) < 5 or rows[0][4].strip() != "平均延迟":
            log.error("%s HTTPS result CSV has an unexpected header", self.family)
            return rows_out
        best = {}
        for row in rows[1:]:
            if len(row) < 5:
                continue
            ip = row[0].strip()
            if not valid_ip(ip, self.version):
                continue
            try:
                latency = float(row[4])
            except (ValueError, TypeError):
                continue
            if latency > 0:
                best[ip] = min(latency, best.get(ip, float("inf")))
        return list(best.items())

    def run_scan(self, force=False):
        if not self.scan_lock.acquire(blocking=False):
            return {"ok": False, "reason": "scan_already_running"}
        try:
            config_error = test_hosts_error(self.family, HTTPS_TEST_HOSTS[self.family])
            if config_error:
                return {"ok": False, "reason": "invalid_https_test_hosts", "detail": config_error}
            if not self.source.is_file():
                return {"ok": False, "reason": f"source file not found: {self.source}"}
            raw_lines = self.source.read_text(encoding="utf-8-sig").splitlines()
            lines, invalid, seen = [], [], set()
            for raw in raw_lines:
                value = raw.strip()
                if not value or value.startswith("#"):
                    continue
                try:
                    network = ipaddress.ip_network(value, strict=False)
                    if network.version != 6:
                        raise ValueError("IPv6 CIDR required")
                    normalized = str(network)
                except ValueError:
                    invalid.append(value)
                    continue
                if normalized not in seen:
                    seen.add(normalized)
                    lines.append(normalized)
            if invalid:
                return {"ok": False, "reason": "source_contains_invalid_or_non_ipv6_entries",
                        "invalid_count": len(invalid), "invalid_examples": invalid[:5]}
            if not lines:
                return {"ok": False, "reason": "source_file_has_no_valid_ipv6_cidrs"}
            networks = list(ipaddress.collapse_addresses(ipaddress.ip_network(x) for x in lines))
            ranges, cumulative_ends, total_addresses = [], [], 0
            for network in networks:
                ranges.append((int(network.network_address), network.num_addresses))
                total_addresses += network.num_addresses
                cumulative_ends.append(total_addresses)
            target = min(max(1, IPV6_SCAN_TARGET), total_addresses)
            if target == total_addresses:
                offsets = list(range(total_addresses))
            else:
                selected = set()
                while len(selected) < target:
                    selected.add(random.randrange(total_addresses))
                offsets = sorted(selected)
            sampled = []
            for offset in offsets:
                idx = bisect_right(cumulative_ends, offset)
                previous = cumulative_ends[idx - 1] if idx else 0
                sampled.append(str(ipaddress.IPv6Address(ranges[idx][0] + offset - previous)))
            # Recheck a bounded number of candidates that previously exhausted
            # all three HTTPS domains before spending the remaining scan budget
            # on fresh random CIDR samples.
            pending = [
                item["ip"] for item in self.fault_store.pending_candidates(self.family, limit=300)
                if valid_ip(item["ip"], 6)
            ] if self.fault_store is not None else []
            sampled = list(dict.fromkeys(pending + sampled))[:max(target, len(pending))]
            latency_limit = 185 if self.family == "ipv60" else 120
            results = scan_batch(
                sampled, HTTPS_TEST_HOSTS[self.family], HTTPS_TEST_PATHS[self.family], HTTPS_ATTEMPTS,
                HTTPS_CONCURRENCY, HTTPS_TIMEOUT, latency_limit,
                fault_store=self.fault_store, family=self.family,
            )
            qualified = [r for r in results if r.get("qualified")]
            rows = []
            for r in sorted(qualified, key=lambda x: x["latency"]):
                rows.append([
                    r["ip"], r["sent"], r["received"], f'{r["loss"]:.2f}%',
                    f'{r["latency"]:.2f}', "", "", f'{r["tcp_ms"]:.2f}',
                    f'{r["tls_ms"]:.2f}', f'{r["ttfb_ms"]:.2f}', f'{r["https_ms"]:.2f}',
                    r["status"], r["host"],
                ])
            temp = self.result.with_name(f".{self.result.name}.tmp")
            try:
                with temp.open("w", encoding="utf-8-sig", newline="") as f:
                    writer = csv.writer(f)
                    writer.writerow(CSV_HEADER)
                    writer.writerows(rows)
                temp.replace(self.result)
            finally:
                temp.unlink(missing_ok=True)
            log.info("%s native HTTPS scan: targets=%d passed=%d hosts=%d",
                     self.family, len(sampled), len(qualified), len(HTTPS_TEST_HOSTS[self.family]))
            return {"ok": True, "targets": len(sampled), "candidates": len(qualified),
                    "failed": len(results) - len(qualified)}
        except (OSError, UnicodeError, ValueError, RuntimeError) as exc:
            log.exception("%s native HTTPS scan failed", self.family)
            return {"ok": False, "reason": "https_scan_failed", "detail": str(exc)}
        finally:
            self.scan_lock.release()

    def refresh(self):
        config_error = test_hosts_error(self.family, HTTPS_TEST_HOSTS[self.family])
        if config_error:
            return {"ok": False, "reason": "invalid_https_test_hosts", "detail": config_error}
        candidates = self._read_candidates()
        if not candidates:
            return {"ok": False, "reason": "no_valid_candidates"}
        now = time.time()
        latency = dict(candidates)
        with self.lock:
            pool = self.state["ips"]
            burned = self.state["burned"]
            for ip in [ip for ip, until in burned.items() if float(until) <= now]:
                del burned[ip]
            for ip, meta in pool.items():
                if ip in latency:
                    meta["lat"] = latency[ip]
                    meta["last_test"] = now

            # Retain original burn policy, but do not burn an IP based on a single failure.
            for ip in [ip for ip, m in pool.items()
                       if int(m.get("fail", 0)) >= 3 and int(m.get("fail", 0)) > int(m.get("ok", 0))]:
                burned[ip] = now + BURN_SECONDS
                del pool[ip]

            active = sum(1 for m in pool.values() if float(m.get("cool_until", 0)) <= now)
            want = ADD_PER_REFRESH if active >= POOL_MIN else max(POOL_MAX - active, 0)
            # Prefer addresses that have earned seven-day permanent qualification.
            try:
                from .quality import QualityStore
                permanent = dict(QualityStore(self.base.parent / "quality" / f"{self.family}.sqlite3").active(self.family))
            except Exception:
                log.exception("could not read permanent IP quality database")
                permanent = {}
            fresh = sorted(
                [(ip, lat) for ip, lat in candidates if ip not in pool and ip not in burned],
                key=lambda x: (0 if x[0] in permanent else 1, permanent.get(x[0], x[1]), x[1])
            )[:FRESH_TOP]

        batch = fresh[:max(want * 3, want)]
        accepted = []
        if batch and want > 0:
            checks = scan_batch(
                [ip for ip, _ in batch], HTTPS_TEST_HOSTS[self.family], HTTPS_TEST_PATHS[self.family],
                HTTPS_ATTEMPTS, HTTPS_CONCURRENCY, HTTPS_TIMEOUT,
                185 if self.family == "ipv60" else 120,
                fault_store=self.fault_store, family=self.family,
            )
            passed = {item["ip"] for item in checks if item.get("qualified")}
            for ip, lat in batch:
                if ip in passed and len(accepted) < want:
                    accepted.append((ip, lat))

        with self.lock:
            pool = self.state["ips"]
            now = time.time()
            active_ips = [ip for ip, m in pool.items() if float(m.get("cool_until", 0)) <= now]
            overflow = len(active_ips) + len(accepted) - POOL_MAX
            if overflow > 0:
                evictable = active_ips
                evict = sorted(evictable, key=lambda ip: ip_weight(pool[ip]))[:overflow]
                for ip in evict:
                    del pool[ip]
            for ip, lat in accepted:
                pool[ip] = {"lat": lat, "ok": 0, "fail": 0, "cool_until": 0,
                            "added": now, "last_test": now}
            self.state["meta"]["last_refresh"] = now
            self.store.save(self.state)
            total = len(pool)
        return {"ok": True, "added": len(accepted), "total": total,
                "active": self.status()["active"]}

    def mark_result(self, ip, success: bool):
        if not valid_ip(ip, self.version):
            raise ValueError("IP family mismatch")
        now = time.time()
        with self.lock:
            meta = self.state["ips"].get(ip)
            if not meta:
                raise KeyError(ip)
            key = "ok" if success else "fail"
            meta[key] = int(meta.get(key, 0)) + 1
            if not success:
                meta["cool_until"] = now + random.uniform(COOLDOWN_MIN, COOLDOWN_MAX)
            meta["last_result"] = now
            self.store.save(self.state)

    def get_candidates(self):
        now = time.time()
        with self.lock:
            return [
                {"ip": ip, "latency_ms": m.get("lat"), "weight": ip_weight(m)}
                for ip, m in self.state["ips"].items()
                if float(m.get("cool_until", 0)) <= now
            ]
