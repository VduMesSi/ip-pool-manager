import ipaddress
import random
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor

CSV_HEADER = [
    "IP 地址", "已发送", "已接收", "丢包率", "平均延迟",
    "下载速度(MB/s)", "地区码", "TCP连接(ms)", "TLS握手(ms)",
    "HTTP首字节(ms)", "HTTPS总耗时(ms)", "HTTP状态码", "测试域名",
]


def _test_once(ip, host, path, timeout, send_sni=True):
    started = time.monotonic()
    tcp_ms = tls_ms = ttfb_ms = None
    status = None
    raw = tls = None
    stage = "tcp"
    try:
        raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        raw.connect((ip, 443, 0, 0))
        tcp_done = time.monotonic()
        tcp_ms = (tcp_done - started) * 1000

        stage = "tls"
        context = ssl.create_default_context()
        if not send_sni:
            context.check_hostname = False
        tls = context.wrap_socket(raw, server_hostname=host if send_sni else None)
        raw = None
        if not send_sni:
            ssl.match_hostname(tls.getpeercert(), host)
        tls_done = time.monotonic()
        tls_ms = (tls_done - tcp_done) * 1000
        tls.settimeout(timeout)

        stage = "http"
        if send_sni:
            request = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "User-Agent: ip-pool-manager/1.0\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
        else:
            # HTTP/1.0 permits a request without Host; use the server's default vhost.
            request = (
                f"GET {path} HTTP/1.0\r\n"
                "User-Agent: ip-pool-manager/1.0\r\n"
                "Accept: */*\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
        tls.sendall(request)
        line = bytearray()
        while not line.endswith(b"\n"):
            chunk = tls.recv(256)
            if not chunk:
                raise OSError("connection closed before HTTP status")
            line.extend(chunk)
            if len(line) > 4096:
                raise OSError("HTTP status line too long")
        ttfb_ms = (time.monotonic() - tls_done) * 1000
        parts = bytes(line).decode("iso-8859-1", "replace").strip().split()
        if len(parts) < 2 or not parts[0].startswith("HTTP/"):
            raise OSError("invalid HTTP status line")
        status = int(parts[1])
        if status != 200:
            raise OSError(f"unexpected HTTP status {status}")
        return {
            "ok": True, "tcp_ms": tcp_ms, "tls_ms": tls_ms,
            "ttfb_ms": ttfb_ms, "https_ms": (time.monotonic() - started) * 1000,
            "status": status, "stage": "complete",
        }
    except (OSError, ssl.SSLError, ValueError) as exc:
        # Once TCP/443 is established, failures belong to the TLS/SNI or
        # HTTP/Host layer. Keep them out of IP TCP-quality penalties; the
        # scanner will try the other configured domains before queuing review.
        category = ("tls_sni" if send_sni else "tls_no_sni") if stage == "tls" else "http_host" if stage == "http" else None
        return {
            "ok": False, "tcp_ms": tcp_ms, "tls_ms": tls_ms,
            "ttfb_ms": ttfb_ms, "status": status, "error": str(exc),
            "stage": stage, "domain_fault": category,
        }
    finally:
        for sock in (tls, raw):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


def _test_host_round(ip, host, path, attempts, timeout, latency_limit, send_sni=True):
    samples = [_test_once(ip, host, path, timeout, send_sni=send_sni) for _ in range(attempts)]
    good = [item for item in samples if item["ok"]]
    domain_errors = [item for item in samples if item.get("domain_fault")]
    failure_stage = next((item.get("stage") for item in samples if not item["ok"]), None)
    host_success = len(good) == attempts
    if good:
        average = lambda key: sum(item[key] for item in good) / len(good)
        metrics = {
            "received": len(good), "latency": average("tcp_ms"),
            "tcp_ms": average("tcp_ms"), "tls_ms": average("tls_ms"),
            "ttfb_ms": average("ttfb_ms"), "https_ms": average("https_ms"),
            "status": 200,
        }
    else:
        metrics = {
            "received": 0, "latency": None, "tcp_ms": None, "tls_ms": None,
            "ttfb_ms": None, "https_ms": None, "status": "",
        }
    return {
        "host": host, "host_success": host_success, "send_sni": send_sni,
        "qualified": host_success and metrics["latency"] <= latency_limit,
        "sent": attempts,
        "loss": (attempts - len(good)) * 100.0 / attempts,
        "failure_stage": failure_stage,
        "domain_fault": domain_errors[0].get("domain_fault") if domain_errors else None,
        "error": domain_errors[0].get("error") if domain_errors else next(
            (item.get("error") for item in samples if not item["ok"]), ""
        ),
        "host_checks": [{
            "host": host, "domain_fault": item.get("domain_fault"),
            "error": item.get("error", ""), "ok": item["ok"],
        } for item in samples],
        **metrics,
    }


def _test_ip(ip, hosts, path, attempts, timeout, latency_limit):
    if not hosts:
        raise RuntimeError("HTTPS test hosts are not configured")
    primary_index = int(ipaddress.IPv6Address(ip)) % len(hosts)
    primary = hosts[primary_index]
    alternatives = [host for host in hosts if host != primary]
    selected_hosts = [primary, *random.sample(alternatives, min(2, len(alternatives)))]
    checked = []

    for host in selected_hosts:
        result = _test_host_round(ip, host, path, attempts, timeout, latency_limit)
        checked.append(result)
        # A complete HTTP 200 round confirms this route. High TCP latency is
        # an IP quality result, not a reason to retry with another SNI.
        if result["host_success"]:
            result.update({
                "ip": ip,
                "hosts_tried": [item["host"] for item in checked],
                "fallback_used": len(checked) > 1,
                "host_checks": [check for item in checked for check in item["host_checks"]],
                "sent": attempts, "received": attempts, "loss": 0.0,
                "domain_fault": None, "error": "", "failure_stage": None,
            })
            return result

    all_domain_failures = all(item.get("domain_fault") for item in checked)
    host_summary = "; ".join(
        f"{item['host']}: {item.get('error') or item.get('failure_stage') or 'failed'}"
        for item in checked
    )
    sent = attempts * len(checked)
    received = sum(item["received"] for item in checked)
    if all_domain_failures:
        domain_fault = "multi_domain_https_failed"
        error = f"3-domain HTTPS fallback exhausted; pending secondary verification. {host_summary}"
        failure_stage = "domain"
    else:
        domain_fault = None
        error = host_summary
        failure_stage = next(
            (item["failure_stage"] for item in checked if not item.get("domain_fault")),
            "tcp",
        )
    return {
        "ip": ip, "host": primary,
        "hosts_tried": [item["host"] for item in checked],
        "host_checks": [check for item in checked for check in item["host_checks"]],
        "sent": sent, "received": received,
        "loss": (sent - received) * 100.0 / sent,
        "latency": None, "tcp_ms": None, "tls_ms": None,
        "ttfb_ms": None, "https_ms": None, "status": "",
        "domain_fault": domain_fault, "error": error,
        "failure_stage": failure_stage, "qualified": False,
        "host_success": False, "fallback_used": len(checked) > 1,
    }


def _test_tcp_latency(ip, attempts=3, timeout=3.0):
    """Measure only IPv6 TCP/443 connect latency; no TLS or HTTP is attempted."""
    samples = []
    for _ in range(attempts):
        started = time.monotonic()
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect((ip, 443, 0, 0))
            samples.append((time.monotonic() - started) * 1000)
        except OSError:
            samples.append(None)
        finally:
            sock.close()
    good = [value for value in samples if value is not None]
    latency = sum(good) / len(good) if good else None
    loss = (attempts - len(good)) * 100.0 / attempts
    return {
        "sent": attempts, "received": len(good), "loss": loss,
        "latency": latency, "tcp_ms": latency,
        "qualified": False, "quality_sample": True,
        "verification_mode": "tcp_only",
    }


def _test_ipv6_g1(ip, host, path, timeout, latency_limit):
    # G pool policy: three SNI attempts, then three no-SNI attempts.
    sni = _test_host_round(ip, host, path, 3, timeout, latency_limit, send_sni=True)
    checked = [sni]
    if sni["host_success"]:
        result = dict(sni)
        result.update({
            "ip": ip, "hosts_tried": [host], "fallback_used": False,
            "host_checks": sni["host_checks"], "sent": 3, "received": 3,
            "loss": 0.0, "domain_fault": None, "error": "",
            "failure_stage": None, "verification_mode": "sni",
        })
        return result

    no_sni = _test_host_round(ip, host, path, 3, timeout, latency_limit, send_sni=False)
    checked.append(no_sni)
    all_checks = [check for item in checked for check in item["host_checks"]]
    if no_sni["host_success"]:
        result = dict(no_sni)
        result.update({
            "ip": ip, "hosts_tried": [host], "fallback_used": True,
            "host_checks": all_checks, "sent": 3, "received": 3,
            "loss": 0.0, "domain_fault": None, "error": "",
            "failure_stage": None, "verification_mode": "no_sni",
        })
        return result

    # Both HTTPS modes failed. For G1 only, fall back to three TCP/443
    # measurements. These are valid daily IPv6 quality samples, but are
    # deliberately not HTTPS-qualified and are not written to the fresh-pass CSV.
    tcp = _test_tcp_latency(ip, attempts=3, timeout=timeout)
    errors = "; ".join(
        f"{'SNI' if item['send_sni'] else 'no-SNI'}: {item.get('error') or item.get('failure_stage') or 'failed'}"
        for item in checked
    )
    return {
        "ip": ip, "host": host, "hosts_tried": [host],
        "host_checks": all_checks,
        "tls_ms": None, "ttfb_ms": None, "https_ms": None, "status": "",
        "domain_fault": None, "https_domain_fault": "multi_mode_https_failed",
        "error": errors, "failure_stage": "tcp_only",
        "host_success": False, "fallback_used": True,
        **tcp,
    }


def test_ip(ip, hosts, path, attempts, timeout, latency_limit):
    if not hosts:
        raise RuntimeError("HTTPS test hosts are not configured")
    return _test_ip(ip, hosts, path, attempts, timeout, latency_limit)


def scan_batch(ips, hosts, path, attempts, concurrency, timeout, latency_limit,
               fault_store=None, family=None):
    if not hosts:
        raise RuntimeError("HTTPS test hosts are not configured")
    if not path.startswith("/") or any(c in path for c in "\r\n"):
        raise ValueError("HTTPS test path must be an absolute URL path")
    if attempts < 1 or concurrency < 1 or timeout <= 0:
        raise ValueError("invalid HTTPS scan parameters")
    results = []
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        if family == "ipv6":
            if len(hosts) != 1:
                raise RuntimeError("ipv6 G1 scan requires exactly one configured host")
            futures = [
                executor.submit(_test_ipv6_g1, ip, hosts[0], path, timeout, latency_limit)
                for ip in ips
            ]
        else:
            futures = [
                executor.submit(_test_ip, ip, hosts, path, attempts, timeout, latency_limit)
                for ip in ips
            ]
        for future in futures:
            results.append(future.result())

    if fault_store is not None and family:
        by_host = {}
        pending_ips, resolved_ips, tcp_failures = [], [], []
        for item in results:
            for check in item.get("host_checks", []):
                host = check["host"]
                if check.get("domain_fault"):
                    entry = by_host.setdefault(host, {"faults": [], "healthy": False})
                    entry["faults"].append((check["domain_fault"], check.get("error", "")))
                elif check.get("ok"):
                    by_host.setdefault(host, {"faults": [], "healthy": False})["healthy"] = True
            if item.get("domain_fault") in ("multi_domain_https_failed", "multi_mode_https_failed"):
                pending_ips.append(item["ip"])
            elif item.get("host_success"):
                resolved_ips.append(item["ip"])
            elif item.get("failure_stage") == "tcp":
                tcp_failures.append(item)

        for host, state in by_host.items():
            # A single candidate failing one SNI is not enough to declare the
            # domain down. Require failures from >=3 distinct IPv6 addresses
            # and no successful address for that same host in this batch.
            failed_ips = {
                item["ip"] for item in results
                if any(check["host"] == host and check.get("domain_fault")
                       for check in item.get("host_checks", []))
            }
            if len(failed_ips) >= 3 and not state["healthy"]:
                category, message = state["faults"][0]
                fault_store.report(
                    family, host, "test_domain_unavailable",
                    f"{len(failed_ips)} IPv6 candidates failed this domain; first error: {message}",
                )
            elif state["healthy"]:
                fault_store.report(family, host, None, "")

        for item in results:
            if item.get("domain_fault") == "multi_domain_https_failed":
                fault_store.record_candidate_failure(family, item["ip"], item["error"])
            elif item.get("host_success"):
                fault_store.resolve_candidate(family, item["ip"])

        if pending_ips:
            pending_count = len(fault_store.pending_candidates(family, limit=10000))
            examples = ", ".join(pending_ips[:5])
            fault_store.report(
                family, "HTTPS fallback verification", "https_fallback_failed",
                f"{len(pending_ips)} candidates exhausted HTTPS fallback verification in this batch; "
                f"{pending_count} awaiting secondary verification. Examples: {examples}",
            )
        elif not fault_store.pending_candidates(family, limit=1):
            fault_store.report(family, "three-domain HTTPS fallback", None, "")

        if tcp_failures:
            examples = ", ".join(item["ip"] for item in tcp_failures[:3])
            fault_store.report(
                family, "IPv6 TCP/443", "ipv6_connect",
                f"{len(tcp_failures)} target connection failures in batch; examples: {examples}",
            )
        else:
            fault_store.report(family, "IPv6 TCP/443", None, "")
    return results
