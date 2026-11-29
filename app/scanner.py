import ipaddress
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor

CSV_HEADER = [
    "IP 地址", "已发送", "已接收", "丢包率", "平均延迟",
    "下载速度(MB/s)", "地区码", "TCP连接(ms)", "TLS握手(ms)",
    "HTTP首字节(ms)", "HTTPS总耗时(ms)", "HTTP状态码", "测试域名",
]


def _test_once(ip, host, path, timeout):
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
        tls = context.wrap_socket(raw, server_hostname=host)
        raw = None
        tls_done = time.monotonic()
        tls_ms = (tls_done - tcp_done) * 1000
        tls.settimeout(timeout)

        stage = "http"
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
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
        category = None
        if stage == "tls" and isinstance(exc, ssl.SSLError):
            category = "tls_sni"
        elif stage == "http" and (
            status is not None or str(exc) in ("invalid HTTP status line", "HTTP status line too long")
        ):
            category = "http_host"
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


def _test_ip(ip, hosts, path, attempts, timeout, latency_limit):
    # Stable SNI/Host assignment keeps daily measurements comparable.
    host = hosts[int(ipaddress.IPv6Address(ip)) % len(hosts)]
    samples = [_test_once(ip, host, path, timeout) for _ in range(attempts)]
    domain_errors = [x for x in samples if x.get("domain_fault")]
    good = [x for x in samples if x["ok"]]
    loss = (attempts - len(good)) * 100.0 / attempts
    domain_fault = domain_errors[0].get("domain_fault") if domain_errors else None
    error = domain_errors[0].get("error") if domain_errors else None
    if not good:
        return {
            "ip": ip, "sent": attempts, "received": 0, "loss": loss,
            "latency": None, "tcp_ms": None, "tls_ms": None,
            "ttfb_ms": None, "https_ms": None, "status": "",
            "host": host, "domain_fault": domain_fault, "error": error,
            "qualified": False,
            "failure_stage": next((x.get("stage") for x in samples if not x["ok"]), None),
        }
    avg = lambda key: sum(x[key] for x in good) / len(good)
    latency = avg("tcp_ms")
    return {
        "ip": ip, "sent": attempts, "received": len(good), "loss": loss,
        "latency": latency, "tcp_ms": avg("tcp_ms"),
        "tls_ms": avg("tls_ms"), "ttfb_ms": avg("ttfb_ms"),
        "https_ms": avg("https_ms"), "status": 200, "host": host,
        "domain_fault": domain_fault, "error": error,
        "qualified": not domain_fault and len(good) == attempts and latency <= latency_limit,
        "failure_stage": next((x.get("stage") for x in samples if not x["ok"]), None),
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
        futures = [
            executor.submit(_test_ip, ip, hosts, path, attempts, timeout, latency_limit)
            for ip in ips
        ]
        for future in futures:
            results.append(future.result())

    # A TLS/SNI or HTTP Host failure belongs to the test domain, not the IP.
    if fault_store is not None and family:
        by_host = {}
        for item in results:
            host = item["host"]
            if item.get("domain_fault"):
                entry = by_host.setdefault(host, {"faults": [], "healthy": False})
                entry["faults"].append((item["domain_fault"], item.get("error", "")))
            elif item.get("received", 0) == attempts:
                by_host.setdefault(host, {"faults": [], "healthy": False})["healthy"] = True
        for host, state in by_host.items():
            if state["faults"]:
                categories = [item[0] for item in state["faults"]]
                category = categories[0]
                message = state["faults"][0][1]
                if len(state["faults"]) >= 3:
                    category = "test_domain_unavailable"
                    message = f"{len(state['faults'])} IPv6 targets failed this domain; first error: {message}"
                fault_store.report(family, host, category, message)
            elif state["healthy"]:
                fault_store.report(family, host, None, "")

        tcp_failures = [
            item for item in results
            if item.get("failure_stage") == "tcp" and not item.get("domain_fault")
        ]
        if tcp_failures:
            examples = ", ".join(item["ip"] for item in tcp_failures[:3])
            fault_store.report(
                family, "IPv6 TCP/443", "ipv6_connect",
                f"{len(tcp_failures)} target connection failures in batch; examples: {examples}",
            )
        else:
            fault_store.report(family, "IPv6 TCP/443", None, "")
    return results
