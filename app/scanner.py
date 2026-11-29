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
    raw = None
    tls = None
    try:
        raw = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        raw.connect((ip, 443, 0, 0))
        tcp_done = time.monotonic()
        tcp_ms = (tcp_done - started) * 1000
        context = ssl.create_default_context()
        tls = context.wrap_socket(raw, server_hostname=host)
        raw = None
        tls_done = time.monotonic()
        tls_ms = (tls_done - tcp_done) * 1000
        tls.settimeout(timeout)
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: ip-pool-manager/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        tls.sendall(request)
        line = b""
        while not line.endswith(b"\n"):
            chunk = tls.recv(1)
            if not chunk:
                raise OSError("connection closed before HTTP status")
            line += chunk
            if len(line) > 4096:
                raise OSError("HTTP status line too long")
        ttfb_ms = (time.monotonic() - tls_done) * 1000
        parts = line.decode("iso-8859-1", "replace").strip().split()
        if len(parts) < 2 or not parts[0].startswith("HTTP/"):
            raise OSError("invalid HTTP status line")
        status = int(parts[1])
        if status != 200:
            raise OSError(f"unexpected HTTP status {status}")
        return {
            "ok": True, "tcp_ms": tcp_ms, "tls_ms": tls_ms,
            "ttfb_ms": ttfb_ms, "https_ms": (time.monotonic() - started) * 1000,
            "status": status,
        }
    except (OSError, ssl.SSLError, ValueError) as exc:
        return {
            "ok": False, "tcp_ms": tcp_ms, "tls_ms": tls_ms,
            "ttfb_ms": ttfb_ms, "status": status, "error": str(exc),
        }
    finally:
        try:
            if raw is not None:
                raw.close()
        except OSError:
            pass
        try:
            if tls is not None:
                tls.close()
        except OSError:
            pass


def _test_ip(ip, hosts, path, attempts, timeout, latency_limit):
    # A stable host per IP keeps its daily quality measurements comparable.
    host = hosts[int(ipaddress.IPv6Address(ip)) % len(hosts)]
    samples = [_test_once(ip, host, path, timeout) for _ in range(attempts)]
    good = [x for x in samples if x["ok"]]
    loss = (attempts - len(good)) * 100.0 / attempts
    if not good:
        return {
            "ip": ip, "sent": attempts, "received": 0, "loss": loss,
            "latency": None, "tcp_ms": None, "tls_ms": None,
            "ttfb_ms": None, "https_ms": None, "status": "", "host": host,
        }
    avg = lambda key: sum(x[key] for x in good) / len(good)
    # Keep the historical latency thresholds comparable to CFST TCP connect latency.
    # TLS and HTTP timings are recorded separately; HTTPS success is still mandatory.
    latency = avg("tcp_ms")
    return {
        "ip": ip, "sent": attempts, "received": len(good), "loss": loss,
        "latency": latency, "tcp_ms": avg("tcp_ms"),
        "tls_ms": avg("tls_ms"), "ttfb_ms": avg("ttfb_ms"), "https_ms": avg("https_ms"),
        "status": 200, "host": host,
        "qualified": len(good) == attempts and latency <= latency_limit,
    }


def test_ip(ip, hosts, path, attempts, timeout, latency_limit):
    if not hosts:
        raise RuntimeError("HTTPS_TEST_HOSTS is not configured")
    return _test_ip(ip, hosts, path, attempts, timeout, latency_limit)


def scan_batch(ips, hosts, path, attempts, concurrency, timeout, latency_limit):
    if not hosts:
        raise RuntimeError(
            "HTTPS_TEST_HOSTS is not configured; set one or more valid test hostnames"
        )
    if not path.startswith("/") or any(c in path for c in "\r\n"):
        raise ValueError("HTTPS_TEST_PATH must be an absolute URL path")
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
    return results
