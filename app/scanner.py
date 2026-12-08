import socket
import time
from concurrent.futures import ThreadPoolExecutor

# Keep the existing CSV columns so current readers and dashboards remain compatible.
CSV_HEADER = [
    "IP 地址", "已发送", "已接收", "丢包率", "平均延迟",
    "下载速度(MB/s)", "地区码", "TCP连接(ms)", "TLS握手(ms)",
    "HTTP首字节(ms)", "HTTPS总耗时(ms)", "HTTP状态码", "测试域名",
]


def _test_once(ip, timeout):
    """Measure one IPv6 TCP connection to the target address on port 443."""
    started = time.monotonic()
    conn = None
    try:
        conn = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        conn.settimeout(timeout)
        conn.connect((ip, 443, 0, 0))
        return {"ok": True, "tcp_ms": (time.monotonic() - started) * 1000.0, "stage": "tcp"}
    except OSError as exc:
        return {"ok": False, "tcp_ms": None, "stage": "tcp", "error": str(exc)}
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def _test_ip(ip, attempts, timeout, latency_limit, max_spread=None):
    """Run the same TCP-only probe policy for ipv60 and ipv6."""
    if attempts < 1 or timeout <= 0:
        raise ValueError("invalid TCP probe parameters")
    samples = [_test_once(ip, timeout) for _ in range(attempts)]
    good = [item for item in samples if item["ok"]]
    tcp_times = [item["tcp_ms"] for item in good]
    latency = sum(tcp_times) / len(tcp_times) if tcp_times else None
    received = len(good)
    loss = (attempts - received) * 100.0 / attempts
    first_failure = next((item for item in samples if not item["ok"]), None)
    min_latency = min(tcp_times) if tcp_times else None
    max_latency = max(tcp_times) if tcp_times else None
    latency_spread = (max_latency - min_latency) if min_latency is not None else None
    stable = max_spread is None or (received == attempts and latency_spread is not None and latency_spread <= max_spread)
    qualified = received == attempts and latency is not None and latency < latency_limit and stable
    return {
        "ip": ip, "host": "", "hosts_tried": [],
        "sent": attempts, "received": received, "loss": loss,
        "min_latency": min_latency, "max_latency": max_latency,
        "latency_spread": latency_spread,
        "latency": latency, "tcp_ms": latency,
        "tls_ms": None, "ttfb_ms": None, "https_ms": None,
        "status": "", "stage": "tcp",
        "failure_stage": "tcp" if first_failure else None,
        "error": first_failure.get("error", "") if first_failure else "",
        "qualified": qualified, "verification_mode": "tcp",
    }


def test_ip(ip, attempts, timeout, latency_limit, max_spread=None):
    return _test_ip(ip, attempts, timeout, latency_limit, max_spread)


def scan_batch(ips, attempts, concurrency, timeout, latency_limit, max_spread=None):
    """Scan a batch using one identical TCP/443 policy for both IPv6 pools."""
    if attempts < 1 or concurrency < 1 or timeout <= 0:
        raise ValueError("invalid TCP scan parameters")
    results = []
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [
            executor.submit(_test_ip, ip, attempts, timeout, latency_limit, max_spread)
            for ip in ips
        ]
        for future in futures:
            results.append(future.result())
    return results
