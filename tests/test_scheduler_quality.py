import tempfile
import threading
import unittest
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app.config import TCP_ATTEMPTS, TCP_CONCURRENCY, TCP_TIMEOUT
from app.scheduler import MAX_LATENCY, _run_batch


class SchedulerTCPQualityTests(unittest.TestCase):
    def _run(self, family, result):
        with tempfile.TemporaryDirectory() as directory:
            ip = "2001:db8::10"
            day = date(2026, 11, 29)
            engine = SimpleNamespace(
                family=family,
                scan_lock=threading.Lock(),
                result=Path(directory) / f"result_{family}.csv",
                fault_store=None,
            )
            quality = Mock()
            with patch("app.scheduler.scan_batch", return_value=[result]) as scan:
                _run_batch(engine, [ip], 1, quality, day)
            scan.assert_called_once_with(
                [ip], TCP_ATTEMPTS, TCP_CONCURRENCY, TCP_TIMEOUT, MAX_LATENCY[family]
            )
            return quality, ip, day

    def test_both_pools_record_partial_tcp_loss(self):
        for family in ("lax", "jpn", "fra"):
            with self.subTest(family=family):
                result = {
                    "ip": "2001:db8::10", "sent": 4, "received": 3,
                    "loss": 25.0, "latency": 18.0, "tcp_ms": 18.0,
                    "qualified": False,
                }
                quality, ip, day = self._run(family, result)
                quality.record.assert_called_once_with(ip, family, day, 18.0, 25.0)

    def test_both_pools_record_total_tcp_failure_as_full_loss(self):
        for family in ("lax", "jpn"):
            with self.subTest(family=family):
                result = {
                    "ip": "2001:db8::10", "sent": 4, "received": 0,
                    "loss": 100.0, "latency": None, "tcp_ms": None,
                    "qualified": False,
                }
                quality, ip, day = self._run(family, result)
                quality.record.assert_called_once_with(
                    ip, family, day, MAX_LATENCY[family] + 1.0, 100.0
                )


if __name__ == "__main__":
    unittest.main()
