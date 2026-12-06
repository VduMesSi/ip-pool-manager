import asyncio
import sqlite3
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import patch

from app.quality import QualityStore
from app import permanent_recheck
from app import scanner


class ScannerLatencyBoundaryTests(unittest.TestCase):
    def test_latency_equal_to_limit_is_not_qualified(self):
        sample = {"ok": True, "tcp_ms": 165.0, "stage": "tcp"}
        with patch.object(scanner, "_test_once", return_value=sample):
            result = scanner._test_ip("2606:4700:4700::1", 4, 1.0, 165.0)
        self.assertEqual(result["latency"], 165.0)
        self.assertFalse(result["qualified"])

    def test_latency_below_limit_is_qualified(self):
        sample = {"ok": True, "tcp_ms": 164.99, "stage": "tcp"}
        with patch.object(scanner, "_test_once", return_value=sample):
            result = scanner._test_ip("2606:4700:4700::1", 4, 1.0, 165.0)
        self.assertEqual(result["latency"], 164.99)
        self.assertTrue(result["qualified"])


class QualityQualificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = QualityStore(Path(self.tmp.name) / "quality.sqlite3")

    def tearDown(self):
        self.tmp.cleanup()

    def test_historical_ip_requires_seven_consecutive_qualifying_days(self):
        ip = "2606:4700:4700::1111"
        start = date(2026, 11, 1)
        with self.store._connect() as db:
            db.execute(
                "INSERT INTO permanent_ips(ip,family,first_qualified_at,last_qualified_day,status) "
                "VALUES(?,?,?,?,?)",
                (ip, "lax", "2026-01-01", "2026-01-07", "historical"),
            )

        for offset in range(6):
            self.store.record(ip, "lax", start + timedelta(days=offset), 150, 0)
        with self.store._connect() as db:
            status = db.execute(
                "SELECT status FROM permanent_ips WHERE ip=? AND family='lax'", (ip,)
            ).fetchone()["status"]
        self.assertEqual(status, "historical")

        self.store.record(ip, "lax", start + timedelta(days=6), 150, 0)
        with self.store._connect() as db:
            row = db.execute(
                "SELECT status, first_qualified_at FROM permanent_ips WHERE ip=? AND family='lax'",
                (ip,),
            ).fetchone()
        self.assertEqual(row["status"], "active")
        self.assertEqual(row["first_qualified_at"], "2026-01-01")

    def test_bad_day_breaks_seven_day_qualification(self):
        ip = "2606:4700:4700::2222"
        start = date(2026, 11, 1)
        for offset in range(7):
            latency = 170 if offset == 3 else 150
            self.store.record(ip, "lax", start + timedelta(days=offset), latency, 0)
        with self.store._connect() as db:
            count = db.execute(
                "SELECT COUNT(*) FROM permanent_ips WHERE ip=? AND family='lax'", (ip,)
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_two_same_day_samples_are_one_day_and_use_worst_loss(self):
        ip = "2606:4700:4700::3333"
        day = date(2026, 11, 1)
        self.store.record(ip, "lax", day, 150, 0)
        self.store.record(ip, "lax", day, 160, 25)
        with self.store._connect() as db:
            row = db.execute(
                "SELECT latency_sum, samples, max_loss FROM ip_daily_quality "
                "WHERE ip=? AND family='lax' AND day=?",
                (ip, day.isoformat()),
            ).fetchone()
        self.assertEqual(row["samples"], 2)
        self.assertEqual(row["latency_sum"] / row["samples"], 155)
        self.assertEqual(row["max_loss"], 25)

    def test_record_many_rolls_back_entire_batch_on_write_failure(self):
        first = "2606:4700:4700::4444"
        second = "2606:4700:4700::5555"
        original = self.store._qualify
        calls = {"count": 0}

        def fail_on_second(db, ip, family, day):
            calls["count"] += 1
            if calls["count"] == 2:
                raise RuntimeError("simulated qualification write failure")
            original(db, ip, family, day)

        self.store._qualify = fail_on_second
        with self.assertRaises(RuntimeError):
            self.store.record_many([
                (first, "lax", date(2026, 11, 1), 150, 0),
                (second, "lax", date(2026, 11, 1), 150, 0),
            ])
        with self.store._connect() as db:
            count = db.execute("SELECT COUNT(*) FROM ip_daily_quality").fetchone()[0]
        self.assertEqual(count, 0)


class PermanentRecheckSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "quality"
        self.root.mkdir()
        self.ip = "2606:4700:4700::6666"
        store = QualityStore(self.root / "lax.sqlite3")
        with store._connect() as db:
            db.execute(
                "INSERT INTO permanent_ips(ip,family,first_qualified_at,last_qualified_day,status) "
                "VALUES(?,?,?,?,?)",
                (self.ip, "lax", "2026-01-01", "2026-01-07", "active"),
            )
        for family in ("jpn", "fra"):
            QualityStore(self.root / f"{family}.sqlite3")

    def tearDown(self):
        self.tmp.cleanup()

    def _daily_rows(self):
        with sqlite3.connect(self.root / "lax.sqlite3") as db:
            return db.execute("SELECT COUNT(*) FROM ip_daily_quality").fetchone()[0]

    def test_wan_preflight_failure_writes_no_quality(self):
        with patch.object(permanent_recheck, "DATA_DIR", self.root.parent), \
             patch.object(permanent_recheck, "_internet_ok", return_value=False):
            with self.assertRaises(permanent_recheck.ConnectivityUnavailable):
                permanent_recheck._run_permanent_recheck()
        self.assertEqual(self._daily_rows(), 0)

    def test_wan_guard_runs_once_for_the_entire_cycle(self):
        jpn_ip = "2606:4700:4700::7777"
        jpn_store = QualityStore(self.root / "jpn.sqlite3")
        with jpn_store._connect() as db:
            db.execute(
                "INSERT INTO permanent_ips(ip,family,first_qualified_at,last_qualified_day,status) "
                "VALUES(?,?,?,?,?)",
                (jpn_ip, "jpn", "2026-01-01", "2026-01-07", "active"),
            )
        def scan_side_effect(ips, *args):
            ip = ips[0]
            latency = 100 if ip == self.ip else 40
            return [{"ip": ip, "latency": latency, "loss": 0, "qualified": True}]

        with patch.object(permanent_recheck, "DATA_DIR", self.root.parent), \\
             patch.object(permanent_recheck, "_internet_ok", return_value=True) as wan_guard, \\
             patch.object(permanent_recheck, "scan_batch", side_effect=scan_side_effect):
            result = permanent_recheck._run_permanent_recheck()
        self.assertTrue(result["ok"])
        wan_guard.assert_called_once_with()
        self.assertEqual(result["families"]["lax"]["recorded"], 1)
        self.assertEqual(result["families"]["jpn"]["recorded"], 1)

    def test_individual_ip_failure_is_recorded_when_wan_is_healthy(self):
        scan_result = [{
            "ip": self.ip, "latency": None, "loss": 100.0, "qualified": False,
        }]
        with patch.object(permanent_recheck, "DATA_DIR", self.root.parent), \
             patch.object(permanent_recheck, "_internet_ok", side_effect=[True, True]), \
             patch.object(permanent_recheck, "scan_batch", return_value=scan_result):
            result = permanent_recheck._run_permanent_recheck()
        self.assertTrue(result["ok"])
        with sqlite3.connect(self.root / "lax.sqlite3") as db:
            row = db.execute(
                "SELECT latency_sum, samples, max_loss FROM ip_daily_quality "
                "WHERE ip=? AND family='lax'",
                (self.ip,),
            ).fetchone()
        self.assertEqual(row[0], permanent_recheck.QUALIFICATION_LATENCY["lax"] + 1.0)
        self.assertEqual(row[1], 1)
        self.assertEqual(row[2], 100.0)

    def test_failed_family_is_skipped_while_later_family_continues(self):
        jpn_ip = "2606:4700:4700::7777"
        jpn_store = QualityStore(self.root / "jpn.sqlite3")
        with jpn_store._connect() as db:
            db.execute(
                "INSERT INTO permanent_ips(ip,family,first_qualified_at,last_qualified_day,status) "
                "VALUES(?,?,?,?,?)",
                (jpn_ip, "jpn", "2026-01-01", "2026-01-07", "active"),
            )

        def scan_side_effect(ips, *args):
            if ips == [self.ip]:
                raise RuntimeError("simulated lax scan failure")
            return [{"ip": jpn_ip, "latency": 40, "loss": 0, "qualified": True}]

        with patch.object(permanent_recheck, "DATA_DIR", self.root.parent), \
             patch.object(permanent_recheck, "_internet_ok", side_effect=[True, True, True]), \
             patch.object(permanent_recheck, "scan_batch", side_effect=scan_side_effect):
            result = permanent_recheck._run_permanent_recheck()
        self.assertFalse(result["ok"])
        self.assertEqual(result["failed_families"], ["lax"])
        with sqlite3.connect(self.root / "jpn.sqlite3") as db:
            count = db.execute("SELECT COUNT(*) FROM ip_daily_quality").fetchone()[0]
        self.assertEqual(count, 1)

    def test_incomplete_scan_result_is_not_recorded(self):
        with patch.object(permanent_recheck, "DATA_DIR", self.root.parent), \
             patch.object(permanent_recheck, "_internet_ok", side_effect=[True, True, True]), \
             patch.object(permanent_recheck, "scan_batch", return_value=[]):
            result = permanent_recheck._run_permanent_recheck()
        self.assertFalse(result["ok"])
        self.assertEqual(result["failed_families"], ["lax"])
        self.assertEqual(self._daily_rows(), 0)


if __name__ == "__main__":
    unittest.main()
