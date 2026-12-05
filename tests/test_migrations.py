import sqlite3
import tempfile
import unittest
from pathlib import Path

from app.migrations import migrate_legacy_data


class MigrationTests(unittest.TestCase):
    def test_legacy_directories_files_and_quality_families_are_renamed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for old, prefix, new in (
                ("ipv60", "ipv60", "lax"),
                ("ipv6", "ipv6", "jpn"),
            ):
                directory = root / old
                directory.mkdir()
                (directory / f"{prefix}.txt").write_text("2001:db8::/32\n", encoding="utf-8")
                (directory / f"result_{prefix}.csv").write_text("header\n", encoding="utf-8")
                (directory / f"pool_state_{prefix}.json").write_text('{"ips":{},"burned":{},"meta":{}}', encoding="utf-8")

            quality = root / "quality"
            quality.mkdir()
            for old, new in (("ipv60", "lax"), ("ipv6", "jpn")):
                path = quality / f"{old}.sqlite3"
                with sqlite3.connect(path) as db:
                    db.executescript("""
                        CREATE TABLE ip_daily_quality(ip TEXT, family TEXT, day TEXT);
                        CREATE TABLE permanent_ips(ip TEXT, family TEXT, status TEXT);
                    """)
                    db.execute("INSERT INTO ip_daily_quality VALUES('2001:db8::1', ?, '2026-12-01')", (old,))
                    db.execute("INSERT INTO permanent_ips VALUES('2001:db8::1', ?, 'active')", (old,))

            migrate_legacy_data(root)

            self.assertFalse((root / "ipv60").exists())
            self.assertFalse((root / "ipv6").exists())
            for directory, prefix in (("lax", "lax"), ("jpn", "jpn")):
                self.assertTrue((root / directory / f"{prefix}.txt").is_file())
                self.assertTrue((root / directory / f"result_{prefix}.csv").is_file())
                self.assertTrue((root / directory / f"pool_state_{prefix}.json").is_file())

            for family in ("lax", "jpn"):
                with sqlite3.connect(quality / f"{family}.sqlite3") as db:
                    daily = db.execute("SELECT family FROM ip_daily_quality").fetchone()[0]
                    permanent = db.execute("SELECT family FROM permanent_ips").fetchone()[0]
                self.assertEqual(daily, family)
                self.assertEqual(permanent, family)
                self.assertFalse((quality / f"{'ipv60' if family == 'lax' else 'ipv6'}.sqlite3").exists())


    def test_domain_fault_database_family_labels_are_migrated(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            quality = root / "quality"
            quality.mkdir()
            path = quality / "domain_faults.sqlite3"
            with sqlite3.connect(path) as db:
                db.executescript("""
                    CREATE TABLE domain_state(family TEXT, host TEXT);
                    CREATE TABLE domain_events(family TEXT, host TEXT);
                    CREATE TABLE candidate_verifications(family TEXT, ip TEXT);
                """)
                for old in ("ipv60", "ipv6"):
                    db.execute("INSERT INTO domain_state VALUES(?, 'example.test')", (old,))
                    db.execute("INSERT INTO domain_events VALUES(?, 'example.test')", (old,))
                    db.execute("INSERT INTO candidate_verifications VALUES(?, '2001:db8::1')", (old,))

            migrate_legacy_data(root)

            with sqlite3.connect(path) as db:
                for table in ("domain_state", "domain_events", "candidate_verifications"):
                    families = {row[0] for row in db.execute(f"SELECT family FROM {table}")}
                    self.assertEqual(families, {"lax", "jpn"})

    def test_existing_canonical_file_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            old = root / "ipv6"
            new = root / "jpn"
            old.mkdir()
            new.mkdir()
            (old / "ipv6.txt").write_text("legacy", encoding="utf-8")
            (new / "jpn.txt").write_text("canonical", encoding="utf-8")
            migrate_legacy_data(root)
            self.assertEqual((new / "jpn.txt").read_text(encoding="utf-8"), "canonical")
            self.assertTrue((old / "ipv6.txt").is_file())



if __name__ == "__main__":
    unittest.main()
