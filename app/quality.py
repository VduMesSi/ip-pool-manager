import ipaddress
import sqlite3
import threading
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo
from pathlib import Path

class QualityStore:
    """Durable per-IP daily quality history and seven-day qualification."""
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        with self._connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS ip_daily_quality (
                ip TEXT NOT NULL, family TEXT NOT NULL, day TEXT NOT NULL,
                latency_sum REAL NOT NULL DEFAULT 0,
                samples INTEGER NOT NULL DEFAULT 0,
                max_loss REAL NOT NULL DEFAULT 0,
                max_spread REAL,
                stability_samples INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(ip, family, day)
            );
            CREATE TABLE IF NOT EXISTS permanent_ips (
                ip TEXT NOT NULL, family TEXT NOT NULL,
                first_qualified_at TEXT NOT NULL,
                last_qualified_day TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                PRIMARY KEY(ip, family)
            );
            CREATE INDEX IF NOT EXISTS idx_daily_family_day
                ON ip_daily_quality(family, day);
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(ip_daily_quality)")}
            if "max_spread" not in columns:
                db.execute("ALTER TABLE ip_daily_quality ADD COLUMN max_spread REAL")
            if "stability_samples" not in columns:
                db.execute("ALTER TABLE ip_daily_quality ADD COLUMN stability_samples INTEGER NOT NULL DEFAULT 0")
    def _connect(self):
        db=sqlite3.connect(self.path, timeout=30)
        db.row_factory=sqlite3.Row
        return db
    def record(self, ip, family, day, latency, loss=0.0, spread=None):
        self.record_many([(ip, family, day, latency, loss, spread)])

    def record_many(self, records):
        """Atomically append a batch of samples and update qualification states."""
        prepared = []
        for record in records:
            if len(record) == 5:
                ip, family, day, latency, loss = record
                spread = None
            else:
                ip, family, day, latency, loss, spread = record
            parsed = ipaddress.ip_address(ip)
            if (family.startswith("ipv4")) != (parsed.version == 4):
                continue
            day = day.isoformat() if hasattr(day, "isoformat") else str(day)
            prepared.append((str(parsed), family, day, float(latency), float(loss),
                             None if spread is None else float(spread)))

        if not prepared:
            return

        with self.lock, self._connect() as db:
            for ip, family, day, latency, loss, spread in prepared:
                db.execute("""
                  INSERT INTO ip_daily_quality(ip,family,day,latency_sum,samples,max_loss,max_spread,stability_samples)
                  VALUES(?,?,?,?,1,?,?,?)
                  ON CONFLICT(ip,family,day) DO UPDATE SET
                    latency_sum=latency_sum+excluded.latency_sum,
                    samples=samples+1,
                    max_loss=MAX(max_loss,excluded.max_loss),
                    max_spread=CASE
                      WHEN excluded.stability_samples=0 THEN ip_daily_quality.max_spread
                      WHEN ip_daily_quality.stability_samples=0 THEN excluded.max_spread
                      ELSE MAX(ip_daily_quality.max_spread,excluded.max_spread) END,
                    stability_samples=stability_samples+excluded.stability_samples
                """, (ip, family, day, latency, loss, spread, 1 if spread is not None else 0))
                self._qualify(db, ip, family, day)
    def _qualify(self, db, ip, family, day):
        end=date.fromisoformat(day)
        start=end-timedelta(days=6)
        rows=db.execute("""
          SELECT day, latency_sum, samples, max_loss, max_spread, stability_samples FROM ip_daily_quality
          WHERE ip=? AND family=? AND day BETWEEN ? AND ?
          ORDER BY day
        """,(ip,family,start.isoformat(),end.isoformat())).fetchall()
        by_day={r["day"]:r for r in rows}
        eligible=True
        for i in range(7):
            key=(start+timedelta(days=i)).isoformat()
            row=by_day.get(key)
            if not row or row["samples"] < 1:
                eligible=False; break
            latency_limit = {"lax": 165, "jpn": 50, "fra": 185}.get(family)
            if latency_limit is None:
                raise ValueError(f"unknown quality family: {family}")
            if row["latency_sum"]/row["samples"] >= latency_limit or row["max_loss"] > 0:
                eligible=False; break
            if family in ("lax", "fra") and (
                row["stability_samples"] < row["samples"]
                or row["max_spread"] is None or row["max_spread"] > 25
            ):
                eligible=False; break
        existing=db.execute("SELECT first_qualified_at FROM permanent_ips WHERE ip=? AND family=?",(ip,family)).fetchone()
        if eligible:
            first=existing["first_qualified_at"] if existing else end.isoformat()
            db.execute("""
              INSERT INTO permanent_ips(ip,family,first_qualified_at,last_qualified_day,status)
              VALUES(?,?,?,?, 'active')
              ON CONFLICT(ip,family) DO UPDATE SET
                last_qualified_day=excluded.last_qualified_day,status='active'
            """,(ip,family,first,end.isoformat()))
        elif existing:
            # Preserve the record and history; only mark it historical, never delete it.
            db.execute("UPDATE permanent_ips SET status='historical' WHERE ip=? AND family=?",(ip,family))
    def active(self, family):
        # Keep a qualification current through the day after its last qualifying
        # scan; a missed full calendar day makes the address historical.
        cutoff=(datetime.now(ZoneInfo("Asia/Taipei")).date()-timedelta(days=1)).isoformat()
        with self.lock, self._connect() as db:
            db.execute("""
              UPDATE permanent_ips SET status='historical'
              WHERE family=? AND status='active' AND last_qualified_day<?
            """,(family,cutoff))
            rows=db.execute("""
              SELECT p.ip, q.latency_sum/q.samples AS latency
              FROM permanent_ips p
              JOIN ip_daily_quality q ON q.ip=p.ip AND q.family=p.family
                AND q.day=p.last_qualified_day
              WHERE p.family=? AND p.status='active'
                AND p.last_qualified_day>=?
              ORDER BY latency ASC
            """,(family,cutoff)).fetchall()
            return [(r["ip"],float(r["latency"])) for r in rows]
    def known(self, family):
        with self._connect() as db:
            return {r["ip"] for r in db.execute(
                "SELECT ip FROM permanent_ips WHERE family=?",(family,)).fetchall()}
