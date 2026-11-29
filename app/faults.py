import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path


class DomainFaultStore:
    """Persist aggregated domain incidents and per-IP secondary verification state."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS domain_state (
                    family TEXT NOT NULL,
                    host TEXT NOT NULL,
                    status TEXT NOT NULL,
                    category TEXT,
                    message TEXT,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    occurrences INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY(family, host)
                );
                CREATE TABLE IF NOT EXISTS domain_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    family TEXT NOT NULL,
                    host TEXT NOT NULL,
                    event TEXT NOT NULL,
                    category TEXT,
                    message TEXT,
                    timestamp TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_domain_events_time
                    ON domain_events(timestamp DESC);
                CREATE TABLE IF NOT EXISTS candidate_verifications (
                    family TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    status TEXT NOT NULL,
                    message TEXT NOT NULL DEFAULT '',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    occurrences INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY(family, ip)
                );
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def report(self, family: str, host: str, category: str | None, message: str = ""):
        now = self._now()
        with self._lock, self._connect() as db:
            row = db.execute(
                "SELECT * FROM domain_state WHERE family=? AND host=?",
                (family, host),
            ).fetchone()
            if category:
                if row and row["status"] == "fault" and row["category"] == category:
                    db.execute("""
                        UPDATE domain_state SET last_seen=?, occurrences=occurrences+1,
                            message=? WHERE family=? AND host=?
                    """, (now, message[:500], family, host))
                    return
                db.execute("""
                    INSERT INTO domain_state(
                        family,host,status,category,message,first_seen,last_seen,occurrences
                    ) VALUES(?,?,'fault',?,?,?,?,1)
                    ON CONFLICT(family,host) DO UPDATE SET
                        status='fault',category=excluded.category,message=excluded.message,
                        first_seen=excluded.first_seen,last_seen=excluded.last_seen,occurrences=1
                """, (family, host, category, message[:500], now, now))
                db.execute("""
                    INSERT INTO domain_events(family,host,event,category,message,timestamp)
                    VALUES(?,?,'fault',?,?,?)
                """, (family, host, category, message[:500], now))
            elif row and row["status"] == "fault":
                db.execute("""
                    UPDATE domain_state SET status='healthy',last_seen=?,message=''
                    WHERE family=? AND host=?
                """, (now, family, host))
                db.execute("""
                    INSERT INTO domain_events(family,host,event,category,message,timestamp)
                    VALUES(?,?,'recovered',?,?,?)
                """, (family, host, row["category"], "测试目标已恢复", now))
            elif not row:
                db.execute("""
                    INSERT INTO domain_state(
                        family,host,status,category,message,first_seen,last_seen,occurrences
                    ) VALUES(?,?,'healthy',NULL,'',?,?,0)
                """, (family, host, now, now))

    def record_candidate_failure(self, family: str, ip: str, message: str):
        now = self._now()
        with self._lock, self._connect() as db:
            db.execute("""
                INSERT INTO candidate_verifications(
                    family,ip,status,message,first_seen,last_seen,occurrences
                ) VALUES(?,?,'pending',?,?,?,1)
                ON CONFLICT(family,ip) DO UPDATE SET
                    status='pending',message=excluded.message,last_seen=excluded.last_seen,
                    occurrences=candidate_verifications.occurrences+1
            """, (family, ip, message[:1000], now, now))

    def resolve_candidate(self, family: str, ip: str):
        now = self._now()
        with self._lock, self._connect() as db:
            row = db.execute(
                "SELECT status,message FROM candidate_verifications WHERE family=? AND ip=?",
                (family, ip),
            ).fetchone()
            if row and row["status"] == "pending":
                db.execute("""
                    UPDATE candidate_verifications SET status='resolved',last_seen=?
                    WHERE family=? AND ip=?
                """, (now, family, ip))
                db.execute("""
                    INSERT INTO domain_events(family,host,event,category,message,timestamp)
                    VALUES(?,?,'recovered','multi_domain_https_failed',?,?)
                """, (family, ip, "候选 IPv6 地址二次验证通过", now))

    def pending_candidates(self, family: str, limit: int = 100):
        limit = max(1, min(int(limit), 10000))
        with self._connect() as db:
            rows = db.execute("""
                SELECT ip,message,first_seen,last_seen,occurrences
                FROM candidate_verifications
                WHERE family=? AND status='pending'
                ORDER BY first_seen ASC, last_seen ASC LIMIT ?
            """, (family, limit)).fetchall()
            return [dict(row) for row in rows]

    def recent(self, limit: int = 20):
        limit = max(1, min(int(limit), 100))
        with self._connect() as db:
            rows = db.execute("""
                SELECT family,host,event,category,message,timestamp
                FROM domain_events ORDER BY id DESC LIMIT ?
            """, (limit,)).fetchall()
            return [dict(row) for row in rows]
