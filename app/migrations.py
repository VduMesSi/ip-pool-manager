import logging
import sqlite3
from pathlib import Path

log = logging.getLogger("ip-pool.migrations")

# Old family name -> canonical family name.
LEGACY_FAMILIES = {"ipv60": "lax", "ipv6": "jpn"}
STATE_FILES = {
    "ipv60.txt": "lax.txt",
    "result_ipv60.csv": "result_lax.csv",
    "pool_state_ipv60.json": "pool_state_lax.json",
    "ipv6.txt": "jpn.txt",
    "result_ipv6.csv": "result_jpn.csv",
    "pool_state_ipv6.json": "pool_state_jpn.json",
}

def _move_if_missing(source: Path, target: Path) -> bool:
    if not source.exists():
        return False
    if target.exists():
        log.warning("Legacy data left untouched because destination already exists: %s -> %s", source, target)
        return False
    source.replace(target)
    log.info("Migrated data path: %s -> %s", source, target)
    return True

def _migrate_quality_database(path: Path) -> None:
    if not path.is_file():
        return
    with sqlite3.connect(path, timeout=30) as db:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for table in ("ip_daily_quality", "permanent_ips", "domain_events", "domain_state", "candidate_verifications"):
            if table in tables:
                columns = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                if "family" in columns:
                    db.execute(f"UPDATE {table} SET family='lax' WHERE family='ipv60'")
                    db.execute(f"UPDATE {table} SET family='jpn' WHERE family='ipv6'")
        db.commit()

def migrate_legacy_data(data_dir: Path) -> None:
    """One-time, idempotent on-disk rename; preserve the existing pool and quality records."""
    data_dir = Path(data_dir)
    for old, new in LEGACY_FAMILIES.items():
        old_dir, new_dir = data_dir / old, data_dir / new
        if old_dir.is_dir() and new_dir.is_dir():
            for source in old_dir.iterdir():
                if source.is_file():
                    target_name = STATE_FILES.get(source.name, source.name)
                    _move_if_missing(source, new_dir / target_name)
            try:
                old_dir.rmdir()
            except OSError:
                # Keep the legacy directory if it contains conflicts or subdirectories.
                pass
        else:
            _move_if_missing(old_dir, new_dir)

    # Rename family-specific files inside canonical directories when a directory
    # had already been created by a partial/manual migration.
    for directory in (data_dir / "lax", data_dir / "jpn"):
        if directory.is_dir():
            for old_name, new_name in STATE_FILES.items():
                if old_name.startswith(("ipv60", "result_ipv60", "pool_state_ipv60")):
                    expected_dir = "lax"
                elif old_name.startswith(("ipv6", "result_ipv6", "pool_state_ipv6")):
                    expected_dir = "jpn"
                else:
                    continue
                if directory.name == expected_dir:
                    _move_if_missing(directory / old_name, directory / new_name)

    quality = data_dir / "quality"
    if quality.is_dir():
        _move_if_missing(quality / "ipv60.sqlite3", quality / "lax.sqlite3")
        _move_if_missing(quality / "ipv6.sqlite3", quality / "jpn.sqlite3")
        _migrate_quality_database(quality / "lax.sqlite3")
        _migrate_quality_database(quality / "jpn.sqlite3")
        # Preserve readable legacy incident history while normalizing its family labels.
        _migrate_quality_database(quality / "domain_faults.sqlite3")
