import hmac, logging, os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from .config import (
    DATA_DIR, API_TOKEN, SCHEDULER_ENABLED, PERMANENT_RECHECK_ENABLED,
)
from .engine import PoolEngine
from .faults import DomainFaultStore
from .scheduler import start_scheduler, stop_scheduler, run_full_cycle
from .permanent_recheck import start_permanent_recheck_scheduler
from .migrations import migrate_legacy_data

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
migrate_legacy_data(DATA_DIR)
domain_faults = DomainFaultStore(DATA_DIR / "quality" / "domain_faults.sqlite3")
# Keep the historical domain-fault database readable for API compatibility.
# TCP-only scans no longer create or depend on domain-fault records.
engines = {family: PoolEngine(family, DATA_DIR, domain_faults) for family in ("lax", "jpn")}
# FRA is a standby-only engine: never add it to the production engine mapping.
fra_engine = PoolEngine("fra", DATA_DIR, domain_faults)


@asynccontextmanager
async def lifespan(app: FastAPI):
    tasks = []
    if SCHEDULER_ENABLED:
        tasks.extend(start_scheduler(engines, fra_engine))
    if PERMANENT_RECHECK_ENABLED:
        # This scheduler has its own switch and never enters the random scan cycle.
        tasks.append(start_permanent_recheck_scheduler())
    logging.getLogger("ip-pool.scheduler").info(
        "random scan scheduler %s; timezone=Asia/Taipei; allowed run times=07:30,13:30,19:30",
        "enabled" if SCHEDULER_ENABLED else "disabled",
    )
    logging.getLogger("ip-pool.permanent-recheck").info(
        "permanent recheck scheduler %s; timezone=Asia/Taipei; allowed run times=10:00,19:00; max_records=100",
        "enabled" if PERMANENT_RECHECK_ENABLED else "disabled",
    )
    try:
        yield
    finally:
        if tasks:
            await stop_scheduler(tasks)


app = FastAPI(title="NAS IP Pool Manager", version="0.7.0", lifespan=lifespan)


def resolve_engine(family: str):
    family = {"ipv60": "lax", "ipv6": "jpn"}.get(family, family)
    if family == "fra":
        return fra_engine
    return engines.get(family)


def authorize(authorization: str | None):
    if not API_TOKEN:
        raise HTTPException(status_code=503, detail="API_TOKEN is not configured")
    if not isinstance(authorization, str) or not hmac.compare_digest(authorization, f"Bearer {API_TOKEN}"):
        raise HTTPException(status_code=401, detail="unauthorized")


class ResultInput(BaseModel):
    ip: str
    success: bool


@app.get("/health")
def health():
    return {
        "ok": True,
        "service": "nas-ip-pool-manager",
        "version": "0.7.0",
        "scheduler_enabled": SCHEDULER_ENABLED,
        "scheduler_timezone": "Asia/Taipei",
        "scheduler_run_times": ["07:30", "13:30", "19:30"],
        "permanent_recheck_enabled": PERMANENT_RECHECK_ENABLED,
        "permanent_recheck_run_times": ["10:00", "19:00"],
        "permanent_recheck_max_records": 100,
        "scan_mode": "TCP/443",
        "test_hosts": {"lax": [], "jpn": []},
        "settings_error": None,
    }


@app.get("/api/v1/status")
def status(authorization: str | None = Header(default=None)):
    authorize(authorization)
    return {
        **{family: engine.status() for family, engine in engines.items()},
        "fra_standby": fra_engine.status(),
        "domain_faults": domain_faults.recent(20),
        "scan_mode": "TCP/443",
        "test_hosts": {"lax": [], "jpn": []},
        "settings_error": None,
    }


@app.get("/api/v1/{family}/pool")
def pool(family: str, authorization: str | None = Header(default=None)):
    authorize(authorization)
    engine = resolve_engine(family)
    if engine is None:
        raise HTTPException(404, "unknown family")
    return engine.status()


@app.post("/api/v1/{family}/scan")
def scan(family: str, authorization: str | None = Header(default=None)):
    authorize(authorization)
    engine = resolve_engine(family)
    if engine is None:
        raise HTTPException(404, "unknown family")
    result = engine.run_scan()
    if not result.get("ok"):
        raise HTTPException(409, result)
    return result


@app.post("/api/v1/{family}/refresh")
def refresh(family: str, authorization: str | None = Header(default=None)):
    authorize(authorization)
    engine = resolve_engine(family)
    if engine is None:
        raise HTTPException(404, "unknown family")
    return engine.refresh()


@app.post("/api/v1/{family}/scan-refresh")
def scan_refresh(family: str, authorization: str | None = Header(default=None)):
    authorize(authorization)
    engine = resolve_engine(family)
    if engine is None:
        raise HTTPException(404, "unknown family")
    result = engine.run_scan()
    if not result.get("ok"):
        raise HTTPException(409, result)
    result["pool"] = engine.refresh()
    return result


@app.post("/api/v1/scan-cycle")
async def scan_cycle(authorization: str | None = Header(default=None)):
    authorize(authorization)
    result = await run_full_cycle(engines, fra_engine)
    if not result.get("ok"):
        raise HTTPException(409, result)
    return result


@app.post("/api/v1/{family}/result")
def mark_result(family: str, payload: ResultInput,
                authorization: str | None = Header(default=None)):
    authorize(authorization)
    engine = resolve_engine(family)
    if engine is None:
        raise HTTPException(404, "unknown family")
    try:
        engine.mark_result(payload.ip, payload.success)
    except (ValueError, KeyError) as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


@app.get("/api/v1/faults/recent")
def recent_faults(authorization: str | None = Header(default=None)):
    authorize(authorization)
    return {"events": domain_faults.recent(20)}
