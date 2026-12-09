import asyncio
import bisect
import sys
import csv
import ipaddress
import logging
import random
import socket
import time
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from .config import DATA_DIR, TCP_TIMEOUT, TCP_ATTEMPTS, TCP_CONCURRENCY
from .quality import QualityStore
from .scanner import scan_batch, CSV_HEADER

log=logging.getLogger("ip-pool.scheduler")
TZ=ZoneInfo("Asia/Taipei")
RUN_TIMES=((7,30),(13,30),(19,30))
TARGETS={"lax":3000,"jpn":1500,"fra":3000}
BATCH_SIZES={"lax":150,"jpn":75,"fra":150}
MAX_LATENCY={"lax":185,"jpn":80,"fra":200}
STABILITY_ATTEMPTS=5
MAX_SPREAD_MS=25
BATCH_PAUSE_SECONDS=90
CYCLE_LOCK=asyncio.Lock()

def _read_source(path, version):
    networks=[]
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        value=raw.strip()
        if not value or value.startswith("#"): continue
        net=ipaddress.ip_network(value,strict=False)
        if net.version != version: raise ValueError(f"wrong IP family in {path}: {value}")
        networks.append(net)
    return list(ipaddress.collapse_addresses(networks)) if networks else []

def _random_source_ips(networks, count, excluded):
    """Uniformly sample exactly count available addresses without scanning CIDRs."""
    if count <= 0 or not networks:
        return []

    ranges = []
    starts = []
    ends = []
    total = 0
    for net in sorted(networks, key=lambda item: int(item.network_address)):
        start = int(net.network_address)
        ranges.append((start, net.num_addresses))
        starts.append(start)
        total += net.num_addresses
        ends.append(total)

    blocked = set()
    for value in excluded:
        try:
            address = ipaddress.ip_address(value)
        except (TypeError, ValueError):
            continue
        number = int(address)
        index = bisect.bisect_right(starts, number) - 1
        if index >= 0:
            network_start, size = ranges[index]
            if number < network_start + size:
                previous = ends[index - 1] if index else 0
                blocked.add(previous + number - network_start)

    blocked = sorted(blocked)
    available = total - len(blocked)
    if available < count:
        return []

    # random.sample(range(...)) is efficient, but range length is limited by
    # Py_ssize_t. IPv6 source ranges can exceed that limit, so use randrange
    # with a set for those very large address spaces.
    if available <= sys.maxsize:
        ranks = random.sample(range(available), count)
    else:
        ranks = set()
        while len(ranks) < count:
            ranks.add(random.randrange(available))
        ranks = list(ranks)

    def rank_to_offset(rank):
        low, high = rank, rank + len(blocked)
        while low < high:
            middle = (low + high) // 2
            allowed_through_middle = middle + 1 - bisect.bisect_right(blocked, middle)
            if allowed_through_middle > rank:
                high = middle
            else:
                low = middle + 1
        return low

    selected = []
    for rank in ranks:
        offset = rank_to_offset(rank)
        index = bisect.bisect_right(ends, offset)
        previous = ends[index - 1] if index else 0
        selected.append(str(ipaddress.ip_address(ranges[index][0] + offset - previous)))
    return selected

def _source_candidates(engine, quality, count):
    networks=_read_source(engine.source,engine.version)
    # Every scheduled test target is freshly sampled from the user's own CIDRs.
    # Existing pool/permanent/burned addresses are excluded; no historical-IP
    # quota is mixed into the random source sample.
    excluded={ip for ip,_ in quality.active(engine.family)}
    excluded.update(engine.state.get("ips",{}).keys())
    now=time.time()
    excluded.update(ip for ip,until in engine.state.get("burned",{}).items() if float(until)>now)
    fresh = _random_source_ips(networks, count, excluded)
    return fresh


def _internet_ok():
    """Pass on >=2/3 TCP/443 targets in round 1; otherwise retry up to two more rounds."""
    hosts=("www.baidu.com","www.microsoft.com","www.qq.com")
    for round_no in (1,2,3):
        successes=0
        for host in hosts:
            started=time.monotonic()
            try:
                addresses=socket.getaddrinfo(host,443,socket.AF_INET6,socket.SOCK_STREAM)
                if not addresses:
                    raise OSError("no IPv6 address returned")
                family,socktype,proto,_,sockaddr=addresses[0]
                with socket.socket(family,socktype,proto) as conn:
                    conn.settimeout(2.0)
                    conn.connect(sockaddr)
                successes+=1
                log.info("IPv6 WAN check round %d: %s:443 reachable (%.2fs)",
                         round_no,host,time.monotonic()-started)
            except OSError as exc:
                log.warning("WAN check round %d: %s:443 failed after %.2fs: %s",
                            round_no,host,time.monotonic()-started,exc)
        log.info("WAN check round %d summary: %d/3 targets reachable",
                 round_no,successes)
        if successes>=2:
            log.info("WAN check passed on round %d",round_no)
            return True
        if round_no<3:
            log.warning("WAN check round %d did not meet 2/3; retrying in 3 seconds",
                        round_no)
            time.sleep(3)
    log.error("WAN check failed: fewer than 2/3 targets reachable in all 3 rounds")
    return False

def _write_csv_atomic(path,header,rows):
    temp=path.with_name(f".{path.name}.tmp")
    try:
        with temp.open("w",encoding="utf-8-sig",newline="") as f:
            writer=csv.writer(f)
            writer.writerow(header)
            writer.writerows(rows)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)

def _parse_csv(path,family):
    with path.open("r",encoding="utf-8-sig",newline="") as f: rows=list(csv.reader(f))
    if not rows or len(rows[0])<5 or rows[0][4].strip()!="平均延迟":
        raise RuntimeError(f"unexpected scan result CSV format: {path}")
    out={}
    for row in rows[1:]:
        if len(row)<5: continue
        try:
            addr=ipaddress.ip_address(row[0].strip())
            if addr.version!=(4 if family=="ipv4" else 6): continue
            latency=float(row[4]); loss=float(row[3].strip().rstrip("%") or 0)
            if 0<latency<=60000:
                key=str(addr)
                if key not in out or latency<out[key][0]:
                    out[key]=(latency,loss,row)
        except (ValueError,TypeError): continue
    return rows[0],out

def _run_batch(engine,ips,batch_no,quality,day):
    if not ips: return 0
    if not engine.scan_lock.acquire(blocking=False):
        raise RuntimeError(f"{engine.family} scan already running; batch skipped")
    try:
        started=time.monotonic()
        latency_limit=MAX_LATENCY[engine.family]
        attempts=STABILITY_ATTEMPTS if engine.family in ("lax","fra") else TCP_ATTEMPTS
        max_spread=MAX_SPREAD_MS if engine.family in ("lax","fra") else None
        results=scan_batch(ips,attempts,TCP_CONCURRENCY,TCP_TIMEOUT,latency_limit,max_spread)
        if len(results) != len(ips):
            raise RuntimeError(
                f"incomplete scan result: expected {len(ips)}, got {len(results)}"
            )
        result_ips = [item.get("ip") for item in results]
        if len(set(result_ips)) != len(ips) or set(result_ips) != set(ips):
            raise RuntimeError("scan results do not match input IPs exactly")
        # Persist one completed batch in one SQLite transaction. A failed write
        # rolls back the whole batch instead of leaving partial daily history.
        records=[]
        for item in results:
            latency=item.get("latency")
            if latency is None:
                latency=latency_limit+1.0
            records.append((
                item["ip"],engine.family,day,latency,item["loss"],
                item.get("latency_spread"),
            ))
        quality.record_many(records)
        passed=[item for item in results if item.get("qualified")]
        rows=[]
        for item in sorted(passed,key=lambda x:x["latency"]):
            rows.append([
                item["ip"],item["sent"],item["received"],f'{item["loss"]:.2f}%',
                f'{item["latency"]:.2f}',"","",f'{item["tcp_ms"]:.2f}',
                "","","","","",
            ])
        existing={}
        if engine.result.is_file():
            try:
                _,existing=_parse_csv(engine.result,engine.family)
            except (OSError,RuntimeError):
                log.exception("could not read previous %s result CSV; retaining current batch only",engine.family)
        for row in rows:
            ip=row[0]
            item=(float(row[4]),float(row[3].rstrip("%")),row)
            if ip not in existing or item[0]<existing[ip][0]:
                existing[ip]=item
        merged=(row for _,(_,_,row) in sorted(existing.items(),key=lambda x:x[1][0]))
        _write_csv_atomic(engine.result,CSV_HEADER,merged)
        log.info(
            "%s TCP/443 batch %d: targets=%d passed=%d duration=%.1fs",
            engine.family,batch_no,len(ips),len(passed),time.monotonic()-started,
        )
        return len(passed)
    finally:
        engine.scan_lock.release()

def _append_permanent_candidates(engine,quality):
    header=CSV_HEADER
    existing={}
    if engine.result.is_file():
        try:
            header,existing=_parse_csv(engine.result,engine.family)
        except (OSError,RuntimeError):
            log.exception("could not read %s result CSV while appending permanent candidates",engine.family)
    for ip,lat in quality.active(engine.family):
        if ip not in existing:
            existing[ip]=(lat,0.0,[ip,"","","",f"{lat:.2f}"]+[""]*8)
    rows=(row for _,(_,_,row) in sorted(existing.items(),key=lambda x:x[1][0]))
    _write_csv_atomic(engine.result,header,rows)

async def run_full_cycle(engines, fra_engine=None):
    if CYCLE_LOCK.locked(): return {"ok":False,"reason":"cycle_already_running"}
    async with CYCLE_LOCK:
        started=time.monotonic()
        families=("lax","jpn")
        qualities={f:QualityStore(DATA_DIR/"quality"/f"{f}.sqlite3") for f in families}
        if fra_engine is not None:
            qualities["fra"]=QualityStore(DATA_DIR/"quality"/"fra.sqlite3")
        day=datetime.now(TZ).date()
        try:
            candidates={f:_source_candidates(engines[f],qualities[f],TARGETS[f]) for f in families}
        except Exception as exc:
            log.exception("production source preparation failed; cycle stopped before scanning")
            return {"ok":False,"reason":"source_preparation_failed","detail":str(exc)}
        insufficient={
            f:{"required":TARGETS[f],"available":len(candidates[f])}
            for f in families if len(candidates[f]) < TARGETS[f]
        }
        if insufficient:
            log.error("production sample quota not met; cycle stopped before scanning: %s",insufficient)
            return {"ok":False,"reason":"insufficient_scan_targets","families":insufficient}
        fra_errors=[]
        if fra_engine is not None:
            # FRA receives the same per-pool sample quota, outside the production 3000-target budget.
            # A bad FRA source file must not prevent either production pool from running.
            try:
                candidates["fra"]=_source_candidates(fra_engine,qualities["fra"],TARGETS["fra"])
                if len(candidates["fra"]) < TARGETS["fra"]:
                    detail=f"insufficient FRA source IPs: required={TARGETS['fra']} available={len(candidates['fra'])}"
                    log.error(detail)
                    fra_errors.append({"stage":"source","detail":detail})
                    candidates["fra"]=[]
            except Exception as exc:
                log.exception("FRA standby source preparation failed; continuing production pools")
                candidates["fra"]=[]
                fra_errors.append({"stage":"source","detail":str(exc)})
        queues={f:[v[i:i+BATCH_SIZES[f]] for i in range(0,len(v),BATCH_SIZES[f])] for f,v in candidates.items()}
        engines_all={**engines}
        if fra_engine is not None: engines_all["fra"]=fra_engine
        order=("lax","jpn","fra") if fra_engine is not None else families
        rounds=max((len(queues.get(f,[])) for f in order),default=0)
        schedule=[]
        for i in range(rounds):
            for family in order:
                if i<len(queues.get(family,[])): schedule.append((family,queues[family][i]))
        if not schedule: return {"ok":False,"reason":"no_scan_targets"}
        production_targets=sum(len(candidates[f]) for f in families)
        production_batches=sum(len(queues[f]) for f in families)
        log.info("scan cycle started: production_targets=%d lax=%d jpn=%d fra_standby=%d batches=%d",
                 production_targets,len(candidates["lax"]),len(candidates["jpn"]),
                 len(candidates.get("fra",[])),len(schedule))
        completed=[]
        for index,(family,ips) in enumerate(schedule,1):
            if not await asyncio.to_thread(_internet_ok):
                log.error("cycle aborted before batch %d: WAN check failed",index)
                return {"ok":False,"reason":"outbound_connectivity_lost","completed_batches":completed,
                        "fra_standby":{"targets":len(candidates.get("fra",[])),"errors":fra_errors}}
            try:
                count=await asyncio.to_thread(_run_batch,engines_all[family],ips,index,qualities[family],day)
            except Exception as exc:
                log.exception("%s batch %d failed",family,index)
                if family=="fra":
                    fra_errors.append({"batch":index,"detail":str(exc)})
                    completed.append({"family":"fra","targets":len(ips),"results":0,"ok":False})
                    if index<len(schedule): await asyncio.sleep(BATCH_PAUSE_SECONDS)
                    continue
                return {"ok":False,"reason":"batch_failed","family":family,
                        "failed_batch":index,"detail":str(exc),"completed_batches":completed,
                        "fra_standby":{"targets":len(candidates.get("fra",[])),"errors":fra_errors}}
            completed.append({"family":family,"targets":len(ips),"results":count,"ok":True})
            if index<len(schedule): await asyncio.sleep(BATCH_PAUSE_SECONDS)
        for family in families:
            _append_permanent_candidates(engines[family],qualities[family])
            refreshed=await asyncio.to_thread(engines[family].refresh)
            log.info("%s post-cycle refresh: %s",family,refreshed)
        fra_status={"targets":len(candidates.get("fra",[])),"batches":len(queues.get("fra",[])),
                    "errors":fra_errors,"pool":None}
        if fra_engine is not None:
            try:
                _append_permanent_candidates(fra_engine,qualities["fra"])
                fra_status["pool"]=await asyncio.to_thread(fra_engine.refresh)
            except Exception as exc:
                log.exception("FRA standby post-cycle refresh failed")
                fra_errors.append({"stage":"refresh","detail":str(exc)})
        return {"ok":True,"batches":completed,"total_targets":production_targets,
                "production_batches":production_batches,"fra_standby":fra_status,
                "duration_seconds":round(time.monotonic()-started,1)}
def _next_run(now):
    for hour,minute in RUN_TIMES:
        candidate=now.replace(hour=hour,minute=minute,second=0,microsecond=0)
        if candidate>now: return candidate
    tomorrow=now+timedelta(days=1); hour,minute=RUN_TIMES[0]
    return tomorrow.replace(hour=hour,minute=minute,second=0,microsecond=0)

async def _scheduler_loop(engines, fra_engine=None):
    while True:
        now=datetime.now(TZ); nxt=_next_run(now)
        log.info("next scan cycle at %s Asia/Taipei",nxt.isoformat(timespec="minutes"))
        await asyncio.sleep(max(1,(nxt-now).total_seconds()))
        try: await run_full_cycle(engines,fra_engine)
        except Exception: log.exception("scheduled scan cycle failed; scheduler remains active")

def start_scheduler(engines, fra_engine=None):
    return [asyncio.create_task(_scheduler_loop(engines,fra_engine),name="ip-pool-batched-scheduler")]

async def stop_scheduler(tasks):
    for task in tasks: task.cancel()
    await asyncio.gather(*tasks,return_exceptions=True)
