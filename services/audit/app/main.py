import os, json, hashlib, logging
from typing import Optional, Any
from fastapi import FastAPI, Query
from pydantic import BaseModel
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool
from prometheus_client import Counter, make_asgi_app

log = logging.getLogger("audit")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))

def _require(n):
    v = os.getenv(n)
    if not v: raise RuntimeError(f"env {n} is required")
    return v

DB_DSN    = open(_require("DB_DSN_FILE")).read().strip()
RETENTION = int(_require("RETENTION_DAYS"))
GENESIS   = "0" * 64

pool = ConnectionPool(DB_DSN, min_size=1, max_size=5, check=ConnectionPool.check_connection)
events_total = Counter("audit_events_total", "Security events", ["service", "event_type", "tenant_id"])
dupes_total  = Counter("audit_duplicates_total", "Duplicate events dropped")

app = FastAPI(title="Audit & Monitoring Service (Observer)")
app.mount("/metrics", make_asgi_app())

KNOWN = {"event_id", "timestamp", "request_id", "service", "tenant_id", "subject",
         "event_type", "object_type", "object_id", "reason_code", "policy_version"}

class Event(BaseModel):
    model_config = {"extra": "allow"}
    event_id: str
    timestamp: float
    service: str
    event_type: str
    request_id: Optional[str] = None
    tenant_id: Optional[str] = None
    subject: Optional[str] = None
    object_type: Optional[str] = None
    object_id: Optional[str] = None
    reason_code: Optional[str] = None
    policy_version: Optional[str] = None

def canonical(ev: dict, prev_hash: str) -> str:
    payload = json.dumps({**ev, "prev_hash": prev_hash}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode()).hexdigest()

@app.get("/health")
def health(): return {"status": "ok", "service": "audit"}

@app.post("/v1/events", status_code=202)
def ingest(ev: Event):
    data = ev.model_dump()
    extra = {k: v for k, v in data.items() if k not in KNOWN}
    with pool.connection() as c:
        # сериализуем запись в цепочку, чтобы prev_hash был согласован при параллельных вставках
        c.execute("SELECT pg_advisory_xact_lock(42)")
        if c.execute("SELECT 1 FROM audit_events WHERE event_id=%s", (ev.event_id,)).fetchone():
            dupes_total.inc()
            return {"accepted": False, "reason": "duplicate"}
        row = c.execute("SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row[0] if row else GENESIS
        h = canonical(data, prev)
        c.execute("""INSERT INTO audit_events (event_id, ts, request_id, service, tenant_id, subject,
                     event_type, object_type, object_id, reason_code, policy_version, extra, prev_hash, hash)
                     VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                  (ev.event_id, ev.timestamp, ev.request_id, ev.service, ev.tenant_id, ev.subject,
                   ev.event_type, ev.object_type, ev.object_id, ev.reason_code, ev.policy_version,
                   Jsonb(extra), prev, h))
    events_total.labels(ev.service, ev.event_type, ev.tenant_id or "none").inc()
    return {"accepted": True, "hash": h}

@app.get("/v1/events")
def list_events(tenant_id: Optional[str] = None, event_type: Optional[str] = None,
                limit: int = Query(50, le=500)):
    q, args = "SELECT seq, ts, service, tenant_id, subject, event_type, object_id, reason_code, hash FROM audit_events WHERE 1=1", []
    if tenant_id:  q += " AND tenant_id=%s";  args.append(tenant_id)
    if event_type: q += " AND event_type=%s"; args.append(event_type)
    q += " ORDER BY seq DESC LIMIT %s"; args.append(limit)
    with pool.connection() as c:
        rows = c.execute(q, args).fetchall()
    cols = ["seq", "ts", "service", "tenant_id", "subject", "event_type", "object_id", "reason_code", "hash"]
    return {"items": [dict(zip(cols, r)) for r in rows]}

@app.get("/v1/verify")
def verify():
    """Проверка целостности цепочки: пересчёт хешей от первой записи."""
    with pool.connection() as c:
        rows = c.execute("""SELECT seq, event_id::text, ts, request_id, service, tenant_id, subject, event_type,
                            object_type, object_id, reason_code, policy_version, extra, prev_hash, hash
                            FROM audit_events ORDER BY seq""").fetchall()
    prev, checked = GENESIS, 0
    for r in rows:
        seq, *fields, extra, prev_hash, h = r
        ev = dict(zip(["event_id", "timestamp", "request_id", "service", "tenant_id", "subject", "event_type",
                       "object_type", "object_id", "reason_code", "policy_version"], fields))
        ev.update(extra or {})
        if prev_hash != prev or canonical(ev, prev) != h:
            return {"ok": False, "broken_at_seq": seq, "checked": checked}
        prev, checked = h, checked + 1
    return {"ok": True, "checked": checked}