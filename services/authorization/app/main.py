import os, time, uuid, logging
from typing import Optional
from fastapi import FastAPI
from pydantic import BaseModel
import yaml, httpx
from psycopg_pool import ConnectionPool
from prometheus_client import Counter, make_asgi_app

log = logging.getLogger("pdp")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))

def _require(name):
    v = os.getenv(name)
    if not v: raise RuntimeError(f"env {name} is required")
    return v

POLICY_PATH = _require("POLICY_PATH")
AUDIT_URL   = _require("AUDIT_URL")
DB_DSN      = open(_require("DB_DSN_FILE")).read().strip()

with open(POLICY_PATH) as f:
    POLICY = yaml.safe_load(f)
POLICY_VERSION = str(POLICY["version"])
ROLES = POLICY["roles"]

pool = ConnectionPool(DB_DSN, min_size=1, max_size=5, check=ConnectionPool.check_connection)
http = httpx.AsyncClient(timeout=2.0)
decisions = Counter("pdp_decisions_total", "PDP decisions", ["decision", "tenant_id"])

app = FastAPI(title="Authorization Service (Decision Point)")
app.mount("/metrics", make_asgi_app())

class DecideIn(BaseModel):
    subject: str
    roles: list[str] = []
    tenant_id: str
    request_id: str
    object_type: str
    object_id: str
    action: str

class DecideOut(BaseModel):
    allow: bool
    reason_code: str
    policy_version: str = POLICY_VERSION
    evaluated_at: float = 0.0

async def audit(req: DecideIn, event_type: str, reason: str):
    event = {"event_id": str(uuid.uuid4()), "timestamp": time.time(), "request_id": req.request_id,
             "service": "pdp", "tenant_id": req.tenant_id, "subject": req.subject,
             "event_type": event_type, "object_type": req.object_type, "object_id": req.object_id,
             "reason_code": reason, "policy_version": POLICY_VERSION}
    for attempt in (1, 2):
        try:
            r = await http.post(f"{AUDIT_URL}/v1/events", json=event)
            r.raise_for_status()
            return
        except Exception as e:
            log.warning("audit unavailable (attempt %d): %s", attempt, e)

def role_allows(roles: list[str], object_type: str, action: str) -> bool:
    return any(action in ROLES.get(r, {}).get(object_type, []) for r in roles)

def owner_tenant(object_type: str, object_id: str) -> Optional[str]:
    if object_type != "record":
        return None
    base_id = object_id.split(":", 1)[0]
    with pool.connection() as conn:
        row = conn.execute("SELECT tenant_id FROM records WHERE id = %s", (base_id,)).fetchone()
    return row[0] if row else None

@app.get("/health")
def health():
    return {"status": "ok", "service": "pdp", "policy_version": POLICY_VERSION}

@app.post("/v1/decide", response_model=DecideOut)
async def decide(req: DecideIn):
    now = time.time()
    # 1. ролевая проверка (статическая часть политики)
    if not role_allows(req.roles, req.object_type, req.action):
        decisions.labels("deny", req.tenant_id).inc()
        await audit(req, "DECISION_DENY", "RBAC")
        return DecideOut(allow=False, reason_code="RBAC", evaluated_at=now)
    # 2. атрибутная проверка владения (динамическая часть)
    owner = owner_tenant(req.object_type, req.object_id)
    if owner is None or owner != req.tenant_id:
        decisions.labels("deny", req.tenant_id).inc()
        # внутри различаем причины, клиенту — единый код
        await audit(req, "DECISION_DENY", "ABSENT" if owner is None else "FOREIGN_OWNER")
        return DecideOut(allow=False, reason_code="OWNERSHIP_OR_ABSENT", evaluated_at=now)
    decisions.labels("allow", req.tenant_id).inc()
    await audit(req, "DECISION_ALLOW", "OK")
    return DecideOut(allow=True, reason_code="OK", evaluated_at=now)