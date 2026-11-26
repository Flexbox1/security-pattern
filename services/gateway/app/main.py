import os, time, uuid, asyncio, logging
from typing import Optional
from fastapi import FastAPI, Request, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import jwt, httpx
from prometheus_client import Counter, Histogram, make_asgi_app

log = logging.getLogger("gateway")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))

# ---------- конфигурация (fail-fast: без значений по умолчанию для security-параметров) ----------
def _require(name: str) -> str:
    v = os.getenv(name)
    if not v:
        raise RuntimeError(f"env {name} is required")
    return v

PDP_URL        = _require("PDP_URL")
AUDIT_URL      = _require("AUDIT_URL")
PROCESSING_URL = _require("PROCESSING_URL")
JWT_TTL        = int(_require("JWT_TTL_SECONDS"))
PRIVATE_KEY    = open(_require("JWT_PRIVATE_KEY_PATH")).read()
PUBLIC_KEY     = open(_require("JWT_PUBLIC_KEY_PATH")).read()
ISSUER         = "security-pattern-gateway"
PDP_TIMEOUT    = 0.3

# ---------- метрики ----------
auth_total  = Counter("gateway_auth_total", "Auth outcomes", ["outcome"])
pdp_total   = Counter("gateway_pdp_decisions_total", "PDP decisions", ["decision"])
rate_total  = Counter("gateway_rate_limited_total", "Rate limited requests")
latency     = Histogram("gateway_request_seconds", "Request latency")

# ---------- пользователи (демо; в проде — OIDC) ----------
ph = PasswordHasher()
USERS = {
    "user-a": {"hash": ph.hash("Password-A1!"), "tenant_id": "tenant-a", "roles": ["owner"]},
    "user-b": {"hash": ph.hash("Password-B1!"), "tenant_id": "tenant-b", "roles": ["owner"]},
}

# ---------- маркерная корзина на арендатора ----------
class TokenBucket:
    def __init__(self, capacity=60, rate=1.0):
        self.capacity, self.rate, self.state = capacity, rate, {}
    def allow(self, key: str) -> bool:
        now = time.monotonic()
        tokens, last = self.state.get(key, (self.capacity, now))
        tokens = min(self.capacity, tokens + (now - last) * self.rate)
        if tokens < 1:
            self.state[key] = (tokens, now); return False
        self.state[key] = (tokens - 1, now); return True

bucket = TokenBucket()

# ---------- аудит (fail-open, асинхронно) ----------
http = httpx.AsyncClient(timeout=60.0)

async def audit(event_type: str, tenant_id: Optional[str], request_id: str,
                subject: Optional[str] = None, reason: str = "", obj: str = ""):
    event = {"event_id": str(uuid.uuid4()), "timestamp": time.time(), "request_id": request_id,
             "service": "gateway", "tenant_id": tenant_id, "subject": subject,
             "event_type": event_type, "object_id": obj, "reason_code": reason}
    for attempt in (1, 2):
        try:
            r = await http.post(f"{AUDIT_URL}/v1/events", json=event)
            r.raise_for_status()
            return
        except Exception as e:  # недоступность аудита не блокирует запрос
            log.warning("audit unavailable (attempt %d): %s", attempt, e)

# ---------- приложение ----------
app = FastAPI(title="API Gateway (Enforcement Point)")
app.mount("/metrics", make_asgi_app())

class LoginIn(BaseModel):
    username: str
    password: str

@app.get("/health")
def health():
    return {"status": "ok", "service": "gateway"}

@app.post("/v1/auth/login")
async def login(body: LoginIn):
    rid = str(uuid.uuid4())
    user = USERS.get(body.username)
    try:
        if not user: raise VerifyMismatchError
        ph.verify(user["hash"], body.password)
    except VerifyMismatchError:
        auth_total.labels("failed").inc()
        await audit("AUTH_FAILED", None, rid, body.username)
        raise HTTPException(401, {"reason_code": "BAD_CREDENTIALS"})
    now = int(time.time())
    claims = {"iss": ISSUER, "sub": body.username, "tenant_id": user["tenant_id"],
              "roles": user["roles"], "iat": now, "exp": now + JWT_TTL, "jti": str(uuid.uuid4())}
    token = jwt.encode(claims, PRIVATE_KEY, algorithm="RS256")
    auth_total.labels("success").inc()
    await audit("AUTH_SUCCESS", user["tenant_id"], rid, body.username)
    return {"access_token": token, "token_type": "Bearer", "expires_in": JWT_TTL}

# ---------- контекст запроса: единственный доверенный источник tenant_id — токен ----------
class Ctx(BaseModel):
    subject: str
    tenant_id: str
    roles: list[str]
    request_id: str

async def context(request: Request) -> Ctx:
    rid = str(uuid.uuid4())
    hdr = request.headers.get("Authorization", "")
    if not hdr.startswith("Bearer "):
        await audit("AUTH_MISSING", None, rid)
        raise HTTPException(401, {"reason_code": "AUTH_MISSING", "event_type": "AUTH_MISSING"})
    try:
        claims = jwt.decode(hdr[7:], PUBLIC_KEY, algorithms=["RS256"], issuer=ISSUER,
                            options={"require": ["exp", "sub", "iss"]})
    except jwt.PyJWTError as e:
        await audit("AUTH_INVALID", None, rid, reason=type(e).__name__)
        raise HTTPException(401, {"reason_code": "AUTH_INVALID"})
    if not claims.get("tenant_id"):
        raise HTTPException(401, {"reason_code": "NO_TENANT"})
    ctx = Ctx(subject=claims["sub"], tenant_id=claims["tenant_id"],
              roles=claims.get("roles", []), request_id=rid)
    if not bucket.allow(ctx.tenant_id):
        rate_total.inc()
        await audit("RATE_LIMIT", ctx.tenant_id, rid, ctx.subject)
        raise HTTPException(429, {"reason_code": "RATE_LIMIT"})
    return ctx

# ---------- PDP: fail-closed ----------
async def decide(ctx: Ctx, object_type: str, object_id: str, action: str) -> dict:
    payload = {"subject": ctx.subject, "roles": ctx.roles, "tenant_id": ctx.tenant_id,
               "request_id": ctx.request_id, "object_type": object_type,
               "object_id": object_id, "action": action}
    try:
        r = await http.post(f"{PDP_URL}/v1/decide", json=payload, timeout=PDP_TIMEOUT)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        pdp_total.labels("unavailable").inc()
        await audit("PDP_UNAVAILABLE", ctx.tenant_id, ctx.request_id, ctx.subject, str(e))
        raise HTTPException(503, {"reason_code": "PDP_UNAVAILABLE"})

async def enforce(ctx: Ctx, object_type: str, object_id: str, action: str):
    d = await decide(ctx, object_type, object_id, action)
    if not d.get("allow"):
        pdp_total.labels("deny").inc()
        reason = d.get("reason_code", "DENY")
        await audit("ACCESS_DENIED", ctx.tenant_id, ctx.request_id, ctx.subject, reason, object_id)
        # Чужой/несуществующий объект → 404, чтобы не раскрывать его существование
        status = 404 if reason == "OWNERSHIP_OR_ABSENT" else 403
        raise HTTPException(status, {"reason_code": reason})
    pdp_total.labels("allow").inc()
    await audit("ACCESS_GRANTED", ctx.tenant_id, ctx.request_id, ctx.subject, "OK", object_id)

def ctx_headers(ctx: Ctx) -> dict:
    return {"X-Request-Id": ctx.request_id, "X-Tenant-Id": ctx.tenant_id, "X-Subject": ctx.subject}

async def forward(method: str, path: str, ctx: Ctx, body=None):
    try:
        r = await http.request(method, f"{PROCESSING_URL}{path}", json=body, headers=ctx_headers(ctx))
        return JSONResponse(status_code=r.status_code, content=r.json())
    except Exception:
        raise HTTPException(502, {"reason_code": "PROCESSING_UNAVAILABLE"})

# ---------- защищённые маршруты ----------
@app.get("/v1/data/{object_id}")
async def read_data(object_id: str, ctx: Ctx = Depends(context)):
    with latency.time():
        await enforce(ctx, "record", object_id, "read")
        return await forward("GET", f"/v1/data/{object_id}", ctx)

@app.post("/v1/data/{object_id}")
async def write_data(object_id: str, request: Request, ctx: Ctx = Depends(context)):
    body = await request.json()
    body.pop("tenant_id", None)              # tenant_id из тела игнорируется
    with latency.time():
        await enforce(ctx, "record", object_id, "write")
        return await forward("POST", f"/v1/data/{object_id}", ctx, body)

@app.post("/v1/jobs")
async def create_job(request: Request, ctx: Ctx = Depends(context)):
    body = await request.json()
    body.pop("tenant_id", None)
    object_id = body.get("object_id", "")
    with latency.time():
        await enforce(ctx, "record", object_id, "process")
        return await forward("POST", "/v1/jobs", ctx, body)

@app.exception_handler(HTTPException)
async def http_exc(_, exc: HTTPException):
    detail = exc.detail if isinstance(exc.detail, dict) else {"reason_code": str(exc.detail)}
    return JSONResponse(status_code=exc.status_code, content=detail)