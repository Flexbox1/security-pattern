import os, time, uuid, base64, logging, secrets as rnd
from typing import Optional
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from psycopg_pool import ConnectionPool
from prometheus_client import Counter, make_asgi_app

log = logging.getLogger("security")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))

def _require(n):
    v = os.getenv(n)
    if not v: raise RuntimeError(f"env {n} is required")
    return v

KMS_URL   = _require("KMS_URL")
KMS_TOKEN = open(_require("KMS_TOKEN_FILE")).read().strip()
DB_DSN    = open(_require("DB_DSN_FILE")).read().strip()
AUDIT_URL = _require("AUDIT_URL")
CACHE_TTL = int(_require("KEY_CACHE_TTL"))
KEK_NAME  = "kek"
ALG       = "AES-256-GCM"

pool = ConnectionPool(DB_DSN, min_size=1, max_size=5, check=ConnectionPool.check_connection)
http = httpx.AsyncClient(timeout=3.0)
kms  = httpx.AsyncClient(base_url=KMS_URL, headers={"X-Vault-Token": KMS_TOKEN}, timeout=3.0)

ops          = Counter("security_ops_total", "Crypto operations", ["op", "tenant_id"])
foreign      = Counter("security_decrypt_foreign_total", "Decrypt attempts on foreign records")
tag_failed   = Counter("security_decrypt_tag_failed_total", "AES-GCM tag failures")

app = FastAPI(title="Security Service (Security Boundary)")
app.mount("/metrics", make_asgi_app())

# ---------- KMS: KEK в Vault Transit ----------
@app.on_event("startup")
async def init_kms():
    r = await kms.post("/v1/sys/mounts/transit", json={"type": "transit"})
    if r.status_code not in (204, 400):        # 400 = уже смонтирован
        raise RuntimeError(f"vault mount failed: {r.text}")
    r = await kms.post(f"/v1/transit/keys/{KEK_NAME}", json={"type": "aes256-gcm96"})
    if r.status_code not in (200, 204):
        raise RuntimeError(f"vault key failed: {r.text}")
    log.info("KEK ready in Vault Transit")

async def wrap(dek: bytes) -> str:
    r = await kms.post(f"/v1/transit/encrypt/{KEK_NAME}",
                       json={"plaintext": base64.b64encode(dek).decode()})
    r.raise_for_status()
    return r.json()["data"]["ciphertext"]

async def unwrap(wrapped: str) -> bytes:
    r = await kms.post(f"/v1/transit/decrypt/{KEK_NAME}", json={"ciphertext": wrapped})
    r.raise_for_status()
    return base64.b64decode(r.json()["data"]["plaintext"])

# ---------- реестр DEK ----------
_cache: dict[tuple[str, int], tuple[bytes, float]] = {}

def _evict():
    now = time.monotonic()
    for k in [k for k, (_, t) in _cache.items() if t < now]:
        _cache.pop(k)

async def current_key(tenant_id: str) -> tuple[int, bytes]:
    with pool.connection() as c:
        row = c.execute("SELECT key_version, wrapped_dek FROM tenant_keys WHERE tenant_id=%s "
                        "ORDER BY key_version DESC LIMIT 1", (tenant_id,)).fetchone()
    if row is None:
        dek = AESGCM.generate_key(256)
        wrapped = await wrap(dek)
        with pool.connection() as c:
            c.execute("INSERT INTO tenant_keys VALUES (%s, 1, %s)", (tenant_id, wrapped))
        return 1, dek
    return row[0], await key_by_version(tenant_id, row[0], row[1])

async def key_by_version(tenant_id: str, version: int, wrapped: Optional[str] = None) -> bytes:
    _evict()
    hit = _cache.get((tenant_id, version))
    if hit: return hit[0]
    if wrapped is None:
        with pool.connection() as c:
            row = c.execute("SELECT wrapped_dek FROM tenant_keys WHERE tenant_id=%s AND key_version=%s",
                            (tenant_id, version)).fetchone()
        if row is None: raise HTTPException(403, {"reason_code": "KEY_NOT_FOUND"})
        wrapped = row[0]
    dek = await unwrap(wrapped)
    _cache[(tenant_id, version)] = (dek, time.monotonic() + CACHE_TTL)
    return dek

def aad(tenant_id: str, object_id: str, version: int) -> bytes:
    return f"{tenant_id}|{object_id}|{version}".encode()

# ---------- аудит ----------
async def audit(event_type: str, tenant_id: str, request_id: str, obj: str = "", reason: str = "", **extra):
    ev = {"event_id": str(uuid.uuid4()), "timestamp": time.time(), "request_id": request_id,
          "service": "security", "tenant_id": tenant_id, "subject": "security-service",
          "event_type": event_type, "object_id": obj, "reason_code": reason, **extra}
    for attempt in (1, 2):
        try:
            r = await http.post(f"{AUDIT_URL}/v1/events", json=ev)
            r.raise_for_status()
            return
        except Exception as e:
            log.warning("audit unavailable (attempt %d): %s", attempt, e)

# ---------- Tenant Context Validator ----------
def validate_ctx(body_tenant: str, hdr_tenant: Optional[str]):
    if hdr_tenant is None or hdr_tenant != body_tenant:
        raise HTTPException(403, {"reason_code": "TENANT_CONTEXT_INVALID"})

# ---------- API ----------
class EncIn(BaseModel):
    tenant_id: str
    object_id: str
    plaintext: str                              # UTF-8 строка (для бинарных данных — base64)

class DecIn(BaseModel):
    tenant_id: str
    ref: Optional[str] = None
    object_id: Optional[str] = None

@app.get("/health")
def health(): return {"status": "ok", "service": "security"}

@app.post("/v1/encrypt")
async def encrypt(body: EncIn, x_tenant_id: Optional[str] = Header(None),
                  x_request_id: str = Header(default_factory=lambda: str(uuid.uuid4()))):
    validate_ctx(body.tenant_id, x_tenant_id)
    version, dek = await current_key(body.tenant_id)
    nonce = rnd.token_bytes(12)
    sealed = AESGCM(dek).encrypt(nonce, body.plaintext.encode(), aad(body.tenant_id, body.object_id, version))
    ct, tag = sealed[:-16], sealed[-16:]
    ref = str(uuid.uuid4())
    with pool.connection() as c:
        c.execute("INSERT INTO envelopes (ref, object_id, tenant_id, alg, key_version, nonce, tag, ciphertext) "
                  "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                  (ref, body.object_id, body.tenant_id, ALG, version, nonce, tag, ct))
    ops.labels("encrypt", body.tenant_id).inc()
    await audit("ENCRYPT", body.tenant_id, x_request_id, body.object_id, "OK", key_version=version)
    return {"ref": ref, "alg": ALG, "key_version": version}

@app.post("/v1/decrypt")
async def decrypt(body: DecIn, x_tenant_id: Optional[str] = Header(None),
                  x_request_id: str = Header(default_factory=lambda: str(uuid.uuid4()))):
    validate_ctx(body.tenant_id, x_tenant_id)
    with pool.connection() as c:
        if body.ref:
            row = c.execute("SELECT object_id, tenant_id, key_version, nonce, tag, ciphertext "
                            "FROM envelopes WHERE ref=%s", (body.ref,)).fetchone()
        else:
            row = c.execute("SELECT object_id, tenant_id, key_version, nonce, tag, ciphertext "
                            "FROM envelopes WHERE object_id=%s ORDER BY created_at DESC LIMIT 1",
                            (body.object_id,)).fetchone()
    if row is None:
        raise HTTPException(404, {"reason_code": "NOT_FOUND"})
    object_id, owner, version, nonce, tag, ct = row
    # быстрая проверка владельца до криптографии
    if owner != body.tenant_id:
        foreign.inc()
        await audit("DECRYPT_FOREIGN_ATTEMPT", body.tenant_id, x_request_id, object_id, owner_tenant=owner)
        raise HTTPException(403, {"reason_code": "TENANT_MISMATCH"})
    dek = await key_by_version(body.tenant_id, version)
    try:
        pt = AESGCM(dek).decrypt(bytes(nonce), bytes(ct) + bytes(tag), aad(body.tenant_id, object_id, version))
    except InvalidTag:
        tag_failed.inc()
        await audit("DECRYPT_TAG_FAILED", body.tenant_id, x_request_id, object_id, "INTEGRITY")
        raise HTTPException(403, {"reason_code": "INTEGRITY"})
    ops.labels("decrypt", body.tenant_id).inc()
    await audit("DECRYPT", body.tenant_id, x_request_id, object_id, "OK", key_version=version)
    return {"object_id": object_id, "plaintext": pt.decode(), "key_version": version}

@app.exception_handler(HTTPException)
async def http_exc(_, exc: HTTPException):
    d = exc.detail if isinstance(exc.detail, dict) else {"reason_code": str(exc.detail)}
    return JSONResponse(status_code=exc.status_code, content=d)