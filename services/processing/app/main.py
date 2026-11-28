import os, time, uuid, json, logging
from typing import Optional
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import httpx
from prometheus_client import Counter, make_asgi_app
from app.worker import run

log = logging.getLogger("processing")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))

def _require(n):
    v = os.getenv(n)
    if not v: raise RuntimeError(f"env {n} is required")
    return v

SECURITY_URL = _require("SECURITY_URL")
AUDIT_URL    = _require("AUDIT_URL")
SANDBOX_MODE = _require("SANDBOX_MODE")          # local | k8s
NS_PREFIX    = os.getenv("NAMESPACE_PREFIX", "tenant-")
SANDBOX_IMG  = os.getenv("SANDBOX_IMAGE", "processing:dev")

http = httpx.AsyncClient(timeout=5.0)
jobs_total = Counter("processing_jobs_total", "Sandbox jobs", ["status", "tenant_id"])

app = FastAPI(title="Tenant Processing Service (Isolated Executor)")
app.mount("/metrics", make_asgi_app())

async def audit(event_type, tenant_id, request_id, subject, obj="", reason=""):
    ev = {"event_id": str(uuid.uuid4()), "timestamp": time.time(), "request_id": request_id,
          "service": "processing", "tenant_id": tenant_id, "subject": subject,
          "event_type": event_type, "object_id": obj, "reason_code": reason}
    for attempt in (1, 2):
        try:
            r = await http.post(f"{AUDIT_URL}/v1/events", json=ev)
            r.raise_for_status()
            return
        except Exception as e:
            log.warning("audit unavailable (attempt %d): %s", attempt, e)

class Ctx(BaseModel):
    tenant_id: str
    subject: str
    request_id: str

def ctx(x_tenant_id: Optional[str] = Header(None), x_subject: Optional[str] = Header(None),
        x_request_id: Optional[str] = Header(None)) -> Ctx:
    # заголовки формирует только шлюз: сервис доступен лишь из сети core
    if not x_tenant_id or not x_subject:
        raise HTTPException(401, {"reason_code": "NO_CONTEXT"})
    return Ctx(tenant_id=x_tenant_id, subject=x_subject, request_id=x_request_id or str(uuid.uuid4()))

def sec_headers(c: Ctx): return {"X-Tenant-Id": c.tenant_id, "X-Request-Id": c.request_id}

@app.get("/health")
def health(): return {"status": "ok", "service": "processing", "sandbox_mode": SANDBOX_MODE}

# ---------- данные ----------
@app.get("/v1/data/{object_id}")
async def read(object_id: str, request: Request):
    c = ctx(request.headers.get("X-Tenant-Id"), request.headers.get("X-Subject"), request.headers.get("X-Request-Id"))
    r = await http.post(f"{SECURITY_URL}/v1/decrypt", headers=sec_headers(c),
                        json={"tenant_id": c.tenant_id, "object_id": object_id})
    if r.status_code != 200:
        try:
            detail = r.json()
        except Exception:
            detail = {"reason_code": "SECURITY_ERROR"}
        raise HTTPException(r.status_code, detail)
    return {"object_id": object_id, "tenant_id": c.tenant_id, "data": r.json()["plaintext"]}

@app.post("/v1/data/{object_id}")
async def write(object_id: str, request: Request):
    c = ctx(request.headers.get("X-Tenant-Id"), request.headers.get("X-Subject"), request.headers.get("X-Request-Id"))
    body = await request.json()
    r = await http.post(f"{SECURITY_URL}/v1/encrypt", headers=sec_headers(c),
                        json={"tenant_id": c.tenant_id, "object_id": object_id, "plaintext": str(body.get("payload", ""))})
    if r.status_code != 200:
        try:
            detail = r.json()
        except Exception:
            detail = {"reason_code": "SECURITY_ERROR"}
        raise HTTPException(r.status_code, detail)
    return {"object_id": object_id, "stored": True, **r.json()}

# ---------- задания ----------
class JobIn(BaseModel):
    operation: str
    object_id: str

@app.post("/v1/jobs")
async def create_job(body: JobIn, request: Request):
    c = ctx(request.headers.get("X-Tenant-Id"), request.headers.get("X-Subject"), request.headers.get("X-Request-Id"))
    name = f"sandbox-{c.tenant_id}-{uuid.uuid4().hex[:8]}"
    await audit("SANDBOX_STARTED", c.tenant_id, c.request_id, c.subject, body.object_id, name)
    try:
        if SANDBOX_MODE == "k8s":
            result = run_k8s_job(name, c, body)
        else:
            result = run(SECURITY_URL, c.tenant_id, c.request_id, body.object_id, body.operation)
    except PermissionError as e:
        jobs_total.labels("denied", c.tenant_id).inc()
        await audit("SANDBOX_FINISHED", c.tenant_id, c.request_id, c.subject, body.object_id, str(e))
        raise HTTPException(403, {"reason_code": str(e)})
    except Exception as e:
        # детали только в лог: наружу уходит лишь код причины
        log.error("sandbox %s failed: %s", name, e)
        jobs_total.labels("failed", c.tenant_id).inc()
        await audit("SANDBOX_FINISHED", c.tenant_id, c.request_id, c.subject, body.object_id, "FAILED")
        raise HTTPException(500, {"reason_code": "SANDBOX_FAILED"})
    jobs_total.labels("completed", c.tenant_id).inc()
    await audit("SANDBOX_FINISHED", c.tenant_id, c.request_id, c.subject, body.object_id, "OK")
    return {"job": name, "status": "completed", **result}

# ---------- Kubernetes Job (режим k8s) ----------
def run_k8s_job(name: str, c: Ctx, body: JobIn) -> dict:
    from kubernetes import client, config
    config.load_incluster_config()
    batch, core = client.BatchV1Api(), client.CoreV1Api()
    ns = f"{NS_PREFIX}{c.tenant_id.removeprefix('tenant-')}"
    env = {"SECURITY_URL": SECURITY_URL, "TENANT_ID": c.tenant_id, "REQUEST_ID": c.request_id,
           "OBJECT_ID": body.object_id, "OPERATION": body.operation}
    job = client.V1Job(
        metadata=client.V1ObjectMeta(name=name, namespace=ns, labels={"role": "sandbox", "tenant": c.tenant_id}),
        spec=client.V1JobSpec(backoff_limit=0, active_deadline_seconds=300, ttl_seconds_after_finished=60,
            template=client.V1PodTemplateSpec(
                metadata=client.V1ObjectMeta(labels={"role": "sandbox", "tenant": c.tenant_id}),
                spec=client.V1PodSpec(restart_policy="Never", automount_service_account_token=False,
                    security_context=client.V1PodSecurityContext(run_as_non_root=True, run_as_user=10001,
                        seccomp_profile=client.V1SeccompProfile(type="RuntimeDefault")),
                    containers=[client.V1Container(name="worker", image=SANDBOX_IMG, image_pull_policy="Never",
                        command=["python", "-m", "app.sandbox"],
                        env=[client.V1EnvVar(name=k, value=v) for k, v in env.items()],
                        security_context=client.V1SecurityContext(allow_privilege_escalation=False,
                            read_only_root_filesystem=True, capabilities=client.V1Capabilities(drop=["ALL"])),
                        resources=client.V1ResourceRequirements(requests={"cpu": "250m", "memory": "128Mi"},
                                                                limits={"cpu": "500m", "memory": "256Mi"}),
                        volume_mounts=[client.V1VolumeMount(name="work", mount_path="/work")])],
                    volumes=[client.V1Volume(name="work", empty_dir=client.V1EmptyDirVolumeSource(size_limit="64Mi"))]))))
    batch.create_namespaced_job(ns, job)
    deadline = time.time() + 300
    while time.time() < deadline:
        s = batch.read_namespaced_job_status(name, ns).status
        if s.succeeded or s.failed: break
        time.sleep(1)
    pod = core.list_namespaced_pod(ns, label_selector=f"job-name={name}").items[0]
    # _preload_content=False: берём сырой лог, иначе клиент сам распарсит JSON-строку и вернёт str(dict)
    raw = core.read_namespaced_pod_log(pod.metadata.name, ns, _preload_content=False).data.decode()
    out = raw.strip().splitlines()[-1]
    batch.delete_namespaced_job(name, ns, propagation_policy="Background")   # том уничтожается вместе с Job
    res = json.loads(out)
    if "error" in res:
        raise PermissionError(res["error"])
    return res

@app.exception_handler(HTTPException)
async def http_exc(_, exc: HTTPException):
    d = exc.detail if isinstance(exc.detail, dict) else {"reason_code": str(exc.detail)}
    return JSONResponse(status_code=exc.status_code, content=d)