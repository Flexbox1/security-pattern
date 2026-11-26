import json, subprocess, urllib.request, uuid, pytest
import os
BASE = os.environ.get("E2E_BASE", "http://localhost:8080")
A = "a0a0a0a0-0000-4000-8000-0000000000a1"

def call(method, path, token=None, body=None):
    req = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())

def login(user, pwd):
    code, data = call("POST", "/v1/auth/login", body={"username": user, "password": pwd})
    assert code == 200
    return data["access_token"]

@pytest.fixture(scope="module")
def tok_a(): return login("user-a", "Password-A1!")

@pytest.fixture(scope="module")
def tok_b(): return login("user-b", "Password-B1!")

# --- базовая функциональность ---
def test_write_read_own(tok_a):
    assert call("POST", f"/v1/data/{A}", tok_a, {"payload": "e2e payload"})[0] == 200
    code, data = call("GET", f"/v1/data/{A}", tok_a)
    assert code == 200 and data["data"] == "e2e payload"

def test_job_own(tok_a):
    code, data = call("POST", "/v1/jobs", tok_a, {"operation": "uppercase", "object_id": A})
    assert code == 200 and data["status"] == "completed"
    code, data = call("GET", f"/v1/data/{A}:result", tok_a)
    assert code == 200 and data["data"] == "E2E PAYLOAD"

# --- У1: горизонтальная эскалация ---
def test_u1_read_foreign(tok_b):
    code, data = call("GET", f"/v1/data/{A}", tok_b)
    assert code == 404 and data["reason_code"] == "OWNERSHIP_OR_ABSENT"

def test_u1_job_foreign(tok_b):
    assert call("POST", "/v1/jobs", tok_b, {"operation": "uppercase", "object_id": A})[0] == 404

def test_u1_absent_indistinguishable(tok_a):
    code, data = call("GET", f"/v1/data/{uuid.uuid4()}", tok_a)
    assert code == 404 and data["reason_code"] == "OWNERSHIP_OR_ABSENT"

def test_u1_body_tenant_ignored(tok_b):
    code, _ = call("POST", f"/v1/data/{A}", tok_b, {"tenant_id": "tenant-a", "payload": "x"})
    assert code == 404

# --- аутентификация ---
def test_no_token():
    assert call("GET", f"/v1/data/{A}")[0] == 401

def test_bad_token():
    assert call("GET", f"/v1/data/{A}", "invalid.token")[0] == 401

# --- У2: подмена метки владельца в хранилище ---
if os.environ.get("E2E_TARGET") == "k8s":
    PSQL = ["kubectl", "-n", "security-pattern", "exec", "deploy/postgres", "--",
            "psql", "-U", "app", "-d", "security", "-c"]
else:
    PSQL = ["docker", "compose", "-f", "deploy/compose/docker-compose.yml",
            "exec", "-T", "postgres", "psql", "-U", "app", "-d", "security", "-c"]

def test_u2_label_tamper(tok_a, tok_b):
    call("POST", f"/v1/data/{A}", tok_a, {"payload": "u2 secret"})
    # нарушитель с доступом к БД помечает конверт как принадлежащий tenant-b
    subprocess.run(PSQL + [f"UPDATE envelopes SET tenant_id='tenant-b' WHERE object_id='{A}';"], check=True)
    try:
        code, data = call("GET", f"/v1/data/{A}", tok_a)   # владелец: метка не его → отказ
        assert code in (403, 404)
    finally:
        subprocess.run(PSQL + [f"UPDATE envelopes SET tenant_id='tenant-a' WHERE object_id='{A}';"], check=True)
    code, data = call("GET", f"/v1/data/{A}", tok_a)       # после восстановления — доступ есть
    assert code == 200 and data["data"] == "u2 secret"