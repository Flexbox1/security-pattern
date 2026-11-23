import httpx

OPERATIONS = {
    "uppercase": lambda s: s.upper(),
    "wordcount": lambda s: str(len(s.split())),
    "reverse":   lambda s: s[::-1],
}

def run(security_url: str, tenant_id: str, request_id: str, object_id: str, operation: str) -> dict:
    """Расшифровать вход → выполнить операцию → зашифровать результат. Только через Security Service."""
    if operation not in OPERATIONS:
        raise ValueError("UNKNOWN_OPERATION")
    hdr = {"X-Tenant-Id": tenant_id, "X-Request-Id": request_id}
    with httpx.Client(base_url=security_url, headers=hdr, timeout=5.0) as sec:
        r = sec.post("/v1/decrypt", json={"tenant_id": tenant_id, "object_id": object_id})
        if r.status_code != 200:
            raise PermissionError(r.json().get("reason_code", "DECRYPT_FAILED"))
        data = r.json()["plaintext"]
        result = OPERATIONS[operation](data)       # потенциально уязвимый код
        data = None
        r = sec.post("/v1/encrypt", json={"tenant_id": tenant_id,
                                          "object_id": f"{object_id}:result", "plaintext": result})
        r.raise_for_status()
        return {"result_object_id": f"{object_id}:result", "ref": r.json()["ref"]}