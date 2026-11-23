import os, sys, json
from app.worker import run

if __name__ == "__main__":
    env = {k: os.environ[k] for k in ("SECURITY_URL", "TENANT_ID", "REQUEST_ID", "OBJECT_ID", "OPERATION")}
    try:
        print(json.dumps(run(env["SECURITY_URL"], env["TENANT_ID"], env["REQUEST_ID"],
                             env["OBJECT_ID"], env["OPERATION"])))
    except Exception as e:
        print(json.dumps({"error": str(e)})); sys.exit(1)