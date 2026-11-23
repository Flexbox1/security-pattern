import sys, json, urllib.request
url, tenant, body = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
req = urllib.request.Request(f"http://security:8443{url}", data=json.dumps(body).encode(),
      headers={"Content-Type": "application/json", "X-Tenant-Id": tenant}, method="POST")
try:
    with urllib.request.urlopen(req) as r: print(r.status, r.read().decode())
except urllib.error.HTTPError as e: print(e.code, e.read().decode())