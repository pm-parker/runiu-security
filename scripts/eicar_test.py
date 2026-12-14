#!/usr/bin/env python3
"""在 NAS 上以包用户运行：EICAR 端到端扫描（经 unix socket 调 /api/scan）。"""
import json
import os
import subprocess
import time

SOCK = "/vol1/@appcenter/elastic-defend/app.sock"
TMP = "/vol1/1000/safe-test/eicar-test"
os.makedirs(TMP, exist_ok=True)
# 包用户要能读
subprocess.run(["chmod", "-R", "a+rX", "/vol1/1000/safe-test"], check=False)
EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
with open(f"{TMP}/eicar.com", "wb") as f:
    f.write(EICAR)
with open(f"{TMP}/clean.txt", "w") as f:
    f.write("hello fnos\n")


def api(path, body=None, uid=1):
    cmd = ["curl", "-s", "--unix-socket", SOCK, "-H", "X-Trim-Userid: %d" % uid, f"http://localhost{path}"]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {"raw": r.stdout[:300]}


print("folders:", json.dumps(api("/api/folders"), ensure_ascii=False)[:300])
print("scan:", json.dumps(api("/api/scan/start", {"mode": "custom", "paths": [TMP]}), ensure_ascii=False)[:400])
t0 = time.time()
found = None
for _ in range(120):
    h = api("/api/history?limit=20")
    items = h.get("items") or h.get("list") or h.get("data") or h
    if isinstance(items, dict):
        items = items.get("items") or items.get("list") or []
    for it in items if isinstance(items, list) else []:
        if not isinstance(it, dict) or it.get("kind") != "finding":
            continue
        s = json.dumps(it, ensure_ascii=False)
        if "eicar" in s.lower():
            found = s
            break
    if found:
        break
    st = api("/api/status")
    sc = st.get("scan") if isinstance(st, dict) else None
    if (not isinstance(sc, dict) or not sc.get("running")) and time.time() - t0 > 5:
        break
    time.sleep(1)
print(f"elapsed={time.time() - t0:.1f}s")
print("HIT:", found[:500] if found else "(none)")
av = api("/api/av/status")
print("av after:", "running=", av.get("running"), "mem=", av.get("memory_mb"), "MB")
print("RESULT:", "PASS" if found and ("Eicar" in found or "EICAR" in found) else "FAIL")
