#!/usr/bin/env python3
"""方案 B 处置链路 E2E：overview 计数 → 单个忽略 → 批量隔离 → 状态流转 → 角标归零。"""
import json, subprocess, sys

S = sys.argv[1] if len(sys.argv) > 1 else "/tmp/v4shot/app.sock"


def call(method: str, path: str, body: dict | None = None) -> dict:
    cmd = ["curl", "-s", "--unix-socket", S, "-X", method, "-H", "Content-Type: application/json", "http://localhost" + path]
    if body is not None:
        cmd += ["-d", json.dumps(body)]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    try:
        return json.loads(out)
    except ValueError:
        return {"_raw": out[:300]}


def show(tag: str, d: dict, keys: list) -> None:
    e = d.get("error") or {}
    print(tag, " ".join("%s=%s" % (k, d.get(k)) for k in keys), ("ERR:%s %s" % (e.get("code"), e.get("message"))) if e else "")


ov = call("GET", "/api/v1/overview")
show("1) overview 初始:", ov, ["health", "healthReason", "openDetectionCount", "quarantineCount"])
dets = call("GET", "/api/v1/detections")
ids = [i["id"] for i in dets.get("items", [])]
print("   待处置 ids:", ids)

d1 = ids[0]
r = call("POST", "/api/v1/detections/%s/ignore" % d1)
show("2) 忽略单个:", r, ["id", "status"])

r = call("POST", "/api/v1/detections/actions", {"action": "quarantine"})
show("3) 批量隔离剩余:", r, ["action"])
print("   succeeded=%s failed=%s skipped=%s" % (r.get("succeeded"), [(f.get("detectionId", "")[:12], f.get("code")) for f in r.get("failed", [])], r.get("skipped")))

dets = call("GET", "/api/v1/detections")
print("4) 状态流转:", " | ".join("%s:%s" % (i["id"][:12], i["status"]) for i in dets.get("items", [])))

ov = call("GET", "/api/v1/overview")
show("5) overview 终态:", ov, ["health", "healthReason", "openDetectionCount", "quarantineCount"])

q = call("GET", "/api/v1/quarantine")
print("6) 隔离区:", " | ".join("%s(%s)" % (i.get("fileName"), i.get("status")) for i in q.get("items", [])))

# 幂等/冲突：再忽略一次应 409 ALREADY_DISPOSED
r = call("POST", "/api/v1/detections/%s/ignore" % d1)
show("7) 重复忽略应 409:", r, ["code"])

# 恢复一个 → status=restored，openDetectionCount 不变（restored 不算待处置）
qid = (q.get("items") or [{}])[0].get("id")
if qid:
    r = call("POST", "/api/v1/quarantine/%s/actions" % qid, {"action": "restore"})
    show("8) 恢复:", r, ["status", "detectionId"])
    dets = call("GET", "/api/v1/detections")
    print("   恢复后状态:", " | ".join("%s:%s" % (i["id"][:12], i["status"]) for i in dets.get("items", [])))
