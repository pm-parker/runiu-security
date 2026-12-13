#!/usr/bin/env python3
"""查询 Defend 拦截告警的结构（诊断用）：按 (kind, action, type) 分布 + 最新一条精简字段。
用法（NAS 上 root）：python3 ed_alerts_shape.py [索引通配]
"""
import base64
import collections
import json
import sys
import urllib.request

try:
    with open("/var/lib/elastic-defend/state/es_auth") as _f:
        AUTH = _f.read().strip()
except OSError as exc:
    sys.exit(f"读取凭据失败（需 root）: {exc}")
ES = "http://127.0.0.1:39200"
IDX = sys.argv[1] if len(sys.argv) > 1 else "logs-endpoint.alerts-*"


def search(body):
    req = urllib.request.Request(
        f"{ES}/{IDX}/_search", data=json.dumps(body).encode(),
        headers={"Authorization": "Basic " + base64.b64encode(AUTH.encode()).decode(),
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except (OSError, ValueError) as exc:
        sys.exit(f"ES 查询失败: {exc}")


FIELDS = ["@timestamp", "event.kind", "event.action", "event.type", "event.category", "message",
          "file.path", "file.name", "file.hash.sha256", "file.Ext.malware_classification",
          "process.name", "process.executable", "process.command_line",
          "rule.name", "rule.id", "severity", "host.hostname",
          "Endpoint.policy.applied.name", "Endpoint.policy.applied.artifacts.global.identifiers.name"]

d = search({"size": 100, "query": {"match_all": {}}, "_source": FIELDS,
            "sort": [{"@timestamp": "desc"}]})
hits = d["hits"]["hits"]
print("total:", d["hits"]["total"])
c = collections.Counter()
for h in hits:
    e = h["_source"].get("event", {})
    c[(e.get("kind"), e.get("action"), tuple(e.get("type") or []))] += 1
for k, v in c.most_common():
    print(v, "|", k)
print("=== 最新一条（精简字段）===")
print(json.dumps(hits[0]["_source"] if hits else {}, ensure_ascii=False, indent=1)[:2000])
print("=== 全部一行摘要 ===")
for h in hits:
    s = h["_source"]
    e = s.get("event", {})
    f = s.get("file") or {}
    print(s["@timestamp"][11:19], "|", e.get("action"), "|", (s.get("message") or "")[:60], "|",
          f.get("path") or f.get("name") or (s.get("process") or {}).get("name"))
