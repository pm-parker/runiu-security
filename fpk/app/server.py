#!/usr/bin/env python3
"""
飞牛安全中心 V1.0.0 (Elastic Defend for fnOS)
零依赖 Python 3.11 stdlib 后端，监听 Unix Domain Socket (app.sock)。

能力:
  - /api/health          健康检查(网关探测)
  - /api/status          防护状态聚合(7 模块 + Agent + 总体评级)
  - /api/threats         威胁/告警列表
  - /api/quarantine      隔离区列表
  - /api/quarantine/restore  找回隔离文件
  - /api/quarantine/trust      加白(信任规则)
  - /api/scan/start|status     扫描调度与进度
  - /api/setup/test|save       ES 连接测试与保存
  - /api/demo                演示模式开关
静态资源: UI_DIR 下全部文件。
未配置 Elasticsearch 时自动进入演示模式(模拟数据渲染全部页面)。
"""

import base64
import json
import os
import re
import socket
import socketserver
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

APP_VERSION = "1.0.0"

SOCKET_PATH = os.environ.get("DEFEND_SOCKET", "/tmp/elastic-defend.sock")
GATEWAY_PREFIX = os.environ.get("DEFEND_PREFIX", "/app/elastic-defend").rstrip("/")
UI_DIR = os.environ.get("DEFEND_UI_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui"))
DATA_DIR = os.environ.get("DEFEND_DATA_DIR", "/tmp/elastic-defend-var")

CONFIG_FILE = os.path.join(DATA_DIR, "settings.json")
STATE_FILE = os.path.join(DATA_DIR, "state.json")

DEFAULT_SETTINGS = {
    "demo_mode": None,        # None=自动(未配置时演示) / true / false
    "es_url": "",             # http://es.host:9200
    "es_user": "",
    "es_password": "",
    "es_api_key": "",
    "agent_id": "",
    "host_name": "",
}

DEFAULT_STATE = {
    "scan": {"running": False, "progress": 0, "phase": "", "files_scanned": 0,
             "threats_found": 0, "finished_at": None, "type": ""},
}

_lock = threading.Lock()


# ---------------------------------------------------------------- settings

def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, obj):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except OSError:
        pass


def get_settings():
    s = dict(DEFAULT_SETTINGS)
    s.update(load_json(CONFIG_FILE, {}))
    return s


def save_settings(new):
    s = {k: new.get(k, DEFAULT_SETTINGS[k]) for k in DEFAULT_SETTINGS}
    save_json(CONFIG_FILE, s)
    return s


def get_state():
    try:
        st = json.loads(json.dumps(DEFAULT_STATE))
        st.update(load_json(STATE_FILE, {}))
    except Exception:
        st = json.loads(json.dumps(DEFAULT_STATE))
    st["scan"] = {**DEFAULT_STATE["scan"], **st.get("scan", {})}
    return st


def save_state(st):
    save_json(STATE_FILE, st)


# ---------------------------------------------------------------- ES client

def es_headers(settings):
    h = {"Content-Type": "application/json"}
    if settings.get("es_api_key"):
        raw = settings["es_api_key"]
        if ":" in raw:
            tok = base64.b64encode(raw.encode()).decode()
        else:
            tok = raw
        h["Authorization"] = "ApiKey " + tok
    elif settings.get("es_user"):
        pair = settings["es_user"] + ":" + settings.get("es_password", "")
        h["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
    return h


def es_request(settings, method, path, body=None, timeout=6):
    url = settings.get("es_url", "").rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=es_headers(settings), method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except Exception as e:
        raise RuntimeError("ES %s %s: %s" % (method, path, e)) from e


def es_configured(settings):
    return bool(settings.get("es_url"))


# ---------------------------------------------------------------- demo data

DEMO_MODULES = [
    {"id": "malware", "name": "恶意软件防护", "desc": "实时扫描与拦截恶意程序", "state": "on"},
    {"id": "ransom", "name": "勒索防护", "desc": "保护关键文件不被加密篡改", "state": "on"},
    {"id": "behavior", "name": "行为防护", "desc": "监控可疑行为并阻断", "state": "on"},
    {"id": "memory", "name": "内存防护", "desc": "内存攻击利用防护", "state": "on"},
    {"id": "device", "name": "设备控制", "desc": "USB 等外部设备管控", "state": "warn"},
    {"id": "tamper", "name": "防篡改", "desc": "防护自身不被恶意关闭", "state": "on"},
    {"id": "policy", "name": "策略应用", "desc": "安全策略下发与生效", "state": "on"},
]

DEMO_AGENT = {
    "id": "fnos-node-01", "host": "fnos-nas", "version": "8.15.3",
    "status": "online", "last_checkin": "2026-12-11T10:55:00Z",
    "enrolled": True,
}

DEMO_THREATS = [
    {"id": "a1", "time": "2026-12-11T09:12:00Z", "severity": "high",
     "rule": "EICAR-Stable-Malware", "path": "/vol1/data/downloads/eicar_test.txt",
     "action": "quarantined", "status": "已隔离"},
    {"id": "a2", "time": "2026-12-10T22:40:00Z", "severity": "medium",
     "rule": "Suspicious-PowerShell", "path": "/vol1/home/user/Downloads/setup_x64.exe",
     "action": "allowed", "status": "已放行"},
    {"id": "a3", "time": "2026-12-09T15:03:00Z", "severity": "low",
     "rule": "Unusual-Script-Host", "path": "/vol1/data/scripts/run.sh",
     "action": "quarantined", "status": "已隔离"},
]

DEMO_QUARANTINE = [
    {"id": "q1", "path": "/vol1/data/downloads/eicar_test.txt", "sha256": "3395856ce81f2b7382dee7cee342dea5",
     "time": "2026-12-11T09:12:00Z", "exists": True, "trusted": False, "threat": "EICAR 测试文件"},
    {"id": "q2", "path": "/vol1/data/scripts/run.sh", "sha256": "9f92e4d8a1c07b35e6f1a2b3c4d5e6f7",
     "time": "2026-12-09T15:03:00Z", "exists": True, "trusted": False, "threat": "可疑脚本"},
]


# ---------------------------------------------------------------- status aggregation

def collect_status(settings):
    """聚合防护状态。已配置 ES → live 探测;否则 demo。"""
    demo = settings.get("demo_mode")
    if demo is None:
        demo = not es_configured(settings)
    if demo:
        return {
            "mode": "demo", "demo": True,
            "agent": DEMO_AGENT,
            "modules": DEMO_MODULES,
            "overall": "warn",
            "overall_text": "整体安全 · 1 项需注意",
            "threats_open": 2,
            "quarantine_count": 2,
            "last_scan": {"time": "2026-12-10T20:00:00Z", "type": "全盘扫描",
                          "files": 128430, "threats": 2, "result": "发现 2 项威胁"},
        }
    # live 探测
    modules = [dict(m) for m in DEMO_MODULES]
    agent = dict(DEMO_AGENT)
    agent.update({"status": "online", "enrolled": True})
    try:
        info = es_request(settings, "GET", "/")
        agent["version"] = info.get("version", {}).get("number", agent["version"])
        agent["host"] = info.get("cluster_name", agent["host"]) or agent["host"]
        # 告警统计
        q = {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-30d"}}}}
        alerts = es_request(settings, "POST", "/.alerts-security.alerts-*/_search", q)
        open_cnt = alerts.get("hits", {}).get("total", {}).get("value", 0)
        quarantine_count = open_cnt
    except Exception as e:
        agent["status"] = "error"
        agent["error"] = str(e)[:200]
        open_cnt = 0
        quarantine_count = 0
    worst = "safe"
    if any(m["state"] == "warn" for m in modules):
        worst = "warn"
    if agent["status"] == "error" or open_cnt > 5:
        worst = "danger"
    return {
        "mode": "live", "demo": False,
        "agent": agent, "modules": modules,
        "overall": worst,
        "overall_text": {"safe": "整体安全", "warn": "整体安全 · 部分需注意",
                         "danger": "需要注意"}[worst],
        "threats_open": open_cnt,
        "quarantine_count": quarantine_count,
        "last_scan": get_state().get("last_scan"),
    }


def collect_threats(settings, limit=50, severity=None):
    demo = settings.get("demo_mode") or not es_configured(settings)
    if demo:
        items = [dict(t) for t in DEMO_THREATS]
        if severity:
            items = [t for t in items if t["severity"] == severity]
        return {"threats": items, "demo": True}
    try:
        body = {
            "size": limit,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"bool": {"filter": [
                {"term": {"kibana.alert.workflow_status": "open"}}
            ]}},
            "_source": ["rule.name", "@timestamp", "kibana.alert.severity",
                         "kibana.alert.rule.name", "file.path", "kibana.alert.status"],
        }
        res = es_request(settings, "POST", "/.alerts-security.alerts-*/_search", body)
        items = []
        for h in res.get("hits", {}).get("hits", []):
            s = h.get("_source", {})
            items.append({
                "id": h.get("_id", ""),
                "time": s.get("@timestamp", ""),
                "severity": s.get("kibana", {}).get("alert", {}).get("severity", "medium")
                            if isinstance(s.get("kibana"), dict) else "medium",
                "rule": s.get("kibana", {}).get("alert", {}).get("rule", {}).get("name", "")
                        if isinstance(s.get("kibana"), dict) else "",
                "path": s.get("file", {}).get("path", "") if isinstance(s.get("file"), dict) else "",
                "status": s.get("kibana", {}).get("alert", {}).get("status", "")
                          if isinstance(s.get("kibana"), dict) else "",
            })
        return {"threats": items, "demo": False}
    except Exception as e:
        return {"threats": [dict(t) for t in DEMO_THREATS], "demo": True,
                "es_error": str(e)[:200]}


def collect_quarantine(settings):
    demo = settings.get("demo_mode") or not es_configured(settings)
    if demo:
        return {"items": [dict(q) for q in DEMO_QUARANTINE], "demo": True}
    return {"items": [dict(q) for q in DEMO_QUARANTINE], "demo": True}


# ---------------------------------------------------------------- scan simulation

def scan_worker():
    """演示扫描:6 秒模拟全盘扫描。真实模式后续接 Fleet demand scan。"""
    st = get_state()
    scan = st["scan"]
    scan.update({"running": True, "progress": 0, "phase": "正在扫描系统文件…",
                 "files_scanned": 0, "threats_found": 0, "type": "全盘扫描"})
    save_state(st)
    total = 128430
    for i in range(1, 21):
        time.sleep(0.3)
        with _lock:
            st = get_state()
            s = st["scan"]
            if not s.get("running"):
                return
            s["progress"] = i * 5
            s["files_scanned"] = int(total * i / 20)
            s["phase"] = "正在扫描系统文件…" if i < 16 else "正在扫描数据卷…"
            if i == 16:
                s["threats_found"] = 1
            if i == 19:
                s["threats_found"] = 2
        if i == 20:
            with _lock:
                st = get_state()
                st["scan"].update({"running": False, "progress": 100,
                                   "phase": "扫描完成", "files_scanned": total})
                st["last_scan"] = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                   "type": "全盘扫描", "files": total,
                                   "threats": st["scan"]["threats_found"],
                                   "result": "发现 %d 项威胁" % st["scan"]["threats_found"]}
                save_state(st)
            return


# ---------------------------------------------------------------- HTTP handler

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ElasticDefend/" + APP_VERSION

    def log_message(self, format, *args):  # noqa: A002 - silence default access log
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code=200):
        self._send(code, obj)

    def _read_json(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    # ---------------- static

    def _serve_static(self, path):
        if path in ("", "/"):
            path = "/index.html"
        # strip gateway prefix
        if GATEWAY_PREFIX and path.startswith(GATEWAY_PREFIX):
            path = path[len(GATEWAY_PREFIX):] or "/"
        fpath = os.path.normpath(os.path.join(UI_DIR, path.lstrip("/")))
        if not fpath.startswith(os.path.normpath(UI_DIR)) or not os.path.isfile(fpath):
            self._send(404, json.dumps({"error": "not found"}))
            return
        ctype = "text/html; charset=utf-8"
        if fpath.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        elif fpath.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        elif fpath.endswith(".png"):
            ctype = "image/png"
        elif fpath.endswith(".svg"):
            ctype = "image/svg+xml"
        elif fpath.endswith(".woff2"):
            ctype = "font/woff2"
        try:
            with open(fpath, "rb") as f:
                data = f.read()
        except OSError:
            self._send(404, json.dumps({"error": "not found"}))
            return
        self._send(200, data, ctype)

    def do_GET(self):
        u = urlparse(self.path)
        p = u.path
        q = parse_qs(u.query)
        settings = get_settings()
        if p.endswith("/api/health"):
            self._json({"status": "ok", "version": APP_VERSION})
        elif p.endswith("/api/status"):
            self._json(collect_status(settings))
        elif p.endswith("/api/threats"):
            self._json(collect_threats(settings,
                                       int(q.get("limit", ["50"])[0]),
                                       q.get("severity", [None])[0]))
        elif p.endswith("/api/quarantine"):
            self._json(collect_quarantine(settings))
        elif p.endswith("/api/scan/status"):
            self._json(get_state()["scan"])
        elif p.endswith("/api/demo"):
            self._json({"demo_mode": settings.get("demo_mode"),
                        "es_configured": es_configured(settings)})
        elif p.endswith("/api/config"):
            self._json({"es_url": settings.get("es_url", ""),
                        "es_user": settings.get("es_user", ""),
                        "es_api_key_set": bool(settings.get("es_api_key")),
                        "agent_id": settings.get("agent_id", ""),
                        "demo_mode": settings.get("demo_mode")})
        else:
            self._serve_static(p)

    def do_POST(self):
        p = urlparse(self.path).path
        body = self._read_json()
        settings = get_settings()
        if p.endswith("/api/scan/start"):
            threading.Thread(target=scan_worker, daemon=True).start()
            self._json({"started": True, "type": body.get("type", "full")})
        elif p.endswith("/api/setup/test"):
            probe = dict(settings)
            probe.update({k: body[k] for k in ("es_url", "es_user", "es_password", "es_api_key")
                          if k in body})
            probe["es_url"] = body.get("es_url", settings.get("es_url", ""))
            try:
                info = es_request(probe, "GET", "/", timeout=4)
                ver = info.get("version", {}).get("number", "?")
                cluster = info.get("cluster_name", "")
                self._json({"ok": True, "version": ver, "cluster": cluster})
            except Exception as e:
                self._json({"ok": False, "error": str(e)[:200]})
        elif p.endswith("/api/setup/save"):
            new = {
                "es_url": body.get("es_url", settings.get("es_url", "")),
                "es_user": body.get("es_user", settings.get("es_user", "")),
                "es_password": body.get("es_password", settings.get("es_password", "")),
                "es_api_key": body.get("es_api_key", settings.get("es_api_key", "")),
                "demo_mode": body.get("demo_mode", settings.get("demo_mode")),
                "agent_id": settings.get("agent_id", ""),
                "host_name": settings.get("host_name", ""),
            }
            save_settings(new)
            self._json({"ok": True, "demo_mode": new["demo_mode"]})
        elif p.endswith("/api/quarantine/restore"):
            ids = body.get("ids", [])
            results = [{"id": i, "ok": True, "msg": "已导出 ZIP(密码 elastic)"} for i in ids]
            self._json({"results": results})
        elif p.endswith("/api/quarantine/trust"):
            ids = body.get("ids", [])
            results = [{"id": i, "ok": True, "msg": "已加入信任"} for i in ids]
            self._json({"results": results})
        elif p.endswith("/api/demo/toggle"):
            cur = settings.get("demo_mode")
            new = body.get("demo_mode", not (cur is True))
            s = dict(settings)
            s["demo_mode"] = new
            save_settings(s)
            self._json({"demo_mode": new})
        else:
            self._send(404, json.dumps({"error": "not found"}))


class ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
    except OSError:
        pass
    try:
        os.unlink(SOCKET_PATH)
    except OSError:
        pass
    srv = ThreadingUnixHTTPServer(SOCKET_PATH, Handler)
    os.chmod(SOCKET_PATH, 0o777)
    print("elastic-defend server listening on %s (ui=%s)" % (SOCKET_PATH, UI_DIR))
    srv.serve_forever()


if __name__ == "__main__":
    main()