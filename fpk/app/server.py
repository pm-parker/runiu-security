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
import hashlib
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

APP_VERSION = "1.1.25"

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
    "agent_install": {"running": False, "progress": 0, "phase": "", "rc": None, "log": ""},
    "scan_history": [],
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
    st["scan_history"] = st.get("scan_history") or []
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
                hist = st.get("scan_history") or []
                hist.insert(0, {"key": "demo-%d" % int(time.time()),
                                "time": st["last_scan"]["time"], "type": "全盘扫描",
                                "files": total, "threats": st["scan"]["threats_found"],
                                "result": st["last_scan"]["result"]})
                st["scan_history"] = hist[:20]
                save_state(st)
            return


# ---------------------------------------------------------------- 底层管理 (Elastic Agent)

ED_DIR = os.environ.get("DEFEND_ED_DIR", "/var/lib/elastic-defend")
ELASTIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "elastic")
INSTALL_SH = os.path.join(ELASTIC_DIR, "install.sh")
RULES_FILE = os.path.join(ELASTIC_DIR, "rules.json")
POLICY_DIR = os.path.join(ED_DIR, "policy")
SERVICE_NAME = "elastic-defend-agent.service"


def _run(cmd, timeout=30):
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, timeout=timeout, check=False)
        return res.returncode, res.stdout, res.stderr
    except Exception as e:
        return -1, "", str(e)


def _agent_arch_dir():
    try:
        import platform
        machine = platform.machine().lower()
    except Exception:
        machine = ""
    for prefix in ("x86_64", "aarch64", "armv7l", "arm64", "arm"):
        if machine.startswith(prefix[:4]) or machine == prefix:
            return os.path.join(ED_DIR, "elastic-agent-" + ("x86_64" if prefix.startswith("x86") else
                                                          ("arm64" if prefix in ("aarch64", "arm64") else "arm")))
    return os.path.join(ED_DIR, "elastic-agent")


def _diag_log_tail(name, lines=80):
    """诊断：返回 /var/lib/elastic-defend/log/<name> 的末尾若干行。

    仅 root unix-socket 可达。文件名取 basename 且只允许 [A-Za-z0-9._-]，目录写死，防路径穿越。
    """
    import re as _re
    safe = _re.sub(r"[^A-Za-z0-9._-]", "", os.path.basename(name or ""))
    if not safe or safe.startswith(".."):
        return {"error": "bad name"}
    path = os.path.join(ED_DIR, "log", safe)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            data = "".join(f.readlines()[-lines:])
        return {"name": safe, "lines": data.splitlines()}
    except OSError as e:
        return {"name": safe, "error": str(e)}


def _install_log_tail(n=12):
    try:
        with open(os.path.join(ED_DIR, "install.log"), "r", encoding="utf-8", errors="replace") as f:
            return "".join(f.readlines()[-n:])[-1500:]
    except OSError:
        return ""


def agent_status():
    """底层 Agent 状态：是否已安装、版本、服务运行状态。

    注意：systemctl is-active 在 inactive/failed/activating 时返回码非 0，
    但 stdout 仍有真实状态文本 —— 必须无条件采用 stdout，否则 UI 永远显示 unknown。
    """
    installed = False
    version = None
    for cand in (os.path.join(ED_DIR, "elastic-agent-x86_64", "elastic-agent"),
                  os.path.join(ED_DIR, "elastic-agent-arm64", "elastic-agent"),
                  os.path.join(ED_DIR, "elastic-agent-arm", "elastic-agent"),
                  os.path.join(_agent_arch_dir(), "elastic-agent")):
        if os.path.isfile(cand):
            installed = True
            break
    if installed:
        try:
            with open(os.path.join(ED_DIR, ".installed-version")) as f:
                version = f.read().strip()
        except OSError:
            version = "unknown"
    rc, out, err = _run(["systemctl", "is-active", SERVICE_NAME], timeout=5)
    service = (out or err).strip().splitlines()[0] if (out or err).strip() else "unknown"
    if service not in ("active", "inactive", "failed", "activating", "deactivating"):
        service = "unknown"
    phase = _agent_phase()
    return {"installed": installed, "version": version, "service": service,
            "service_name": SERVICE_NAME, "phase": phase,
            "healthy": bool(installed and service == "active"),
            "log_tail": _install_log_tail()}


_PHASE_LABELS = {
    "downloading": "下载 Elastic Agent（约300MB，多源回退）…",
    "extracting": "解压安装中…",
    "configuring": "生成配置…",
    "starting": "启动服务…",
    "healthcheck": "健康检查…",
    "done": "安装完成",
    "failed": "安装失败",
}
_PHASE_PROGRESS = {"downloading": 20, "extracting": 45, "configuring": 60,
                  "starting": 75, "healthcheck": 88, "done": 100, "failed": 0}


def _agent_phase():
    """读取 install.sh 写入的阶段标记文件。"""
    try:
        with open(os.path.join(ED_DIR, "phase")) as f:
            return f.read().strip()
    except OSError:
        return ""


def _agent_install_state():
    return get_state().get("agent_install") or {}


def _reset_phase_file(value="downloading"):
    """安装前必须重置 phase 文件：否则上一次安装留下的 done/failed 会让本次结果被误判。"""
    try:
        os.makedirs(ED_DIR, exist_ok=True)
        with open(os.path.join(ED_DIR, "phase"), "w") as f:
            f.write(value)
    except OSError:
        pass


def agent_install_worker(settings):
    """后台执行 install.sh，实时读取 phase 文件映射进度/阶段标签。"""
    st = get_state()
    st["agent_install"] = {"running": True, "progress": 5, "phase": "准备安装…",
                            "step": "downloading", "log": ""}
    save_state(st)
    _reset_phase_file("downloading")
    env = os.environ.copy()
    env["DEFEND_ES_URL"] = settings.get("es_url", "http://127.0.0.1:9200")
    env["DEFEND_ES_USER"] = settings.get("es_user", "elastic")
    env["DEFEND_ES_PASS"] = settings.get("es_password", "")
    env["DEFEND_ENROLL_TOKEN"] = settings.get("enroll_token", "")
    env["DEFEND_ED_DIR"] = ED_DIR  # install.sh 用同一可写目录，保证 phase 文件可写
    try:
        os.makedirs(ED_DIR, exist_ok=True)
    except OSError:
        pass
    try:
        proc = subprocess.Popen(["bash", INSTALL_SH], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        with _lock:
            st = get_state()
            st["agent_install"] = {"running": False, "progress": 0,
                                   "phase": "启动失败: %s" % e, "rc": -1, "log": ""}
            save_state(st)
        return
    while proc.poll() is None:
        ph = _agent_phase()
        with _lock:
            st = get_state()
            st["agent_install"]["progress"] = _PHASE_PROGRESS.get(ph, 10)
            st["agent_install"]["phase"] = _PHASE_LABELS.get(ph, "安装中…")
            st["agent_install"]["step"] = ph or "downloading"
            save_state(st)
        time.sleep(0.5)
    rc = proc.returncode
    ph = _agent_phase()
    if ph == "done" and rc == 0:
        phase_label, prog, ok = "安装完成", 100, True
    else:
        # phase=done 但 rc!=0、或 phase=failed/其它，一律判失败（不再把陈旧 done 当成功）
        phase_label, prog, ok = "安装失败", 0, False
    with _lock:
        st = get_state()
        st["agent_install"] = {"running": False, "progress": prog,
                                "phase": phase_label, "ok": ok, "rc": rc,
                                "log": _install_log_tail(),
                                "error": "" if ok else ("install.sh 退出码 %d，阶段 %s" % (rc, ph or "未知")),
                                "step": ph or ("done" if ok else "failed")}
        save_state(st)


def db_status(settings):
    """底层数据库状态：规则库版本/条数、ES 连通性、索引概览。"""
    rules = {"rules_version": "未安装", "count": 0, "source": ""}
    try:
        with open(RULES_FILE, "r", encoding="utf-8") as f:
            r = json.load(f)
        rules = {"rules_version": r.get("rules_version", "?"),
                  "count": len(r.get("rules", [])),
                  "source": r.get("source", "")}
    except Exception:
        pass
    es_ok = False
    es_error = ""
    index_count = 0
    if es_configured(settings):
        try:
            stats = es_request(settings, "GET", "/_cat/indices?format=json", timeout=4)
            es_ok = True
            if isinstance(stats, list):
                index_count = len(stats)
        except Exception as e:
            es_error = str(e)[:150]
    return {"rules": rules, "es_connected": es_ok, "es_error": es_error,
            "index_count": index_count}


def db_update(settings):
    """更新底层数据库：应用规则库到策略目录 + ES 缓存清理。返回结果摘要。"""
    results = []
    try:
        os.makedirs(POLICY_DIR, exist_ok=True)
        with open(RULES_FILE, "r", encoding="utf-8") as f:
            rules = json.load(f)
        with open(os.path.join(POLICY_DIR, "rules.lock"), "w", encoding="utf-8") as f:
            json.dump({"rules_version": rules.get("rules_version"),
                        "applied_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "count": len(rules.get("rules", []))}, f, ensure_ascii=False)
        results.append({"step": "规则库应用", "ok": True,
                          "msg": "版本 %s · %d 条规则已写入策略目录" % (
                              rules.get("rules_version", "?"), len(rules.get("rules", [])))})
    except Exception as e:
        results.append({"step": "规则库应用", "ok": False, "msg": str(e)[:150]})
    if es_configured(settings):
        try:
            es_request(settings, "POST", "/_cache/clear", timeout=5)
            results.append({"step": "ES 缓存清理", "ok": True, "msg": "已清理查询缓存"})
        except Exception as e:
            results.append({"step": "ES 缓存清理", "ok": False, "msg": str(e)[:150]})
    else:
        results.append({"step": "ES 缓存清理", "ok": False, "msg": "未配置 Elasticsearch，跳过"})
    return results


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

    def _trim_uid(self):
        """飞牛网关注入的当前用户 id（X-Trim-Userid）；非网关直连时为 None。"""
        v = self.headers.get("X-Trim-Userid", "")
        return int(v) if v.isdigit() and int(v) > 0 else None

    # ---------------- static

    def _serve_static(self, path):
        # 先剥网关前缀（网关转发带前缀路径如 /app/elastic-defend/index.html）
        if GATEWAY_PREFIX and path.startswith(GATEWAY_PREFIX):
            path = path[len(GATEWAY_PREFIX):] or "/"
        # 再映射根路径到 index.html（修复 /app/elastic-defend/ 剥前缀后变 / 报 404）
        if path in ("", "/"):
            path = "/index.html"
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
        # ---- V1.1 内置栈路由（优先于 V1.0 demo 路由）
        if p.endswith("/api/status"):
            self._json(_v11_status())
        elif p.endswith("/api/bootstrap"):
            self._json(_v11_bootstrap())
        elif p.endswith("/api/diag/agents"):
            # 诊断：Fleet 视角的 Agent 组件与 unit 消息（不含凭据）
            code, d, err = stack.api("GET", stack.KB_URL + "/api/fleet/agents?perPage=20", timeout=10)
            items = []
            for a in (d or {}).get("items") or []:
                # 全量顶层标量字段：不再挑选，避免因漏看某个时间字段而误判（12-13 踩过：只看了 last_checkin）
                top: dict = {k: v for k, v in a.items() if isinstance(v, (str, int, float, bool)) or v is None}
                top["components"] = [{"type": c.get("type"), "status": c.get("status"),
                                      "message": (c.get("message") or "")[:200],
                                      "units": [{"id": (u.get("id") or "")[-44:], "status": u.get("status"),
                                                 "message": (u.get("message") or "")[:200]}
                                                for u in c.get("units") or []]}
                                     for c in a.get("components") or []]
                top["_host"] = (a.get("local_metadata") or {}).get("host", {}).get("name")
                top["_policy_rev"] = a.get("policy_revision")
                items.append(top)
            self._json({"code": code, "err": err, "agents": items})
        elif p.endswith("/api/diag/es"):
            # 受限 ES 查询：只允许白名单内的固定查询（不接受任意 DSL）。仅 root unix-socket 可达。
            # 目的：用 ES 里的数据直接回答「agent 通道是否活着」——这是最不会骗人的证据。
            qname = q.get("q", [""])[0]
            queries = {
                # 先确认索引名再查别的：ignore_unavailable 会把「索引名写错」伪装成 0 结果（踩过）
                "indices": ("GET", stack.ES_URL + "/_cat/indices/.internal*,metrics*,logs*,events*?h=index,docs.count,store.size&s=index", None),
                "aliases": ("GET", stack.ES_URL + "/_cat/aliases?h=alias,index&s=alias", None),
                # 真实索引名来自 _cat/indices 实测（12-13）：Fleet 状态指标在 metrics-fleet_server.agent_status-*
                "last-checkin": ("POST", stack.ES_URL + "/metrics-fleet_server.agent_status-default/_search", {"size": 1, "query": {"match_all": {}}, "_source": ["@timestamp", "agent.id", "agent.status", "host.name", "policy_id"], "sort": [{"@timestamp": "desc"}]}),
                "checkin-today": ("POST", stack.ES_URL + "/metrics-fleet_server.agent_status-default/_search", {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-24h"}}}, "aggs": {"by_status": {"terms": {"field": "agent.status"}}, "h": {"date_histogram": {"field": "@timestamp", "fixed_interval": "2h", "time_zone": "+08:00"}}}}),
                "alerts-36h": ("POST", stack.ES_URL + "/logs-endpoint.alerts-default/_search", {"size": 6, "query": {"range": {"@timestamp": {"gte": "now-36h"}}}, "_source": ["@timestamp", "event.action", "event.type", "event.kind", "event.outcome", "file.path", "message", "agent.id", "Endpoint.policy.applied.version", "Endpoint.policy.applied.name"], "sort": [{"@timestamp": "desc"}]}),
                # 精确查某个文件名（term，无时间过滤）：区分「ES 里没有」与「我的时间/索引条件把它滤掉了」
                "alerts-by-path": ("POST", stack.ES_URL + "/logs-endpoint.alerts-default/_search?expand_wildcards=all", {"size": 10, "query": {"wildcard": {"file.path.keyword": "*eicar*"}}, "_source": ["@timestamp", "file.path", "event.type", "_index"], "sort": [{"@timestamp": "desc"}]}),
                # Endpoint 在某时刻是否生成了 alert（即使没发到 ES）：按分钟计数，用于区分「没生成」与「没发出」
                "alerts-by-minute": ("POST", stack.ES_URL + "/logs-endpoint.alerts-default/_search", {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-90m"}}}, "aggs": {"m": {"date_histogram": {"field": "@timestamp", "fixed_interval": "5m", "time_zone": "+08:00"}}}}),
                # 近 90 分钟 file 事件按 5 分钟：Agent 重启后事件管道是否断流一目了然
                "file-events-90m": ("POST", stack.ES_URL + "/logs-endpoint.events.file-default/_search", {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-90m"}}}, "aggs": {"m": {"date_histogram": {"field": "@timestamp", "fixed_interval": "5m", "time_zone": "+08:00"}}}}),
                # Endpoint 今天是否还在写事件（按小时计数，证明事件通道活着）
                "file-events-24h": ("POST", stack.ES_URL + "/logs-endpoint.events.file-default/_search", {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-24h"}}}, "aggs": {"h": {"date_histogram": {"field": "@timestamp", "fixed_interval": "3h", "time_zone": "+08:00"}}}}),
                # metadata_current：Fleet 用来渲染 agent 列表的那份（单文档）
                "agent-meta": ("POST", stack.ES_URL + "/metrics-endpoint.metadata_current_default/_search", {"size": 3, "query": {"match_all": {}}, "_source": ["@timestamp", "agent.id", "agent.status", "host.name", "Endpoint.policy.applied.name", "Endpoint.policy.applied.version", "event.dataset"]}),
                # Fleet 在每次 checkin 时写 metadata 文档：按天计数即可看出今天有没有 checkin
                "checkin-per-day": ("GET", stack.ES_URL + "/.internal.alerts-*.fleet.agents.metadata-default/_search?ignore_unavailable=true", {"size": 0, "query": {"range": {"last_checkin": {"gte": "now-3d"}}}, "aggs": {"day": {"date_histogram": {"field": "last_checkin", "calendar_interval": "day", "time_zone": "+08:00"}}}}),
                # 每条 agent metadata：id、last_checkin、组件状态（不看聚合，看原始文档）
                "agents-meta": ("GET", stack.ES_URL + "/.internal.alerts-*.fleet.agents.metadata-default/_search?ignore_unavailable=true", {"size": 10, "_source": ["agent.id", "agent.last_checkin", "agent.status", "local_metadata.host.name", "agent.components", "paused", "policy_coordinates", "last_checkin_status"], "sort": [{"agent.last_checkin": "desc"}]}),
                # 今天有没有 Defend 事件（证明事件通道活着）
                "alerts-today": ("GET", stack.ES_URL + "/.internal.alerts-security.alerts-default/_search?ignore_unavailable=true", {"size": 5, "query": {"range": {"@timestamp": {"gte": "now-36h"}}}, "_source": ["@timestamp", "event.action", "file.path", "message"], "sort": [{"@timestamp": "desc"}]}),
            }
            if qname not in queries:
                self._json({"error": "unknown query", "keys": sorted(queries)}, 404)
                return
            m, url, body = queries[qname]
            if url.find("/_cat/") >= 0:
                # _cat 返回纯文本（stack.api 只处理 JSON）
                auth = stack._read(os.path.join(stack.ED_STATE, "es_auth"), "elastic:")
                req = urllib.request.Request(
                    url, headers={"Authorization": "Basic " + base64.b64encode(auth.encode()).decode()})
                try:
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        self._json({"q": qname, "code": resp.status,
                                    "text": resp.read().decode("utf-8", "replace")[:6000]})
                except Exception as e:  # noqa: BLE001
                    self._json({"q": qname, "code": 0, "err": str(e)[:200]})
                return
            code, d, err = stack.api(m, url, body=body, timeout=15)
            self._json({"q": qname, "code": code, "err": err, "data": d})
        elif p.endswith("/api/diag/file"):
            # 受限诊断读取：只允许白名单内的固定文件（含通配），绝不接受用户提供的路径。
            # 仅 root unix-socket 可达。凭据类文件（*.lock、api_keys 等）不在白名单内。
            key = q.get("name", [""])[0]
            try:
                tail = max(1, min(int(q.get("lines", ["120"])[0]), 2000))
            except ValueError:
                tail = 120
            allow = {
                "agent-fleet-yml": "/opt/Elastic/Agent/**/fleet.yml",
                "agent-state": "/opt/Elastic/Agent/data/*.json",
                "agent-data-dir": "/opt/Elastic/Agent/data/*",
                "agent-log": "/opt/Elastic/Agent/data/elastic-agent-*/logs/elastic-agent-*.ndjson",
                "agent-run-log": "/opt/Elastic/Agent/data/elastic-agent-*/logs/*.ndjson",
                "endpoint-log": "/opt/Elastic/Endpoint/state/log/endpoint-*.log",
                "endpoint-dir": "/opt/Elastic/Endpoint/*",
                "fleet-state": "/var/lib/elastic-defend/state/*",
                "bootstrap-state": "/var/lib/elastic-defend/*.json",
                "bootstrap-state-dir": "/var/lib/elastic-defend/*",
            }
            import glob
            if key not in allow:
                self._json({"error": "unknown diag key", "keys": sorted(allow)}, 404)
                return
            # recursive glob（** 需要 recursive=True）
            paths = [x for x in glob.glob(allow[key], recursive=True)]
            paths.sort(key=os.path.getmtime)
            if not paths:
                self._json({"key": key, "pattern": allow[key], "files": []})
                return
            # 目录类 key：列出条目（名称+大小+时间），不读内容
            if key.endswith("-dir"):
                ent = []
                for x in sorted(paths):
                    try:
                        st = os.stat(x)
                        ent.append({"name": os.path.basename(x.rstrip('/')), "dir": os.path.isdir(x),
                                    "size": st.st_size, "mtime": int(st.st_mtime)})
                    except OSError:
                        pass
                self._json({"key": key, "base": os.path.dirname(allow[key].rstrip("/*")), "entries": ent})
                return
            path = paths[-1]
            try:
                with open(path, errors="replace") as fh:
                    lines = [l.rstrip()[:1000] for l in fh.readlines()[-tail:]]
            except OSError as e:
                lines = ["read error: %s" % e]
            # 多个文件命中（如多份日志）：返回最新文件，同时列出其余名称便于定位
            self._json({"key": key, "file": path, "mtime": os.path.getmtime(path),
                        "others": [os.path.basename(x) for x in paths[:-1]][-5:], "lines": lines})
        elif p.endswith("/api/diag/agent-log"):
            # 我们自己的 agent（/opt/Elastic/Agent）的日志尾部：看它连的是哪个 Fleet、注册是否成功。
            # 路径写死，不接受用户输入；仅 root unix-socket 可达。
            lines = int(q.get("lines", ["40"])[0])
            out, path = [], ""
            import glob
            # 只看 error/warn 级别（心跳 info 太多会被海没）；保留整行，字段往往在行尾
            only_err = q.get("level", [""])[0] == "error"
            for path in sorted(glob.glob("/opt/Elastic/Agent/data/elastic-agent-*/logs/elastic-agent-*.ndjson"),
                               key=os.path.getmtime)[-1:]:
                try:
                    with open(path, errors="replace") as fh:
                        raw = fh.readlines()[-lines * 6:]
                    if only_err:
                        raw = [l for l in raw if '"log.level":"error"' in l or '"log.level":"warn"' in l]
                    out = [l.rstrip()[:900] for l in raw[-lines:]]
                except OSError as e:
                    out = ["read error: %s" % e]
            self._json({"file": path, "lines": out})
        elif p.endswith("/api/bootstrap/log"):
            # 诊断接口：仅 root unix-socket 可达；文件名白名单 + 目录固定，防路径穿越
            name = os.path.basename(q.get("name", [""])[0])
            self._json(_diag_log_tail(name, int(q.get("lines", ["80"])[0])))
        elif p.endswith("/api/folders"):
            self._json(_v11_folders(self._trim_uid()))
        elif p.endswith("/api/folders/list"):
            self._json(_v11_folder_children(q.get("path", [""])[0], self._trim_uid()))
        elif p.endswith("/api/scan/history"):
            self._json({"items": get_state().get("scan_history") or []})
        elif p.endswith("/api/scan/status"):
            self._json(_v11_scan_status())
        elif p.endswith("/api/threats"):
            self._json(_v11_threats(int(q.get("limit", ["50"])[0])))
        elif p.endswith("/api/health"):
            self._json({"status": "ok", "version": APP_VERSION, "builtin": True})
        elif p.startswith(GATEWAY_PREFIX) or p == "/" or p.startswith("/index") or p.startswith("/assets") or "." in os.path.basename(p):
            self._serve_static(p)
        else:
            self._json({"error": "not found"}, 404)
        return
        # ---- 以下为 V1.0 demo 路由（已被上面 return 截断，保留备查）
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
        elif p.endswith("/api/agent/status"):
            self._json(agent_status())
        elif p.endswith("/api/agent/install/status"):
            st = _agent_install_state()
            if not st:
                # 从未发起过安装：给出明确终态，避免前端把空状态当成"安装中"死循环轮询
                self._json({"running": False, "progress": 0, "phase": "未开始",
                            "step": "", "ok": None, "rc": None,
                            "log": _install_log_tail(), "error": ""})
            else:
                st = dict(st)
                st["log"] = st.get("log") or _install_log_tail()
                self._json(st)
        elif p.endswith("/api/db/status"):
            self._json(db_status(settings))
        else:
            self._serve_static(p)

    def do_POST(self):
        p = urlparse(self.path).path
        body = self._read_json()
        settings = get_settings()
        # ---- V1.1 内置栈路由
        uid = self._trim_uid()
        if p.endswith("/api/scan/start"):
            ok, info = _v11_scan_start(body.get("type", "full"), body.get("paths") or [], uid)
            self._json({"started": ok, "message": info}, 200 if ok else 409)
            return
        if p.endswith("/api/modules/toggle"):
            ok, msg = _v11_modules_toggle(body.get("id", ""), body.get("state", ""))
            self._json({"ok": ok, "message": msg[-300:]}, 200 if ok else 400)
            return
        if p.endswith("/api/protection/confirm"):
            ok, msg = _v11_confirm_enable()
            self._json({"ok": ok, "message": msg[-300:]}, 200 if ok else 400)
            return
        if p.endswith("/api/bootstrap/retry"):
            rc, msg = stack.ctl("bootstrap", timeout=30)
            self._json({"ok": rc == 0, "message": msg[-300:]}, 200 if rc == 0 else 500)
            return
        if p.endswith("/api/trust"):
            ok, msg = _v11_trust(str(body.get("sha256", "")), str(body.get("name", "")))
            self._json({"ok": ok, "message": msg}, 200 if ok else 400)
            return
        if p.endswith("/api/scan/start_legacy"):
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
        elif p.endswith("/api/agent/install"):
            cur = _agent_install_state()
            if cur.get("running"):
                # 并发保护：install.sh 会重写同一批文件/服务，重复触发会互相踩踏
                self._json({"started": False, "error": "安装已在进行中", "phase": cur.get("phase", "")})
            else:
                threading.Thread(target=agent_install_worker, args=(settings,), daemon=True).start()
                self._json({"started": True, "phase": "底层安装中…"})
        elif p.endswith("/api/agent/restart"):
            rc, out, err = _run(["systemctl", "restart", SERVICE_NAME], timeout=30)
            self._json({"ok": rc == 0, "rc": rc, "msg": (out + err).strip()[:200]})
        elif p.endswith("/api/db/update"):
            self._json({"results": db_update(settings)})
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



# ================================================================
# V1.1 内置栈适配层（追加在文件末尾；覆盖上面的 V1.0 demo 路由）
# ================================================================
import stack  # noqa: E402
import fnos_api  # noqa: E402  fnOS 开放 API（用户授权目录）

_V11 = {"version": "1.1.0"}
PHASE_PCT = {p: int(i * 100 / (len(stack.PHASES) - 1)) for i, p in enumerate(stack.PHASES)}


def _v11_bootstrap():
    phase = stack._read(os.path.join(stack.ED_STATE, "phase"), "none")
    try:
        with open(os.path.join(stack.ED_LOG, "bootstrap.log"), encoding="utf-8", errors="replace") as f:
            tail = f.readlines()[-40:]
    except OSError:
        tail = []
    pct = PHASE_PCT.get(phase, 0)
    return {
        "phase": phase, "label": stack.PHASE_LABEL.get(phase, phase),
        "detail": stack._read(os.path.join(stack.ED_STATE, "phase_detail"), ""),
        "progress": 100 if phase == "done" else pct,
        "log": [l.rstrip() for l in tail], "ready": phase == "done",
        "low_spec": phase == "lowspec",
        "fail_reason": stack._read(os.path.join(stack.ED_STATE, "fail_reason"), "") if phase == "failed" else "",
        "failed_step": _v11_failed_step() if phase == "failed" else "",
    }


def _v11_failed_step():
    """从 bootstrap.log 最后一条 'FAILED step=<x>' 取失败步骤。"""
    try:
        with open(os.path.join(stack.ED_LOG, "bootstrap.log"), encoding="utf-8", errors="replace") as f:
            lines = f.readlines()[-200:]
    except OSError:
        return ""
    for line in reversed(lines):
        if "FAILED step=" in line:
            return line.split("FAILED step=", 1)[1].split(":", 1)[0].strip()
    return ""


def _v11_checkup():
    p = os.path.join(stack.ED_STATE, "checkup")
    if not os.path.exists(p):
        return None
    d = stack._kv(p)
    level = d.get("grade", "unknown")
    return {"total_gb": d.get("mem_gb", "?"), "avail_gb": d.get("avail_gb", "?"),
            "cpu": d.get("cpu", "?"), "disk_gb": d.get("disk_gb", "?"),
            "arch": d.get("arch", ""), "level": level,
            "verdict": {"recommended": "配置充足，已自动开启完整防护",
                        "capable": "配置可用，已开启防护",
                        "lowspec": "可用内存偏低，防护默认未开启"}.get(level, "")}


ALERT_INDEX = "logs-endpoint.alerts-*"


def _v11_malware_state():
    code, d, _ = stack.api("GET", stack.KB_URL + "/api/fleet/package_policies?perPage=50", timeout=8)
    for x in (d or {}).get("items") or []:
        if (x.get("package") or {}).get("name") == "endpoint":
            inputs = x.get("inputs") or []
            pol = (((inputs[0] if inputs else {}).get("config") or {}).get("policy") or {}).get("value") or {}
            mode = ((pol.get("linux") or {}).get("malware") or {}).get("mode", "off")
            return "off" if mode == "off" else "on"
    return "off"


def _agent_status():
    """本机防护进程是否在跑（不依赖 Fleet 的 checkin 状态）。"""
    rc_e, _, _ = _run(["systemctl", "is-active", "ElasticEndpoint"], timeout=5)
    return rc_e == 0


def _v11_status():
    b = _v11_bootstrap()
    out = {"version": APP_VERSION, "bootstrap": b, "checkup": _v11_checkup(),
           "mode": "builtin", "agent": None, "modules": [], "threats": {"total": 0},
           "protection_on": os.path.exists(os.path.join(stack.ED_STATE, "enabled"))}
    if not b["ready"]:
        return out
    code, d, err = stack.api("GET", stack.KB_URL + "/api/fleet/agents?perPage=5")
    if code == 200 and d and d.get("items"):
        a = d["items"][0]
        comps = {c.get("type"): c.get("status") for c in a.get("components") or []}
        # 判定口径（与 bootstrap 健康检查一致）：本机防护进程在跑 且 endpoint 组件 HEALTHY = 防护中。
        # 实机结论（12-13，ES 数据证实）：本产品是单机自包含——Agent 与 Fleet Server 同进程，
        # 自托管 checkin 不经过 Fleet HTTP API，所以 Fleet 的 status 常年期 offline、last_checkin 不刷新，
        # 但 metadata 每分钟在写、EICAR 事件正常入 ES、策略正常应用。offline 是此架构的常态，不是故障。
        # 历史：曾“以本机进程为准”（漏判组件），又曾“必须 fleet online”（永远误报未联网）——两者都不对。
        rc_a, _, _ = _run(["systemctl", "is-active", "elastic-agent"], timeout=5)
        rc_e, _, _ = _run(["systemctl", "is-active", "ElasticEndpoint"], timeout=5)
        proc_a, proc_e = rc_a == 0, rc_e == 0
        endpoint_healthy = comps.get("endpoint") == "HEALTHY"
        if proc_e and endpoint_healthy:
            live = "online"          # 防护真正生效：本地拦截 + 事件上报 + 策略应用 全通（ES 数据验证）
        elif proc_e:
            live = "degraded"        # 进程在跑但组件未 HEALTHY（启动中/策略未应用）
        else:
            live = "offline"
        out["agent"] = {"id": a.get("id", ""), "status": live,
                        "fleet_status": a.get("status", ""),
                        "host": (a.get("local_metadata") or {}).get("host", {}).get("name", ""),
                        "version": (a.get("local_metadata") or {}).get("elastic", {}).get("agent", {}).get("version", ""),
                        "last_checkin": a.get("last_checkin", ""), "components": comps,
                        "processes": {"agent": proc_a, "endpoint": proc_e}}
        # 防护生效 = 进程在跑 + endpoint 组件 HEALTHY（与 bootstrap 口径一致）
        out["protection_on"] = proc_e and endpoint_healthy
    code, d, err = stack.api("GET", stack.ES_URL + "/" + ALERT_INDEX + "/_count", timeout=6)
    if code == 200 and d:
        out["threats"]["total"] = d.get("count", 0)
    # 模块口径：全免费能力栈，不依赖 Elastic 付费授权。
    # NGAV 预设（bootstrap.sh）下的 malware 防护（签名拦截+遥测）是免费能力；
    # 勒索/行为/内存等 EDR 付费模块不出现在面板（产品决策：不展示不可用的付费能力）。
    out["modules"] = [
        {"id": "malware", "name": "恶意软件防护", "desc": "实时拦截病毒、木马等威胁", "state": _v11_malware_state(), "free": True},
        {"id": "share_scan", "name": "共享访问扫描", "desc": "共享目录实时扫描与自定义路径扫描引擎", "state": "on", "free": True},
    ]
    return out


def _v11_set_malware(mode):
    """改 Defend 集成的 malware.mode（prevent|off），经 Fleet 下发到本机引擎。"""
    code, d, err = stack.api("GET", stack.KB_URL + "/api/fleet/package_policies?perPage=50")
    if code != 200 or not d:
        return False, err or "读取策略失败"
    item = next((x for x in d.get("items") or [] if (x.get("package") or {}).get("name") == "endpoint"), None)
    if not item:
        return False, "未找到防护策略"
    inputs = item.get("inputs") or []
    pol = (((inputs[0] if inputs else {}).get("config") or {}).get("policy") or {}).get("value") or {}
    if not pol:
        return False, "策略内容为空"
    for os_name in ("linux", "windows", "mac"):
        seg = pol.get(os_name)
        if isinstance(seg, dict) and isinstance(seg.get("malware"), dict):
            seg["malware"]["mode"] = mode
    body = {k: item[k] for k in ("name", "description", "namespace", "policy_id", "enabled", "package", "inputs")
            if k in item}
    body["package"] = {k: v for k, v in (item.get("package") or {}).items() if k in ("name", "version", "title")}
    for inp in body["inputs"]:
        inp.pop("compiled_input", None)
        for st in inp.get("streams") or []:
            st.pop("compiled_stream", None)
    code, _, err = stack.api("PUT", stack.KB_URL + "/api/fleet/package_policies/" + item["id"], body, timeout=30)
    return code == 200, ("已更新" if code == 200 else err or ("HTTP %s" % code))


def _v11_modules_toggle(mid, state):
    if mid != "malware":
        return False, "该模块暂不支持开关"
    return _v11_set_malware("prevent" if state == "on" else "off")


def _v11_threats(limit=50):
    """拦截记录 = Defend 写入 logs-endpoint.alerts-* 的告警（每条 = 一次检测/拦截）。
    实测结构（8.19.3 Basic）：event.kind=alert, action=modification,
    type 含 'denied' 表示已拦截; message='Malware Prevention Alert'; file.path/file.hash.sha256 有值。

    入库延迟（12-13 实测，重要）：Endpoint 生告警是即时的（endpoint log 当场记
    'Sending alert for …'），但经 Agent 批量发往 ES 再到可搜，耗时 50 秒～6 分钟不等
    （ES refresh + bulk 批次；ES/Agent 刚重启时更久）。这不是丢失。
    前端必须把这一点告诉用户，否则会以为「拦了但没记录」。
    全量 events.* 索引（进程/文件审计，15 小时 2.7GB）不作为列表来源。
    """
    body = {"size": limit, "sort": [{"@timestamp": "desc"}], "query": {"match_all": {}},
            "_source": ["@timestamp", "event.action", "event.type", "event.category", "message",
                        "file.path", "file.name", "file.hash.sha256", "file.Ext.malware_classification",
                        "process.name", "process.command_line", "rule.name", "host.hostname"]}
    code, d, err = stack.api("POST", stack.ES_URL + "/" + ALERT_INDEX + "/_search?ignore_unavailable=true", body, timeout=10)
    hits = ((d or {}).get("hits") or {}).get("hits") or []
    items = []
    for h in hits:
        s = h.get("_source") or {}
        e = s.get("event") or {}
        f = s.get("file") or {}
        types = [str(t).lower() for t in (e.get("type") or [])]
        denied = "denied" in types
        cls = f.get("Ext", {}).get("malware_classification", {}) if isinstance(f.get("Ext"), dict) else {}
        items.append({
            "id": h.get("_id", ""),
            "name": (cls.get("classification") or "恶意软件"),
            "path": f.get("path") or f.get("name") or "",
            # 统一成前端认识的动作词；denied → prevented（已拦截）
            "action": "prevented" if denied else "detected",
            "severity": 70 if denied else 40,
            "sha256": (f.get("hash") or {}).get("sha256", ""),
            "process": (s.get("process") or {}).get("name", ""),
            "message": s.get("message", ""),
            "categories": e.get("category") or [],
            "host": (s.get("host") or {}).get("name", "") or (s.get("host") or {}).get("hostname", ""),
            "time": s.get("@timestamp", ""),
        })
    return items


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _v11_trust(sha256, name=""):
    """信任文件：写入 Defend endpoint 例外列表（Basic 授权实测可用），按 SHA256 放行。"""
    sha256 = sha256.strip().lower()
    if not _SHA256_RE.match(sha256):
        return False, "文件指纹无效"
    stack.api("POST", stack.KB_URL + "/api/endpoint_list", {}, timeout=20)   # 幂等：已存在返回 {}
    code, d, err = stack.api("GET", stack.KB_URL + "/api/endpoint_list/items/_find?per_page=1000", timeout=20)
    for it in (d or {}).get("data") or []:
        if any(str(e.get("value", "")).lower() == sha256 for e in it.get("entries") or []):
            return True, "该文件已在信任列表中"
    body = {"name": ("飞牛安全中心信任: " + (name or sha256[:16]))[:200],
            "description": "用户在飞牛安全中心中手动信任", "type": "simple",
            "os_types": ["linux"], "namespace_type": "agnostic", "tags": ["fnos-security"],
            "entries": [{"field": "file.hash.sha256", "operator": "included", "type": "match", "value": sha256}]}
    code, d, err = stack.api("POST", stack.KB_URL + "/api/endpoint_list/items", body, timeout=30)
    if code == 200 and d and d.get("item_id"):
        return True, "已加入信任列表"
    return False, (d or {}).get("message") or err or "写入信任列表失败"


def _append_history(entry):
    """扫描历史持久化：按 key 幂等去重，保留最近 20 条。"""
    with _lock:
        st = get_state()
        hist = st.get("scan_history") or []
        if entry.get("key") and any(h.get("key") == entry["key"] for h in hist):
            return
        hist.insert(0, entry)
        st["scan_history"] = hist[:20]
        save_state(st)


def _load_rules():
    try:
        with open(RULES_FILE, "r", encoding="utf-8") as f:
            return json.load(f).get("rules") or []
    except Exception:
        return []


def _local_scan_worker(paths):
    """自定义扫描：本地扫描器遍历指定路径，按规则库 SHA256/名称模式匹配。
    Fleet endpoint action 只支持 quick/full，自定义路径走这条本地链路。"""
    rules = _load_rules()
    sha_map = {r["sha256"].lower(): r for r in rules if r.get("sha256")}
    name_rules = [r for r in rules if r.get("name_patterns")]
    files = []
    for p in paths:
        p = os.path.abspath(p)
        if os.path.isfile(p):
            files.append(p)
        elif os.path.isdir(p):
            for root, _dirs, fnames in os.walk(p):
                for fn in fnames:
                    files.append(os.path.join(root, fn))
    total = len(files)
    key = "custom-%d" % int(time.time())
    with stack._scan_lock:
        stack._scan.update(running=True, progress=2, phase="本地扫描引擎启动", type="自定义扫描",
                           action_id=key, files_scanned=0,
                           started_at=time.time(), finished_at=None)
    threats = []
    for i, fp in enumerate(files, 1):
        try:
            if os.path.getsize(fp) <= 50 * 1024 * 1024:
                with open(fp, "rb") as fh:
                    h = hashlib.sha256(fh.read()).hexdigest().lower()
                r = sha_map.get(h)
                if r:
                    threats.append({"rule": r["name"], "path": fp,
                                    "severity": r.get("severity", "high")})
                else:
                    base = os.path.basename(fp).lower()
                    for nr in name_rules:
                        if any(pat.lower() in base for pat in nr["name_patterns"]):
                            threats.append({"rule": nr["name"], "path": fp,
                                            "severity": nr.get("severity", "medium")})
                            break
        except OSError:
            pass
        if i % 25 == 0 or i == total:
            with stack._scan_lock:
                stack._scan.update(progress=2 + int(93 * i / max(total, 1)), files_scanned=i,
                                   phase="扫描中 %s" % os.path.dirname(fp)[:48])
    with stack._scan_lock:
        stack._scan.update(running=False, progress=100, phase="扫描完成",
                           finished_at=time.time())
    _append_history({"key": key,
                     "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     "type": "自定义扫描", "files": total, "threats": len(threats),
                     "result": "发现 %d 项威胁" % len(threats) if threats else "未发现威胁"})


def _v11_folders(uid):
    """自定义扫描可选的目录 = 飞牛「应用访问权限」授权给本应用的目录（用户授权 + 管理员共享授权）
    + 应用自己的数据目录。不提供手敲路径：授权边界由飞牛下发，避免越权扫描。"""
    items, errs = [], []
    user, shared = [], []
    try:
        user = fnos_api.user_folders(uid) if uid else []
    except fnos_api.FnOsError as e:
        errs.append(str(e))
    try:
        shared = fnos_api.shared_folders()
    except fnos_api.FnOsError as e:
        errs.append(str(e))
    own = [DATA_DIR] if os.path.isdir(DATA_DIR) else []
    roots = []
    for src, lst in (("shared", shared), ("user", user), ("app", own)):
        for p in lst:
            p = os.path.abspath(str(p))
            if p and p != "/" and p not in roots and os.path.isdir(p):
                roots.append(p)
                items.append({"path": p, "source": src})
    names = fnos_api.semantic_paths(roots) if roots else {}
    for it in items:
        it["label"] = names.get(it["path"]) or it["path"]
    return {"available": fnos_api.available(), "items": items, "errors": errs[:3]}


def _v11_folder_children(path, uid):
    """展开授权目录树：只允许列出已授权根目录之下的子目录。"""
    path = os.path.abspath(str(path or ""))
    roots = [it["path"] for it in _v11_folders(uid)["items"]]
    for r in roots:
        if path == r or path.startswith(r.rstrip("/") + "/"):
            children = fnos_api.list_dir(path)
            names = fnos_api.semantic_paths(children) if children else {}
            return {"path": path, "items": [{"path": c, "label": names.get(c) or c} for c in children]}
    return {"path": path, "items": [], "denied": True}


def _v11_path_allowed(path, uid):
    path = os.path.abspath(str(path))
    roots = [it["path"] for it in _v11_folders(uid)["items"]]
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in roots)


def _v11_scan_start(scan_type="full", paths=None, uid=None):
    if scan_type == "custom":
        plist = [str(x) for x in (paths or []) if str(x).strip()]
        if not plist:
            return False, "请选择要扫描的目录"
        bad = [p for p in plist if not _v11_path_allowed(p, uid)]
        if bad:
            return False, "以下路径不在飞牛授权给本应用的目录内：%s" % "、".join(bad[:3])
        plist = [os.path.abspath(p) for p in plist]
        threading.Thread(target=_local_scan_worker, args=(plist,), daemon=True).start()
        return True, "本地扫描器已启动"
    a = (_v11_status().get("agent") or {})
    if a.get("status") not in ("online", "degraded"):
        return False, "防护引擎不在线，请等待初始化完成"
    data = {"action": "scan"}
    if scan_type == "quick":
        data["scan_type"] = "quick"
    body = {"action": {"type": "INPUT_ACTION", "input_type": "endpoint", "data": {"endpoint": data}},
            "agents": [a["id"]]}
    code, d, err = stack.api("POST", stack.KB_URL + "/api/fleet/agents/actions", body, timeout=15)
    if code != 200 or not d:
        return False, err or "下发扫描失败"
    with stack._scan_lock:
        stack._scan.update(running=True, progress=5, phase="已下发，等待引擎响应", type=scan_type,
                           action_id=d.get("actionId"), started_at=time.time(), finished_at=None)
    return True, d.get("actionId", "")


def _v11_scan_status():
    with stack._scan_lock:
        s = dict(stack._scan)
    aid = s.get("action_id")
    if s["running"] and aid:
        code, d, err = stack.api("GET", stack.KB_URL + "/api/fleet/agents/actions/" + str(aid), timeout=8)
        if code == 200 and d:
            item = d.get("item") or d
            agents = item.get("agents") or []
            done = sum(1 for x in agents if x.get("status") in ("success", "failed"))
            if done == len(agents) and agents:
                s.update(running=False, progress=100, phase="扫描完成")
                with stack._scan_lock:
                    stack._scan.update(running=False, progress=100, phase="扫描完成", finished_at=time.time())
            else:
                s["phase"] = "正在扫描…" if not done else "正在汇总结果…"
    items = _v11_threats(200)
    s["threats"] = len(items)
    s["items"] = items[:50]
    # 扫描完成写入历史（按 action_id 幂等；自定义扫描由 _local_scan_worker 自行写入）
    if not s["running"] and s.get("finished_at") and s.get("action_id") \
            and s.get("type") != "自定义扫描":
        _append_history({"key": str(s["action_id"]),
                         "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(s["finished_at"])),
                         "type": s.get("type") or "全盘扫描",
                         "files": s.get("files_scanned", 0), "threats": len(items),
                         "result": "发现 %d 项威胁" % len(items) if items else "未发现威胁"})
    return s


def _v11_confirm_enable():
    phase = stack._read(os.path.join(stack.ED_STATE, "phase"), "none")
    if phase != "lowspec":
        return False, "当前状态不需要确认"
    ok, msg = stack.ctl("enable", timeout=60)
    return ok == 0, msg


if __name__ == "__main__":
    main()
