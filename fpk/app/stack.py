"""飞牛安全中心 V1.1 业务层：对接内置 ES / Kibana Fleet / bootstrap 状态。"""
import base64
import json
import os
import subprocess
import threading
import time
import urllib.error
import urllib.request

APP_DIR = os.path.dirname(os.path.abspath(__file__))
ED_ROOT = os.environ.get("DEFEND_ROOT", "/var/lib/elastic-defend")
ED_STATE = os.path.join(ED_ROOT, "state")
ED_LOG = os.path.join(ED_ROOT, "log")
CTL = os.path.join(APP_DIR, "elastic", "ctl.sh")
ES_URL = "http://127.0.0.1:39200"
KB_URL = "http://127.0.0.1:35601"

PHASES = ["checkup", "extract", "configuring", "starting_es", "starting_kibana",
          "fleet_setup", "agent_install", "health", "done"]
PHASE_LABEL = {
    "none": "准备初始化", "checkup": "硬件体检", "extract": "释放内置组件",
    "configuring": "生成安全配置", "starting_es": "启动搜索引擎",
    "starting_kibana": "启动管理内核", "fleet_setup": "配置防护策略",
    "agent_install": "安装防护引擎", "health": "验证防护生效",
    "done": "防护已就绪", "failed": "初始化失败", "lowspec": "等待确认开启",
}

_scan = {"running": False, "progress": 0, "phase": "", "type": "",
         "action_id": None, "started_at": None, "finished_at": None}
_scan_lock = threading.Lock()


def _read(path, default=""):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return default


def _kv(path):
    out = {}
    for line in _read(path).splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def ctl(*args, timeout=20):
    try:
        r = subprocess.run(["bash", CTL, *args], capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()
    except Exception as e:  # noqa: BLE001
        return 1, str(e)[:200]


def api(method, url, body=None, timeout=10):
    """带 elastic 认证请求内置栈，返回 (http_code, dict|None, err)。"""
    auth = _read(os.path.join(ED_STATE, "es_auth"), "elastic:")
    headers = {"Authorization": "Basic " + base64.b64encode(auth.encode()).decode(),
               "kbn-xsrf": "true", "Content-Type": "application/json"}
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(raw) if raw else {}), ""
    except urllib.error.HTTPError as e:
        return e.code, None, e.read().decode("utf-8", "replace")[:300]
    except Exception as e:  # noqa: BLE001
        return 0, None, str(e)[:200]
