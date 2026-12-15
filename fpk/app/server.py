#!/usr/bin/env python3
"""飞牛安全中心 V3 · 服务端（纯标准库）。

架构约束（docs/V3-轻量化改造方案.md）：
- 只监听 unix socket（$TRIM_APPDEST/app.sock），零 TCP 端口，经飞牛统一网关访问
- 零出站：不连任何远端；规则库随包；不查更新
- 非 root：guard.enforce() 启动期校验 euid≠0、数据目录在数据卷、无旧版遗留路径
- 不碰系统：不 systemctl、不 nftables/iptables、不 eBPF、不写 /etc /opt /usr
- 本地能力：指定目录 / 快速 / 全盘 / 定时 四种扫描 + inotify 落地监控（仅授权目录）
"""
import json
import os
import signal
import socket
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler
from http import HTTPStatus
from socketserver import ThreadingMixIn, UnixStreamServer
from urllib.parse import parse_qs, unquote, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine  # noqa: E402
import fnos_api  # noqa: E402
import guard  # noqa: E402
import scheduler  # noqa: E402
import clamd  # noqa: E402
import engine_yara  # noqa: E402

APP_DEST = os.environ.get("TRIM_APPDEST", os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.environ.get("TRIM_PKGVAR") or os.path.join(APP_DEST, "var")
SOCKET_PATH = os.environ.get("DEFEND_SOCKET", os.path.join(APP_DEST, "app.sock"))


def _pkg_version() -> str:
    """从包内 app/VERSION 读版本（deploy.sh build 时写入），供 /api/health 与 UI 展示。"""
    try:
        with open(os.path.join(APP_DEST, "VERSION"), encoding="utf-8") as fh:
            v = fh.read().strip()
            return v or "unknown"
    except OSError:
        return "unknown"
UI_DIR = os.path.join(APP_DEST, "ui")

# 停止旧版默认值再被任何路径命中（server.py 曾默认 /tmp/elastic-defend*）。开发模式（guard.dev_mode）例外。
if (SOCKET_PATH.startswith("/tmp/") or DATA_DIR.startswith("/tmp/")) and not guard.dev_mode():
    print("guard: 拒绝使用 /tmp 作为 socket/数据目录（12-12 事故根因）", file=sys.stderr)
    sys.exit(1)

try:
    os.makedirs(DATA_DIR, exist_ok=True)
except OSError as e:
    print("guard: 无法创建数据目录 %s: %r" % (DATA_DIR, e), file=sys.stderr)
    sys.exit(1)
STATE_FILE = os.path.join(DATA_DIR, "state.json")
HISTORY_FILE = os.path.join(DATA_DIR, "history.jsonl")
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")
WATCH_QUEUE = os.path.join(DATA_DIR, "watch-queue.jsonl")
WATCH_ROOTS = os.path.join(DATA_DIR, "watch-roots.json")
WATCH_PID = os.path.join(DATA_DIR, "watcher.pid")

SCAN_MODES = ("quick", "full", "custom")
DEFAULTS = {
    # 双引擎独立开关（用户要求：能在设置里分别开关）。关掉的引擎不 fork、不下载、不占内存
    "engine_av": True,                  # ClamAV：签名库（3.6M+ 签名，压缩包内部，成熟稳定）
    "engine_yara": True,                # YARA-X：行为/家族规则（yara-forge，不依赖样本哈希）
    "yara_auto_update": True,           # YARA 规则每日自动更新（仅访问 github.com/YARAHQ）
    "yara_update_time": "03:45",
    "realtime_protect": True,
    "max_read_bps": 50 * 1024 * 1024,     # 50 MiB/s：默认限速，不抢 NAS IO
    "max_file_size": 256 * 1024 * 1024,   # 单文件上限
    "quick_depth": 6,
    "watch_enabled": True,
    "av_auto_update": True,              # 病毒库每日自动更新（仅访问 database.clamav.net）
    "av_update_time": "03:30",           # 自动更新时间 HH:MM
    "av_idle_stop_min": 30,              # clamd 空闲 N 分钟后退出释放内存（0 = 常驻）
}

_lock = threading.RLock()
_engine = engine.Engine(DATA_DIR)
_ctl = None  # 当前扫描 Control
_last = None  # 上次扫描快照
_findings = []  # 本次/上次扫描发现（内存 + history 落盘）


def _load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _save_json(path, obj):
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def settings():
    d = dict(DEFAULTS)
    d.update(_load_json(SETTINGS_FILE, {}) or {})
    return d


def save_settings(patch):
    with _lock:
        cur = settings()
        for k in ("realtime_protect", "watch_enabled", "engine_av", "engine_yara", "av_auto_update", "yara_auto_update"):
            if k in patch:
                cur[k] = bool(patch[k])
        for k in ("max_read_bps", "max_file_size", "quick_depth", "av_idle_stop_min"):
            if k in patch:
                try:
                    cur[k] = max(0, int(patch[k]))
                except (TypeError, ValueError):
                    pass
        for k in ("av_update_time", "yara_update_time"):
            v = patch.get(k)
            if v and isinstance(v, str) and len(v) == 5 and v[2] == ":" and v[:2].isdigit() and v[3:].isdigit() and int(v[:2]) < 24 and int(v[3:]) < 60:
                cur[k] = v
        _save_json(SETTINGS_FILE, cur)
    if "watch_enabled" in patch:
        sync_watcher()
    return cur


def _append_history(entry):
    entry = dict(entry, ts=entry.get("ts") or int(time.time()))
    with _lock:
        try:
            with open(HISTORY_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass


def _history(limit=50):
    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()[-limit:]
        return [json.loads(x) for x in lines if x.strip()]
    except (OSError, ValueError):
        return []


# ---------------- 扫描 ----------------

def _quick_roots():
    """快速扫描：当前用户主目录 + 公共共享目录。只取飞牛真实存在的路径。"""
    cands = []
    for base in ("/vol1/@home", "/vol2/@home"):
        if os.path.isdir(base):
            try:
                cands.extend(os.path.join(base, d) for d in os.listdir(base) if os.path.isdir(os.path.join(base, d)))
            except OSError:
                pass
    for base in ("/vol1/共享文件夹", "/vol1/共享目录", "/vol2/共享文件夹"):
        if os.path.isdir(base):
            cands.append(base)
    return cands


def _full_roots():
    return [os.path.join("/vol%d" % i) for i in range(1, 9) if os.path.isdir("/vol%d" % i)]


def _dev_roots():
    """本地冒烟测试用：DEFEND_DEV=1 时允许用 DEFEND_DEV_ROOTS（冒号分隔）模拟授权目录。仅非飞牛环境生效。"""
    if os.environ.get("DEFEND_DEV") != "1" or os.path.exists("/usr/trim"):
        return []
    return [p for p in os.environ.get("DEFEND_DEV_ROOTS", "").split(":") if p and os.path.isdir(p)]


def authorized_roots(uid):
    """飞牛授权目录（用户授权 + 管理员共享授权）。开放 API 不可用时返回 None。"""
    dev = _dev_roots()
    if dev:
        return dev
    if not fnos_api.available():
        return None
    try:
        a = fnos_api.user_folders(uid) if uid else []
        b = fnos_api.shared_folders()
    except fnos_api.FnOsError:
        return None
    out = []
    for p in list(a) + list(b):
        if p and p not in out:
            out.append(p)
    return out


def path_allowed(path, uid, roots_cache):
    """按飞牛授权边界 + /vol* 双重校验。realpath 防穿越/软链。"""
    rp = os.path.realpath(path)
    dev = _dev_roots()
    if not dev and not rp.startswith("/vol"):
        return False
    if not os.path.isdir(rp):
        return False
    roots = roots_cache if roots_cache is not None else (authorized_roots(uid) or [])
    for r in roots:
        rr = os.path.realpath(r)
        if rp == rr or rp.startswith(rr.rstrip("/") + "/"):
            return True
    return False


def _opts_for(mode, s):
    o = {"max_read_bps": s.get("max_read_bps", 0), "max_file_size": s.get("max_file_size", 0),
         "use_av": bool(s.get("engine_av", True)), "use_yara": bool(s.get("engine_yara", True))}
    if mode == "quick":
        o["max_depth"] = int(s.get("quick_depth", 6))
    return o


def _on_progress(snap):
    global _last
    prev = (_last or {}).get("state")
    _last = dict(snap, mode=(_last or {}).get("mode") if _last else None)
    _last["state"] = snap["state"]
    # 终态落一条 history（UI「上次扫描」面板与日志页都消费它）；每秒多次回调只会在跨到终态时触发一次
    if snap.get("state") in ("done", "cancelled") and prev not in ("done", "cancelled"):
        _append_history({
            "kind": "scan_done", "mode": _last.get("mode"), "state": snap["state"],
            "files": snap.get("files", 0), "skipped": snap.get("skipped", 0),
            "findings": len(_findings), "findings_detail": list(_findings)[:50],
            "duration": snap.get("elapsed", 0), "error": snap.get("error"),
        })


def _on_finding(hit):
    _findings.append(hit)
    _append_history({"kind": "finding", "mode": (_last or {}).get("mode"), **hit})


def start_scan(mode, paths=None, uid=None, source="manual"):
    """mode: quick | full | custom。custom 必须给 paths 且每个都在授权边界内。"""
    global _ctl, _last, _findings
    s = settings()
    with _lock:
        if _ctl and not _ctl.done:
            return False, "已有扫描在进行中", _ctl.snapshot()
        if mode == "custom":
            if not paths:
                return False, "未选择扫描目录", None
            roots_cache = authorized_roots(uid)
            bad = [p for p in paths if not path_allowed(p, uid, roots_cache)]
            if bad:
                return False, "以下目录不在飞牛授权给本应用的范围内：%s" % bad[0], None
            roots = list(paths)
        elif mode == "full":
            roots = _full_roots()
        else:
            roots = _quick_roots()
        if not roots:
            return False, "没有可扫描的目录（未授权或存储卷未挂载）", None
        if not s.get("engine_av", True) and not s.get("engine_yara", True):
            return False, "两个引擎都已关闭，请在「设置」里至少开启一个", None
        _findings = []
        _last = {"mode": mode, "source": source, "started": int(time.time()), "state": "running"}
        _ctl = _engine.start(roots, _opts_for(mode, s), on_progress=_on_progress, on_finding=_on_finding)
        if _ctl is None:
            return False, "引擎忙", None
        _append_history({"kind": "scan_start", "mode": mode, "source": source, "roots": roots[:8]})
    touch_av()
    return True, "ok", _ctl.snapshot()


def scan_status():
    with _lock:
        if _ctl is not None:
            snap = _ctl.snapshot()
        elif _last:
            snap = dict(_last)
        else:
            snap = {"state": "idle", "files": 0, "skipped": 0, "bytes": 0, "findings": 0, "current": "", "elapsed": 0, "error": None}
        if _last:
            snap["mode"] = _last.get("mode")
            snap["source"] = _last.get("source")
            snap["started"] = _last.get("started")
        # 本次扫描明细只来自 ctl.findings；上次扫描用 _last 冻结的明细（不含之后进来的实时防护记录，否则两者混在一起且随时间膨胀）
        if _ctl is not None:
            snap["findings_detail"] = list(_ctl.findings)[:200]
        elif _last and isinstance(_last.get("findings_detail"), list):
            snap["findings_detail"] = _last["findings_detail"]
        else:
            snap["findings_detail"] = []
        snap["findings_total"] = len(_findings)  # 全局累计（含实时防护），供「发现」面板计数
        snap["rules"] = {"heuristic": len(engine.HEURISTICS), "hash_blocklist": _engine.rules.count()}
        snap["av"] = {"active": not _engine.av_unavailable, "reason": _engine.av_unavailable, "running": clamd.ping()}
        return snap


def scan_control(action):
    with _lock:
        c = _ctl
    if not c or c.done:
        return False, "没有进行中的扫描"
    if action == "pause":
        c.pause()
    elif action == "resume":
        c.resume()
    elif action == "cancel":
        c.cancel()
    else:
        return False, "未知操作"
    return True, "ok"


# ---------------- 落地监控（inotify 子进程） ----------------

def _watch_roots(uid=None):
    """监控根 = 用户授权目录 + 共享授权目录。"""
    r = authorized_roots(uid)
    return list(r) if r else []


def sync_watcher():
    """根据设置与授权目录启停 watcher 子进程。启动失败不影响主服务。"""
    s = settings()
    if not s.get("watch_enabled", True) or not s.get("realtime_protect", True):
        _stop_watcher()
        return "off"
    roots = _watch_roots()
    if not roots:
        _stop_watcher()
        return "no-roots"
    try:
        with open(WATCH_PID, "r", encoding="utf-8") as f:
            pid = int(f.read().strip() or 0)
    except (OSError, ValueError):
        pid = 0
    if pid and os.path.isdir("/proc/%d" % pid):
        # 已在跑：若根列表变了则重启
        if _load_json(WATCH_ROOTS, []) == roots:
            return "running"
        _stop_watcher()
    _save_json(WATCH_ROOTS, roots)
    import subprocess  # noqa: PLC0415 - 仅此处需要
    try:
        with open(os.path.join(DATA_DIR, "watcher.log"), "ab") as lf:
            subprocess.Popen([sys.executable, os.path.join(APP_DEST, "watcher.py"), WATCH_ROOTS, WATCH_QUEUE, WATCH_PID],
                             stdout=lf, stderr=lf, cwd=DATA_DIR, start_new_session=True)
    except OSError:
        return "failed"
    return "started"


def _stop_watcher():
    try:
        with open(WATCH_PID, "r", encoding="utf-8") as f:
            pid = int(f.read().strip() or 0)
    except (OSError, ValueError):
        pid = 0
    if pid and os.path.isdir("/proc/%d" % pid):
        try:
            os.kill(pid, 15)
        except OSError:
            pass
    try:
        os.unlink(WATCH_PID)
    except OSError:
        pass


def watcher_status():
    try:
        with open(WATCH_PID, "r", encoding="utf-8") as f:
            pid = int(f.read().strip() or 0)
    except (OSError, ValueError):
        pid = 0
    alive = bool(pid) and os.path.isdir("/proc/%d" % pid)
    q = _load_json(WATCH_ROOTS, []) or []
    return {"running": alive, "pid": pid if alive else 0, "roots": len(q), "engine": "inotify" if alive else "off"}


def drain_watch_queue():
    """消费 watcher 写入的事件行，对新文件做即时扫描（ClamAV + 启发式 + 黑名单 + YARA）。返回处理条数。"""
    if not os.path.exists(WATCH_QUEUE):
        return 0
    s = settings()
    _NullCtl.opts = _watch_opts(s)
    if s.get("engine_yara", True):
        _engine.ensure_yara()   # 刷新 yara_unavailable（规则刚更新完时要重新变成就绪）
    try:
        with open(WATCH_QUEUE, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except OSError:
        return 0
    if not lines:
        return 0
    try:
        os.unlink(WATCH_QUEUE)
    except OSError:
        pass
    n = 0
    for ln in lines[-2000:]:
        try:
            ev = json.loads(ln)
        except ValueError:
            continue
        p = ev.get("path")
        if not p or not os.path.isfile(p):
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        hit = _engine._inspect(p, st, None, _watch_opts(s), _NullCtl())
        n += 1
        if hit:
            hit["source"] = "realtime"
            _findings.insert(0, hit)
            _append_history({"kind": "finding", "mode": "realtime", **hit})
    # 实时场景把攒下的 YARA 批次立刻冲掉（不等 512），否则要等下次事件
    if _engine._yara_pending:
        hits, err = engine_yara.scan_batch([q for q, _ in _engine._yara_pending])
        _engine._yara_pending = []
        if not err:
            for path, rules in hits.items():
                rules.sort(key=lambda r: ({"high": 0, "medium": 1, "low": 2}[r["sev"]], r["rule"]))
                top = rules[0]
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                hit = _engine._finding(path, st, "", "yara:" + top["rule"], "YARA-X 检出：" + top["rule"] + (" — " + top["desc"][:120] if top["desc"] else ""), top["sev"])
                hit["engine"], hit["source"] = "yara", "realtime"
                _findings.insert(0, hit)
                _append_history({"kind": "finding", "mode": "realtime", **hit})
    return n


def _watch_opts(s):
    """落地监控用的扫描 opts：不限速（单文件）、尊重引擎开关。YARA 只开给 ≥ 这个尺寸的文件没意义，
    所以统一交给引擎层按 MAX_FILE 过滤；ClamAV 关掉时只用启发式 + 黑名单 + YARA。"""
    return {"max_read_bps": 0, "use_av": bool(s.get("engine_av", True)), "use_yara": bool(s.get("engine_yara", True))}


class _NullCtl:
    """给 _inspect 用的最小控制对象：永不暂停/取消；计数器由 _inspect 累加但不读。"""

    opts = {}
    av_checked = 0
    av_errors = 0
    files_scanned = 0
    current = ""

    def check(self):
        pass


def _watch_loop():
    while True:
        time.sleep(2.0)
        try:
            drain_watch_queue()
        except Exception:
            pass


# ---------------- 定时 ----------------

def _on_schedule(job):
    mode = job.get("mode", "quick")
    paths = job.get("roots") or None
    if mode == "custom" and not paths:
        paths = _watch_roots() or None
        mode = "custom" if paths else "quick"
    start_scan(mode, paths=paths, uid=None, source="schedule:%s" % job.get("id"))


_sched = scheduler.Scheduler(DATA_DIR, _on_schedule)


# ---------------- ClamAV 病毒库 ----------------

_av_lock = threading.Lock()
_av_update_state = {"running": False, "started": None, "finished": None, "last_ok": None, "last_result": None, "log": []}
_av_last_used = [0.0]   # monotonic，最后一次 clamd 被使用的时间


def av_status():
    st = clamd.status()
    st["unavailable_reason"] = _engine.av_unavailable
    st["update"] = dict(_av_update_state, log=list(_av_update_state["log"])[-12:])
    s = settings()
    st["settings"] = {"auto": bool(s.get("av_auto_update", True)), "time": s.get("av_update_time", "03:30"), "idle_stop_min": int(s.get("av_idle_stop_min", 30))}
    st["memory_mb"] = clamd.rss_mb()
    return st


_yara_update_lock = threading.Lock()


def yara_status():
    # 不可用原因按当前库状态实时算（不能靠上次扫描时缓存的 yara_unavailable，否则库更新后仍显示旧文案）
    if not engine_yara.available():
        _engine.yara_unavailable = "YARA-X 引擎未安装（应用包内缺少 yr）"
    else:
        engine_yara.ensure_db_seed()  # 升级后首开 UI 就能看到种子库就绪，不用等首次扫描
        if not engine_yara.db_ready():
            _engine.yara_unavailable = "YARA 规则未下载：请先在「病毒库」页更新"
        else:
            _engine.yara_unavailable = ""
    st = engine_yara.status()
    st["unavailable_reason"] = _engine.yara_unavailable
    s = settings()
    st["enabled"] = bool(s.get("engine_yara", True))
    st["settings"] = {"auto": bool(s.get("yara_auto_update", True)), "time": s.get("yara_update_time", "03:45")}
    return st


def yara_update(source="manual"):
    """同步触发 yara-forge 规则更新（下载 + yr compile）。与 av_update 不同，这里在调用线程里跑完，
    前端用轮询 yara_status().update.running 看进度。返回 (ok, info)。"""
    if not engine_yara.available():
        return False, {"error": "YARA-X 引擎未安装（应用包内缺少 yr）"}
    ok, info = engine_yara.update()
    if ok:
        _append_history({"kind": "yara_update", "source": source, **info})
    else:
        _append_history({"kind": "yara_update_failed", "source": source, "error": info.get("error", "")})
    return ok, info


def engines_status():
    """设置页/概览用：两个引擎各自的可用性、库版本、开关状态，一眼看清。"""
    s = settings()
    av = av_status()
    yr = yara_status()
    return {
        "clamav": {"enabled": bool(s.get("engine_av", True)), "available": av.get("available"), "running": av.get("running"),
                   "db_ready": av.get("db_ready"), "db": av.get("db"), "memory_mb": av.get("memory_mb", 0),
                   "unavailable_reason": av.get("unavailable_reason", "")},
        "yara": {"enabled": bool(s.get("engine_yara", True)), "available": yr.get("available"), "db_ready": yr.get("db_ready"),
                 "db": yr.get("db"), "memory_mb": 0, "unavailable_reason": yr.get("unavailable_reason", "")},
    }


def av_update(source="manual"):
    """异步触发 freshclam。返回 (ok, msg)。同步去重：已有更新在跑则拒绝。"""
    with _av_lock:
        if _av_update_state["running"]:
            return False, "病毒库更新已在进行中"
        if not clamd.available():
            return False, "ClamAV 引擎未安装（应用包内缺少 clamd/freshclam）"
        _av_update_state.update(running=True, started=int(time.time()), finished=None, log=[])
        was_running = clamd.ping()

    def _run():
        lines = _av_update_state["log"]
        ok, out = clamd.update(on_log=lambda l: (lines.append(l), None)[1])
        with _av_lock:
            _av_update_state.update(running=False, finished=int(time.time()), last_ok=ok, last_result={k: v for k, v in out.items() if k != "log"})
        if ok:
            _append_history({"kind": "av_update", "source": source, "changed": out.get("changed", 0), "secs": out.get("secs")})
            # 更新后让 clamd 重载（RELOAD 比重启快；若之前没在跑则不拉起，按需启动）
            if was_running and clamd.ping():
                try:
                    clamd.reload()
                except OSError:
                    pass
        else:
            _append_history({"kind": "av_update_failed", "source": source, "error": (out or {}).get("error", "?")})

    threading.Thread(target=_run, daemon=True, name="av-update").start()
    return True, "已开始更新"


_yara_last_day = [0]         # 与 ClamAV 分开记，避免同一分钟只触发一个（0 = 今天还没跑）
_yara_bootstrapped = [False]


def _av_housekeeping():
    """后台循环：每日定时更新两套库；clamd 空闲自动退出释放内存；YARA 首次启动自动拉库。"""
    last_day = None
    while True:
        time.sleep(30)
        try:
            s = settings()
            now = time.localtime()
            hhmm = time.strftime("%H:%M", now)
            # ClamAV 病毒库
            if s.get("av_auto_update", True) and s.get("engine_av", True) and hhmm == s.get("av_update_time", "03:30") and last_day != now.tm_yday:
                last_day = now.tm_yday
                av_update(source="schedule")
            # YARA 规则：首次启动（库为空）在服务起来 2 分钟后自动拉一次，之后按点定时
            if s.get("engine_yara", True) and engine_yara.available():
                if not _yara_bootstrapped[0]:
                    _yara_bootstrapped[0] = True
                    if not engine_yara.db_ready():
                        threading.Timer(120, yara_update, kwargs={"source": "bootstrap"}).start()
                if s.get("yara_auto_update", True) and hhmm == s.get("yara_update_time", "03:45") and _yara_last_day[0] != now.tm_yday:
                    _yara_last_day[0] = now.tm_yday
                    yara_update(source="schedule")
            idle = int(s.get("av_idle_stop_min", 30))
            if idle > 0 and clamd.ping() and not (_ctl and not _ctl.done) and not _av_update_state["running"]:
                if time.monotonic() - _av_last_used[0] > idle * 60:
                    clamd.stop()
                    _append_history({"kind": "av_idle_stop"})
        except Exception:
            traceback.print_exc()


def touch_av():
    _av_last_used[0] = time.monotonic()


# ---------------- 状态汇总 ----------------

def status(uid=None):
    s = settings()
    fnapi = fnos_api.available()
    roots = authorized_roots(uid) if fnapi else None
    return {
        "version": _pkg_version(),
        "arch": "local",
        "euid": os.geteuid(),
        "root_denied": os.geteuid() == 0,
        "data_dir": DATA_DIR,
        "fnos_api": fnapi,
        "authorized_roots": roots,
        "realtime_protect": bool(s.get("realtime_protect", True)),
        "watch": watcher_status(),
        "settings": s,
        "rules": {"heuristic": len(engine.HEURISTICS), "hash_blocklist": _engine.rules.count(), "clamav": True, "clamav_sigs": (clamd.db_version() or {}).get("sigs", 0),
                  "yara": True, "yara_rules": (engine_yara.db_version() or {}).get("rules", 0)},
        "av": {"engine": "clamav", "enabled": bool(s.get("engine_av", True)), "available": clamd.available(), "running": clamd.ping(), "db_ready": clamd.db_ready(), "unavailable_reason": _engine.av_unavailable},
        "yara": {"engine": "yara-x", "enabled": bool(s.get("engine_yara", True)), "available": engine_yara.available(), "db_ready": engine_yara.db_ready(), "db": engine_yara.db_version(), "unavailable_reason": _engine.yara_unavailable},
        "capabilities": {
            "local_scan": True, "realtime_file_watch": True, "schedule": True, "signature_db_update": True,
            "behavior_block": False, "ransomware_runtime_block": False, "network_protection": False, "cloud_intel": False,
        },
        "network": {"listen_tcp": False, "outbound": False, "outbound_except": ["database.clamav.net（仅 ClamAV 库更新时）", "github.com / api.github.com（仅 YARA 规则更新时）"], "firewall_rules": False, "ebpf": False},
    }


# ---------------- HTTP ----------------

class Handler(BaseHTTPRequestHandler):
    server_version = "fnos-sec/3.0"

    # 飞牛网关不剥离 /app/<name> 前缀（实测：magpie 的 socket 对 /app/magpie/ 命中、对 / 404），
    # 所以这里自己剥。UI 的 API 基址同样按带前缀的页面目录计算，两边对齐。
    _PREFIXES = tuple(
        f"/app/{n}" for n in {
            os.environ.get("TRIM_APPNAME") or "elastic-defend",
            "elastic-defend",
        }
    )

    @classmethod
    def _norm_path(cls, raw: str) -> str:
        p = urlparse(raw).path or "/"
        for pre in cls._PREFIXES:
            if p == pre:
                return "/"
            if p.startswith(pre + "/"):
                return p[len(pre):] or "/"
        return p

    def log_message(self, format, *args):  # noqa: A002 - 关闭默认访问日志
        pass

    def _uid(self):
        v = self.headers.get("X-Trim-Userid") or self.headers.get("X-Trim-Uid") or ""
        try:
            return int(v) if v else None
        except ValueError:
            return None

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store" if ctype.startswith("application/json") else "max-age=300")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code=200):
        self._send(code, obj)

    def _read_json(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0 or n > 2 * 1024 * 1024:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    def _static(self, rel):
        rel = unquote(rel).lstrip("/") or "index.html"
        if rel in ("", "index.html"):
            rel = "index.html"
        p = os.path.normpath(os.path.join(UI_DIR, rel))
        if not p.startswith(UI_DIR + os.sep) and p != os.path.join(UI_DIR, "index.html"):
            return self._json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)
        if not os.path.isfile(p):
            # SPA 兼底：桌面图标可能直接打开 /app/<name>/<applaunchname>（如 elastic-defend.main，带点但不是文件），
            # 只对真正的静态资源扩展名返回 404，其它无对应文件的路径回 index.html
            _STATIC_EXT = (".js", ".mjs", ".css", ".svg", ".png", ".jpg", ".ico", ".woff", ".woff2", ".map", ".json", ".ttf")
            if rel.lower().endswith(_STATIC_EXT):
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            p = os.path.join(UI_DIR, "index.html")
            if not os.path.isfile(p):
                return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
        # 明确的 MIME 表：浏览器对 <link rel=stylesheet> 启用严格 MIME 检查，CSS 回 octet-stream 会整张丢弃
        # （3.5.1 实机「页面错乱」根因）。不要用一行三元链，漏一个扩展名就是整站裸奔。
        _MIME = {
            ".html": "text/html; charset=utf-8",
            ".js": "application/javascript; charset=utf-8", ".mjs": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".json": "application/json; charset=utf-8", ".map": "application/json; charset=utf-8",
            ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
            ".gif": "image/gif", ".webp": "image/webp", ".ico": "image/x-icon",
            ".woff": "font/woff", ".woff2": "font/woff2", ".ttf": "font/ttf", ".otf": "font/otf",
            ".txt": "text/plain; charset=utf-8", ".md": "text/plain; charset=utf-8",
        }
        ctype = next((v for k, v in _MIME.items() if p.lower().endswith(k)), "application/octet-stream")
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            return self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
        self._send(HTTPStatus.OK, data, ctype)

    def do_GET(self):
        u = urlparse(self.path)
        path, q = self._norm_path(self.path), parse_qs(u.query)
        try:
            if not path.startswith("/api/"):
                return self._static(path)
            uid = self._uid()
            if path == "/api/health":
                return self._json({"ok": True, "v": _pkg_version(), "euid": os.geteuid()})
            if path == "/api/status":
                return self._json(status(uid))
            if path == "/api/scan/status":
                return self._json(scan_status())
            if path == "/api/folders":
                r = authorized_roots(uid)
                if r is None:
                    return self._json({"available": False, "paths": [], "semantic": {}}, HTTPStatus.OK)
                return self._json({"available": True, "paths": r, "semantic": fnos_api.semantic_paths(r)})
            if path == "/api/folders/list":
                p = (q.get("path") or [""])[0]
                if not p or not path_allowed(p, uid, None):
                    return self._json({"error": "目录不在授权范围内", "path": p}, 409)
                kids = fnos_api.list_dir(p)
                return self._json({"path": p, "dirs": kids, "semantic": fnos_api.semantic_paths(kids)})
            if path == "/api/schedule":
                return self._json({"jobs": _sched.list(), "presets": scheduler.PRESETS})
            if path == "/api/history":
                lim = int((q.get("limit") or ["50"])[0]) if (q.get("limit") or ["50"])[0].isdigit() else 50
                return self._json({"items": _history(min(lim, 500))})
            if path == "/api/watcher":
                return self._json({"watcher": watcher_status(), "queue_drained": drain_watch_queue()})
            if path == "/api/av/status":
                return self._json(av_status())
            if path == "/api/yara/status":
                return self._json(yara_status())
            if path == "/api/engines":
                return self._json(engines_status())
            return self._json({"error": "unknown"}, HTTPStatus.NOT_FOUND)
        except Exception as e:
            traceback.print_exc()
            return self._json({"error": repr(e)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_POST(self):
        u = urlparse(self.path)
        path = self._norm_path(self.path)
        body = self._read_json()
        try:
            if not path.startswith("/api/"):
                return self._json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)
            uid = self._uid()
            if path == "/api/scan/start":
                mode = body.get("mode") or "quick"
                if mode not in SCAN_MODES:
                    return self._json({"error": "mode 必须是 quick/full/custom"}, 400)
                paths = body.get("paths")
                if mode == "custom":
                    paths = [p for p in (paths or []) if isinstance(p, str)]
                ok, msg, snap = start_scan(mode, paths=paths if mode == "custom" else None, uid=uid, source="manual")
                return self._json({"ok": ok, "message": msg, "scan": snap}, HTTPStatus.OK if ok else HTTPStatus.CONFLICT)
            if path == "/api/scan/control":
                act = body.get("action") or ""
                ok, msg = scan_control(act)
                return self._json({"ok": ok, "message": msg}, HTTPStatus.OK if ok else HTTPStatus.CONFLICT)
            if path == "/api/settings":
                saved = save_settings(body or {})
                # 引擎开关变化 → 立即同步（关 ClamAV 就停掉 clamd 释放内存）
                if "engine_av" in (body or {}) and not saved.get("engine_av", True):
                    clamd.stop()
                return self._json({"ok": True, "settings": saved, "engines": engines_status()})
            if path == "/api/rules/import":
                text = body.get("text") or ""
                n = _engine.rules.import_list(text)
                return self._json({"ok": n != 0, "imported": abs(n), "persisted": n >= 0, "total": _engine.rules.count()})
            if path == "/api/schedule":
                j = body.get("job") or body
                try:
                    rec = _sched.put(j)
                except (KeyError, ValueError) as e:
                    return self._json({"error": str(e)}, 400)
                return self._json({"ok": True, "job": rec})
            if path == "/api/watcher/sync":
                return self._json({"ok": True, "result": sync_watcher(), "watcher": watcher_status()})
            if path == "/api/av/update":
                ok, msg = av_update(source="manual")
                return self._json({"ok": ok, "message": msg, "av": av_status()}, HTTPStatus.OK if ok else HTTPStatus.CONFLICT)
            if path == "/api/yara/update":
                if not settings().get("engine_yara", True):
                    return self._json({"ok": False, "message": "YARA-X 引擎已关闭，请先在「设置」里开启", "yara": yara_status()}, HTTPStatus.CONFLICT)
                ok, info = yara_update(source="manual")
                return self._json({"ok": ok, "message": info.get("error") or "规则已更新到 %s（%d 条）" % (info.get("version", "?"), info.get("rules", 0)), "yara": yara_status()}, HTTPStatus.OK if ok else HTTPStatus.CONFLICT)
            if path == "/api/av/control":
                act = body.get("action") or ""
                if act == "start":
                    ok, msg = clamd.start()
                    touch_av()
                elif act == "stop":
                    ok, msg = clamd.stop() or True, "已停止"
                else:
                    return self._json({"error": "action 必须是 start/stop"}, 400)
                return self._json({"ok": ok, "message": msg, "av": av_status()}, HTTPStatus.OK if ok else HTTPStatus.CONFLICT)
            return self._json({"error": "unknown"}, HTTPStatus.NOT_FOUND)
        except Exception as e:
            traceback.print_exc()
            return self._json({"error": repr(e)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_DELETE(self):
        u = urlparse(self.path)
        path, q = self._norm_path(self.path), parse_qs(u.query)
        try:
            if path == "/api/schedule":
                jid = (q.get("id") or [""])[0]
                return self._json({"ok": _sched.delete(jid)})
            if path == "/api/findings":
                # 只清除本应用的记录，不碰用户文件
                n = len(_findings)
                _findings.clear()
                return self._json({"ok": True, "cleared": n})
            return self._json({"error": "unknown"}, HTTPStatus.NOT_FOUND)
        except Exception as e:
            return self._json({"error": repr(e)}, HTTPStatus.INTERNAL_SERVER_ERROR)


class Server(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    if not guard.enforce(DATA_DIR, [SOCKET_PATH]):
        return 1
    try:
        if os.path.exists(SOCKET_PATH):
            os.unlink(SOCKET_PATH)
    except OSError:
        pass
    srv = Server(SOCKET_PATH, Handler)
    os.chmod(SOCKET_PATH, 0o660)  # 同组可连（飞牛网关以同组身份连入）
    # 飞牛停应用/升级发 SIGTERM：Python 默认直接死、不跑 finally → clamd 变孤儿（真机 3.2.1 实测）。
    # 这里把 SIGTERM/SIGINT 转成 serve_forever 的正常退出，让下面 finally 有机会停 clamd/watcher。
    def _graceful(signum, frame):  # noqa: ARG001
        threading.Thread(target=srv.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, _graceful)
    signal.signal(signal.SIGINT, _graceful)
    threading.Thread(target=_watch_loop, daemon=True, name="watch-drain").start()
    threading.Thread(target=_av_housekeeping, daemon=True, name="av-housekeeping").start()
    _sched.start()
    sync_watcher()
    print("fnos-sec 3.0 listening on %s (euid=%d, data=%s)" % (SOCKET_PATH, os.geteuid(), DATA_DIR), file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _stop_watcher()
        _sched.stop()
        clamd.stop()
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
