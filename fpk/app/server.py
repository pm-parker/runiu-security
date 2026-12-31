#!/usr/bin/env python3
"""Runiu Antivirus（儒牛安全） V3 · 服务端（纯标准库）。

架构约束（docs/V3-轻量化改造方案.md）：
- 只监听 unix socket（$TRIM_APPDEST/app.sock），零 TCP 端口，经飞牛统一网关访问
- 零出站：不连任何远端；规则库随包；不查更新
- 非 root：guard.enforce() 启动期校验 euid≠0、数据目录在数据卷、无旧版遗留路径
- 不碰系统：不 systemctl、不 nftables/iptables、不 eBPF、不写 /etc /opt /usr
- 本地能力：指定目录 / 快速 / 全盘 / 定时 四种扫描 + inotify 落地监控（仅授权目录）
"""
import atexit
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler
from http import HTTPStatus
from socketserver import ThreadingMixIn, UnixStreamServer
from urllib.parse import parse_qs, unquote, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import watch_queue
import engine  # noqa: E402
import fnos_api  # noqa: E402
import guard  # noqa: E402
import scheduler  # noqa: E402
import clamd  # noqa: E402
import engine_yara  # noqa: E402
import engine_kvrt  # noqa: E402
import tasks  # noqa: E402
import detections as detmod  # noqa: E402
import api_v1  # noqa: E402
import api_messages  # noqa: E402
import allowlist  # noqa: E402
import perf  # noqa: E402
from threadname import NamedThread, set_thread_name  # noqa: E402

APP_DEST = os.environ.get("TRIM_APPDEST", os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.environ.get("TRIM_PKGVAR") or os.path.join(APP_DEST, "var")
SOCKET_PATH = os.environ.get("DEFEND_SOCKET", os.path.join(APP_DEST, "app.sock"))


import quarantine


# 隔离区目录名：儒牛安全中心-隔离区（兼容改名前的「飞牛安全中心-隔离区」），后缀 .runiu
QUARANTINE_DIRNAME = "\u9646\u725b\u5b89\u5168\u4e2d\u5fc3-\u9694\u79bb\u533a"
QUARANTINE_DIRNAMES = (QUARANTINE_DIRNAME, "\u98de\u725b\u5b89\u5168\u4e2d\u5fc3-\u9694\u79bb\u533a")
QUAR_SUFFIX = ".runiu"


def _pkg_version() -> str:
    """从包内 app/VERSION 读版本（deploy.sh build 时写入），供 /api/health 与 UI 展示。"""
    try:
        with open(os.path.join(APP_DEST, "VERSION"), encoding="utf-8") as fh:
            v = fh.read().strip()
            return v or "unknown"
    except OSError:
        return "unknown"


# 飞牛注入的宿主诊断信息（cmd/main 用 VAR=… nohup 启动，环境变量全部继承）。只收版本/架构/语言，
# 不收 TRIM_SYS_MACHINE_ID（设备唯一标识，不出网关）。本地开发环境这些变量不存在 → 全部 None。
_HOST_ENV_KEYS = ("TRIM_SYS_VERSION", "TRIM_SYS_ARCH", "TRIM_KERNEL_VERSION", "TRIM_SYS_LANGUAGE", "TRIM_SYS_TIMEZONE")


def host_info():
    """宿主 fnOS 版本 / 架构 / 内核 / 语言 / 时区，供 /api/health 与关于页「运行环境」。
    版本/语言：TRIM_SYS_* 环境变量优先（零开销，但需 fnOS ≥ 1.2.1200），缺失时回退飞牛开放 API（1h 缓存）。"""
    info = {k: (os.environ.get(k) or None) for k in _HOST_ENV_KEYS}
    if not info["TRIM_SYS_VERSION"] or not info["TRIM_SYS_LANGUAGE"]:
        pc = fnos_api.platform_config() if fnos_api.available() else None
        if pc:
            info["TRIM_SYS_VERSION"] = info["TRIM_SYS_VERSION"] or pc.get("version")
            info["TRIM_SYS_LANGUAGE"] = info["TRIM_SYS_LANGUAGE"] or pc.get("language")
    info["arch"] = info.pop("TRIM_SYS_ARCH")
    info["kernel"] = info.pop("TRIM_KERNEL_VERSION")
    info["language"] = info.pop("TRIM_SYS_LANGUAGE")
    info["timezone"] = info.pop("TRIM_SYS_TIMEZONE")
    info["version"] = info.pop("TRIM_SYS_VERSION")
    return info


def _pkg_build_time():
    """包构建时间（pack-fpk.py 写入 app/BUILD_TIME，RFC3339 UTC）；关于页产品区「构建于」数据源。
    旧包没有该文件 → None（UI 不显示该段，而不是显示占位符）。"""
    try:
        with open(os.path.join(APP_DEST, "BUILD_TIME"), encoding="utf-8") as fh:
            v = fh.read().strip()
            return v or None
    except OSError:
        return None
UI_DIR = os.path.join(APP_DEST, "ui")

# 停止旧版默认值再被任何路径命中（server.py 曾默认 /tmp/runiu-security*）。开发模式（guard.dev_mode）例外。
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
WATCH_PID = os.path.join(DATA_DIR, "watcher.pid")
WATCH_ROOTS = os.path.join(DATA_DIR, "watch-roots.json")
WATCH_DISABLED = os.path.join(DATA_DIR, "watch-disabled.json")   # 用户逐目录关闭的监控（v1 /watches PATCH enabled=false）
WATCH_STATE = os.path.join(DATA_DIR, "watcher-state.json")  # 守护状态：退出原因/重启次数/上次启动时间
# watcher 子进程退出后的退避重启节奏（秒）。连续失败超过 WATCH_MAX_FAILS 次才置 faulted，不再无限拉起。
WATCH_BACKOFF = (2, 5, 10, 30, 60, 120)
WATCH_MAX_FAILS = len(WATCH_BACKOFF) + 2
_watch_lock = threading.RLock()  # 可重入：sync_watcher/_note_watcher_exit 持锁期间会调 _save_watch_state（内部也加锁）
_watch_proc = None  # Popen 句柄：子进程退出后必须 waitpid 回收，否则变 zombie，kill -0 永远“存活”（真机 3.5.x 落地监控“未运行”根因）
_watch_state = {"last_exit_reason": "", "last_exit_code": None, "last_exit_ts": 0, "restarts": 0, "consecutive_fails": 0, "last_start_ts": 0, "faulted": False, "manual_stop": False}
WATCH_ROOTS = os.path.join(DATA_DIR, "watch-roots.json")
WATCH_PID = os.path.join(DATA_DIR, "watcher.pid")
_PROC_ROOT = "/proc"  # 测试时指向假 /proc 目录（test_dual_listen）

SCAN_MODES = ("quick", "full", "custom", "file")
DEFAULTS = {
    # 双引擎独立开关（用户要求：能在设置里分别开关）。关掉的引擎不 fork、不下载、不占内存
    "engine_av": True,                  # ClamAV：签名库（3.6M+ 签名，压缩包内部，成熟稳定）
    "engine_yara": True,                # YARA-X：行为/家族规则（yara-forge，不依赖样本哈希）
    "engine_heuri": True,               # 内置启发式（8 条 NAS 场景规则：双扩展名/勒索信/Windows 可执行落地等）
    # 卡巴斯基反病毒引擎（第三引擎，方案 P1）：默认关闭——不随包分发、开启时才从官方直链拉取部署
    "engine_kvrt": False,
    "kvrt_consent": False,              # KVRT 三协议同意（EULA/隐私政策/KSN）；-accepteula 会代签 KSN，必须用户明确同意
    # CVAP 复核查询（Issue #99）：独立第三方服务，仅 SHA-256 查已有报告；默认无 key、未同意
    "cvap_api_key": "",                 # 明文存 settings.json（DATA_DIR 0700）；GET 接口永不回显
    "cvap_consent": False,               # 用户明示同意「把哈希发往 CVERC 平台」；lookup 两层闸之一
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
    "scan_cache": True,                  # m11723 持久缓存：清洁结论跨扫描复用（病毒库/规则更新自动失效）
    # 第三方签名库（SaneSecurity，免费免账号；方案 P0）：勾选的库 id 列表，None = 默认子集
    "av_thirdparty": list(clamd.THIRD_PARTY_DEFAULT),
    "av_pua": True,                      # DetectPUA：PUA 命中记可疑不记恶意
}

_lock = threading.RLock()
_engine = engine.Engine(DATA_DIR)
_tasks = tasks.ScanStore(DATA_DIR)
_idem = tasks.IdempotencyStore(DATA_DIR)
_dets = detmod.DetectionStore(DATA_DIR)
# P4：record() 节流写盘后，脏数据靠这三处兜底：watch-drain 每 2s、SIGTERM 优雅退出、进程正常退出
atexit.register(_dets.flush)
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
        _json_cache.pop(path, None)   # 写入后下一次读必须看到新内容
        return True
    except OSError:
        return False


# 按「文件指纹」缓存的 JSON 读：settings.json / watches.json 这类每个 API 请求、每 2s 守护循环都要读的小文件，
# 之前每次都 open+json.load（真机 _watch_loop 2s 一次 + 前端 10s 轮询 5 个接口）。mtime_ns+size 任一变化才重读，
# 所以 save_settings 之后下一次读立即生效（不需要 TTL 过期）；文件消失则缓存失效。
_json_cache = {}   # path -> ((mtime_ns, size), value)
_json_cache_lock = threading.Lock()


def _load_json_cached(path, default):
    try:
        st = os.stat(path)
    except OSError:
        with _json_cache_lock:
            _json_cache.pop(path, None)
        return default
    fp = (st.st_ino, st.st_mtime_ns, st.st_size)   # ino：_save_json 是 os.replace 换 inode，同一纳秒内写两次也能区分
    with _json_cache_lock:
        hit = _json_cache.get(path)
        if hit and hit[0] == fp:
            return hit[1]
    val = _load_json(path, default)
    # 解析失败（半写入/损坏）不入缓存：下一次读重试。空文件 {} 是合法值，要入缓存
    if not (val is default and os.path.getsize(path) != 0):
        with _json_cache_lock:
            _json_cache[path] = (fp, val)
    return val


def settings():
    d = dict(DEFAULTS)
    d.update(_load_json_cached(SETTINGS_FILE, {}) or {})
    return d


def save_settings(patch):
    with _lock:
        cur = settings()
        for k in ("realtime_protect", "watch_enabled", "engine_av", "engine_yara", "engine_heuri", "engine_kvrt", "kvrt_consent", "av_auto_update", "yara_auto_update", "av_pua", "scan_cache", "cvap_consent"):
            if k in patch:
                cur[k] = bool(patch[k])
        if "av_thirdparty" in patch:
            ids = patch.get("av_thirdparty")
            if isinstance(ids, list):
                valid = {c[0] for c in clamd.THIRD_PARTY_CATALOG}
                cur["av_thirdparty"] = [i for i in ids if i in valid]
        # CVAP API Key（字符串）：仅 cvap_put 调用；空串 = 清除
        if "cvap_api_key" in patch and isinstance(patch["cvap_api_key"], str):
            cur["cvap_api_key"] = patch["cvap_api_key"].strip()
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
        if not _save_json(SETTINGS_FILE, cur):
            raise OSError("无法保存设置")
    if "watch_enabled" in patch or "realtime_protect" in patch:
        # 用户改了开关：清掉历史退避/熔断，让它立即按新设置拉起（force）
        with _watch_lock:
            _watch_state.update(faulted=False, consecutive_fails=0)
            _watch_state.pop("next_retry_mono", None)
        sync_watcher(force=bool(cur.get("watch_enabled", True) and cur.get("realtime_protect", True)))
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
    """末尾 limit 条**合法**记录（旧->新顺序）。从文件尾部倒序分块读，不解析整份（U3：history.jsonl
    可长到几 MB，/overview 与 onPoll 每 2s 调一次，不能每轮全文读）。
    与旧实现的有意差异：空行 / 坏 JSON 行跳过且不占 limit 名额（旧版坏 JSON 会让整批返回 []）；
    limit<=0 返回 []（旧版 readlines()[-0:] 会返回全部，无调用方依赖）。"""
    if limit <= 0:
        return []
    try:
        with open(HISTORY_FILE, "rb") as f:
            f.seek(0, os.SEEK_END)
            pos = f.tell()
            chunk = 64 * 1024
            tail = b""
            # 倒着读直到够 limit 个非空行（多读一点无妨，下面再切）
            while pos > 0 and tail.count(b"\n") <= limit:
                step = min(chunk, pos)
                pos -= step
                f.seek(pos)
                tail = f.read(step) + tail
            lines = tail.split(b"\n")
            if pos > 0:
                lines = lines[1:]  # 第一个元素是被截断的残行（或空）
            out = []
            for raw in lines:
                if not raw.strip():
                    continue
                try:
                    out.append(json.loads(raw))
                except ValueError:
                    continue
            return out[-limit:]
    except (OSError, ValueError):
        return []


# ---------------- 扫描 ----------------

def _quick_roots(uid=None):
    """快速扫描：授权目录中「用户主目录」与「共享文件夹」类的顶层目录（飞牛语义路径可识别时），
    否则退化为全部授权目录。只取飞牛真实存在的路径，不扫未授权区域。"""
    roots = _full_roots(uid)
    sem = fnos_api.semantic_paths(roots) if fnos_api.available() else {}
    # semanticPath 形如 "/我的文件/xxx"（用户主目录）或 "/共享文件夹/xxx"（管理员共享）；
    # 快速扫描优先取这两类，其它授权目录（如外部磁盘根）留给全盘扫描
    picked = [p for p in roots if sem.get(p, "").startswith(("/我的文件", "/我的空间", "/共享文件夹", "/共享"))]
    return picked or list(roots)


def _full_roots(uid=None):
    """全盘扫描 = 飞牛授权给本应用的全部目录（设计原则：只碰授权目录，不扫系统盘/其它用户数据）。
    开放 API 不可用且无授权时回退到已挂载的 /volN（老版本行为），避免「全盘」按钮完全不可用。"""
    dev = _dev_roots()
    if dev:
        return dev
    r = authorized_roots(uid)
    if r:
        return list(r)
    return ["/vol%d" % i for i in range(1, 9) if os.path.isdir("/vol%d" % i)]


def _dev_roots():
    """本地冒烟测试用：DEFEND_DEV=1 时允许用 DEFEND_DEV_ROOTS（冒号分隔）模拟授权目录。仅非飞牛环境生效。"""
    if os.environ.get("DEFEND_DEV") != "1" or os.path.exists("/usr/trim"):
        return []
    return [p for p in os.environ.get("DEFEND_DEV_ROOTS", "").split(":") if p and os.path.isdir(p)]


_auth_lock = threading.Lock()
_auth_cache = {}          # uid(or None) -> (monotonic, roots)；RPC 失败不入缓存，避免飞牛重启期间 30s 内全 403
AUTH_ROOTS_TTL = 30.0    # 秒；_watch_loop 每 10s 巡检一次 authorized_roots(None)，授权变更最迟 10s 内被 watcher 发现


def invalidate_auth_cache():
    """用户主动操作（授权目录变更 / 立即同步 / 设置保存）后调用，下一次 authorized_roots 重新走 RPC。"""
    with _auth_lock:
        _auth_cache.clear()


def authorized_roots(uid, refresh=False):
    """飞牛授权目录（用户授权 + 管理员共享授权）。开放 API 不可用时返回 None。
    30s TTL 按 uid 缓存：overview/status/detections 一次请求里 3 处调用只打 1 次 RPC，
    前端 10s 轮询不再每次 6 个 RPC（测试机实测 overview 51-164ms → 预期 <10ms）。"""
    dev = _dev_roots()
    if dev:
        return dev
    if not refresh:
        with _auth_lock:
            hit = _auth_cache.get(uid)
        if hit and time.monotonic() - hit[0] < AUTH_ROOTS_TTL:
            return list(hit[1]) if hit[1] is not None else None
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
    with _auth_lock:
        _auth_cache[uid] = (time.monotonic(), list(out))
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


def file_allowed(path, uid, roots_cache):
    """单文件版 path_allowed（文件管理器右键「用儒牛扫描」）。
    飞牛文档承诺：用户经右键入口打开文件时系统自动完成对该文件的**个人授权**（文件级，不是目录级），
    所以不能只查 getUserAccessibleFolders 的目录前缀——那样自动授权永远查不到。改用飞牛权威的
    checkUserACL(uid,[path]).readable 判定；开放 API 不可用时才退回目录前缀匹配（老行为）。
    realpath 防穿越/软链；授权根本身不能是文件，所以只走前缀匹配。"""
    if not isinstance(path, str) or not path.startswith("/"):
        return False, "invalid"
    try:
        rp = os.path.realpath(path)
    except OSError:
        return False, "invalid"
    if os.path.islink(path) or not os.path.isfile(rp):
        return False, "missing"
    if fnos_api.available() and uid:
        try:
            acl = fnos_api.check_acl(uid, [rp]) or []
            if acl and isinstance(acl[0], dict):
                return bool(acl[0].get("readable")), ("ok" if acl[0].get("readable") else "forbidden")
        except fnos_api.FnOsError:
            pass  # RPC 失败退回目录前缀匹配
    roots = roots_cache if roots_cache is not None else (authorized_roots(uid) or [])
    for r in roots:
        rr = os.path.realpath(r)
        if rp.startswith(rr.rstrip("/") + "/"):
            return True, "ok"
    return False, "forbidden"


def _any_engine_on(s):
    """至少一个引擎开着（含卡巴斯基、启发式）。三个引擎平等：卡巴斯基可以独立承担扫描/监控。"""
    return bool(s.get("engine_av", True) or s.get("engine_yara", True) or s.get("engine_heuri", True) or s.get("engine_kvrt", False))


def _kvrt_usable(s):
    """卡巴斯基实际可用 = 开关开 && 已部署 && 已同意三协议。未部署时调用方自动回退到 ClamAV/YARA，不出现无引擎状态。"""
    return bool(s.get("engine_kvrt", False)) and engine_kvrt.available() and engine_kvrt.consent_granted()


def _kvrt_consent_ok(s=None):
    """注入给 engine_kvrt 的同意查询。未同意时 scan_paths 直接拒绝 fork（底层单点闸）。"""
    return bool((settings() if s is None else s).get("kvrt_consent", False))


engine_kvrt.set_consent_fn(_kvrt_consent_ok)


def _engine_gate(s):
    """扫描 / 监控启动前的引擎门槛。返回错误文案，None 表示放行。
    - 三引擎全关 → 拒绝
    - 只开 Kaspersky 但尚未部署完成 → 拒绝并说明（部署中 / 失败都要走这里，不能静默无引擎跑）
    - 其余组合放行：卡巴斯基可用则参与；不可用且有其他引擎则自动回退"""
    if not _any_engine_on(s):
        return "所有检测引擎均已关闭，请在「设置」里至少开启一个"
    if s.get("engine_kvrt", False) and not engine_kvrt.available() and not s.get("engine_av", True) and not s.get("engine_yara", True):
        return "Kaspersky 尚未部署完成，暂不能单独承担扫描；请等待部署完成或先开启 ClamAV / YARA-X"
    if s.get("engine_kvrt", False) and engine_kvrt.available() and not engine_kvrt.consent_granted() and not s.get("engine_av", True) and not s.get("engine_yara", True):
        return "Kaspersky 需先同意最终用户许可协议、隐私政策与 KSN 声明（设置 → Kaspersky Anti-Virus）"
    return None


def _opts_for(mode, s, extra=None):
    o = {"max_read_bps": s.get("max_read_bps", 0), "max_file_size": s.get("max_file_size", 0),
         "use_av": bool(s.get("engine_av", True)), "use_yara": bool(s.get("engine_yara", True)),
         "use_heuri": bool(s.get("engine_heuri", True)),
         # 卡巴斯基引擎（方案 P1）：与 ClamAV / YARA-X 同等地位，参与所有扫描模式；未部署时自动为 False
         "use_kvrt": _kvrt_usable(s),
         "scan_cache": bool(s.get("scan_cache", True))}
    if mode == "quick":
        o["max_depth"] = int(s.get("quick_depth", 6))
    if extra:
        o.update(extra)
    return o


def path_allowed_for(uid):
    """返回 path -> bool 判定器（契约：按读取者授权裁剪 displayPath，聚合接口不泄露未授权路径）。"""
    roots = authorized_roots(uid) or []
    # roots 的 realpath 每个只算一次；之前是每条 detection × 每个 root 各算一次（1882 条 × N）
    rr = [os.path.realpath(r) for r in roots]
    rr = [(r, r.rstrip("/")) for r in rr]

    def _vis(p):
        if not p:
            return False
        try:
            # 已授权目录本身或其子路径可见；不要求是目录（文件也要能判定）
            rp = os.path.realpath(p)
            for r, bare in rr:
                if rp == r or rp.startswith(bare + "/"):
                    return True
        except OSError:
            return False
        return False
    return _vis


def _on_progress(snap):
    global _last
    prev = (_last or {}).get("state")
    _last = dict(snap, mode=(_last or {}).get("mode") if _last else None)
    _last["state"] = snap["state"]
    stats = engine.stats_from_snapshot(snap)
    # 同步扫描任务（契约 /scans）：运行期计数每 0.5s 落一次；终态由 finish() 一次性写入
    tid = snap.get("scan_id") or _current_task_id()
    if tid:
        tstate = snap.get("task_state") or snap.get("state")
        if tstate in tasks.TERMINAL:
            _tasks.finish(tid, tstate, error={"code": "SCAN_FAILED", "message": snap.get("error")} if snap.get("error") else None,
                          stop_reason="user" if tstate == "stopped" else None,
                          counts={"engine_stats": stats, "scanned_files": snap.get("files", 0), "skipped_files": snap.get("skipped", 0),
                                  "detected_files": snap.get("findings", 0), "progress_percent": snap.get("progress")})
        else:
            _tasks.update(tid, state=tstate, engine_stats=stats, progress_percent=snap.get("progress"),
                          scanned_files=snap.get("files", 0), skipped_files=snap.get("skipped", 0),
                          detected_files=snap.get("findings", 0), current_file_path=snap.get("current") or None)
    # 终态落一条 history（UI「上次扫描」面板与日志页都消费它）；每秒多次回调只会在跨到终态时触发一次
    if snap.get("state") in ("done", "cancelled") and prev not in ("done", "cancelled"):
        # 批量路径补查投递（4.2.48）：engine 把暂时性 AV 错误（unavailable / 超时）的路径放在 snapshot['av_pending']，
        # 这里交给 _av_rescan_enqueue，由 av-wake 线程在 clamd 就绪后 _av_rescan_drain 消费。
        # 实时路径自己投递（不经过这里）；stopped/cancelled 同样投递——已扫过的超时文件仍值得补查。
        # 必须在 _tasks.finish 之后的这个一次性块里：每次扫描只投一次，不会因进度回调重复入队（enqueue 内部也有去重）。
        av_pending = list(snap.get("av_pending") or [])
        if av_pending:
            try:
                _av_rescan_enqueue(av_pending)
            except Exception as e:  # noqa: BLE001 - 补查投递失败不能影响终态落盘
                _append_history({"kind": "av_rescan_failed", "mode": _last.get("mode"), "phase": "enqueue", "error": repr(e)[:200]})
        _append_history({
            "kind": "scan_done", "scan_id": tid, "engine_stats": stats, "mode": _last.get("mode"), "state": snap["state"],
            "files": snap.get("files", 0), "skipped": snap.get("skipped", 0),
            "findings": snap.get("findings", 0), "findings_detail": list(_findings)[:50],
            "duration": snap.get("elapsed", 0), "error": snap.get("error"),
            "rescan_queued": len(av_pending),
        })


def _current_task_id():
    t = _tasks.active()
    return t["id"] if t else None


def _suppressed_by_trust(hit):
    """裁决为 clean（信任证据压制成功）的 finding 不进威胁列表（4.1.3 真机验收发现）。
    方案 P4 第 158 行：“白名单只压制启发式/YARA/ML 的 suspicious”——压制 = 不再打扰用户。
    修复前：用户点了“信任此文件”，同文件再落地仍落一条 not_quarantined 待处置，信任形同虚设。
    history 仍记 finding（审计）；只是不建检出、不计入扫描/监控计数。"""
    return (hit.get("verdict") or {}).get("verdict") == "clean"


def _on_finding(hit):
    _findings.append(hit)
    _append_history({"kind": "finding", "mode": (_last or {}).get("mode"), **hit})
    # 检出与隔离对象是两个资源：这里只建检出（不可变），隔离由 /quarantine 另建
    tid = _current_task_id()
    if _suppressed_by_trust(hit):
        return
    try:
        d = _dets.record(hit, source="scan", scan_id=tid)
        hit["det_id"] = d["id"]
        if tid:
            t = _tasks.get(tid) or {}
            ids = list(t.get("detection_ids") or [])
            ids.append(d["id"])
            _tasks.update(tid, detection_ids=ids[-200:])
    except Exception as e:  # noqa: BLE001 - 检出落盘失败不应中断扫描
        _append_history({"kind": "detection_persist_failed", "error": repr(e)[:200]})


def _dispose_quarantine(qpath, roots, status, **kwargs):
    qid = detmod.quarantine_id(qpath)
    transaction = os.urandom(16).hex()
    did = _dets.begin_action(qid, status, transaction)
    operation = {"restored": quarantine.restore, "deleted": quarantine.delete}[status]
    try:
        result = operation(DATA_DIR, qpath, roots, transaction=transaction, **kwargs)
    except quarantine.QuarantineError:
        _dets.finish_action(did)
        raise
    _dets.finish_action(did, status)
    return result, did


def _quarantine_roots(uid):
    """隔离区只允许落在飞牛授权目录（m04103：强制授权目录，不可写时引导去应用设置给读写权限）。"""
    r = authorized_roots(uid)
    return [p for p in (r or []) if p and os.path.isdir(p)]


def quarantine_finding(d, roots=None):
    with _dets.lock:
        current = _dets.get(d.get("id"))
        if not current or current.get("quarantine_id") or current.get("status") not in detmod.OPEN_STATUSES + (detmod.STATUS_IGNORED,):
            raise tasks.TaskError("DISPOSITION_CONFLICT", "检出已变化，请刷新后核查", http=409)
        return _quarantine_record(current, roots)


def _quarantine_record(d, roots):
    """按 detection 记录隔离一个文件（v1 契约层用）。d: DetectionStore 里的记录（含 path/sha256）。返回 quarantine.quarantine() 的结果。
    VA-01：把检出时记下的 sha256/size/mtime 作为身份传下去，隔离前核对磁盘上还是不是同一个文件；
    不一致抛 file_changed（api_v1 层转 409 + detection 置 failed），避免按陈旧告警误隔离用户后来放的同路径新文件。"""
    p = d.get("path") or ""
    if not p:
        raise quarantine.QuarantineError("bad_request", "检出记录缺少文件路径")
    meta = {k: d.get(k) for k in ("signature", "engine", "sha256", "severity")}
    meta["detection_id"] = d.get("id")
    expect = dict(d.get("_identity") or {}, sha256=d.get("sha256"))
    r = quarantine.quarantine(DATA_DIR, p, _quarantine_roots(None) if roots is None else roots, meta, expect=expect)
    _append_history({"kind": "quarantine", "action": "quarantine", "path": p, "to": r["qpath"], "size": r.get("size"),
                     "signature": meta.get("signature"), "engine": meta.get("engine"), "detection_id": d.get("id")})
    # 检出与隔离对象是两个资源，用 quarantineId 关联：必须把关联写回检出，否则 UI 拿不到 disposition 状态
    did = d.get("id")
    if did:
        _dets.set_quarantine(did, detmod.quarantine_id(r["qpath"]), qpath=r["qpath"], orig=p)
    return r


def scheduler_parse_cron(expr):
    return scheduler.parse_cron(expr)


def start_scan(mode, paths=None, uid=None, source="manual", extra_opts=None, directory_id=None, schedule_id=None):
    """mode: quick | full | custom。custom 必须给 paths 且每个都在授权边界内。
    返回 (ok, msg, task|None)；task 是 tasks.ScanStore 的持久任务（契约 /api/v1/scans）。"""
    global _ctl, _last, _findings
    s = settings()
    with _lock:
        if _ctl and not _ctl.done:
            return False, "已有扫描在进行中", _tasks.active()
        # 反向互斥预检：病毒库/规则更新中不开新扫描（更新期间 clamd.reload 拒服务 → 一开扫就 av_errors 静默退化）。
        # 只是给用户一个准确的拒绝理由；真正原子裁决在 Engine.start() 锁内（_updates>0 → None → 「引擎忙」），
        # 这里预检通过后、start 之前若刚好有更新起步，由锁内那遍兜住。
        if _engine.updating:
            return False, "病毒库/规则更新中，完成后再开始扫描", _tasks.active()
        if mode == "custom":
            if not paths:
                return False, "未选择扫描目录", None
            roots_cache = authorized_roots(uid)
            bad = [p for p in paths if not path_allowed(p, uid, roots_cache)]
            if bad:
                return False, "以下目录不在飞牛授权给本应用的范围内：%s" % bad[0], None
            roots = list(paths)
        elif mode == "file":
            # 文件管理器右键「用儒牛扫描」：单文件任务。飞牛右键自动授权是文件级的，走 checkUserACL 而非目录前缀
            if not paths or len(paths) != 1:
                return False, "未指定要扫描的文件", None
            roots_cache = authorized_roots(uid)
            ok, why = file_allowed(paths[0], uid, roots_cache)
            if not ok:
                msg = {"missing": "该文件在 NAS 上不存在（文件管理器传来的是本机路径？）",
                       "invalid": "文件路径无效",
                       "forbidden": "该文件不在飞牛授权给本应用的目录范围内"}.get(why, "无法扫描该文件")
                _append_history({"kind": "file_scan_rejected", "path": paths[0], "why": why, "uid": uid,
                                 "roots": (roots_cache or [])[:4], "api": fnos_api.available()})
                return False, msg, None
            roots = [os.path.realpath(paths[0])]
        elif mode == "full":
            roots = _full_roots(uid)
        else:
            roots = _quick_roots(uid)
        if not roots:
            return False, "没有可扫描的目录（未授权或存储卷未挂载）", None
        msg = _engine_gate(s)
        if msg:
            return False, msg, None
        opts = _opts_for(mode, s, extra_opts)
        try:
            task = _tasks.create(mode, source=source, schedule_id=schedule_id, target_directory_id=directory_id,
                                 display_paths=list(roots), paths=list(roots), opts=opts,
                                 snapshot=api_v1.scan_snapshot(opts, clamd.db_version(), engine_yara.db_version()))
        except tasks.TaskError as e:
            return False, e.message, None
        _findings = []
        _last = {"mode": mode, "source": source, "started": int(time.time()), "state": "running", "paths": list(roots)}
        _tasks.update(task["id"], state="running", started_ts=time.time())
        try:
            _ctl = _engine.start(roots, opts, on_progress=_on_progress, on_finding=_on_finding, scan_id=task["id"])
        except Exception:
            _tasks.finish(task["id"], "failed", error={"code": "ENGINE_START_FAILED", "message": "启动扫描失败"})
            raise
        if _ctl is None:
            # 包含「预检通过后、start 之前刚好有更新起步」的窗口（Engine.start 锁内裁决）。统一报「引擎忙」，
            # 前端 retryable；不再区分是扫描还是更新，二者用户动作相同：等一下再试。
            _tasks.finish(task["id"], "failed", error={"code": "ENGINE_BUSY", "message": "引擎忙", "retryable": True})
            return False, "引擎忙", None
        _ctl.on_pause = _on_pause_state
        _append_history({"kind": "scan_start", "mode": mode, "source": source, "roots": roots[:8], "scan_id": task["id"], "schedule_id": schedule_id})
    touch_av()
    return True, "ok", _tasks.get(task["id"])


def _on_pause_state(ctl, paused):
    """引擎在文件安全边界真正进入/离开 paused 时的回执（契约：服务确认前 UI 不能显示已暂停）。"""
    tid = getattr(ctl, "scan_id", None)
    with _lock:
        if tid and ctl is _ctl and not ctl.done and not ctl.stopping and paused == ctl.is_paused():
            _tasks.update(tid, state="paused" if paused else "running")


def scan_status(task_id=None):
    with _lock:
        if task_id is not None:
            return _ctl.snapshot() if _ctl and _ctl.scan_id == task_id else None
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
            snap["paths"] = _last.get("paths") or []   # 本次扫描实际目录（「再扫一次」用）
        # 本次扫描明细只来自 ctl.findings；上次扫描用 _last 冻结的明细（不含之后进来的实时防护记录，否则两者混在一起且随时间膨胀）
        if _ctl is not None:
            snap["findings_detail"] = list(_ctl.findings)[:200]
        elif _last and isinstance(_last.get("findings_detail"), list):
            snap["findings_detail"] = _last["findings_detail"]
        else:
            snap["findings_detail"] = []
        snap["findings_total"] = len(_findings)  # 全局累计（含实时防护），供「发现」面板计数
        snap["rules"] = {"heuristic": len(engine.HEURISTICS), "hash_blocklist": _engine.rules.count()}
        snap["av"] = {"active": not _engine.av_unavailable, "reason": _engine.av_unavailable}
    snap["av"]["running"] = clamd.ping()
    return snap


def scan_control(action, task_id=None):
    """pause / resume / cancel（stop）。只表达意图，真实状态由引擎回执落库。"""
    with _lock:
        return _control_locked(_ctl, action, task_id)


def _control_locked(c, action, task_id):
    if not c or c.done:
        return False, "没有进行中的扫描"
    if task_id and getattr(c, "scan_id", None) != task_id:
        return False, "扫描任务不在活动队列"
    if action == "pause":
        ok, msg = c.pause()
    elif action == "resume":
        ok, msg = c.resume()
    elif action == "cancel":
        ok, msg = c.cancel()
        if ok:
            _tasks.update(c.scan_id, state="stopping")
    else:
        return False, "未知操作"
    return bool(ok), msg


# ---------------- 落地监控（inotify 子进程） ----------------

def _watch_roots(uid=None):
    """监控根 = 用户授权目录 + 共享授权目录 − 用户逐目录关闭的（v1 /watches enabled=false）。"""
    r = authorized_roots(uid)
    if not r:
        return []
    off = set(_load_json_cached(WATCH_DISABLED, []) or [])
    return [p for p in r if p not in off]


def _read_pid(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return int(f.read().strip() or 0)
    except (OSError, ValueError):
        return 0


def _pid_alive(pid):
    # 发信号 0 只做权限/存在性检查，不真正投递。但 zombie 也能通过 kill -0，所以先回收我们自己的子进程
    if not pid:
        return False
    _reap_watcher()
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _reap_watcher(wait=0.0):
    """回收已退出的 watcher 子进程（非阻塞 waitpid）。不回收 → zombie → kill -0 恒为真 → 永不重启。
    wait>0 时阻塞等它退出：SIGKILL 后进程需要几毫秒才死，立即 poll 拿不到；之前就在这里丢了 _watch_proc → defunct（真机实测 2 个）。"""
    global _watch_proc
    proc = _watch_proc
    if proc is None or proc.returncode is not None:
        return
    try:
        if wait > 0:
            proc.wait(timeout=wait)
        else:
            proc.poll()  # 内部 waitpid(WNOHANG)，退出则设置 returncode
    except subprocess.TimeoutExpired:
        pass
    except OSError:
        pass
    # 注意：这里不删 pid 文件——守护循环要靠它知道“上次拉起的进程是谁”，才能记退出原因/重启次数。由 _note_watcher_exit 负责删。


def _save_watch_state():
    with _watch_lock:
        _save_json(WATCH_STATE, dict(_watch_state))


def _load_watch_state():
    d = _load_json_cached(WATCH_STATE, {})
    with _watch_lock:
        if isinstance(d, dict):
            _watch_state.update({k: d[k] for k in _watch_state if k in d})


def sync_watcher(force=False):
    """根据设置与授权目录启停 watcher 子进程。返回 (result, detail)。
    result: running | started | restarted | off | no-roots | failed | faulted | backoff
    - force=True 忽略退避/熔断立即拉起（UI「立即启动」按钮）
    - 已在跑且根列表没变：running；根列表变了：重启（restarted）
    - 子进程反复退出进入熔断（faulted）后不再自动拉起，需 force 或设置变更
    """
    global _watch_proc
    s = settings()
    if force:
        invalidate_auth_cache()   # 用户点了「立即启动」：授权目录可能刚改，不能用 30s 旧值判「根列表没变」
    if not s.get("watch_enabled", True) or not s.get("realtime_protect", True):
        _stop_watcher()
        return "off", {"reason": "落地监控已在设置里关闭"}
    roots = _watch_roots()
    if not roots:
        _stop_watcher()
        return "no-roots", {"reason": "没有已授权的监控目录，请先在飞牛「应用设置 → 授权目录」里添加"}
    with _watch_lock:
        pid = _read_pid(WATCH_PID)
        alive = _pid_alive(pid)
        if alive:
            if _load_json_cached(WATCH_ROOTS, []) == roots and not force:
                return "running", {"pid": pid}
            _stop_watcher()
        elif not force:
            if _watch_state["faulted"]:
                return "faulted", {"reason": _watch_state["last_exit_reason"] or "监控进程反复退出，已暂停自动重启"}
            now = time.monotonic()
            wait = _watch_state.get("next_retry_mono", 0)
            if now < wait:
                return "backoff", {"reason": _watch_state["last_exit_reason"] or "监控进程已退出，等待重试", "retry_in": int(wait - now)}
    _save_json(WATCH_ROOTS, roots)
    try:
        with open(os.path.join(DATA_DIR, "watcher.log"), "ab") as lf:
            p = subprocess.Popen([sys.executable, os.path.join(APP_DEST, "watcher.py"), WATCH_ROOTS, WATCH_QUEUE, WATCH_PID, WATCH_STATE],
                                 stdout=lf, stderr=lf, cwd=DATA_DIR, start_new_session=True)
    except OSError as e:
        _watch_state.update(last_exit_reason="无法启动监控进程：%s" % e, last_exit_ts=int(time.time()))
        _save_watch_state()
        return "failed", {"reason": str(e)}
    _watch_proc = p
    time.sleep(0.4)  # 让它跑过 inotify_add_watch；启动即退（无目录/无权限）在这里就能抓到，不用等守护循环
    rc = p.poll()
    if rc is not None:
        _watch_proc = None
        st = _load_json_cached(WATCH_STATE, {})
        reason = (st.get("last_exit_reason") or "").strip() or "监控进程启动后立即退出（code=%s）" % rc
        # 启动即退也计入退避/熔断，否则守护循环每 15s 无限重拉（沙箱实测 restarts 3 次矕升）
        try:
            os.unlink(WATCH_PID)
        except OSError:
            pass
        _note_watcher_exit(p.pid, reason=reason, code=rc)
        return "failed", {"reason": reason, "code": rc}
    with _watch_lock:
        was_running = alive
        # 清掉上一轮的退出原因：否则下次退出若没写原因（被信号杀死），会沿用旧文案误导用户
        _watch_state.update(last_start_ts=int(time.time()), manual_stop=False, last_exit_reason="", last_exit_code=None)
        _watch_state.pop("next_retry_mono", None)
        _watch_state["consecutive_fails"] = 0
        _watch_state["faulted"] = False   # 真机实测：force 拉起成功后 faulted 仍为 True，UI 一直显「已熔断」
        _save_watch_state()
    return ("restarted" if was_running else "started"), {"pid": p.pid}


def _stop_watcher():
    global _watch_proc
    pid = _read_pid(WATCH_PID)
    _reap_watcher()
    if _pid_alive(pid):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        for _ in range(20):  # 最多等 3s 让它自己退出
            _reap_watcher()
            if not _pid_alive(pid):
                break
            time.sleep(0.15)
        if _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        _reap_watcher(wait=1.0)   # SIGKILL 后必须真的 wait 到，否则下面 _watch_proc=None 一覆盖就是 defunct（真机实测 2 个）
    _watch_proc = None
    try:
        os.unlink(WATCH_PID)
    except OSError:
        pass
    with _watch_lock:
        _watch_state["manual_stop"] = True  # 主动停的不算失败，不触发退避/熔断


def _note_watcher_exit(pid, reason=None, code=None):
    """监控进程退出（守护循环发现 pid 不在 / 启动即退）：记录退出原因（watcher 自己写到 WATCH_STATE 的 last_exit_reason，
    没写就是信号/崩溃），更新退避与熔断计数。"""
    st = _load_json_cached(WATCH_STATE, {})
    reason = (reason or st.get("last_exit_reason") or "").strip()
    code = code if code is not None else st.get("last_exit_code")
    if not reason:
        reason = "监控进程意外退出（code=%s）" % (code if code is not None else "signal")
    with _watch_lock:
        _watch_state.update(last_exit_reason=reason, last_exit_ts=int(time.time()))
        _watch_state["restarts"] += 1
        _watch_state["consecutive_fails"] = _watch_state.get("consecutive_fails", 0) + 1
        n = _watch_state["consecutive_fails"]
        if n > WATCH_MAX_FAILS:
            _watch_state["faulted"] = True
            _watch_state.pop("next_retry_mono", None)
        else:
            _watch_state["faulted"] = False
            _watch_state["next_retry_mono"] = time.monotonic() + WATCH_BACKOFF[min(n - 1, len(WATCH_BACKOFF) - 1)]
        _save_watch_state()
    try:
        os.unlink(WATCH_PID)
    except OSError:
        pass


def watcher_status():
    pid = _read_pid(WATCH_PID)
    alive = _pid_alive(pid)
    q = _load_json_cached(WATCH_ROOTS, []) or []
    with _watch_lock:
        st = dict(_watch_state)
    if st.get("next_retry_mono"):
        st["retry_in"] = max(0, int(st["next_retry_mono"] - time.monotonic()))
    st.pop("next_retry_mono", None)
    running = alive and bool(q)
    s = settings()
    report = _load_json_cached(WATCH_STATE + ".coverage", {}) if running else {}
    coverage = {}
    if (isinstance(report, dict) and report.get("schema") == 1 and report.get("pid") == pid
            and type(report.get("mono")) in (int, float) and 0 <= time.monotonic() - report["mono"] <= 20
            and isinstance(report.get("roots"), dict)):
        for r in q:
            value = report["roots"].get(r)
            coverage[api_v1.dir_id(r)] = value if value in ("registered", "partial", "failed") else "unknown"
    # 给 UI 的一句话状态：运行中 / 关闭 / 无目录 / 退避中 / 熔断 / 已退出
    if not s.get("watch_enabled", True) or not s.get("realtime_protect", True):
        text = "已关闭"
    elif not q:
        text = "未授权目录"
    elif running:
        text = ("运行中" if coverage and all(v == "registered" for v in coverage.values())
                else "运行中：覆盖不完整或未收到注册心跳")
    elif st.get("faulted"):
        text = "异常：" + (st.get("last_exit_reason") or "监控进程反复退出")
    elif st.get("retry_in"):
        text = "%ds 后重试：%s" % (st["retry_in"], st.get("last_exit_reason") or "监控进程已退出")
    else:
        text = "未运行：" + (st.get("last_exit_reason") or "")
    return {"running": running, "coverage": coverage, "pid": pid if alive else 0, "roots": len(q), "engine": "inotify" if running else "off",
            "last_exit_reason": st.get("last_exit_reason", ""), "last_exit_ts": st.get("last_exit_ts", 0),
            "restarts": st.get("restarts", 0), "consecutive_fails": st.get("consecutive_fails", 0),
            "last_start_ts": st.get("last_start_ts", 0), "faulted": bool(st.get("faulted")), "retry_in": st.get("retry_in", 0), "text": text,
            "kvrt": dict(_kvrt_watch_state, max_dir=KVRT_WATCH_MAX_DIR)}


def drain_watch_queue():
    """消费 watcher 写入的事件行，对新文件做即时扫描（ClamAV + 启发式 + 黑名单 + YARA）。返回处理条数。"""
    return watch_queue.drain(WATCH_QUEUE, _scan_watch_batch)


def _dedupe_watch_events(events):
    """批内按文件身份去重（#3 C1）。返回 [(path, st), ...] 保持事件顺序。
    同一文件一次落盘会产生 inotify create + modify×N，每个事件独立走 _inspect 会把同一条 finding
    写 3 次。path + size + mtime_ns + inode + dev 相同 = 同一份内容，只扫一次；文件在两次事件之间
    真的被改写了（身份变了）照常再扫。不跨批缓存——会与「落盘后又改写」的合法检出冲突，且重启即失效。"""
    seen = set()
    out = []
    for ev in events:
        p = ev.get("path")
        if not p:
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if not engine.stat.S_ISREG(st.st_mode):
            continue
        key = (p, engine.version_key(st))
        if key in seen:
            continue
        seen.add(key)
        out.append((p, st))
    return out


def _ensure_av_async():
    """实时监控按需拉起 clamd（#3 C1 真机发现）。
    ensure_av() 只在手动扫描前调；升级/重启后或 idle 停掉后，实时监控会永久退化到 YARA-only，
    直到有人手动点一次扫描。这里在后台线程拉起（clamd.start 最多 180s，不能阻塞 2s 周期的 drain），
    本批照常走：ping 失败 → av_errors → av_unavailable 事件，下一批就能用上。"""
    if _av_waking[0]:
        return
    _av_waking[0] = True

    def _run():
        try:
            ok, why = _engine.ensure_av()
            if ok:
                touch_av()
                try:
                    _av_rescan_drain()
                except Exception as e:  # noqa: BLE001 - 补查失败不能影响 av-wake 线程
                    _append_history({"kind": "av_rescan_failed", "mode": "realtime", "error": repr(e)[:200]})
            else:
                _append_history({"kind": "av_start_failed", "mode": "realtime", "error": why[:200]})
        except Exception as e:  # noqa: BLE001 - 拉起失败不能影响监控线程
            _append_history({"kind": "av_start_failed", "mode": "realtime", "error": repr(e)[:200]})
        finally:
            _av_waking[0] = False

    NamedThread(target=_run, name="av-wake", daemon=True).start()


# ---- inotify 队列溢出后的增量补扫 ----
# watcher 的内核队列（默认 max_queued_events=16384）在大批量拷贝时会溢出：内核丢事件，watcher 只能把覆盖标 partial。
# 丢掉的文件不会再有事件 → 永远不扫。这里按 mtime 把溢出前 OVERFLOW_RESCAN_WINDOW 秒内改动的常规文件找回来。
# 不全盘：os.walk + lstat 1 万文件 ~1s（真机实测），只读内容的是命中的那几个。
OVERFLOW_RESCAN_WINDOW = 900   # 15 分钟：溢出通常发生在持续大批量写入期间，窗口留足
OVERFLOW_RESCAN_MAX = 20000   # 补扫文件数上限：超过说明窗口太大，只扫前 2 万个并记 skipped（防一次补扫跑半小时）


def _recent_files(roots, since_ts, limit=OVERFLOW_RESCAN_MAX):
    """返回 ([(path, st)], skipped)：roots 下 mtime >= since_ts 的常规文件（跳过隔离区/系统目录/不可读），按 mtime 降序（最新的先扫）。"""
    import watcher as _w
    out = []
    # 隔离区名单单一来源：engine._SKIP_DIRNAMES（含 quarantine.QUARANTINE_DIRNAMES），与全盘 _enumerate 保持一致
    skip_dirs = set(_w.SKIP_DIRS) | set(engine._SKIP_DIRNAMES)
    for root in roots:
        for dp, dns, fns in os.walk(root, followlinks=False):
            dns[:] = [d for d in dns if d not in skip_dirs and not d.startswith("@")]
            for fn in fns:
                if not _w._interesting(fn) or fn.endswith(engine.quarantine.SUFFIX):
                    continue
                p = os.path.join(dp, fn)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not engine.stat.S_ISREG(st.st_mode) or st.st_mtime < since_ts:
                    continue
                out.append((st.st_mtime, p, st))
    out.sort(key=lambda t: -t[0])
    skipped = max(0, len(out) - limit)
    return [(p, st) for _, p, st in out[:limit]], skipped


def _overflow_rescan(s, since_sec=OVERFLOW_RESCAN_WINDOW):
    roots = _watch_roots()
    if not roots:
        return 0
    since_ts = time.time() - since_sec
    files, skipped = _recent_files(roots, since_ts)
    ctl = _NullCtl(_watch_opts(s))
    ctl.av_error = _engine.av_unavailable
    ctl.yara_unavailable = _engine.yara_unavailable
    n = 0
    for p, st in files:
        try:
            hit = _engine._inspect(p, st, None, ctl.opts, ctl)
        except OSError:
            continue
        if hit:
            ctl.findings.append(hit)
            if ctl._yara_pending and len(ctl._yara_pending[-1]) == 3:
                ctl._yara_pending.pop()
                ctl.yara_skipped += 1
        if len(ctl._yara_pending) >= engine.engine_yara.BATCH:
            _engine._flush_yara(ctl, None)
        n += 1
    _engine._flush_yara(ctl, None)
    for hit in ctl.findings:
        hit["source"] = "realtime"
        _findings.insert(0, hit)
        _append_history({"kind": "finding", "mode": "realtime", "rescan": "overflow", **hit})
        _record_monitor_detection(hit)
    _append_history({"kind": "overflow_rescan_done", "mode": "realtime", "files": n, "findings": len(ctl.findings),
                     "skipped": skipped, "window_sec": since_sec, "av_errors": ctl.av_errors})
    if ctl.av_pending:
        _av_rescan_enqueue(ctl.av_pending)
    return n


def _scan_watch_batch(events):
    s = settings()
    # P7：watcher 队列溢出 → 事件丢了。对授权目录做近期 mtime 增量补扫（不全盘：溢出只影响最近几分钟的落地）
    if any(ev.get("event") == "overflow" for ev in events):
        events = [ev for ev in events if ev.get("event") != "overflow"]
        try:
            _overflow_rescan(s, since_sec=OVERFLOW_RESCAN_WINDOW)
        except Exception as e:  # noqa: BLE001 - 补扫失败不能影响同批正常事件
            _append_history({"kind": "overflow_rescan_failed", "mode": "realtime", "error": repr(e)[:200]})
    ctl = _NullCtl(_watch_opts(s))
    if s.get("engine_yara", True):
        _engine.ensure_yara()   # 刷新 yara_unavailable（规则刚更新完时要重新变成就绪）
    # 没装 clamd 二进制 / 已标不可用 / 引擎关 → 不拉起（ensure_av 对前两者会直接返回失败，这里避免每批写一条 av_start_failed）
    if ctl.opts.get("use_av") and not _engine.av_unavailable and clamd.available() and not clamd.ping():
        _ensure_av_async()
    ctl.av_error = _engine.av_unavailable
    ctl.yara_unavailable = _engine.yara_unavailable
    files = _dedupe_watch_events(events)
    for p, st in files:
        hit = _engine._inspect(p, st, None, ctl.opts, ctl)
        if hit:
            ctl.findings.append(hit)
            # 实时 AV 命中已足以告警；不重放、不重复登记同文件。
            if ctl._yara_pending and len(ctl._yara_pending[-1]) == 3:
                ctl._yara_pending.pop()
                ctl.yara_skipped += 1
        if len(ctl._yara_pending) >= engine.engine_yara.BATCH:
            _engine._flush_yara(ctl, None)
    _engine._flush_yara(ctl, None)
    if ctl.failed_paths:
        # 先持久记录可补查的文件再发布告警。写失败则抛出，让队列保留批次。
        entry = {"kind": "yara_incomplete", "mode": "realtime", "ts": int(time.time()),
                 "files": len(ctl.failed_paths), "failures": ctl.failed_paths,
                 "error": "YARA_INCOMPLETE",
                 "message": "实时 YARA 有 %d 个文件未完成；请在引擎恢复后对失败清单中的目录执行自定义扫描" % len(ctl.failed_paths)}
        with _lock, open(HISTORY_FILE, "a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
    for hit in ctl.findings:
        hit["source"] = "realtime"
        _findings.insert(0, hit)
        _append_history({"kind": "finding", "mode": "realtime", **hit})
        _record_monitor_detection(hit)
    if ctl.opts.get("use_kvrt"):
        # B1-⑭：缓存命中文件跳过 KVRT realtime 入队（KVRT 每批 15s 固定开销，旧 clean 文件再跑一遍纯浪费；
        # KVRT 阶段在手动扫描里仍对全量跑，不受此影响）。注意：引擎关/未装时此集合为空，不受影响。
        kvrt_files = [(p, st) for p, st in files if p not in ctl.cache_hit_paths]
        if kvrt_files:
            _kvrt_watch_enqueue(kvrt_files, {h["path"] for h in ctl.findings})
    if ctl.av_errors > ctl.av_identity_errors:
        _append_history({"kind": "av_incomplete" if ctl.av_error else "av_unavailable", "mode": "realtime",
                         "files": len(files), "av_errors": ctl.av_errors - ctl.av_identity_errors,
                         "error": "AV_INCOMPLETE", "message": "实时 ClamAV 未完成，请补查",
                         "detail": ctl.av_error or "ClamAV 未取得有效结果，请补查",
                         "rescan_queued": len(ctl.av_pending) if not ctl.av_error else 0})
    if ctl.av_pending:
        _av_rescan_enqueue(ctl.av_pending)
    return len(files)


# ---- AV 冷启动窗口期落地文件的补查 ----
# 真机验收 #46 实测：watcher 刚拉起时 clamd 还在冷启动（空闲停机后 180s），第一批落地的文件全部走
# av_errors → 只留一条「请补查」，文件永远不会再被扫。这里把「引擎暂时不在」的路径存下来，av-wake 成功后重扫。
_AV_RESCAN_MAX = 2000   # 超出丢弃最旧的（冷启动窗口最长 180s，正常不会到）
_av_rescan_pending = []
_av_rescan_lock = threading.Lock()


def _av_rescan_enqueue(paths):
    with _av_rescan_lock:
        for p in paths:
            if p not in _av_rescan_pending:
                _av_rescan_pending.append(p)
        del _av_rescan_pending[:-_AV_RESCAN_MAX]


def _av_rescan_take():
    with _av_rescan_lock:
        batch, _av_rescan_pending[:] = _av_rescan_pending[:], []
    return batch


def _av_rescan_drain():
    """AV 就绪后调用：对冷启动窗口期落地的文件重跑一遍完整 _inspect。文件已不在的跳过。"""
    if not clamd.ping():
        return 0
    paths = _av_rescan_take()
    if not paths:
        return 0
    s = settings()
    ctl = _NullCtl(_watch_opts(s))
    ctl.av_error = _engine.av_unavailable
    ctl.yara_unavailable = _engine.yara_unavailable
    n = 0
    for p in paths:
        try:
            st = os.lstat(p)
        except OSError:
            continue   # 已被移走/删除
        hit = _engine._inspect(p, st, None, ctl.opts, ctl)
        if hit:
            ctl.findings.append(hit)
        n += 1
    _engine._flush_yara(ctl, None)
    for hit in ctl.findings:
        hit["source"] = "realtime"
        _findings.insert(0, hit)
        _append_history({"kind": "finding", "mode": "realtime", "rescan": True, **hit})
        _record_monitor_detection(hit)
    _append_history({"kind": "av_rescan_done", "mode": "realtime", "files": n, "findings": len(ctl.findings)})
    if ctl.av_pending:   # 补查期间又 ping 失败（极端：刚好被 idle stop）→ 放回队列
        _av_rescan_enqueue(ctl.av_pending)
    return n


def _record_monitor_detection(hit):
    """落地监控检出 → 不可变检出（source=monitor，与扫描检出同表，隔离/恢复走同一套处置）。
    信任压制为 clean 的不建检出（_suppressed_by_trust）。"""
    if _suppressed_by_trust(hit):
        return
    try:
        d = _dets.record(hit, source="monitor", scan_id=hit.get("scan_id"))
        hit["det_id"] = d["id"]
    except Exception as e:  # noqa: BLE001 - 检出落盘失败不影响监控
        _append_history({"kind": "detection_persist_failed", "error": repr(e)[:200]})


# ---------------- 落地监控 · 卡巴斯基异步补扫 ----------------
# KVRT 每次启动有 ~15s 固定开销（解包 + 加载病毒库），实测 501 个 4KB 文件扫描 1s、总耗时 17s，
# 不能在 2s 周期的 drain 线程里同步跑。做法：drain 批次里 ClamAV/YARA 未命中的文件进队列，
# 独立线程攒批异步跑 KVRT；命中走和同步批次相同的登记路径（_findings / history / 检出）。
# 同目录文件数 > KVRT_WATCH_MAX_DIR 的大目录不扫（KVRT -custom 只能按目录扫，大目录一跑几分钟），记 kvrt_watch_skipped。
KVRT_WATCH_MAX_DIR = 500
_kvrt_watch_lock = threading.Lock()
_kvrt_watch_pending = {}       # {path: st}，st 为 drain 时的 lstat（后面 same_version 用）
_kvrt_watch_wake = threading.Event()
_kvrt_watch_state = {"running": False, "started": None, "finished": None, "last_checked": 0, "last_hits": 0,
                     "last_error": "", "last_dirs": 0, "last_skipped": 0, "queued": 0, "rounds": 0}


def _kvrt_watch_enqueue(files, hits):
    """drain 批次结束时调用：未命中文件进 KVRT 待补扫队列。files=[(p, st)]，hits=set(path)。"""
    pending = {p: st for p, st in files if p not in hits}
    if not pending:
        return 0
    with _kvrt_watch_lock:
        _kvrt_watch_pending.update(pending)
        _kvrt_watch_state["queued"] = len(_kvrt_watch_pending)
    _kvrt_watch_wake.set()
    return len(pending)


def _kvrt_watch_take():
    """取走当前队列并按父目录分组。返回 (by_dir,)；大目录过滤在 round 里做。"""
    with _kvrt_watch_lock:
        pending = dict(_kvrt_watch_pending)
        _kvrt_watch_pending.clear()
        _kvrt_watch_state["queued"] = 0
    by_dir = {}
    for p, st in pending.items():
        by_dir.setdefault(os.path.dirname(p), {})[p] = st
    return by_dir


def _kvrt_task_new_id():
    return tasks.new_id("scan")


def _kvrt_task_record(tid, display_paths, started, checked, hits, err, skipped, detection_ids, *, receipt=None):
    """Kaspersky 落地补扫明细登记为扫描中心的一条任务（m08788 ①：补扫和主流程一起展示）。
    只在轮次结束时一次性插入终态记录，绝不提前插 queued/running：_tasks.active() 会把它算成
    占槽，用户在补扫期间（可能几分钟）点扫描会被 409。detection_ids 在插入时一并写入
    （update() 对终态不生效）。"""
    now = time.time()
    # err 非空即 failed：KVRT 退出码非 0 说明这轮结果不可信（哪怕部分文件扫过），
    # 不能标 completed 让用户误以为干净；error 信息进任务行（扫描中心可见）。
    state = "failed" if err else "completed"
    t = {"id": tid, "state": state, "mode": "kvrt-rescan", "source": "realtime", "schedule_id": None,
         "target_directory_id": None, "resolved_display_paths": [display_paths] if display_paths else [],
         "paths": [], "opts": {}, "snapshot": {"engines": ["kaspersky"]}, "created_ts": started,
         "started_ts": started, "finished_ts": now, "progress_percent": 100.0 if state == "completed" else None,
         "scanned_files": checked, "skipped_files": skipped, "detected_files": hits,
         "current_file_path": None, "stop_reason": None,
         "error": {"code": "KVRT_ERROR", "message": err} if (err and state == "failed") else None,
         "engine_stats": receipt or {"kvrt_checked": checked, "kvrt_errors": 1 if err else 0},
         "detection_ids": list(detection_ids)[-200:]}
    with _tasks.lock:
        _tasks.tasks[tid] = t
        _tasks.order.append(tid)
        _tasks._trim()
        _tasks.save()


def _kvrt_watch_round():
    """一轮补扫：按目录分组 → 过滤大目录 → 跑 KVRT → 命中走相同登记路径。"""
    by_dir = _kvrt_watch_take()
    if not by_dir:
        return
    s = settings()
    if not _kvrt_usable(s):
        return   # 开关中途关了 / 引擎被移除：丢掉这批，不记 skipped（用户自己关的）
    keep = {d: fs for d, fs in by_dir.items() if len(fs) <= KVRT_WATCH_MAX_DIR}
    big = [d for d in by_dir if d not in keep]
    selected = {p: st for fs in keep.values() for p, st in fs.items()}
    skipped = sum(len(by_dir[d]) for d in big)
    st_ = _kvrt_watch_state
    st_.update({"running": True, "started": int(time.time()), "last_error": "", "last_dirs": len(keep),
                # Monitor.vue 的旧字段单位是目录；任务及回执均按文件计。
                "last_hits": 0, "last_skipped": len(big), "last_skipped_files": skipped})
    st_["rounds"] += 1
    tid, started = _kvrt_task_new_id(), time.time()
    stats, hits_n, checked, errors, err = {}, 0, 0, 0, None
    try:
        if not selected:
            err = "全部目录超过补扫上限，未启动目录检查"
        else:
            ctl = _NullCtl(_watch_opts(s), scan_id=tid)
            hits, err = engine_kvrt.scan_paths(list(selected), on_process=ctl.set_kvrt_process, stats=stats)
            ctl.set_kvrt_process(None)
            eligible = {p: h for p, h in (hits or {}).items() if p in selected}
            found = _engine.kvrt_findings_for(ctl, eligible, selected)
            hits_n, checked = len(found), len(selected)   # checked 维持 main 语义：候选数
            errors = ctl.kvrt_errors
            st_["last_hits"] = hits_n
            _publish_watch_findings(found)
    except Exception as e:  # noqa: BLE001 - 引擎层任何异常都收敛，线程不死
        err = repr(e)[:200]
        _append_history({"kind": "kvrt_watch_error", "mode": "realtime", "error": err})
    finally:
        # 维持 main 语义：checked = 候选数，unknown 只在未启动（selected 为空）时计满；
        # KVRT 覆盖明细看 receipt 的 kvrt_coverage，不能把「命中数」当「已检查数」给任务行。
        unknown = len(selected) - checked if not selected else 0
        receipt = {"kvrt_requested": len(selected), "kvrt_attempted": stats.get("attempted", 0),
                   "kvrt_checked": checked, "kvrt_unknown": unknown, "kvrt_skipped": skipped,
                   "kvrt_coverage": "unknown" if not selected else "verified",
                   "kvrt_errors": errors + int(bool(err) and bool(selected))}
        st_.update({"running": False, "finished": int(time.time()), "last_checked": int(time.time()),
                    "last_error": err or "", "last_engine_stats": receipt})
        ids = [h.get("id") for h in list(_findings) if h.get("scan_id") == tid]
        dirs = sorted(keep or by_dir)
        _kvrt_task_record(tid, ", ".join(dirs[:3]) + (" …" if len(dirs) > 3 else ""),
                          started, checked, hits_n, err, skipped, ids, receipt=receipt)
    if big:
        _append_history({"kind": "kvrt_watch_skipped", "mode": "realtime", "dirs": len(big), "paths": big[:20],
                         "files": skipped, "limit": KVRT_WATCH_MAX_DIR,
                         "message": "Kaspersky 补扫跳过 %d 个大目录（> %d 个文件落地），请对这些目录执行自定义扫描" % (len(big), KVRT_WATCH_MAX_DIR)})


def _publish_watch_findings(found):
    """KVRT 补扫命中 → 与 _scan_watch_batch 相同的登记路径。"""
    for hit in found:
        hit["source"] = "realtime"
        _findings.insert(0, hit)
        _append_history({"kind": "finding", "mode": "realtime", **hit})
        _record_monitor_detection(hit)


def _kvrt_watch_loop():
    while True:
        _kvrt_watch_wake.wait()
        _kvrt_watch_wake.clear()
        try:
            time.sleep(0.5)   # 攒一下同一次拷贝产生的多个文件
            _kvrt_watch_round()
        except Exception:
            traceback.print_exc()


def _watch_opts(s):
    """落地监控用的扫描 opts：不限速（单文件）、尊重引擎开关。YARA 只开给 ≥ 这个尺寸的文件没意义，
    所以统一交给引擎层按 MAX_FILE 过滤；ClamAV 关掉时只用启发式 + 黑名单 + YARA。
    卡巴斯基与扫描路径同等对待：开关开且已部署才传 True（消费方攒批后整体跑 KVRT）。"""
    return {"max_read_bps": 0, "use_av": bool(s.get("engine_av", True)), "use_yara": bool(s.get("engine_yara", True)),
            "use_heuri": bool(s.get("engine_heuri", True)),
            "use_kvrt": _kvrt_usable(s), "scan_cache": bool(s.get("scan_cache", True)),
            # B1-⑬：落地文件可能仍在写入。扫照扫（检出要快），但 mtime 太新的不写缓存，
            # 防止半成品 clean 结论被复用（ext4 ctime 粒度 ~1-4ms，同 jiffy 同长覆写可撞键）。
            "cache_skip_fresh_sec": 2.0}


class _NullCtl(engine.Control):
    """实时批次拥有独立扫描状态，失败清单只保留到本次 ack。"""
    def __init__(self, opts=None, scan_id=None):
        super().__init__([], opts, None, None, engine=_engine, scan_id=scan_id)
        self.failed_paths = []
        self.av_identity_errors = 0

    def identity_failed(self, path, av=False):
        super().identity_failed(path, av)
        self.av_identity_errors += int(av)
        _append_history({"kind": "scan_incomplete", "mode": "realtime", "path": path,
                         "error": "FILE_IDENTITY_UNKNOWN", "message": "无法确认扫描文件身份，请补查"})

    def yara_failed(self, path, reason):
        super().yara_failed(path, reason)
        self.failed_paths.append({"path": path, "reason": reason})


def _watch_loop():
    """守护循环：每 2s 消费落地事件；每 10s 检查 watcher 存活，退出了就按退避节奏拉起。"""
    last_check = 0.0
    while True:
        time.sleep(2.0)
        try:
            drain_watch_queue()
        except Exception:
            traceback.print_exc()
        try:
            _dets.flush()  # P4：把扫描/监控线程节流期间攒下的检出写盘（未脏则直接返回）
        except Exception:
            traceback.print_exc()
        if time.monotonic() - last_check < 10.0:
            continue
        last_check = time.monotonic()
        try:
            s = settings()
            if not s.get("watch_enabled", True) or not s.get("realtime_protect", True) or not _watch_roots():
                continue
            pid = _read_pid(WATCH_PID)
            _reap_watcher()  # 先回收：退出的子进程变 zombie 后 kill -0 仍为真，必须先 poll 掉
            if pid and not _pid_alive(pid):
                if _watch_state.get("manual_stop"):
                    continue
                _note_watcher_exit(pid)
            sync_watcher()
        except Exception:
            traceback.print_exc()


# ---------------- 定时 ----------------

def _on_schedule(job):
    mode = job.get("mode", "quick")
    paths = job.get("roots") or None
    if mode == "custom" and not paths:
        paths = _watch_roots() or None
        mode = "custom" if paths else "quick"
    ok, msg, _ = start_scan(mode, paths=paths, uid=None, source="schedule", schedule_id=job.get("id"),
                            directory_id=job.get("target_directory_id"),
                            extra_opts={"executable_only": True} if mode == "quick" else None)
    if not ok:
        # #3 C2：冲突 / 无引擎 / 无目录必须留下跳过原因，不能让计划「已启用」却从未跑过。
        # 写 history 供 /schedules 的 lastRun 展示；scan_start/scan_done 由 start_scan 自己记。
        _append_history({"kind": "schedule_skipped", "id": job.get("id"), "schedule_id": job.get("id"), "name": job.get("name"),
                         "mode": mode, "reason": msg})


_sched = scheduler.Scheduler(DATA_DIR, _on_schedule)


# ---------------- ClamAV 病毒库 ----------------

_av_lock = threading.Lock()
_av_update_state = {"running": False, "started": None, "finished": None, "last_ok": None, "last_result": None, "log": []}
_av_last_used = [0.0]   # monotonic，最后一次 clamd 被使用的时间
_av_waking = [False]    # 实时监控已在后台拉起 clamd，不重复开线程


def av_status():
    st = clamd.status()
    st["unavailable_reason"] = _engine.av_unavailable
    st["update"] = dict(_av_update_state, log=list(_av_update_state["log"])[-12:])
    s = settings()
    st["settings"] = {"auto": bool(s.get("av_auto_update", True)), "time": s.get("av_update_time", "03:30"), "idle_stop_min": int(s.get("av_idle_stop_min", 30)),
                       "thirdparty": clamd.thirdparty_selected(), "pua": bool(s.get("av_pua", True))}
    st["memory_mb"] = clamd.rss_mb()
    st["thirdparty"] = {"catalog": clamd.thirdparty_catalog(), "installed": clamd.thirdparty_status()}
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
    if not _engine.begin_update():
        return False, {"error": "扫描进行中，完成后再更新", "code": "SCAN_IN_PROGRESS"}
    if not engine_yara.available():
        _engine.end_update()
        return False, {"error": "YARA-X 引擎未安装（应用包内缺少 yr）"}
    try:
        ok, info = engine_yara.update()
    finally:
        _engine.end_update()
    if ok:
        _append_history({"kind": "yara_update", "source": source, **info})
        # B1-⑤：规则**真的变了**，旧 clean 结论（YARA 无命中段）不再成立。realtime 无 _sync 兜底，显式清。
        # 必须看 changed：此前只要 ok 就清 → 每次重启触发的 scheduled yara_update（changed=False）都把
        # 33k 条持久缓存全清（history.jsonl 实测 27 次 yara_update 里 25 次是 changed=False 的白清）。
        if info.get("changed"):
            _engine.cache_invalidate()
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


# ---- 统一「检查更新」：一个按钮，顺序跑两套库，每套给 updated / latest / failed / skipped ----
_upd_lock = threading.Lock()
_upd_state = {"running": False, "started": None, "finished": None, "stage": "", "engines": {}, "summary": ""}


def _upd_set(**kw):
    with _upd_lock:
        _upd_state.update(kw)


def _upd_engine(name, **kw):
    with _upd_lock:
        _upd_state["engines"].setdefault(name, {}).update(kw)


def _describe_av(out):
    """把 freshclam 结果变成用户能读懂的「更新了什么」。"""
    dbs = (out or {}).get("dbs") or {}
    ch = [k for k, v in dbs.items() if v.get("changed")]
    if not ch:
        v = dbs.get("daily", {}).get("to")
        return "已是最新版本" + ("（daily %d）" % v if v else "")
    parts = ["%s %d → %d" % (k, dbs[k]["from"], dbs[k]["to"]) for k in ch]
    return "已更新：" + "，".join(parts)


def _update_kaspersky(source):
    """PR-C：Kaspersky 纳入统一更新（作为 ClamAV/YARA 之后的独立阶段，不进 for 的 if/else 链）。
    只在引擎已开启时调用；未部署不在这里下载（首次部署由设置页开启时后台拉取）。返回 results 值：updated | latest | failed。"""
    name = "kaspersky"
    _upd_set(stage=name)
    _upd_engine(name, status="running", message="正在检查 Kaspersky 更新…")
    try:
        if not engine_kvrt.available():
            raise RuntimeError("Kaspersky 尚未部署完成，请到设置页完成部署")
        upd = engine_kvrt.needs_update(timeout=30) or {}
        if not upd.get("has_update"):
            cur = engine_kvrt.version() or ""
            _upd_engine(name, status="latest", message="已是最新版本（%s）" % cur, version=cur)
            return "latest"
        ok, info = engine_kvrt.update(on_log=lambda l: _upd_engine(name, message=l[:80]))
        if not ok:
            raise RuntimeError((info or {}).get("error") or "更新失败")
        _upd_engine(name, status="updated", message="已更新到 %s" % info.get("version", ""), version=info.get("version"))
        return "updated"
    except Exception as e:  # noqa: BLE001 - 单引擎失败不阻断另一个
        _upd_engine(name, status="failed", message=str(e)[:160])
        return "failed"


def update_all(source="manual"):
    """统一检查并更新 ClamAV + YARA-X + Kaspersky（已开启时）。异步：返回 (started, state_snapshot)；前端轮询 /api/update/status。
    已有更新在跑则拒绝（避免双拉）。m08788 ③：一次更新只在 history 记一条合并事件（kind=update_all），
    含每个引擎/库的结果；不再逐引擎写 av_update/yara_update/kvrt_update。"""
    if not _engine.begin_update():
        return False, dict(_upd_state, blockedBy="scan")
    with _upd_lock:
        if _upd_state["running"]:
            _engine.end_update()
            return False, dict(_upd_state)
        if _av_update_state["running"] or engine_yara.status().get("update", {}).get("running"):
            _engine.end_update()
            return False, dict(_upd_state)
        _upd_state.update(running=True, started=int(time.time()), finished=None, stage="prepare", engines={}, summary="")
        snap = dict(_upd_state)
    s = settings()

    def run():
        results = {}
        engines = [("clamav", bool(s.get("engine_av", True))), ("yara", bool(s.get("engine_yara", True)))]
        for name, enabled in engines:
            if not enabled:
                _upd_engine(name, status="skipped", message="引擎已关闭，跳过")
                results[name] = "skipped"
                continue
            _upd_set(stage=name)
            _upd_engine(name, status="running", message="正在检查…")
            try:
                if name == "clamav":
                    if not clamd.available():
                        raise RuntimeError("ClamAV 引擎未安装")
                    was_running = clamd.ping()
                    _upd_engine(name, message="正在连接病毒库服务器…")
                    ok, out = clamd.update(on_log=lambda l: _upd_engine(name, message=l[:80]))
                    if ok:
                        msg = _describe_av(out)
                        if out.get("changed") and was_running and clamd.ping():
                            try:
                                clamd.reload()
                            except OSError:
                                pass
                        _upd_engine(name, status="updated" if out.get("changed") else "latest", message=msg, version=clamd.db_version())
                        results[name] = "updated" if out.get("changed") else "latest"
                    else:
                        raise RuntimeError((out or {}).get("error") or "freshclam 返回 %s" % (out or {}).get("rc"))
                else:
                    if not engine_yara.available():
                        raise RuntimeError("YARA-X 引擎未安装")
                    _upd_engine(name, message="正在查询 yara-forge 最新版本…")
                    ok, info = engine_yara.update(on_log=lambda l: _upd_engine(name, message=l[:80]))
                    if ok:
                        if info.get("latest"):
                            msg = "已是最新版本（%s）" % info.get("version")
                            _upd_engine(name, status="latest", message=msg, version=info.get("version"))
                            results[name] = "latest"
                        else:
                            msg = "已更新到 %s（%d 条规则）" % (info.get("version"), info.get("rules", 0))
                            _upd_engine(name, status="updated", message=msg, version=info.get("version"))
                            results[name] = "updated"
                    else:
                        raise RuntimeError((info or {}).get("error") or "更新失败")
            except Exception as e:  # noqa: BLE001 - 单引擎失败不阻断另一个
                _upd_engine(name, status="failed", message=str(e)[:160])
                results[name] = "failed"
        # PR-C：Kaspersky 作为独立阶段（已开启才参与；未开启 = skipped，与 ClamAV/YARA 同语义）
        if s.get("engine_kvrt", False):
            results["kaspersky"] = _update_kaspersky(source)
        else:
            _upd_engine("kaspersky", status="skipped", message="引擎已关闭，跳过")
            results["kaspersky"] = "skipped"
        upd = [k for k, v in results.items() if v == "updated"]
        lat = [k for k, v in results.items() if v == "latest"]
        fail = [k for k, v in results.items() if v == "failed"]
        names = {"clamav": "ClamAV", "yara": "YARA-X", "kaspersky": "Kaspersky"}
        if upd:
            summary = "已更新 " + "、".join(names[k] for k in upd) + ("；" + "、".join(names[k] for k in lat) + " 已是最新" if lat else "")
        elif lat:
            summary = "当前已是最新版本"
        else:
            summary = ""
        if fail:
            summary = (summary + "；" if summary else "") + "、".join(names[k] for k in fail) + " 更新失败"
        # m08788 ③：一次「检查并更新」只记一条整合事件（含每个引擎/库的结果），不再逐引擎各记一条
        try:
            _append_history({"kind": "update_all", "source": source, "changed": upd or [], "latest": lat or [], "failed": fail or [],
                             "results": results, "summary": summary, "secs": int(time.time()) - int(_upd_state.get("started") or time.time())})
        except Exception:  # noqa: BLE001 - 记录失败不影响更新本身
            traceback.print_exc()
        if "clamav" in upd or "yara" in upd:
            # 病毒库/规则变了：旧缓存结论对新库不再成立，全清（scan_cache.invalidate_engine 全清 + 指纹重建）
            try:
                _engine.cache_invalidate()
            except Exception:  # noqa: BLE001 - 清理失败不影响更新结果
                traceback.print_exc()
        _upd_set(running=False, finished=int(time.time()), stage="done", summary=summary)

    def run_guarded():
        try:
            run()
        except Exception as e:  # noqa: BLE001 - 与 av_update 同理：不能让 running 卡 True
            traceback.print_exc()
            try:
                _append_history({"kind": "update_all_failed", "source": source, "error": str(e)[:300]})
            except Exception:  # noqa: BLE001 - 兑底路径不能再抛，否则线程带异常退出
                traceback.print_exc()
            _upd_set(running=False, finished=int(time.time()), stage="done", summary="更新失败：" + str(e)[:160])
        finally:
            _engine.end_update()

    NamedThread(target=run_guarded, daemon=True, name="update-all").start()
    return True, snap


def update_all_status():
    with _upd_lock:
        st = dict(_upd_state)
        st["engines"] = {k: dict(v) for k, v in _upd_state["engines"].items()}
    # 扫描中不能更新（见 Engine.busy）：UI 据此置灰按钮，不靠用户点了才发现被拒
    st["blockedBy"] = "scan" if _engine.busy else None
    return st


def av_update(source="manual"):
    """异步触发 freshclam。返回 (ok, msg)。同步去重：已有更新在跑则拒绝。"""
    if not _engine.begin_update():
        return False, "扫描进行中，完成后再更新"
    with _av_lock:
        if _av_update_state["running"]:
            _engine.end_update()
            return False, "病毒库更新已在进行中"
        if not clamd.available():
            _engine.end_update()
            return False, "ClamAV 引擎未安装（应用包内缺少 clamd/freshclam）"
        _av_update_state.update(running=True, started=int(time.time()), finished=None, log=[])
        was_running = clamd.ping()

    def _run():
        lines = _av_update_state["log"]
        try:
            ok, out = clamd.update(on_log=lambda l: (lines.append(l), None)[1])
        except Exception as e:  # noqa: BLE001 - freshclam 路径/权限/磁盘等非 OSError：不能让 running 卡 True
            ok, out = False, {"error": "%s: %s" % (e.__class__.__name__, str(e)[:200])}
            traceback.print_exc()
        try:
            with _av_lock:
                _av_update_state.update(running=False, finished=int(time.time()), last_ok=ok, last_result={k: v for k, v in out.items() if k != "log"})
            try:
                if ok:
                    _append_history({"kind": "av_update", "source": source, "changed": out.get("changed", 0), "secs": out.get("secs")})
                    # B1-④：库真的变了就失效持久缓存。realtime 路径没有开扫前 _sync_cache_meta 兜底，
                    # 不清的话落地监控会继续沿用旧库的 clean 结论，直到下一次手动扫描。
                    if out.get("changed"):
                        _engine.cache_invalidate()
                    # 更新后让 clamd 重载（RELOAD 比重启快；若之前没在跑则不拉起，按需启动）
                    if was_running and clamd.ping():
                        try:
                            clamd.reload()
                        except OSError:
                            pass
                else:
                    _append_history({"kind": "av_update_failed", "source": source, "error": (out or {}).get("error", "?")})
            except Exception:  # noqa: BLE001 - history 写盘失败不应让线程带异常退出
                traceback.print_exc()
        finally:
            # 兑底：上面任何一步（history 写入、reload）抛了，running 也必须回 False，否则之后所有更新被 409 拒绝只能重启
            with _av_lock:
                _av_update_state["running"] = False
            _engine.end_update()

    NamedThread(target=_run, daemon=True, name="av-update").start()
    return True, "已开始更新"


_yara_last_day = [0]         # 与 ClamAV 分开记，避免同一分钟只触发一个（0 = 今天还没跑）
_yara_bootstrapped = [False]


def _last_scheduled_day(kind, scan=400):
    """history.jsonl 里最近一次 source=schedule 的 <kind> 是哪天（tm_yday）；没有返回 0。
    每日更新的 last_day 守卫必须跨重启存活：进程内局部变量每次重启都归零，叠加
    `hhmm >= 设定时刻` 的窗口语义 → 每次重启的第一拍都重跑一轮更新（history 实测 10 次）。"""
    try:
        day = 0
        for e in _history(scan):  # _history 返回旧->新，要最后一条匹配
            if e.get("kind") == kind and e.get("source") == "schedule":
                day = time.localtime(int(e["ts"])).tm_yday
        return day
    except Exception:  # noqa: BLE001 - 读不到历史就当今天没跑（退回旧行为：宁可多跑一次）
        return 0


def _av_housekeeping():
    """后台循环：每日定时更新两套库；clamd 空闲自动退出释放内存；YARA 首次启动自动拉库。"""
    # 从历史恢复「今天是否已跑」，否则每次重启都会在第一拍重跑一轮（两套库各一次）
    last_day = _last_scheduled_day("av_update")
    _yara_last_day[0] = _last_scheduled_day("yara_update")
    while True:
        time.sleep(30)
        try:
            s = settings()
            now = time.localtime()
            hhmm = time.strftime("%H:%M", now)
            # ClamAV 病毒库。扫描中不消耗 last_day；窗口用「≥ 设定时刻且今天未跑」而非严格等号，
            # 扫描 03:29→03:35 跨过设定点也能在结束后的下一拍补跑（严格等号 + 30s 节拍只有 2 拍，扫描不结束就拖到明天）。
            # last_day 只在 av_update() 真正返回 ok 时才记：它可能因 busy / 已在跑 / 引擎未安装返回 False，不能白吃当天配额。
            av_t = s.get("av_update_time", "03:30")
            if s.get("av_auto_update", True) and s.get("engine_av", True) and hhmm >= av_t and last_day != now.tm_yday:
                if av_update(source="schedule")[0]:
                    last_day = now.tm_yday
            # YARA 规则：首次启动（库为空）在服务起来 2 分钟后自动拉一次，之后按点定时
            if s.get("engine_yara", True) and engine_yara.available():
                if not _yara_bootstrapped[0]:
                    _yara_bootstrapped[0] = True
                    if not engine_yara.db_ready():
                        threading.Timer(120, yara_update, kwargs={"source": "bootstrap"}).start()
                ya_t = s.get("yara_update_time", "03:45")
                if s.get("yara_auto_update", True) and hhmm >= ya_t and _yara_last_day[0] != now.tm_yday:
                    if yara_update(source="schedule")[0]:
                        _yara_last_day[0] = now.tm_yday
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
    # 种子库就绪：首开 UI 就看到库已就绪，不用先跑一次扫描（升级/新装后 DB_DIR 为空时拷种子）。
    # ensure_db_seed 内部吞 OSError，失败只在这里记一行 stderr，不影响 status 返回。
    if clamd.available() and not clamd.db_ready() and not clamd.ensure_db_seed():
        print("ensure_db_seed(clamav) 失败：SEED_DIR=%s DB_DIR=%s" % (clamd.SEED_DIR, clamd.DB_DIR), file=sys.stderr)
    if engine_yara.available() and not engine_yara.db_ready():
        engine_yara.ensure_db_seed()
    av_running = clamd.ping()
    return {
        "version": _pkg_version(),
        "buildTime": _pkg_build_time(),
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
        "av": {"engine": "clamav", "enabled": bool(s.get("engine_av", True)), "available": clamd.available(), "running": av_running, "db_ready": clamd.db_ready(),
                # running 为真时旧故障已过去（控制接口手动拉起 / 下一轮 keepalive 自愈），不能再展示上次失败原因
                "unavailable_reason": "" if av_running else _engine.av_unavailable},
        "yara": {"engine": "yara-x", "enabled": bool(s.get("engine_yara", True)), "available": engine_yara.available(), "db_ready": engine_yara.db_ready(), "db": engine_yara.db_version(), "unavailable_reason": _engine.yara_unavailable},
        "capabilities": {
            "local_scan": True, "realtime_file_watch": True, "schedule": True, "signature_db_update": True,
            "behavior_block": False, "ransomware_runtime_block": False, "network_protection": False, "cloud_intel": False,
        },
        "network": {"listen_tcp": False, "outbound": False, "outbound_except": ["database.clamav.net（仅 ClamAV 库更新时）", "github.com / api.github.com（仅 YARA 规则更新时）"], "firewall_rules": False, "ebpf": False},
    }


# ---------------- HTTP ----------------

class Handler(BaseHTTPRequestHandler):
    server_version = "fnos-sec/" + _pkg_version()
    sys_version = ""  # Server 头只留产品名+版本，不暴露 Python 版本
    # #47：HTTP/1.0 每请求建连+建线程；改 1.1 让前端 2s 轮询复用连接。必须配 Content-Length（_json 已带）。
    protocol_version = "HTTP/1.1"
    timeout = 60  # 慢 handler 不永远占线程（飞牛 RPC 最坏 48s，留余量）

    # 飞牛网关不剥离 /app/<name> 前缀（实测：magpie 的 socket 对 /app/magpie/ 命中、对 / 404），
    # 所以这里自己剥。UI 的 API 基址同样按带前缀的页面目录计算，两边对齐。
    _PREFIXES = tuple(
        f"/app/{n}" for n in {
            os.environ.get("TRIM_APPNAME") or "runiu-security",
            "runiu-security",
        }
    )

    @classmethod
    def _norm_path(cls, raw: str) -> str:
        p = urlparse(raw).path or "/"
        p = unquote(p)  # query 里的 path 参数（含中文/空格）由 parse_qs 自解；这里解 path 部分的百分号编码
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
        # index.html 永不缓存（hash 文件名变了但 html 被网关/浏览器缓存 → 3.7.1 实机首刷见旧 UI）；
        # hash 资源长期缓存（文件名变化即失效）；json 不缓存
        if ctype.startswith("application/json"):
            cc = "no-store"
        elif "text/html" in ctype:
            cc = "no-cache"
        else:
            cc = "public, max-age=604800, immutable"
        self.send_header("Cache-Control", cc)
        self.send_header("X-Content-Type-Options", "nosniff")
        try:
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            # 客户端超时/切页断开（前端 fetch 8s 超时、WebView 刷新）：正常现象，不是错误。
            # 之前每 10s 轮询断一次就往 defend.log 写一整页栈（真机 367KB 日志大半是这个）。
            self.close_connection = True

    def handle(self):
        # BaseHTTPRequestHandler.handle 在 handle_one_request 抛 TimeoutError/OSError 时直接往上抛，
        # ThreadingMixIn 每请求一线程 → 线程带异常退出 + 每次往 stderr 打栈。这里收掉并关连接。
        try:
            super().handle()
        except OSError:
            # BrokenPipe / ConnectionReset / socket.timeout 都是 OSError 子类：客户端断开或超时，不是服务端错误
            self.close_connection = True

    def _english(self):
        return api_messages.wants_english(getattr(self, "headers", {}).get("Accept-Language"))

    def _json(self, obj, code=200):
        if self._english():
            obj = api_messages.english_response(self._norm_path(self.path).rstrip("/"), obj)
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

    # ---------------- /api/v1（银霧版契约） ----------------
    def _v1(self, method):
        """返回 True 表示已处理。错误统一为 {error:{code,message,fields}}，与旧 /api 的扁平 {error} 区分。"""
        u = urlparse(self.path)
        path = self._norm_path(self.path)
        if not path.startswith(api_v1.V1 + "/"):
            return False
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        seg = path[len(api_v1.V1) + 1:].strip("/").split("/")
        uid = self._uid()
        body = self._read_json() if method in ("POST", "PUT", "PATCH", "DELETE") else {}
        try:
            out = self._v1_dispatch(method, seg, q, uid, body)
            if out is None:
                self._json({"error": {"code": "NOT_FOUND", "message": "资源不存在"}}, HTTPStatus.NOT_FOUND)
            elif isinstance(out, tuple):
                self._json(out[0], out[1])
            else:
                self._json(out)
        except api_v1.V1Error as e:
            self._json({"error": {"code": e.code, "message": e.message, "fields": e.fields}}, e.http)
        except tasks.TaskError as e:
            self._json({"error": {"code": e.code, "message": e.message, "fields": e.details}}, e.http)
        except Exception as e:  # noqa: BLE001 - 契约层不能把 500 裸成 HTML
            traceback.print_exc()
            self._json({"error": {"code": "INTERNAL", "message": repr(e)[:200]}}, HTTPStatus.INTERNAL_SERVER_ERROR)
        return True

    def _v1_dispatch(self, method, seg, q, uid, body):
        A = api_v1
        srv = sys.modules[__name__]      # 契约层复用 server 模块级函数/单例（globals() 是 dict，不能当模块用）
        r0 = seg[0] if seg else ""
        r1 = seg[1] if len(seg) > 1 else ""
        r2 = seg[2] if len(seg) > 2 else ""
        if r0 == "overview" and method == "GET":
            # ?refresh=1：应用内授权刚完成，绕过 30s 授权缓存重走 RPC（见 api_v1.overview）
            return A.overview(srv, uid, refresh=q.get("refresh") in ("1", "true", "yes"))
        if r0 == "engines" and r1 == "kaspersky":
            # 第三引擎（卡巴斯基反病毒引擎）：状态轮询 / 触发部署 / 只查远端不下载
            if not r2 and method == "GET":
                return A.kaspersky_status(srv)
            if r2 == "deploy" and method == "POST":
                return A.kaspersky_deploy(srv, body), 202
            if r2 == "check" and method == "POST":
                return A.kaspersky_check(srv)
        if r0 == "directories" and method == "GET":
            return A.directories(srv, uid)
        if r0 == "scans":
            if method == "GET" and not r1:
                return A.scans_page(srv, q)
            if method == "POST" and not r1:
                return A.start_scan(srv, uid, body, self.headers.get("Idempotency-Key"))
            if method == "GET" and r1 and not r2:
                return A.scan_get(srv, r1)
            if method == "POST" and r2 == "actions":
                return A.scan_action(srv, r1, body.get("action") or "")
        if r0 == "schedules":
            if method == "GET" and not r1:
                return A.schedules(srv, uid)
            if method == "POST" and not r1:
                return A.put_schedule(srv, uid, body), 201
            if r1 and method == "PATCH":
                return A.put_schedule(srv, uid, body, r1)
            if r1 and method == "DELETE":
                A.delete_schedule(srv, r1)
                return {"ok": True}, 204
            if r1 and r2 == "run" and method == "POST":
                return A.run_schedule(srv, uid, r1)
        if r0 == "watches":
            if method == "GET" and not r1:
                return A.watches(srv, uid)
            if method == "POST" and not r1:
                return A.create_watch(srv, uid, body)
            if r1 and method == "PATCH":
                return A.patch_watch(srv, uid, r1, body)
            if r1 and method == "DELETE":
                A.delete_watch(srv, uid, r1)
                return {"ok": True}, 204
        if r0 == "protection":
            if method == "GET":
                return A.protection(srv, uid)
            if method == "PATCH":
                return A.set_protection(srv, uid, body)
        if r0 == "detections":
            if method == "GET" and not r1:
                return A.detections(srv, uid, q)
            if method == "GET" and r1 == "ids" and not r2:
                return A.detections_ids(srv, uid, q)
            if method == "GET" and r1 and not r2:
                return A.detection(srv, uid, r1)
            if method == "POST" and not r1 and r1 == "" and seg == ["detections", "actions"]:
                return A.detections_actions(srv, uid, body)
            if method == "POST" and r1 == "actions" and not r2:
                return A.detections_actions(srv, uid, body)
            if method == "POST" and r2 == "quarantine":
                return A.quarantine_create(srv, uid, r1)
            if method == "POST" and r2 == "ignore":
                return A.detection_ignore(srv, uid, r1)
            if method == "POST" and r2 == "trust":
                return A.detection_trust(srv, uid, r1)
        if r0 == "allowlist":
            if method == "GET" and not r1:
                return A.allowlist_get(srv, uid)
            if method == "POST" and not r1:
                return A.allowlist_post(srv, uid, body)
            if method == "DELETE" and r1:
                return A.allowlist_delete(srv, uid, r1)
        if r0 == "quarantine":
            if method == "GET" and not r1:
                return A.quarantine_list(srv, uid, q)
            if method == "POST" and r2 == "actions":
                return A.quarantine_action(srv, uid, r1, body.get("action") or "", body)
        if r0 == "settings":
            if method == "GET":
                return A.get_settings(srv, uid)
            if method == "PUT":
                return A.put_settings(srv, uid, body)
        if r0 == "cvap":
            # CVAP 复核查询（Issue #99）：GET 状态 / PUT 配置 / POST lookup；全部需要用户已登录（uid 校验在入口）
            if method == "GET" and not r1:
                return A.cvap_status(srv, uid)
            if method == "PUT" and not r1:
                return A.cvap_put(srv, uid, body)
            if r1 == "lookup" and method == "POST":
                return A.cvap_lookup(srv, uid, body)
        if r0 == "definitions":
            if method == "GET" and not r1:
                return A.definitions(srv)
            if r1 == "check" and method == "POST":
                return A.check_definitions(srv)
            if r1 == "install" and method == "POST":
                return A.install_definitions(srv, body)
            if r1 == "logs" and method == "GET":
                return A.update_logs(srv, q, english=self._english())
            if r1 == "jobs" and r2 and method == "GET":
                return A.install_job(srv, r2)
        if r0 == "components" and method == "GET":
            return A.components(srv)
        if r0 == "activities" and method == "GET":
            return A.activities(srv, q)
        return None
    def _static(self, rel):
        rel = unquote(rel).lstrip("/") or "index.html"
        if rel in ("", "index.html"):
            rel = "index.html"
        p = os.path.normpath(os.path.join(UI_DIR, rel))
        if not p.startswith(UI_DIR + os.sep) and p != os.path.join(UI_DIR, "index.html"):
            return self._json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)
        if not os.path.isfile(p):
            # SPA 兼底：桌面图标可能直接打开 /app/<name>/<applaunchname>（如 runiu-security.main，带点但不是文件），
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
            if path.startswith(api_v1.V1 + "/"):
                return self._v1("GET")
            if not path.startswith("/api/"):
                return self._static(path)
            uid = self._uid()
            if path == "/api/health":
                return self._json({"ok": True, "v": _pkg_version(), "euid": os.geteuid(), "host": host_info()})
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
            if path == "/api/acl":
                # 诊断：app 身份视角飞牛 ACL（readable/writable/deletable）——隔离可用性排查用
                paths = (q.get("paths") or [""])[0]
                plist = [p for p in paths.split(":") if p] or _quarantine_roots(self._uid())
                try:
                    return self._json({"ok": True, "uid": self._uid(), "acl": fnos_api.check_acl(self._uid() or 0, plist)})
                except Exception as e:
                    return self._json({"ok": False, "error": repr(e)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            if path == "/api/perm-probe":
                # 诊断：app 进程内对指定目录依次试 open-w / mkdir / 建文件改名 / 删外部文件，报告哪一步 EACCES
                p = (q.get("path") or [""])[0]
                if not p or not os.path.isdir(p):
                    return self._json({"ok": False, "error": "bad path"}, HTTPStatus.BAD_REQUEST)
                probe_out: dict[str, object] = {"euid": os.geteuid(), "egid": os.getegid()}
                try:
                    probe1 = os.path.join(p, ".probe-open")
                    with open(probe1, "wb"):
                        pass
                    os.unlink(probe1)
                    probe_out["open_w"] = "ok"
                except OSError as e:
                    probe_out["open_w"] = repr(e)
                try:
                    d2 = os.path.join(p, ".probe-mkdir")
                    os.mkdir(d2)
                    os.rmdir(d2)
                    probe_out["mkdir"] = "ok"
                except OSError as e:
                    probe_out["mkdir"] = repr(e)
                try:
                    f1 = os.path.join(p, ".probe-rn-a")
                    with open(f1, "wb"):
                        pass
                    os.rename(f1, os.path.join(p, ".probe-rn-b"))
                    os.unlink(os.path.join(p, ".probe-rn-b"))
                    probe_out["rename_own_file"] = "ok"
                except OSError as e:
                    probe_out["rename_own_file"] = repr(e)
                try:
                    # 用户属主文件：模拟隔离对他人文件的操作（不能真删用户文件，用已有的隔离残留替代）
                    probe_out["groups"] = os.getgroups()
                except OSError as e:
                    probe_out["groups"] = repr(e)
                return self._json({"ok": True, "probe": probe_out})
            if path == "/api/findings":
                # 威胁列表（内存 + 最近 history 里的 finding 合并去重；已隔离的打标）
                qd = {it.get("orig") for it in quarantine.list_items(_quarantine_roots(self._uid()))}
                seen, out = set(), []
                for f in list(_findings) + [e for e in _history(500) if e.get("kind") == "finding"]:
                    if not isinstance(f, dict):
                        continue
                    k = (f.get("sha256") or f.get("rule"), f.get("path"))
                    if k in seen:
                        continue
                    seen.add(k)
                    item = dict(f)
                    item["quarantined"] = f.get("path") in qd
                    item["exists"] = os.path.lexists(f.get("path") or "")
                    try:
                        item["can_quarantine"] = bool(item["exists"]) and not item["quarantined"] \
                            and quarantine.writable(os.path.dirname(os.path.realpath(f.get("path") or "/")))
                    except OSError:
                        item["can_quarantine"] = False
                    out.append(item)
                out.sort(key=lambda x: -(x.get("ts") or 0))
                return self._json({"ok": True, "items": out, "count": len(out)})
            if path == "/api/quarantine":
                # 隔离区列表 + 审计日志 + 可用性（授权目录为空 / 不可写时前端要引导去飞牛应用设置）
                roots = _quarantine_roots(self._uid())
                writable = [quarantine.writable(r) for r in roots]
                vis = path_allowed_for(self._uid())
                items = [it for it in quarantine.list_items(roots) if vis(it.get("orig"))]
                for it in items:
                    try:
                        it["can_restore"] = not os.path.lexists(it.get("orig") or "")
                    except OSError:
                        it["can_restore"] = False
                return self._json({
                    "ok": True, "items": items, "count": len(items),
                    "total_size": sum(int(i.get("size") or 0) for i in items),
                    "roots": roots, "any_writable": any(writable),
                    "roots_detail": [{"root": r, "writable": bool(w)} for r, w in zip(roots, writable)],
                    "dirname": quarantine.QUARANTINE_DIRNAME, "suffix": quarantine.SUFFIX,
                    "log": [{k: event[k] for k in ("ts", "action", "path", "reason", "rolled_back") if k in event}
                            for event in quarantine.log_tail(DATA_DIR, 100) if vis(event.get("path"))],
                })
            if path == "/api/cache":
                return self._json({"ok": True, "cache": _engine.scan_cache.stats(),
                                   "meta": _engine._cache_meta.fingerprint() if _engine._cache_meta else ""})
            if path == "/api/update/status":
                return self._json(update_all_status())
            return self._json({"error": "unknown"}, HTTPStatus.NOT_FOUND)
        except Exception as e:
            traceback.print_exc()
            return self._json({"error": repr(e)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_POST(self):
        u = urlparse(self.path)
        path = self._norm_path(self.path)
        try:
            if path.startswith(api_v1.V1 + "/"):
                return self._v1("POST")
            body = self._read_json()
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
            if path == "/api/quarantine":
                # 隔离：把威胁文件改名 .runiu 后移入授权目录下的隔离区
                roots = _quarantine_roots(self._uid())
                if not roots:
                    return self._json({"ok": False, "code": "no_authorized_root", "message": "还没有飞牛授权目录。请先在飞牛「应用中心 → Runiu Antivirus → 设置 → 应用访问权限」中添加并设为读写"}, HTTPStatus.BAD_REQUEST)
                p = body.get("path") or ""
                if not p:
                    return self._json({"ok": False, "code": "bad_request", "message": "缺少 path"}, HTTPStatus.BAD_REQUEST)
                if not path_allowed_for(self._uid())(p):
                    return self._json({"ok": False, "code": "not_authorized", "message": "文件不在授权范围内"}, HTTPStatus.FORBIDDEN)
                d = _dets.by_path(p, body.get("sha256"))
                if not d:
                    return self._json({"ok": False, "code": "identity_required", "message": "找不到唯一且已授权的待处置检出，请重新扫描"}, HTTPStatus.CONFLICT)
                try:
                    r = quarantine_finding(d, roots)
                except quarantine.QuarantineError as e:
                    code = HTTPStatus.CONFLICT if e.code in ("exists", "file_changed") else HTTPStatus.FORBIDDEN if e.code == "need_write_permission" else HTTPStatus.BAD_REQUEST
                    return self._json({"ok": False, "code": e.code, "message": e.message,
                                       "hint": quarantine.PERM_HINT if e.code == "need_write_permission" else None,
                                       "need_dir": getattr(e, "need_dir", None)}, code)
                return self._json({"ok": True, **r})
            if path == "/api/quarantine/restore":
                roots = _quarantine_roots(self._uid())
                qp = body.get("path") or body.get("qpath") or ""
                try:
                    r, _ = _dispose_quarantine(qp, roots, "restored")
                except quarantine.QuarantineError as e:
                    code = HTTPStatus.CONFLICT if e.code in ("exists", "not_found") else HTTPStatus.FORBIDDEN if e.code == "need_write_permission" else HTTPStatus.BAD_REQUEST
                    return self._json({"ok": False, "code": e.code, "message": e.message,
                                       "hint": quarantine.PERM_HINT if e.code == "need_write_permission" else None,
                                       "need_dir": getattr(e, "need_dir", None)}, code)
                _append_history({"kind": "quarantine", "action": "restore", "path": r.get("orig"), "from": qp})
                return self._json({"ok": True, **r})
            if path == "/api/settings":
                saved = save_settings(body or {})
                # B1：同 put_settings——能力开关变了立即比对缓存指纹（不等下次启动）
                try:
                    _engine._sync_cache_meta()
                except Exception:  # noqa: BLE001
                    pass
                # 已开始的任务仍持有启动时的引擎配置；交给统一闲置回收。
                return self._json({"ok": True, "settings": saved, "engines": engines_status()})
            if path == "/api/cache/clear":
                _engine.scan_cache.clear()
                _engine.cache_invalidate()
                _append_history({"kind": "settings", "action": "cache_clear"})
                return self._json({"ok": True, "cache": _engine.scan_cache.stats()})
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
                res, detail = sync_watcher(force=True)
                return self._json({"ok": res in ("running", "started", "restarted"), "result": res, "detail": detail, "message": detail.get("reason", ""), "watcher": watcher_status()},
                               HTTPStatus.OK if res in ("running", "started", "restarted") else HTTPStatus.CONFLICT)
            if path == "/api/update/status":
                return self._json(update_all_status())
            if path == "/api/update/all":
                started, st = update_all(source="manual")
                if not started:
                    msg = "扫描进行中，完成后再更新" if st.get("blockedBy") == "scan" else "更新已在进行中"
                    return self._json({"ok": False, "message": msg, "update": st}, HTTPStatus.CONFLICT)
                return self._json({"ok": True, "message": "已开始检查更新", "update": st})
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

    def do_PUT(self):
        # 契约：PUT /settings、PUT /schedules（新整）——基类默认 501，必须显式实现
        if not self._v1("PUT"):
            self._json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)

    def do_PATCH(self):
        # 契约：PATCH /protection、/schedules/{id}、/watches/{id}
        if not self._v1("PATCH"):
            self._json({"error": "forbidden"}, HTTPStatus.FORBIDDEN)

    def do_DELETE(self):
        u = urlparse(self.path)
        path, q = self._norm_path(self.path), parse_qs(u.query)
        try:
            if path.startswith(api_v1.V1 + "/"):
                return self._v1("DELETE")
            if path == "/api/schedule":
                jid = (q.get("id") or [""])[0]
                return self._json({"ok": _sched.delete(jid)})
            if path == "/api/findings":
                # 只清除本应用的记录，不碰用户文件
                n = len(_findings)
                _findings.clear()
                return self._json({"ok": True, "cleared": n})
            if path == "/api/quarantine":
                # 彻底删除隔离文件：query confirm=1 才执行（前端二次确认后带上）
                roots = _quarantine_roots(self._uid())
                qp = (q.get("path") or [""])[0]
                confirmed = (q.get("confirm") or ["0"])[0] == "1"
                try:
                    r, _ = _dispose_quarantine(qp, roots, "deleted", confirmed=confirmed)
                except quarantine.QuarantineError as e:
                    return self._json({"ok": False, "code": e.code, "message": e.message}, HTTPStatus.CONFLICT if e.code in ("exists", "confirm_required") else HTTPStatus.BAD_REQUEST)
                _append_history({"kind": "quarantine", "action": "delete", "path": r.get("orig"), "qpath": qp})
                return self._json({"ok": True, **r})
            return self._json({"error": "unknown"}, HTTPStatus.NOT_FOUND)
        except Exception as e:
            return self._json({"error": repr(e)}, HTTPStatus.INTERNAL_SERVER_ERROR)


def _stale_server_pids(exclude=()):
    """找同二进制路径、不是本进程的其他 server.py（#47：升级后旧 server 不死，两个 listener 同时 LISTEN app.sock）。
    只按 /proc/<pid>/cmdline 匹配 argv[0]/argv[1]，不限 uid（卸载重装后包用户可能被删重建，与 clamd.orphan_pids 同理）。
    返回 [(pid, uid), ...]，uid 可能是 None（读不到 /proc/<pid>/status）。"""
    me = os.getpid()
    targets = {os.path.realpath(p) for p in (os.path.abspath(__file__), os.path.join(APP_DEST, "server.py")) if p}
    out = []
    proc = _PROC_ROOT
    try:
        names = [d for d in os.listdir(proc) if d.isdigit()]
    except OSError:
        return out
    for d in names:
        pid = int(d)
        if pid == me or pid in exclude:
            continue
        try:
            with open(os.path.join(proc, d, "cmdline"), "rb") as f:
                argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
            if not argv or not any(a in targets or os.path.realpath(a) in targets for a in argv[:2]):
                continue
            uid = None
            try:
                with open(os.path.join(proc, d, "status"), encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if line.startswith("Uid:"):
                            uid = int(line.split()[1])
                            break
            except (OSError, ValueError, IndexError):
                pass  # uid 读不到仍报告（调用方按 None 处理为「不可杀」）
            out.append((pid, uid))
        except (OSError, ValueError):
            continue
    return out


def _retire_stale_server(wait=8.0):
    """启动前清理旧 server（#47）：SIGTERM → 等它退出（让它的 finally 停掉自己的 clamd/watcher）→ 超时 SIGKILL。
    只杀得到同 uid 的；别人的只报不杀（与飞牛零特权承诺一致）。返回 [(pid, uid, outcome)]。"""
    stale = _stale_server_pids()
    if not stale:
        return []
    mine = os.geteuid()
    done = []
    for pid, uid in stale:
        if uid is not None and uid != mine:
            done.append((pid, uid, "skipped:other-uid"))
            continue
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError as e:
            done.append((pid, uid, "kill-failed:" + e.__class__.__name__))
            continue
        deadline = time.monotonic() + wait
        outcome = "timeout-sigkill"
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except OSError:
                outcome = "terminated"
                break
            time.sleep(0.1)
        if outcome != "terminated":
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        done.append((pid, uid, outcome))
    return done


def _retire_stale_servers_on_start():
    """main() 启动前的 #47 清理：结果打 stderr + 记 history（升级后「随机打到旧代码」要能事后查到）。"""
    for pid, uid, outcome in _retire_stale_server():
        print("stale server pid=%s uid=%s: %s" % (pid, uid, outcome), file=sys.stderr)
        _append_history({"kind": "stale_server_retired", "pid": pid, "uid": uid, "outcome": outcome})


class Server(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True
    # #47：HTTP/1.0 下每个请求新建连接 + 新线程；2s 轮询时 backlog=5 会拒连。keep-alive + 更深队列。
    request_queue_size = 32

    def process_request_thread(self, request, client_address):
        # 每请求一线程：把内核 comm 从 python3 改成 http-req，真机 top -H / gdb 一眼能看出卡在请求里的线程
        set_thread_name("http-req")
        super().process_request_thread(request, client_address)


def main():
    set_thread_name("fnos-sec")   # 主线程：/proc/<pid>/comm 从 python3 变成 fnos-sec，ps 一眼能认
    if not guard.enforce(DATA_DIR, [SOCKET_PATH]):
        return 1
    # #47：升级后旧 server 可能还在 LISTEN（cmd/main stop_app 等 10s 退不干净就放弃，新进程 unlink+bind 新 inode，
    # 旧 listener 还活着）→ 客户端随机打到旧代码。启动前先礼后兵地清掉它，再 unlink socket。
    _retire_stale_servers_on_start()
    try:
        if os.path.exists(SOCKET_PATH):
            os.unlink(SOCKET_PATH)
    except OSError:
        pass
    interrupted = _tasks.reconcile_after_restart()
    if interrupted:
        for i in interrupted:
            _append_history({"kind": "scan_interrupted", "scan_id": i, "error": "服务重启，任务被中断"})
    # VA-02：检出库与隔离区实际内容对账（崩溃在 move 与 set_quarantine 之间的窗口）
    try:
        completed = {}
        for event in quarantine.log_tail(DATA_DIR, 10000):
            action = event.get("action")
            qp = event.get("from") if action == "restore" else event.get("qpath")
            if qp and event.get("transaction") and action in ("restore", "delete"):
                completed[(detmod.quarantine_id(qp), event["transaction"])] = "restored" if action == "restore" else "deleted"
        rec = _dets.reconcile_quarantine(quarantine.list_items(_quarantine_roots(None)), completed)
        if rec["linked"] or rec["reopened"]:
            _append_history({"kind": "quarantine_reconciled", **rec})
    except Exception:  # noqa: BLE001 - 对账失败不阻断启动，下次重启再对
        traceback.print_exc()
    srv = Server(SOCKET_PATH, Handler)
    os.chmod(SOCKET_PATH, 0o660)  # 同组可连（飞牛网关以同组身份连入）
    # 飞牛停应用/升级发 SIGTERM：Python 默认直接死、不跑 finally → clamd 变孤儿（真机 3.2.1 实测）。
    # 这里把 SIGTERM/SIGINT 转成 serve_forever 的正常退出，让下面 finally 有机会停 clamd/watcher。
    def _graceful(signum, frame):  # noqa: ARG001
        # P4：os._exit 会跳过 atexit，节流期间攒下的检出必须在这里显式落盘，否则升级/重启丢检出
        try:
            _dets.flush()
        except Exception:
            traceback.print_exc()
        # #47：飞牛 stop_app 只等 10s。这里不能只靠 srv.shutdown()——serve_forever 可能卡在阻塞的 handler 里，
        # 而 daemon 线程不会阻塞进程退出。直接在独立线程里 os._exit(0) 兑底：先让 shutdown() 跑 3s，到点强制退。
        def _exit_now():
            time.sleep(3.0)
            os._exit(0)
        NamedThread(target=srv.shutdown, daemon=True, name="shutdown").start()
        NamedThread(target=_exit_now, daemon=True, name="exit-now").start()
    signal.signal(signal.SIGTERM, _graceful)
    signal.signal(signal.SIGINT, _graceful)
    NamedThread(target=_watch_loop, daemon=True, name="watch-drain").start()
    NamedThread(target=_kvrt_watch_loop, daemon=True, name="kvrt-watch").start()
    NamedThread(target=_av_housekeeping, daemon=True, name="av-housekeeping").start()
    _sched.start()
    # 白名单/第三方库：注入设置读取回调（clamd 生成 freshclam.conf 时读 av_thirdparty/av_pua）
    clamd.set_settings_loader(settings)
    # 缓存指纹的设置段：旧版 engine 从 sys.modules 取 server，但本进程是 __main__ → 永远取不到；显式注入
    engine.set_capability_settings_loader(settings)
    allowlist.init(DATA_DIR)
    sync_watcher()
    print("fnos-sec %s listening on %s (euid=%d, data=%s)" % (_pkg_version(), SOCKET_PATH, os.geteuid(), DATA_DIR), file=sys.stderr)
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
