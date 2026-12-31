"""Runiu Antivirus（儒牛安全） V4 · /api/v1 契约层（银雾版 openapi.json v0.1.0）。

设计原则（HANDOFF §2）：
- 资源化 REST：overview / directories / scans / schedules / watches / protection / detections / quarantine / settings / definitions / components / activities
- 扫描任务有 ID 且持久化（tasks.ScanStore），支持 pause / resume / stop（引擎 Control 文件安全边界）
- 检出（detection）与隔离对象（quarantine item）是两个资源，用 quarantineId 关联；处置走 POST /quarantine/{id}/actions
- 指定目录扫描用 directoryId（由 /directories 发放），服务端解析为真实路径
- 时间戳 UTC RFC3339（Z）；游标分页，末页 nextCursor=null
- 不实现：localStorage、前台定时器、模拟新文件、演示重置（原型专用）
- 本模块只做契约适配，业务逻辑复用 server.py，不复制状态
"""
import hashlib
import os
import threading
import time
from typing import NoReturn

import tasks
import detections as detmod
import quarantine
import fnos_api
import api_messages
import engine  # 只取 STATS_KEYS（engineStats 白名单唯一来源）；engine 不反向 import api_v1
from tasks import TaskError, rfc3339
from threadname import NamedThread

V1 = "/api/v1"
TZ = "Asia/Shanghai"            # 契约：显示用 NAS 的 IANA 时区；飞牛系统 TZ 固定 CST（UTC+8）
WEEKDAY_ORDER = [1, 2, 3, 4, 5, 6, 0]   # 周一…周日

ENGINE_LABEL = {"clamav": "ClamAV", "yaraX": "YARA-X", "yara": "YARA-X", "kaspersky": "Kaspersky", "kvrt": "Kaspersky", "heuri": "启发式规则", "heuristic": "启发式规则", "hash": "哈希黑名单"}


class V1Error(Exception):
    def __init__(self, code, message, http=400, fields=None):
        super().__init__(message)
        self.code, self.message, self.http, self.fields = code, message, http, fields or {}


def err(code, message, http=400, **fields) -> NoReturn:
    raise V1Error(code, message, http, fields)


def _as_int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


_MIB = 1024 * 1024


def _to_mib(bytes_):
    return max(1, _as_int(bytes_, 256 * _MIB) // _MIB)


_yr_ver = {"v": ""}


def _yara_x_version(srv):
    """yr CLI 版本（缓存）。输出形如 'yara-x-cli 1.25.0' → '1.25.0'。

    注意：engine_yara 模块里是 YR_BIN（没有 YR 属性）——曾因写错属性名抛 AttributeError，
    被下面的 except 吞掉，导致关于页 YARA-X 版本永远空白（真机 4.1.13 复现）。
    失败不写缓存（保持可重试），并保留异常类型便于定位。"""
    if _yr_ver["v"]:
        return _yr_ver["v"]
    ey = srv.engine_yara
    try:
        import subprocess
        if not ey.available():
            return ""
        out = subprocess.run([ey.YR_BIN, "--version"], capture_output=True, text=True, timeout=5).stdout.strip()
        v = out.split()[-1] if out else ""
        if v:
            _yr_ver["v"] = v
        return v
    except Exception:  # noqa: BLE001
        return ""


def _next_ts(next_str):
    """scheduler.next_run 返回本地墙钟 'YYYY-MM-DD HH:MM' → epoch。"""
    if not next_str:
        return None
    try:
        return time.mktime(time.strptime(next_str, "%Y-%m-%d %H:%M"))
    except (ValueError, OverflowError):
        return None


def _e(e, default="clamav"):
    """内部引擎名 → 契约引擎名（只有 clamav / yaraX 两个合法值；启发式/黑名单归到主命中引擎）。"""
    e = (e or "").lower()
    if e.startswith("yara"):
        return "yaraX"
    if e in ("clamav",):
        return "clamav"
    return default


# ------------------------------------------------------------------ 目录资源
_dir_cache = {"ts": 0.0, "uid": None, "items": {}}
_dir_lock = threading.Lock()


def dir_id(path):
    return "dir_" + hashlib.sha256(os.path.realpath(path).encode("utf-8")).hexdigest()[:12]


def _vol_id(path):
    """卷 ID：按挂载卷（/vol1/1000 → /vol1）派生，仅作展示分组，非安全用途。"""
    return "vol_" + hashlib.sha256((os.path.dirname(path.rstrip("/")) or path).encode("utf-8")).hexdigest()[:8]


def directories(srv, uid):
    """授权目录 → 契约 DirectoryPage。id 由 realpath 派生（稳定），扫描/计划/监控请求只传 id。
    契约字段：id,name,hasChildren,displayPath,volumeId。不返回 writable/mounted（契约没有）。"""
    roots = srv.authorized_roots(uid)
    if roots is None:
        return {"items": [], "nextCursor": None}
    with _dir_lock:
        _dir_cache.update(ts=time.time(), uid=uid, items={dir_id(r): r for r in roots})
    items = []
    for r in roots:
        try:
            has_children = any(True for _ in os.scandir(r))
        except OSError:
            has_children = False
        items.append({
            "id": dir_id(r),
            "name": os.path.basename(r.rstrip("/")) or r,
            "hasChildren": has_children,
            "displayPath": r,
            "volumeId": _vol_id(r),
        })
    return {"items": items, "nextCursor": None}


def resolve_dir(srv, uid, did):
    """id → 真实路径。缓存过期/换 uid 则重建；id 不在授权范围 → 404（不泄露路径）。"""
    with _dir_lock:
        hit = _dir_cache["items"].get(did)
        fresh = time.time() - _dir_cache["ts"] < 300 and _dir_cache["uid"] == uid
    if not (hit and fresh):
        directories(srv, uid)
        with _dir_lock:
            hit = _dir_cache["items"].get(did)
    if not hit:
        err("DIRECTORY_NOT_FOUND", "目录不存在或未授权", 404, directoryId=did)
    return hit


def _display_path(srv, uid, p):
    """真实路径 → 展示路径（契约 displayPath）。无语义路径时原样返回。"""
    return p


# ------------------------------------------------------------------ 扫描任务
def scan_target(srv, uid, mode, target_directory_id=None, target_path=None):
    """mode → (roots, extra_opts)。
    quick = 授权目录 + executable_only（用户 m06032：快速扫描排除非可执行文件）
    full  = 授权目录（已挂载数据卷语义）
    custom = targetDirectoryId 解析
    file = targetPath（文件管理器右键「用儒牛扫描」，单文件；边界由 server.start_scan 的 file_allowed 把关）"""
    extra = {}
    if mode == "file":
        p = (target_path or "").strip() if isinstance(target_path, str) else ""
        if not p.startswith("/") or "\x00" in p:
            err("VALIDATION", "请指定要扫描的文件", 422, targetPath="required")
        return [p], extra
    if mode == "custom":
        if not target_directory_id:
            err("VALIDATION", "请选择目录", 422, targetDirectoryId="required")
        return [resolve_dir(srv, uid, target_directory_id)], extra
    if mode == "quick":
        roots = srv._quick_roots(uid)
        extra["executable_only"] = True
    elif mode == "full":
        roots = srv._full_roots(uid)
    else:
        err("VALIDATION", "mode 必须是 quick | full | custom", 422, mode=mode)
    if not roots:
        err("NO_AUTHORIZED_ROOT", "没有可扫描的目录：请先在飞牛「应用中心 → Runiu Antivirus → 设置 → 应用访问权限」授权目录", 409)
    return roots, extra


def scan_snapshot(opts, av, ya):
    """仅使用本任务的执行参数和启动时读取的本地库元数据。"""
    size = opts.get("max_file_size")
    return {"clamav": opts.get("use_av"), "yaraX": opts.get("use_yara"),
            "kaspersky": bool(opts.get("use_kvrt")), "heuristic": bool(opts.get("use_heuri", True)),
            "maxFileMiB": size / _MIB if isinstance(size, int) else None,
            "definitionsVersion": str((av or {}).get("daily") or (ya or {}).get("version") or "")}


def start_scan(srv, uid, body, idem_key=None):
    mode = body.get("mode") or "quick"
    roots, extra = scan_target(srv, uid, mode, body.get("targetDirectoryId"), body.get("targetPath"))
    opts = dict(extra)
    scope = "scan:start:%s" % uid
    if idem_key:
        replay = srv._idem.begin(scope, idem_key, body)
        if replay is not None:
            return replay, 200
    single = mode in ("custom", "file")
    ok, msg, task = srv.start_scan(mode, paths=roots if single else None, uid=uid, source="manual",
                                   extra_opts=opts, directory_id=body.get("targetDirectoryId") if mode == "custom" else None)
    if not ok:
        err("SCAN_SLOT_BUSY" if "进行中" in msg else "SCAN_REJECTED", msg, 409)
    out = serialize_scan(srv, task)
    if idem_key:
        srv._idem.commit(scope, idem_key, body, out)
    return out, 202


def serialize_scan(srv, t):
    """任务 → 契约 Scan。运行期计数合并引擎快照（tasks 只存持久字段）。"""
    if not t:
        return None
    live = srv.scan_status(task_id=t["id"]) if t.get("state") not in tasks.TERMINAL else None
    if not live and t.get("state") not in tasks.TERMINAL:
        t = srv._tasks.get(t["id"]) or t
    scanned, skipped, detected = _as_int(t.get("scanned_files")), _as_int(t.get("skipped_files")), _as_int(t.get("detected_files"))
    percent, current = t.get("progress_percent"), t.get("current_file_path")
    if live:
        scanned, skipped, detected = _as_int(live.get("files"), scanned), _as_int(live.get("skipped"), skipped), _as_int(live.get("findings"), detected)
        percent, current = live.get("progress", percent), live.get("current") or current
    state = (live or {}).get("task_state") or t.get("state", "queued")
    started, finished = t.get("started_ts"), t.get("finished_ts")
    snap = dict(t.get("snapshot") or {})
    if "yara" in snap or not snap:  # 老任务只存了原始库元数据；未知配置不补当前值
        snap = scan_snapshot(t.get("opts") or {}, snap.get("clamav"), snap.get("yara"))
    return {
        "id": t["id"],
        "state": state,
        "mode": t.get("mode", "quick"),
        "targetDirectoryId": t.get("target_directory_id"),
        # file 模式（右键菜单）：被扫描的单个文件；其它模式为 null
        "targetPath": (t.get("resolved_display_paths") or [None])[0] if t.get("mode") == "file" else None,
        "source": t.get("source", "manual"),
        "scheduleId": t.get("schedule_id"),
        "createdAt": rfc3339(t.get("created_ts")),
        "finishedAt": rfc3339(finished) if finished else None,
        "startedAt": rfc3339(started) if started else None,
        "progressPercent": None if state in ("queued",) and percent is None else (_as_int(percent) if percent is not None else None),
        "scannedFiles": scanned,
        "skippedFiles": skipped,
        "detectedFiles": detected,
        "engineStats": {k: v for k, v in (live or t.get("engine_stats") or {}).items()
                        if k in engine.STATS_KEYS},
        "snapshot": snap,
        "pendingAction": "pause" if state == "running" and (live or {}).get("pausing") else None,
        "error": t.get("error"),
        "currentFilePath": (current or None) if state == "running" else None,
        "resolvedDisplayPaths": list(t.get("resolved_display_paths") or []),
    }


def scans_page(srv, q):
    items, nxt = srv._tasks.page(cursor=q.get("cursor"), limit=_as_int(q.get("limit"), 20))
    return {"items": [serialize_scan(srv, t) for t in items], "nextCursor": nxt}


def scan_get(srv, sid):
    t = srv._tasks.get(sid)
    if not t:
        err("SCAN_NOT_FOUND", "扫描任务不存在", 404, scanId=sid)
    return serialize_scan(srv, t)


def scan_action(srv, sid, action):
    if action not in ("pause", "resume", "stop"):
        err("VALIDATION", "action 必须是 pause | resume | stop", 422, action=action)
    t = srv._tasks.get(sid)
    if not t:
        err("SCAN_NOT_FOUND", "扫描任务不存在", 404, scanId=sid)
    if t.get("state") in tasks.TERMINAL:
        err("SCAN_TERMINATED", "任务已结束，无法%s" % {"pause": "暂停", "resume": "继续", "stop": "停止"}[action], 409, scanId=sid, state=t.get("state"))
    # v1 对外语义是 stop；引擎内部叫 cancel（scan_control 只认 pause/resume/cancel）
    ok, msg = srv.scan_control("cancel" if action == "stop" else action, task_id=sid)
    result = serialize_scan(srv, srv._tasks.get(sid))
    if not ok:
        if result and result["state"] in tasks.TERMINAL:
            err("SCAN_TERMINATED", "任务已结束", 409, scanId=sid, state=result["state"])
        err("SCAN_ACTION_REJECTED", msg, 409, scanId=sid, action=action)
    return result, 202


def run_schedule(srv, uid, sid):
    job = srv._sched.jobs.get(sid)
    if not job:
        err("SCHEDULE_NOT_FOUND", "计划不存在", 404, scheduleId=sid)
    mode = job.get("mode", "quick")
    roots, extra = scan_target(srv, uid, mode, job.get("target_directory_id"))
    ok, msg, task = srv.start_scan(mode, paths=roots if mode == "custom" else None, uid=uid, source="schedule",
                                   extra_opts=extra, directory_id=job.get("target_directory_id"), schedule_id=sid)
    if not ok:
        err("SCAN_SLOT_BUSY" if "进行中" in msg else "SCAN_REJECTED", msg, 409)
    return serialize_scan(srv, task), 202


# ------------------------------------------------------------------ 总览
def overview(srv, uid, refresh=False):
    st = srv.status(uid)
    w = st.get("watch") or {}
    av, ya = st.get("av") or {}, st.get("yara") or {}
    s = st.get("settings") or {}
    # refresh=True：前端刚在应用内完成授权（pickUserFile）后立即拉取，必须绕过 30s 授权缓存，
    # 否则拿到的是授权前的空列表 → 横幅不消失（实机 m01159 复现）
    roots = srv.authorized_roots(uid, refresh=True) if refresh else st.get("authorized_roots")
    if roots is None:
        roots = srv.authorized_roots(uid) or []
    active = srv._tasks.active()
    last = srv._tasks.latest_finished()
    _, _, _, open_dets = srv._dets.query(status=detmod.OPEN_STATUSES, visible=srv.path_allowed_for(uid))
    q_items = quarantine.list_items(srv._quarantine_roots(uid))
    clamav_on = bool(s.get("engine_av", True))
    yara_on = bool(s.get("engine_yara", True))
    protect_on = bool(s.get("realtime_protect", True)) and bool(s.get("watch_enabled", True))
    # 总览计数 = 实际受保护目录数（per-dir：授权且存在 + 未被用户关掉 + watcher 在跑 + 引擎可用），
    # 不是授权目录数。与 /watches 的 effective 用同一套判定，两个页面不会给出不同数字。
    try:
        items = watches(srv, uid, snapshot=st, roots=roots)["items"]
    except (OSError, ValueError, RuntimeError):
        items = []  # 未取得覆盖证据，绝不按配置目录数报绿
    effective_dirs = sum(item["effective"] for item in items)
    defs = definitions(srv)
    available_engines = []
    if clamav_on and av.get("available") and av.get("db_ready"):
        available_engines.append("clamav")
    if yara_on and ya.get("available") and ya.get("db_ready"):
        available_engines.append("yaraX")
    # 卡巴斯基与 ClamAV / YARA-X 并列参与「可用引擎」判定（用户 m06438 ②）：开着且已部署才算可用
    if s.get("engine_kvrt", False) and srv.engine_kvrt.available():
        available_engines.append("kaspersky")
    if s.get("engine_heuri", True):
        available_engines.append("heuristic")

    # 健康四级（ACCEPTANCE §1）：ok / warn / off / unknown
    if not roots:
        health, reason = "off", "尚未授权目录"
    elif not protect_on and not (clamav_on or yara_on):
        health, reason = "off", "防护与引擎均已关闭"
    elif open_dets:
        health, reason = "warn", "%d 项威胁待处置" % open_dets
    elif protect_on and not w.get("running"):
        health, reason = "warn", "落地监控未运行：" + (w.get("last_exit_reason") or "请检查授权目录")
    elif not available_engines:
        health, reason = "warn", "没有可用引擎"
    elif not protect_on:
        health, reason = "warn", "落地监控已关闭"
    elif not items or any(item["effectiveReason"] == "coverage_unknown" for item in items):
        health, reason = "unknown", "未取得监控目录的注册状态"
    elif not effective_dirs or any(item["enabled"] and not item["effective"] for item in items):
        health, reason = "warn", "监控未完整覆盖已启用目录"
    else:
        health, reason = "ok", "防护正常"

    # 下一个计划
    nxt_job, nxt_ts = None, None
    for j in srv._sched.list():
        if not j.get("enabled", True):
            continue
        ts = _next_ts(j.get("next"))
        if ts and (nxt_ts is None or ts < nxt_ts):
            nxt_job, nxt_ts = j, ts
    freq = None
    weekday = None
    if nxt_job:
        spec = srv.scheduler_parse_cron(nxt_job["cron"])
        freq = "weekly" if spec.get("dow") not in (None, "*") else "daily"
        if freq == "weekly":
            weekday = _as_int(spec.get("dow"), 1)
    return {
        "health": health,
        "healthReason": reason,
        "timezone": TZ,
        "availableDirectoryCount": sum(item["available"] for item in items),
        "effectiveDirectoryCount": effective_dirs,
        "configuredDirectoryCount": len(roots),
        # 未授权引导横幅（m09292/m09556）：只区分「飞牛 API 不可用」和「授权为空」；用户要求不放跳转/复制按钮
        "authorization": {
            "fnosApi": bool(st.get("fnos_api")),
            "authorized": bool(roots),
        },
        "protectionEnabled": protect_on,
        "clamav": clamav_on,
        "yaraX": yara_on,
        # 卡巴斯基与 ClamAV / YARA-X 并列（用户 m06438 ②）：首页防护状态按同一位次展示
        "kaspersky": bool(s.get("engine_kvrt", False)),
        "kasperskyReady": bool(s.get("engine_kvrt", False)) and srv.engine_kvrt.available(),
        # KSN 云引擎：仅引擎已就绪时探测（未部署/未启用时 None，UI 不渲染）。用户视角只要「已连接 / 未连接」
        "kasperskyCloud": (srv.engine_kvrt.ksn_reachable() if (s.get("engine_kvrt", False) and srv.engine_kvrt.available()) else None),
        "heuristic": bool(s.get("engine_heuri", True)),
        "availableEngines": available_engines,
        "activeScanId": active["id"] if active else None,
        "latestScanId": last["id"] if last else None,
        "latestScanMode": last.get("mode") if last else None,
        "latestScanState": last.get("state") if last else None,
        "latestScanScannedFiles": _as_int(last.get("scanned_files")) if last else None,
        "latestScanFinishedAt": rfc3339(last.get("finished_ts")) if last and last.get("finished_ts") else None,
        "nextScheduleId": nxt_job["id"] if nxt_job else None,
        "nextScheduleMode": nxt_job.get("mode") if nxt_job else None,
        "nextScheduleFrequency": freq,
        "nextScheduleWeekday": weekday,
        "nextScheduleTimezone": nxt_job.get("timezone") or TZ if nxt_job else None,
        "nextRunAt": rfc3339(nxt_ts) if nxt_ts else None,
        "quarantineCount": len(q_items),
        "openDetectionCount": open_dets,
        "definitionsVersion": defs["currentVersion"],
        "definitionsUpdatedAt": defs["installedAt"],
        "productVersion": st.get("version"),
        "productUpdatedAt": st.get("buildTime"),  # pack-fpk.py 注入 app/BUILD_TIME；旧包为 None
        "host": srv.host_info(),  # fnOS 版本/架构/内核/语言/时区；本地开发为全 None
        "reportedAt": rfc3339(time.time()),
    }


# ------------------------------------------------------------------ 监控（watches）
def _watch_reason(st, enabled, directory_exists, coverage):
    s = st.get("settings") or {}
    if not directory_exists:
        return "directory_unavailable"
    if not enabled:
        return "watch_disabled"
    if not s.get("realtime_protect", True) or not s.get("watch_enabled", True):
        return "protection_disabled"
    if not any(s.get(flag, True) and (st.get(key) or {}).get("available") and
               (st.get(key) or {}).get("db_ready") for flag, key in (("engine_av", "av"), ("engine_yara", "yara"))):
        return "no_available_engine"
    if not (st.get("watch") or {}).get("running"):
        return "watcher_failed"
    return {"registered": "active", "partial": "watch_partial", "failed": "watch_unregistered"}.get(coverage, "coverage_unknown")


def watches(srv, uid, snapshot=None, roots=None):
    off = set(srv._load_json(srv.WATCH_DISABLED, []) or [])
    st = snapshot if snapshot is not None else srv.status(uid)
    if roots is None:
        roots = st.get("authorized_roots")
    if roots is None:
        roots = srv.authorized_roots(uid) or []
    coverage = (st.get("watch") or {}).get("coverage") or {}
    items = []
    for r in roots:
        enabled = r not in off
        exists = os.path.isdir(r)
        did = dir_id(r)
        registration = coverage.get(did, "unknown")
        reason = _watch_reason(st, enabled, exists, registration)
        effective = reason == "active"
        items.append({
            "id": did,
            "directoryId": did,
            "enabled": enabled,
            "available": exists,
            "registration": registration,
            "effective": effective,
            "displayPath": r,
            "volumeId": _vol_id(r),
            "effectiveReason": reason,
        })
    return {"items": items, "nextCursor": None}


def create_watch(srv, uid, body):
    did = body.get("directoryId")
    if not did:
        err("VALIDATION", "directoryId 必填", 422, directoryId="required")
    path = resolve_dir(srv, uid, did)
    off = set(srv._load_json(srv.WATCH_DISABLED, []) or [])
    if path not in off and bool(body.get("enabled", True)):
        err("WATCH_EXISTS", "该目录已在监控中", 409, directoryId=did)
    off.discard(path) if body.get("enabled", True) else off.add(path)
    srv._save_json(srv.WATCH_DISABLED, sorted(off))
    srv.sync_watcher(force=True)
    return _watch_by_dir(srv, uid, path), 201


def _set_watch(srv, uid, wid, enabled):
    path = _watch_path(srv, uid, wid)
    off = set(srv._load_json(srv.WATCH_DISABLED, []) or [])
    off.discard(path) if enabled else off.add(path)
    srv._save_json(srv.WATCH_DISABLED, sorted(off))
    srv.sync_watcher(force=True)
    return _watch_by_dir(srv, uid, path)


def patch_watch(srv, uid, wid, body):
    if "enabled" not in body or not isinstance(body["enabled"], bool):
        err("VALIDATION", "enabled 必须是布尔值", 422, enabled="required")
    return _set_watch(srv, uid, wid, bool(body["enabled"]))


def delete_watch(srv, uid, wid):
    _set_watch(srv, uid, wid, False)


def _watch_path(srv, uid, wid):
    for it in watches(srv, uid)["items"]:
        if it["id"] == wid:
            return it["displayPath"]
    err("WATCH_NOT_FOUND", "监控目录不存在", 404, watchId=wid)


def _watch_by_dir(srv, uid, path):
    for it in watches(srv, uid)["items"]:
        if it["displayPath"] == path:
            return it
    err("WATCH_NOT_FOUND", "监控目录不存在", 404)


# ------------------------------------------------------------------ 防护开关
def protection(srv, uid):
    return {"enabled": bool(srv.settings().get("realtime_protect", True))}


def set_protection(srv, uid, body):
    if "enabled" not in body:
        err("VALIDATION", "enabled 必填", 422, enabled="required")
    srv.save_settings({"realtime_protect": bool(body["enabled"])})
    srv.sync_watcher(force=True)
    srv._append_history({"kind": "protection", "enabled": bool(body["enabled"])})
    return protection(srv, uid)


# ------------------------------------------------------------------ 检出
def detections(srv, uid, q):
    vis = srv.path_allowed_for(uid)
    try:
        items, nxt, total, filtered = srv._dets.query(q=q.get("q"), source=q.get("source"), status=detmod.OPEN_STATUSES if q.get("status") == "open" else q.get("status"),
                                                      scan_id=q.get("scanId"),
                                                      cursor=q.get("cursor"), limit=_as_int(q.get("limit"), 50), visible=vis)
    except TaskError as e:
        err(e.code, e.message, e.http)
    return {"items": [detmod.serialize(d, vis) for d in items], "nextCursor": nxt, "total": total, "filtered": filtered}


def detections_ids(srv, uid, q):
    """GET /detections/ids：按与 /detections 相同的筛选条件返回全部待处置 id（不分页，仅 open 状态）。
    供「处理全部筛选结果」使用：客户端先拿到数量并展示确认框，用户确认后再把 ids 原样 POST /detections/actions。
    UX-01 不变：actions 仍只接受客户端显式提交的 ids；本端点不执行任何处置。"""
    vis = srv.path_allowed_for(uid)
    filters = dict(q=q.get("q"), source=q.get("source"), scan_id=q.get("scanId"), visible=vis)
    try:
        ids = srv._dets.ids(**filters)
    except TaskError as e:
        if e.code == "TOO_MANY":
            err(e.code, e.message, e.http, filtered=srv._dets.query(status=detmod.OPEN_STATUSES, limit=1, **filters)[3])
        err(e.code, e.message, e.http)
    return {"ids": ids, "count": len(ids)}


def detection(srv, uid, did):
    d = srv._dets.get(did)
    if not d:
        err("DETECTION_NOT_FOUND", "检出不存在", 404, detectionId=did)
    return detmod.serialize(d, srv.path_allowed_for(uid))


def _quarantine_srv(srv, uid, did):
    d = srv._dets.get(did)
    if not d:
        err("DETECTION_NOT_FOUND", "检出不存在", 404, detectionId=did)
    if d.get("quarantine_id"):
        err("ALREADY_QUARANTINED", "该检出已隔离", 409, detectionId=did)
    if d.get("status") not in detmod.OPEN_STATUSES + (detmod.STATUS_IGNORED,):
        err("ALREADY_DISPOSED", "该检出已处置", 409, detectionId=did, status=d.get("status"))
    vis = srv.path_allowed_for(uid)
    if not vis(d.get("path")):
        err("FORBIDDEN", "无权处置该文件", 403, detectionId=did)
    try:
        res = srv.quarantine_finding(d, srv._quarantine_roots(uid))
    except quarantine.QuarantineError as e:
        with srv._dets.lock:
            current = srv._dets.get(did) or {}
            if not current.get("quarantine_id") and current.get("status") == d.get("status"):
                srv._dets.set_status(did, detmod.STATUS_FAILED, error={"code": e.code, "message": "隔离失败，请核查文件或重新扫描"})
        err(e.code if e.code != "confirm_required" else "VALIDATION", str(e), getattr(e, "http", 409) if getattr(e, "http", None) else 409, detectionId=did, **(getattr(e, "fields", {}) or {}))
    return _q_item(srv, uid, res["qpath"])


def quarantine_create(srv, uid, did):
    """契约是 POST /detections/{id}/quarantine（我之前误写成 /quarantine）。"""
    return _quarantine_srv(srv, uid, did)


def detection_ignore(srv, uid, did):
    """方案 B（用户 m06679 定）：「可以不管，关闭后就当没发生」——置 ignored，不计入待处置，记录保留。"""
    d = srv._dets.get(did)
    if not d:
        err("DETECTION_NOT_FOUND", "检出不存在", 404, detectionId=did)
    if d.get("status") not in detmod.OPEN_STATUSES:
        err("ALREADY_DISPOSED", "该检出已处置", 409, detectionId=did, status=d.get("status"))
    if not srv.path_allowed_for(uid)(d.get("path")) and not srv.path_allowed_for(uid)(d.get("orig") or d.get("path")):
        err("FORBIDDEN", "无权处置该检出", 403, detectionId=did)
    srv._dets.set_status(did, detmod.STATUS_IGNORED)
    srv._append_history({"kind": "detection_ignored", "path": d.get("path"), "detection_id": did, "signature": d.get("signature")})
    return detmod.serialize(srv._dets.get(did), srv.path_allowed_for(uid))


def detection_trust(srv, uid, did):
    """「信任此文件」（方案 P4 用户层白名单）：按 sha256 入库，检出置 trusted。
    硬规则③：只压制可疑级；之后 KVRT/官方库报毒会重新告警并提示曾手动信任。"""
    d = srv._dets.get(did)
    if not d:
        err("DETECTION_NOT_FOUND", "检出不存在", 404, detectionId=did)
    if d.get("status") not in detmod.OPEN_STATUSES:
        err("ALREADY_DISPOSED", "该检出已处置", 409, detectionId=did, status=d.get("status"))
    if not srv.path_allowed_for(uid)(d.get("path")) and not srv.path_allowed_for(uid)(d.get("orig") or d.get("path")):
        err("FORBIDDEN", "无权处置该检出", 403, detectionId=did)
    sha = (d.get("sha256") or "").lower()
    if len(sha) != 64:
        err("NO_HASH", "该检出没有可用的文件哈希，无法信任", 409, detectionId=did)
    vd = d.get("verdict") or {}
    if vd.get("official_hit"):
        # 硬规则①：官方库报毒不能靠信任压到可疑以下 → 允许入库（用户决定）但记录警告
        srv.allowlist.trust_user(sha, d.get("path"), "trusted-from-detection:%s" % did)
        srv._dets.set_status(did, detmod.STATUS_TRUSTED)
        srv._append_history({"kind": "detection_trusted", "path": d.get("path"), "detection_id": did, "sha256": sha,
                             "warning": "official_hit：官方库报毒文件被手动信任，再次检出仍会告警"})
    else:
        srv.allowlist.trust_user(sha, d.get("path"), "trusted-from-detection:%s" % did)
        srv._dets.set_status(did, detmod.STATUS_TRUSTED)
        srv._append_history({"kind": "detection_trusted", "path": d.get("path"), "detection_id": did, "sha256": sha})
    return detmod.serialize(srv._dets.get(did), srv.path_allowed_for(uid))


def detections_actions(srv, uid, body):
    """批量处置：POST /detections/actions {action: quarantine|ignore, ids: [...]}。
    UX-01：ids 必须是用户在界面上看到并确认过的具体检出 id 列表（非空数组）。不再接受省略 ids = 全部待处置，
    否则「筛选后只剩 1 行」时客户端一旦忘记传 ids 就会处置 30 项。要全部处置，调用方自己枚举后传全量 ids。"""
    action = body.get("action")
    if action not in ("quarantine", "ignore"):
        err("VALIDATION", "action 必须是 quarantine | ignore", 422, action=action)
    ids = body.get("ids")
    if ids is None:
        err("VALIDATION", "ids 不能省略：必须提交用户确认过的检出 id 列表（UX-01 锁定对象与范围）", 422, action=action)
    if not isinstance(ids, list) or not ids or not all(isinstance(i, str) for i in ids):
        err("VALIDATION", "ids 必须是非空字符串数组", 422, ids=ids)
    result = {"action": action, "succeeded": [], "failed": [], "skipped": []}
    for did in ids:
        d = srv._dets.get(did)
        if not d:
            result["failed"].append({"detectionId": did, "code": "DETECTION_NOT_FOUND", "message": "检出不存在"})
            continue
        if d.get("status") not in detmod.OPEN_STATUSES:
            result["skipped"].append({"detectionId": did, "status": d.get("status")})
            continue
        try:
            if action == "ignore":
                detection_ignore(srv, uid, did)
            else:
                _quarantine_srv(srv, uid, did)
            result["succeeded"].append(did)
        except TaskError as e:
            result["failed"].append({"detectionId": did, "code": e.code, "message": e.message})
    return result


def quarantine_list(srv, uid, q):
    roots = srv._quarantine_roots(uid)
    vis = srv.path_allowed_for(uid)
    out = []
    for it in quarantine.list_items(roots):
        qid = detmod.quarantine_id(it.get("qpath") or "")
        d = srv._dets.by_quarantine_id(qid)
        orig = it.get("orig") or ""
        if not orig or not vis(orig):
            continue
        out.append({
            "id": qid,
            "detectionId": d["id"] if d else None,
            "status": "quarantined",
            "fileName": os.path.basename(orig),
            "displayPath": orig if (orig and vis(orig)) else "",
            "sizeBytes": _as_int(it.get("size")),
            "quarantinedAt": rfc3339(it.get("quarantined_at")),
            "signature": (d or {}).get("signature") or it.get("signature") or "",
        })
    # 契约只列 status=quarantined（已恢复/删除的从列表消失，历史走 activities）
    return {"items": out, "nextCursor": None}


def _q_item(srv, uid, qpath):
    qid = detmod.quarantine_id(qpath)
    roots = srv._quarantine_roots(uid)
    meta = quarantine._read_meta(qpath)
    d = srv._dets.by_quarantine_id(qid) or {}
    orig = meta.get("orig") or d.get("orig") or ""
    vis = srv.path_allowed_for(uid)
    return {
        "id": qid,
        "detectionId": d.get("id"),
        "status": "quarantined",
        "fileName": os.path.basename(orig),
        "displayPath": orig if (orig and vis(orig)) else "",
        "sizeBytes": _as_int(meta.get("size")),
        "quarantinedAt": rfc3339(meta.get("quarantined_at")),
        "metaMissing": not bool(meta.get("orig")),
        "signature": meta.get("signature") or d.get("signature") or "",
    }


def _qpath_by_id(srv, uid, qid):
    for it in quarantine.list_items(srv._quarantine_roots(uid)):
        if detmod.quarantine_id(it.get("qpath") or "") == qid and srv.path_allowed_for(uid)(it.get("orig")):
            return it["qpath"], it
    err("QUARANTINE_NOT_FOUND", "隔离项不存在", 404, quarantineId=qid)


def _restore_override(srv, uid, qid, it, body):
    """VA-02：meta 缺失的孤儿（隔离中断/写失败）需要用户确认目标路径，服务端不静默落到反推位置。"""
    orig_override = (body or {}).get("orig") or None
    if it.get("meta_missing") and not orig_override:
        err("META_MISSING", "该隔离项缺少元数据，无法确定原始位置。请在请求里带 orig（目标路径）确认后恢复；反推位置：" + str(it.get("orig") or ""), 409,
            quarantineId=qid, derivedOrig=it.get("orig"))
    if orig_override and not srv.path_allowed_for(uid)(orig_override):
        err("FORBIDDEN", "恢复目标不在授权范围内", 403, quarantineId=qid, orig=orig_override)
    return orig_override


def quarantine_action(srv, uid, qid, action, body=None):
    if action not in ("restore", "delete"):
        err("VALIDATION", "action 必须是 restore | delete", 422, action=action)
    qpath, it = _qpath_by_id(srv, uid, qid)
    # 彻底删除的二次确认：confirmName 必须与隔离文件原名一致（契约：服务端强制校验）
    if action == "delete":
        want = it.get("fileName") or os.path.basename(str(it.get("orig") or ""))
        got = (body or {}).get("confirmName") or ""
        if got != want:
            err("CONFIRM_NAME_MISMATCH", "confirmName 与文件名不一致，拒绝删除", 422,
                confirmName=got, expected=want, quarantineId=qid)
    roots = srv._quarantine_roots(uid)
    if action == "restore":
        orig_override = _restore_override(srv, uid, qid, it, body)
        try:
            _, did = srv._dispose_quarantine(qpath, roots, "restored", orig_override=orig_override)
        except quarantine.QuarantineError as e:
            err("QUARANTINE_CONFLICT" if e.code == "exists" else e.code, str(e), 409 if e.code == "exists" else 400, quarantineId=qid)
        status = "restored"
    else:
        # 契约：DELETE 不存在；处置统一 POST /actions {action:delete}，服务端强制二次确认
        try:
            _, did = srv._dispose_quarantine(qpath, roots, "deleted", confirmed=True)
        except quarantine.QuarantineError as e:
            err(e.code, str(e), 400, quarantineId=qid)
        status = "deleted"
    srv._append_history({"kind": "quarantine_" + status, "qpath": qpath, "path": it.get("orig"), "detection_id": did})
    # 活动流水：处置是一条 activity，返回其 id
    acts = srv._history(limit=1)
    act_id = acts[-1].get("id") if acts else "%d_disp" % int(time.time() * 1000)
    return {
        "quarantineId": qid,
        "detectionId": did,
        "activityId": act_id,
        "status": status,
        "disposedAt": rfc3339(time.time()),
    }


# ------------------------------------------------------------------ 计划
def _cron_to_spec(cron):
    """'M H * * D' → 契约 {frequency, time, weekday}。"""
    parts = str(cron or "").split()
    try:
        mm, hh = int(parts[0]), int(parts[1])      # cron 'M H * * D'：分在前、时在后
    except (ValueError, IndexError):
        hh, mm = 3, 30
    dow = parts[4] if len(parts) > 4 else "*"
    if dow in ("*", "?"):
        return {"frequency": "daily", "time": "%02d:%02d" % (hh, mm), "weekday": None}
    try:
        d = int(dow)         # cron 允许 0 或 7 表示周日；契约用 0
    except ValueError:
        return {"frequency": "daily", "time": "%02d:%02d" % (hh, mm), "weekday": None}
    return {"frequency": "weekly", "time": "%02d:%02d" % (hh, mm), "weekday": 0 if d == 7 else d}


def _spec_to_cron(freq, hhmm, weekday):
    """契约 {frequency,time,weekday} → cron 'M H * * D'（分 前 时 后）。weekday 0=周日 → cron 7。"""
    hh, mm = (hhmm or "03:30").split(":")[:2]
    dow = "*" if freq == "daily" else str(7 if _as_int(weekday, 1) == 0 else _as_int(weekday, 1))
    return "%d %d * * %s" % (_as_int(mm, 30), _as_int(hh, 3), dow)


def _schedule_hist(srv, hist):
    """hist 由调用方传入（列表接口读一次复用）；单条接口自己读。读失败当无记录。"""
    if hist is not None:
        return hist
    try:
        return list(srv._history(limit=500) or [])
    except TypeError:
        return []


def _schedule_last_run(hist, jid):
    """从已读的 history 列表找该计划最近一次到点结果：{at, outcome, reason} 或 None。
    outcome = started | skipped。scan_start/schedule_skipped 都带 schedule_id（旧版 scan_start 不带，当无记录）。"""
    for h in reversed(hist):
        schedule_id = h.get("schedule_id") or (h.get("id") if h.get("kind") == "schedule_skipped" else None)
        if schedule_id == jid and h.get("source", "schedule") == "schedule" and h.get("kind") in ("scan_start", "schedule_skipped"):
            return {"at": h.get("ts"), "outcome": "started" if h["kind"] == "scan_start" else "skipped", "reason": h.get("reason")}
    return None


def _schedule_out(srv, uid, j, hist=None):
    sp = _cron_to_spec(j["cron"])
    path = None
    tid = j.get("target_directory_id")
    if tid:
        try:
            path = resolve_dir(srv, uid, tid)
        except V1Error:
            path = None
    elif j.get("roots"):
        path = j["roots"][0]
    return {
        "id": j["id"],
        "name": j.get("name") or ("每周扫描" if sp["frequency"] == "weekly" else "每日扫描"),
        "enabled": bool(j.get("enabled", True)),
        "mode": j.get("mode", "quick"),
        "targetDirectoryId": tid,
        "frequency": sp["frequency"],
        "weekday": sp["weekday"],
        "time": sp["time"],
        "timezone": j.get("timezone") or TZ,
        "nextRunAt": rfc3339(_next_ts(j.get("next"))) if j.get("next") else None,
        "lastRun": _schedule_last_run(_schedule_hist(srv, hist), j["id"]),
        "displayPath": path,
    }


def schedules(srv, uid):
    hist = srv._history(limit=500)
    items = [_schedule_out(srv, uid, j, hist) for j in srv._sched.list()]
    return {"items": items, "nextCursor": None}


def put_schedule(srv, uid, body, jid=None):
    name = (body.get("name") or "").strip()
    mode = body.get("mode") or "quick"
    freq = body.get("frequency") or "daily"
    tm = body.get("time") or "03:30"
    tz = body.get("timezone") or TZ
    if mode not in ("quick", "custom", "full"):
        err("VALIDATION", "mode 非法", 422, mode=mode)
    if freq not in ("daily", "weekly"):
        err("VALIDATION", "frequency 必须是 daily | weekly", 422, frequency=freq)
    if not (isinstance(tm, str) and len(tm) == 5 and tm[2] == ":" and tm[:2].isdigit() and tm[3:].isdigit()) or not (0 <= int(tm[:2]) <= 23 and 0 <= int(tm[3:]) <= 59):
        err("VALIDATION", "time 必须是合法的 HH:MM（00:00–23:59）", 422, time=tm)
    weekday = body.get("weekday")
    if freq == "weekly":
        if weekday is None or not (0 <= _as_int(weekday, -1) <= 6):
            err("VALIDATION", "每周计划必须指定 weekday（0=周日…6=周六）", 422, weekday=weekday)
        weekday = _as_int(weekday)
    else:
        weekday = None
    if jid is None:
        if not name:
            err("VALIDATION", "新建计划必须命名", 422, name="required")
    else:
        old = srv._sched.jobs.get(jid)
        if not old:
            err("SCHEDULE_NOT_FOUND", "计划不存在", 404, scheduleId=jid)
    tid = body.get("targetDirectoryId")
    roots = []
    if mode == "custom":
        if tid:
            roots = [resolve_dir(srv, uid, tid)]
        elif jid:
            roots = list((srv._sched.jobs.get(jid) or {}).get("roots") or [])
    job = {
        "id": jid,
        "name": name or None,
        "cron": _spec_to_cron(freq, tm, weekday),
        "mode": mode,
        "roots": roots,
        "enabled": bool(body.get("enabled", True)),
        "timezone": tz,
        "target_directory_id": tid if mode == "custom" else None,
    }
    if jid:
        old = srv._sched.jobs.get(jid) or {}
        for k in ("enabled",):
            if k not in body:
                job[k] = old.get(k, True)
        if "name" not in body:
            job["name"] = old.get("name")
        if "timezone" not in body:
            job["timezone"] = old.get("timezone")
    try:
        rec = srv._sched.put(job)
    except ValueError as e:
        err("VALIDATION", str(e), 422)
    srv._append_history({"kind": "schedule", "id": rec["id"], "name": rec.get("name"), "enabled": rec["enabled"]})
    return _schedule_out(srv, uid, rec)


def delete_schedule(srv, jid):
    if not srv._sched.delete(jid):
        err("SCHEDULE_NOT_FOUND", "计划不存在", 404, scheduleId=jid)


# ------------------------------------------------------------------ 设置（契约：扁平四项）
def get_settings(srv, uid):
    s = srv.settings()
    return {
        "clamav": bool(s.get("engine_av", True)),
        "yaraX": bool(s.get("engine_yara", True)),
        "maxFileMiB": _to_mib(s.get("max_file_size")),
        "clamavIdleMinutes": max(0, _as_int(s.get("av_idle_stop_min"), 30)),
        # 方案 P0：第三方签名库勾选 + PUA 开关；catalog/installed 只读旁路，供设置页渲染（不进 PUT）
        "thirdPartySigs": list(srv.clamd.thirdparty_selected()),
        "detectPUA": bool(s.get("av_pua", True)),
        "thirdPartyCatalog": srv.clamd.thirdparty_catalog(),
        "thirdPartyInstalled": srv.clamd.thirdparty_status(),
        # 统一开关（UI 只露这一个）：= thirdPartySigs 非空。开 → 恢复 THIRD_PARTY_DEFAULT；关 → 清空。
        # thirdPartySigs 数组接口保留（高级调用方 / 单测），两者同传时以 enhanced 为准。
        "enhanced": bool(srv.clamd.thirdparty_selected()),
        # 第三引擎（卡巴斯基反病毒引擎，方案 P1）：默认关闭；开启后后端后台拉取部署，设置接口不阻塞
        "kaspersky": bool(s.get("engine_kvrt", False)),
        # KVRT 三协议同意（EULA / 隐私政策 / KSN 声明）。-accepteula 会替用户接受 KSN（上传检测对象信息），
        # 未同意时后端拒绝 fork kvrt，开关开了也不会扫。UI 用 kvrtConsentNeeded 驱动二次确认弹窗。
        "kvrtConsent": bool(s.get("kvrt_consent", False)),
        "kvrtConsentNeeded": bool(s.get("engine_kvrt", False)) and not s.get("kvrt_consent", False),
        # 内置启发式（8 条 NAS 场景规则）。用户 m06438 ①：关掉 YARA 后仍见「内置规则」命中，分不清来源；现可单独关
        "heuristic": bool(s.get("engine_heuri", True)),
    }


def _kvrt_start(srv, force=False):
    """后台触发卡巴斯基引擎部署/更新（165 MB 慢链路，绝不能同步阻塞请求）。返回是否真的起了线程。"""
    k = srv.engine_kvrt
    try:
        st = k.status() or {}
    except Exception:  # noqa: BLE001 - 状态读取失败不能影响设置保存
        st = {}
    if st.get("running"):
        return False
    if k.available() and not force:
        return False
    target = k.deploy if (force or not k.available()) else k.update
    NamedThread(target=target, name="kvrt-deploy", daemon=True).start()
    return True


def kaspersky_status(srv):
    st = dict(srv.engine_kvrt.status() or {})
    st["enabled"] = bool(srv.settings().get("engine_kvrt", False))
    return st


def kaspersky_deploy(srv, body):
    """触发部署/更新。引擎未开启时拒绝：默认不开启 = 不允许任何下载。"""
    if not srv.settings().get("engine_kvrt", False):
        err("ENGINE_DISABLED", "Kaspersky Anti-Virus 未开启，请先在设置中开启", 409)
    force = bool(body.get("force")) if isinstance(body, dict) else False
    out = kaspersky_status(srv)
    out["started"] = _kvrt_start(srv, force=force)
    return out


def kaspersky_check(srv):
    """只 HEAD 远端，不下载整包。"""
    if not srv.settings().get("engine_kvrt", False):
        err("ENGINE_DISABLED", "Kaspersky Anti-Virus 未开启，请先在设置中开启", 409)
    try:
        upd = srv.engine_kvrt.needs_update(timeout=10)
    except RuntimeError as e:
        err("UPSTREAM", str(e), 502)
    out = kaspersky_status(srv)
    out["update"] = upd
    return out


def _resolve_engine_patch(cur, body, patch):
    """引擎开关组合决策（纯函数，便于单测）。就地修改 patch，返回组合后的 (clamav, yaraX, kaspersky)。

    规则（用户 m05894 ① + m05936 确认）：
    - Kaspersky 与 ClamAV / YARA-X 同等地位，可以独立承担扫描与监控
    - Kaspersky「本次从关变开」→ 其他引擎自动关闭（前端按 enginesAutoDisabled 提示）；
      用户随后可手动再开做双引擎
    - 启发式规则不受引擎开关影响、始终在
    """
    new = {k: (body[k] if k in body else cur.get(k, k != "kaspersky")) for k in ("clamav", "yaraX", "kaspersky", "heuristic")}
    if new["kaspersky"] and not cur["kaspersky"]:
        for uk, mk in (("clamav", "engine_av"), ("yaraX", "engine_yara")):
            if uk not in body:
                new[uk] = False
                patch[mk] = False
    return new["clamav"], new["yaraX"], new["kaspersky"]


def _kvrt_consent_guard(cur, body, patch):
    """三协议同意与开关的关系（官方文档：silent 模式必须 -accepteula，三个协议绑定不可拆）。
    - 开关与同意解耦：开启 Kaspersky 允许先部署引擎（下载 165MB 不上传任何数据），但未同意前 engine_kvrt.scan_paths 拒绝 fork，
      不会实际扫描。UI 用 kvrtConsentNeeded 驱动二次确认弹窗。
    - 撤回同意（kvrtConsent=false）不自动关开关：用户可能只是想重读协议；底层闸保证不会扫。"""
    if "kvrtConsent" in body:
        if not isinstance(body["kvrtConsent"], bool):
            err("VALIDATION", "kvrtConsent 必须是布尔值", 422, kvrtConsent=body["kvrtConsent"])
        patch["kvrt_consent"] = body["kvrtConsent"]
    return patch.get("kvrt_consent", cur.get("kvrtConsent", False))


def put_settings(srv, uid, body):
    cur = get_settings(srv, uid)
    patch = {}
    for k, mk in (("clamav", "engine_av"), ("yaraX", "engine_yara"), ("detectPUA", "av_pua"), ("kaspersky", "engine_kvrt"), ("heuristic", "engine_heuri")):
        if k in body:
            if not isinstance(body[k], bool):
                err("VALIDATION", "%s 必须是布尔值" % k, 422, **{k: body[k]})
            patch[mk] = body[k]
    if "enhanced" in body:
        if not isinstance(body["enhanced"], bool):
            err("VALIDATION", "enhanced 必须是布尔值", 422, enhanced=body["enhanced"])
        patch["av_thirdparty"] = list(srv.clamd.THIRD_PARTY_DEFAULT) if body["enhanced"] else []
    elif "thirdPartySigs" in body:
        v = body["thirdPartySigs"]
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            err("VALIDATION", "thirdPartySigs 必须是字符串数组", 422, thirdPartySigs=v)
        valid = {c["id"] for c in srv.clamd.thirdparty_catalog()}
        bad = [x for x in v if x not in valid]
        if bad:
            err("VALIDATION", "未知的第三方库 id", 422, thirdPartySigs=bad, known=sorted(valid))
        patch["av_thirdparty"] = list(dict.fromkeys(v))
    if "maxFileMiB" in body:
        v = body["maxFileMiB"]
        if type(v) is not int or not 1 <= v <= 4096:
            err("VALIDATION", "maxFileMiB 范围 1–4096", 422, maxFileMiB=body["maxFileMiB"])
        patch["max_file_size"] = v * _MIB
    if "clamavIdleMinutes" in body:
        v = body["clamavIdleMinutes"]
        if type(v) is not int or not 0 <= v <= 1440:
            err("VALIDATION", "clamavIdleMinutes 范围 0–1440", 422, clamavIdleMinutes=body["clamavIdleMinutes"])
        patch["av_idle_stop_min"] = v
    _kvrt_consent_guard(cur, body, patch)
    clamav_on, yara_on, kvrt_on = _resolve_engine_patch(cur, body, patch)
    heuri_on = "heuristic" in body and body["heuristic"] or ("heuristic" not in body and cur.get("heuristic", True))
    # 契约：全部引擎（含卡巴斯基、启发式）都关才需要 confirmDisableAll，否则 409
    if not (clamav_on or yara_on or kvrt_on or heuri_on) and body.get("confirmDisableAll") is not True:
        err("ENGINES_ALL_DISABLED", "关闭全部引擎需要确认（confirmDisableAll=true）", 409, confirmDisableAll="required")
    # 改了第三方库勾选：下一次更新会按新勾选拉取；被取消勾选的库文件从库目录移除（否则 clamd 仍会加载）
    if "av_thirdparty" in patch:
        removed = srv.clamd.apply_thirdparty_selection(patch["av_thirdparty"])
        if removed:
            patch["_removed_thirdparty"] = removed
    srv.save_settings({k: v for k, v in patch.items() if not k.startswith("_")})
    # B1：检测能力开关（PUA/第三方签名库/heuri/上限/深度）变了 → 缓存指纹含设置位，
    # 立即比对清缓存，不等下次启动（否则保存后到重启前旧 clean 结论仍在被命中 = 漏检窗口）。
    try:
        srv._engine._sync_cache_meta()
    except Exception:  # noqa: BLE001 - 同步失败不影响设置保存
        pass
    # 不在设置请求中停止 clamd：并发任务可能仍在使用旧快照。例外：DetectPUA 是 clamd.conf 级配置，RELOAD 不生效，
    # 不重启会一直沿用旧值（用户 m06438 ①：取消勾选 PUA 后扫描仍见 PUA 命中）。
    if "av_pua" in patch:
        try:
            srv.clamd.reconfigure()
        except Exception as e:  # 重启失败不阻塞保存：设置已落盘，下次冷启动生效
            srv._append_history({"kind": "settings", "av_pua_error": str(e)[:200]})
    srv.sync_watcher(force=True)
    srv._append_history({"kind": "settings", **{k: v for k, v in patch.items()}})
    out = get_settings(srv, uid)
    # 开启卡巴斯基引擎 → 后台拉取部署（首次开启、尚未部署时才起线程）
    if patch.get("engine_kvrt") is True:
        out["kasperskyDeployStarted"] = _kvrt_start(srv, force=False)
    # 告诉前端本次是否自动关掉了其他引擎（设置页据此提示，不让用户以为是自己误操作）
    if kvrt_on and any(patch.get(k) is False for k in ("engine_av", "engine_yara")):
        out["enginesAutoDisabled"] = [lbl for k, lbl in (("engine_av", "clamav"), ("engine_yara", "yaraX")) if patch.get(k) is False]
    return out


# ------------------------------------------------------------------ 白名单（方案 P4）
def allowlist_get(srv, uid):
    """GET /allowlist：三层统计 + 用户层列表。"""
    st = srv.allowlist.stats()
    return {"dpkg": st["dpkg"], "fpk": st["fpk"], "user": srv.allowlist.list_user(), "catalog": srv.clamd.thirdparty_catalog()}


def allowlist_post(srv, uid, body):
    """POST /allowlist {sha256, path, note?}：用户手动信任。"""
    sha = (body.get("sha256") or "").lower()
    import re as _re
    if not _re.fullmatch(r"[0-9a-f]{64}", sha):
        err("VALIDATION", "sha256 必须是 64 位十六进制", 422, sha256=body.get("sha256"))
    p = body.get("path") or ""
    if not p or not srv.path_allowed_for(uid)(p):
        err("FORBIDDEN", "无权信任该路径", 403, path=p)
    srv.allowlist.trust_user(sha, p, body.get("note") or "")
    srv._append_history({"kind": "allowlist_trust", "sha256": sha, "path": p})
    return {"ok": True, "item": {"sha256": sha, "path": p, "note": body.get("note") or ""}}, 201


def allowlist_delete(srv, uid, sha):
    sha = (sha or "").lower()
    if not srv.allowlist.untrust_user(sha):
        err("NOT_FOUND", "该条目不存在", 404, sha256=sha)
    srv._append_history({"kind": "allowlist_untrust", "sha256": sha})
    return {"ok": True}, 200


# ------------------------------------------------------------------ CVAP 复核查询（Issue #99 接 UI）
# 独立第三方服务：只传 SHA-256 查已有报告，不上传文件。两层闸：cvap_consent（用户明示同意）+ api_key。
# key 只存 settings.json（DATA_DIR 0700），GET 永不回显，只回 hasKey；历史记录不记 key。
import cvap as _cvap  # noqa: E402  —— 契约层显式引用；扫描链（engine/scheduler/watcher/tasks/guard）仍不得 import（test_cvap 锁定）
import re as _re_c  # noqa: E402


def cvap_status(srv, uid):
    """GET /cvap：配置状态（不回显 key）。"""
    s = srv.settings()
    key = (s.get("cvap_api_key") or "").strip()
    return {
        "hasKey": bool(key),
        "keyHint": (key[:4] + "…" + key[-4:]) if len(key) >= 12 else ("已设置" if key else ""),
        "consent": bool(s.get("cvap_consent", False)),
        "baseUrl": _cvap.BASE_URL,
    }


def cvap_put(srv, uid, body):
    """PUT /cvap {apiKey?, consent?}：保存 key / 同意或撤回。
    consent=true 必须同时有 key（先存 key 再同意，或一次传齐）；清 key 自动撤回同意。"""
    s = srv.settings()
    patch = {}
    if "apiKey" in body:
        k = body["apiKey"]
        if k is None or k == "":
            patch["cvap_api_key"], patch["cvap_consent"] = "", False
        else:
            if not isinstance(k, str) or not (8 <= len(k) <= 256) or not k.isprintable():
                err("VALIDATION", "API Key 格式不正确", 422, apiKey="required")
            patch["cvap_api_key"] = k.strip()
    if "consent" in body:
        if not isinstance(body["consent"], bool):
            err("VALIDATION", "consent 必须是布尔值", 422, consent=body["consent"])
        if body["consent"]:
            if not (patch.get("cvap_api_key") or s.get("cvap_api_key")):
                err("CVAP_KEY_REQUIRED", "同意前请先填写 API Key", 409, apiKey="required")
            patch["cvap_consent"] = True
        else:
            patch["cvap_consent"] = False
    if not patch:
        return cvap_status(srv, uid)
    srv.save_settings(patch)
    # 历史只记「做了什么」，不记 key
    srv._append_history({"kind": "cvap", **{k: (bool(v) if k == "cvap_consent" else ("set" if v else "cleared")) for k, v in patch.items()}})
    return cvap_status(srv, uid)


def cvap_lookup(srv, uid, body):
    """POST /cvap/lookup {sha256 | detectionId}：查平台已有报告（不上传文件）。
    - detectionId：从检出记录取 sha256（UI 入口用这个；前端永远拿不到哈希与 key）
    - sha256：64 位十六进制（设置页自检 / 高级调用方）
    任何失败/无结论返回 conclusive=false，不作安全判定。"""
    did = (body.get("detectionId") or "").strip()
    if did:
        d = srv._dets.get(did) if hasattr(srv, "_dets") else None
        if not d:
            err("DETECTION_NOT_FOUND", "检出不存在", 404, detectionId=did)
        # 路径授权复用检出详情同一套：无权看该检出就无权查它
        p = d.get("path") or ""
        if p and hasattr(srv, "path_allowed_for") and not srv.path_allowed_for(uid)(p):
            err("FORBIDDEN", "无权查看该检出", 403)
        sha = (d.get("sha256") or "").lower().strip()
        if not _re_c.fullmatch(r"[0-9a-f]{64}", sha):
            err("CVAP_NO_HASH", "该检出记录没有可用的 SHA-256（旧版本记录或文件已变更），请在设置页用哈希自检或升级后重新扫描", 409, detectionId=did)
    else:
        sha = (body.get("sha256") or "").lower().strip()
        if not _re_c.fullmatch(r"[0-9a-f]{64}", sha):
            err("VALIDATION", "sha256 必须是 64 位十六进制", 422, sha256=body.get("sha256"))
    s = srv.settings()
    if not s.get("cvap_consent", False):
        err("CVAP_CONSENT_REQUIRED", "请先在设置中同意把文件哈希发往 CVAP 平台", 409, consent="required")
    key = (s.get("cvap_api_key") or "").strip()
    if not key:
        err("CVAP_KEY_REQUIRED", "请先在设置中填写 CVAP API Key", 409, apiKey="required")
    try:
        res = _cvap.lookup(key, sha)
    except _cvap.CvapError as e:
        # 参数级失败（不发网的那种）；message 不含 key
        return {"sha256": sha, "reputation": {"error": {"kind": e.kind, "message": str(e)}}, "multiscan": {"error": {"kind": e.kind, "message": str(e)}}}
    res["sha256"] = sha
    if did:
        res["detectionId"] = did
    srv._append_history({"kind": "cvap_lookup", "sha256": sha, "detection_id": did or None,
                         "trust": res.get("reputation", {}).get("trust"),
                         "positives": res.get("multiscan", {}).get("positives"),
                         "total": res.get("multiscan", {}).get("total")})
    return res


# ------------------------------------------------------------------ 病毒库（契约：单对象 + check/install job）
_defs_lock = threading.Lock()
_install_jobs = {}   # jobId → job dict（内存；进程重启即丢，契约未要求持久化）
_install_seq = [0]


def _defs_engines(srv, s, av, ya, kvrt_on, kv_cur):
    """引擎/病毒库两块的行数据。引擎 = 扫描程序本体（ClamAV/YARA/Kaspersky 引擎）；病毒库 = 签名数据（ClamAV main+daily / Kaspersky 库=本体）。"""
    dash = "—"
    return {
        "clamav": {"current": (srv.clamd.engine_version() or dash) if bool(s.get("engine_av", True)) else dash, "enabled": bool(s.get("engine_av", True))},
        "yara": {"current": str(ya.get("version") or ya.get("yr") or "") or dash, "enabled": bool(s.get("engine_yara", True))},
        # 引擎块也要有 Kaspersky（m08788 ②）；病毒库块里的 Kaspersky 条目是它的库（KVRT 更新=换包）
        "kaspersky_engine": {"current": kv_cur or (dash if kvrt_on else ""), "enabled": kvrt_on},
        "kaspersky": {"current": kv_cur or (dash if kvrt_on else ""), "enabled": kvrt_on},
    }


def definitions(srv):
    """契约 Definitions：单对象。currentVersion 取 ClamAV daily 版本（主库），installedAt 取最近一次成功更新时间。
    engines：各引擎当前版本 + 是否启用（不发上游，轮询友好）；updateAvailable 由 /definitions/check 填。"""
    av = srv.clamd.db_version() or {}
    ya = srv.engine_yara.db_version() or {}
    daily = str(av.get("daily") or "")
    cur = daily or str(ya.get("version") or "")
    s = srv.settings() or {}
    kvrt_on = bool(s.get("engine_kvrt")) and bool(srv.engine_kvrt.available())
    try:
        kv_cur = str(srv.engine_kvrt.version() or "") if kvrt_on else ""
    except Exception:  # noqa: BLE001 - 版本读不到不拖垮页面
        kv_cur = ""
    engines = _defs_engines(srv, s, av, ya, kvrt_on, kv_cur)
    hist = srv._history(limit=200)
    installed_at = None
    for h in reversed(hist):
        if h.get("kind") in ("update_all", "av_update", "yara_update", "kvrt_update") and h.get("results", h.get("changed", 1)) and not h.get("error"):
            installed_at = h.get("ts")
            break
    if not installed_at and av.get("updated"):
        installed_at = av.get("updated")
    running = srv.update_all_status()
    with _defs_lock:
        job_id = next((jid for jid, j in _install_jobs.items() if j["state"] in ("queued", "running")), None)
    return {
        "currentVersion": cur,
        "installedAt": rfc3339(installed_at),
        "lastCheckedAt": rfc3339(_defs_last_check.get("ts")) if _defs_last_check.get("ts") else None,
        "activeInstallJobId": job_id or (None if not running.get("running") else (running.get("job_id") or None)),
        "blockedBy": running.get("blockedBy"),   # 'scan'：扫描进行中，安装会被拒；UI 据此置灰并说明原因
        "engines": engines,
        "dbVersion": {"daily": daily, "main": str(av.get("main") or "")},
    }


_defs_last_check = {"ts": 0.0, "version": "", "status": ""}


def _probe_latest(label, fn, *a, **kw):
    """调单个上游查询；返回 (latest|None, error|None)。不抛。"""
    try:
        latest = fn(*a, **kw)
    except Exception as e:  # noqa: BLE001
        return None, str(e) or type(e).__name__
    if not latest:
        return None, "上游未返回版本号"
    return latest, None


def check_definitions(srv):
    """契约：同步返回 DefinitionCheck（available / upToDate / error）。只查不装。
    实现：ClamAV 用 DNS TXT current.cvd.clamav.net（freshclam 同款判定，零下载）；
    YARA 用 GitHub releases latest。均不落库。
    #3 C3：任一上游查询失败 → status=error 且 error 带详情，不能静默报 upToDate。"""
    av = srv.clamd.db_version() or {}
    ya = srv.engine_yara.db_version() or {}
    cur_daily = str(av.get("daily") or "")
    cur_yara = str(ya.get("version") or "")

    avail_daily, err_av = _probe_latest("clamav", srv.clamd.latest_daily)
    avail_yara, err_yara = _probe_latest("yara", lambda: (srv.engine_yara.check_latest(timeout=15) or {}).get("latest"))
    errors = {k: e for k, e in (("clamav", err_av), ("yara", err_yara)) if e}
    # PR-C：Kaspersky 并入统一检查。只在已开启时参与；未开启 = 不查（下载 165MB 前必须用户明确开启）
    engines = {"clamav": {"current": cur_daily, "available": avail_daily, "updateAvailable": bool(avail_daily and str(avail_daily) != cur_daily)},
               "yara": {"current": cur_yara, "available": avail_yara, "updateAvailable": bool(avail_yara and str(avail_yara) != cur_yara)}}
    kvrt_enabled = bool(srv.settings().get("engine_kvrt", False))
    if kvrt_enabled:
        cur_kv = str(srv.engine_kvrt.version() or "")
        # needs_update 返回 bool（不是版本号），不能用 _probe_latest（它把 False 当「未返回」记错）
        kv_new, err_kv = False, None
        try:
            kv_new = bool(srv.engine_kvrt.needs_update(timeout=15).get("has_update"))
        except Exception as e:  # noqa: BLE001 - 与 clamav/yara 同语义：查不到 = error，不能静默报 upToDate
            err_kv = str(e) or type(e).__name__
        if err_kv:
            errors["kaspersky"] = err_kv
        engines["kaspersky"] = {"current": cur_kv, "available": None, "updateAvailable": kv_new}
    else:
        engines["kaspersky"] = {"current": str(srv.engine_kvrt.version() or ""), "available": None, "updateAvailable": False, "disabled": True}

    av_new = engines["clamav"]["updateAvailable"]
    ya_new = engines["yara"]["updateAvailable"]
    kv_new = engines["kaspersky"]["updateAvailable"]
    status = "error" if errors else ("available" if (av_new or ya_new or kv_new) else "upToDate")
    _defs_last_check.update(ts=time.time(), status=status, version=cur_daily)
    return {
        "currentVersion": (cur_yara if ya_new and not av_new else cur_daily or cur_yara),
        "availableVersion": str((avail_daily if av_new else avail_yara if ya_new else avail_daily) or avail_yara or ""),
        "status": status,
        "engines": engines,
        "error": ({"code": "CHECK_FAILED", "message": "；".join("%s: %s" % (ENGINE_LABEL.get(k, k), v) for k, v in errors.items()),
                   "engines": errors} if errors else None),
        "checkedAt": rfc3339(time.time()),
    }


def install_definitions(srv, body):
    """契约：202 返回 InstallJob。version 可省略（装最新）。"""
    requested = (body or {}).get("version")
    version = "latest"  # update_all 总是取上游最新，不能把请求值当成安装结果
    with _defs_lock:
        for j in _install_jobs.values():
            if j["state"] in ("queued", "running"):
                err("INSTALL_IN_PROGRESS", "已有安装任务在进行", 409, jobId=j["id"])
        _install_seq[0] += 1
        jid = "install_%d_%d" % (int(time.time()), _install_seq[0])
        job = {"id": jid, "state": "queued", "version": version, "requestedVersion": requested, "progressPercent": 0,
               "createdAt": rfc3339(time.time()), "finishedAt": None, "error": None}
        _install_jobs[jid] = job
    ok, st = srv.update_all(source="manual")
    if not ok:
        # 更新器忙：先丢掉自己这条 queued job，再找真正在跑的那条（否则会找到自己）
        with _defs_lock:
            _install_jobs.pop(jid, None)
            busy = next((j for j in _install_jobs.values() if j["state"] in ("queued", "running")), None)
        if isinstance(st, dict) and st.get("blockedBy") == "scan":
            err("SCAN_IN_PROGRESS", "扫描进行中，完成后再更新", 409)
        err("UPDATE_BUSY", "更新器忙，请稍后重试", 409, jobId=busy["id"] if busy else None)
    srv._append_history({"kind": "definitions", "job": jid, "version": version})

    def _poll():
        while True:
            st = srv.update_all_status()
            engines = st.get("engines") or {}
            done = [k for k, v in engines.items() if v.get("status") in ("updated", "latest", "skipped", "failed")]
            pct = min(95, 10 + 40 * len(done)) if not st.get("finished") else 100
            with _defs_lock:
                j = _install_jobs.get(jid)
                if not j:
                    return
                j["progressPercent"] = pct
            if not st.get("running") or st.get("finished"):
                # #3 C3：部分失败 = failed，error 列出失败引擎；全部成功才是 completed。
                failed = sorted(k for k, v in engines.items() if v.get("status") not in ("latest", "updated", "skipped"))
                ok_engines = sorted(k for k, v in engines.items() if v.get("status") in ("latest", "updated"))
                if failed:
                    error = {"code": "ENGINE_UPDATE_FAILED", "failedEngines": failed, "okEngines": ok_engines,
                             "message": "；".join("%s: %s" % (ENGINE_LABEL.get(k, k), (engines[k].get("message") or "")) for k in failed)}
                elif not ok_engines:
                    error = {"code": "NO_ENGINE_RESULT", "message": "没有引擎完成更新或确认已是最新"}
                else:
                    error = None
                versions = []
                for k in sorted(ok_engines, key=lambda name: engines[name]["status"] != "updated"):
                    value = engines[k].get("version")
                    if isinstance(value, dict):
                        value = value.get("daily")
                    if value:
                        versions.append("%s %s" % (ENGINE_LABEL.get(k, k), value))
                with _defs_lock:
                    j.update(version="、".join(versions) or "版本未知", state="completed" if error is None else "failed", progressPercent=100,
                             finishedAt=rfc3339(time.time()), error=error)
                return
            time.sleep(0.5)
    NamedThread(target=_poll, daemon=True, name="defs-install-poll").start()
    return dict(job), 202


def install_job(srv, jid):
    with _defs_lock:
        j = _install_jobs.get(jid)
    if not j:
        err("JOB_NOT_FOUND", "安装任务不存在", 404, jobId=jid)
    return dict(j)


def update_logs(srv, q, *, english=False):
    limit = _as_int(q.get("limit"), 50)
    hist = srv._history(limit=max(limit * 4, 200))
    items = []
    for h in hist:
        k = h.get("kind")
        if k == "update_all":
            # m08788 ③：统一更新的一条整合事件，notes 逐引擎/库展开
            notes = []
            for key, label in (("clamav", "ClamAV"), ("yara", "YARA-X"), ("kaspersky", "Kaspersky")):
                r = (h.get("results") or {}).get(key)
                if r == "updated":
                    notes.append(("%s: Updated" if english else "%s：已更新") % label)
                elif r == "latest":
                    notes.append(("%s: Already up to date" if english else "%s：已是最新") % label)
                elif r == "skipped":
                    notes.append(("%s: Disabled" if english else "%s：未启用") % label)
                else:
                    notes.append(("%s: Update failed" if english else "%s：更新失败") % label)
            items.append({
                "version": (api_messages.update_summary(str(h.get("summary") or "Combined update"))
                            if english else str(h.get("summary") or "统一更新")),
                "installedAt": rfc3339(h.get("ts")),
                "notes": notes,
            })
        elif k in ("av_update", "yara_update", "av_update_failed", "yara_update_failed", "kvrt_update", "kvrt_update_failed"):
            # 兼容旧记录（合并事件之前的格式）
            eng = {"av_update": "ClamAV", "av_update_failed": "ClamAV", "yara_update": "YARA-X", "yara_update_failed": "YARA-X",
                   "kvrt_update": "Kaspersky", "kvrt_update_failed": "Kaspersky"}[k]
            notes = []
            if h.get("changed") and not isinstance(h.get("changed"), list):
                notes.append(("%s: Items updated: %s" if english else "%s：已更新 %s 项") % (eng, h.get("changed")))
            elif h.get("version") and not k.endswith("_failed"):
                notes.append(("%s: Updated to %s" if english else "%s：已更新到 %s") % (eng, h.get("version")))
            if h.get("error"):
                notes.append("%s: %s" % (eng, api_messages.message(h["error"])) if english else "%s：%s" % (eng, h["error"]))
            if not notes:
                notes.append(("%s: Already up to date" if english else "%s：已是最新") % eng)
            items.append({
                # 旧版更新记录没存 version/daily（4.2.9 之前），回退空串会让 UI 显示空标题（真机 4.2.10「20261213」条目）
                "version": str(h.get("version") or h.get("daily") or ("(Version not recorded)" if english else "（版本未记录）")),
                "installedAt": rfc3339(h.get("ts")),
                "notes": notes,
            })
        else:
            continue
        if len(items) >= limit:
            break
    return {"items": items, "nextCursor": None}


# ------------------------------------------------------------------ 组件 / 活动
def components(srv):
    av = srv.clamd.status() if srv.clamd.available() else {}
    ya = srv.engine_yara.status() if srv.engine_yara.available() else {}
    av_ver = str(av.get("version") or "")
    if not av_ver:
        av_ver = "daily %s" % (srv.clamd.db_version() or {}).get("daily", "")
    return {
        "productVersion": srv._pkg_version(),
        "engines": [
            {"name": "ClamAV", "version": av_ver, "runtimeState": "running" if srv.clamd.ping() else ("disabled" if not srv.settings().get("engine_av", True) else "idle"),
             "licenseName": "GPL-3.0", "licenseSummary": "GNU General Public License v3.0", "licenseSource": "https://docs.clamav.net/manual/Development/contributions.html"},
            {"name": "YARA-X", "version": _yara_x_version(srv), "runtimeState": "running" if srv.settings().get("engine_yara", True) and srv.engine_yara.db_ready() else "disabled",
             "licenseName": "BSD-3-Clause", "licenseSummary": "BSD 3-Clause License (VirusTotal)", "licenseSource": "https://github.com/VirusTotal/yara-x/blob/main/LICENSE"},
            {"name": "yara-forge rules", "version": str((srv.engine_yara.db_version() or {}).get("version") or ""), "runtimeState": "running" if srv.engine_yara.db_ready() else "failed",
             "licenseName": "GPL-3.0", "licenseSummary": "GNU General Public License v3.0", "licenseSource": "https://github.com/YARAHQ/yara-forge"},
            # 第三引擎：默认关闭；开启且已部署 = idle（无常驻进程，扫描时才拉起）；开启但未部署 = failed
            {"name": "Kaspersky Anti-Virus", "version": str(_kvrt_state(srv).get("version") or ""),
             "runtimeState": "disabled" if not srv.settings().get("engine_kvrt", False) else ("idle" if _kvrt_state(srv).get("available") else "failed"),
             "licenseName": "Kaspersky Freeware", "licenseSummary": "Kaspersky 官方免费便携扫描器 KVRT；许可条款以官方下载页为准",
             "licenseSource": "https://www.kaspersky.com/downloads/free-virus-removal-tool"},
        ],
    }


def _kvrt_state(srv):
    """components 用的窄接口：任何异常都收敛成空 dict（不能因为第三引擎没装好而让关于页崩）。"""
    try:
        return dict(srv.engine_kvrt.status() or {})
    except Exception:  # noqa: BLE001
        return {}


_KIND_MAP = {  # history.kind → Activity.kind（契约七类）
    "scan": "scan", "scan_start": "scan", "scan_done": "scan", "scan_failed": "scan", "finding": "detection",
    "schedule": "schedule", "protection": "protection", "quarantine": "quarantine", "restore": "quarantine", "delete": "quarantine",
    "quarantine_restored": "quarantine", "quarantine_deleted": "quarantine",
    "settings": "settings", "av_update": "definitions", "yara_update": "definitions", "av_update_failed": "definitions",
    "yara_update_failed": "definitions", "definitions": "definitions", "watch": "protection", "watcher": "protection",
}


def _activity(h, i):
    kind = _KIND_MAP.get(h.get("kind", ""), "scan")
    summary = h.get("message") or h.get("kind") or ""
    failed = bool(h.get("error")) or str(h.get("kind", "")).endswith("_failed")
    skipped = h.get("changed") == 0 and kind == "definitions"
    return {
        "id": str(h.get("id") or ("%d_%d" % (_as_int(h.get("ts")), i))),
        "at": rfc3339(h.get("ts")),
        "kind": kind,
        "actorId": "local",
        "resourceId": str(h.get("id") or h.get("task_id") or h.get("detection_id") or ""),
        "summary": summary,
        "outcome": "failed" if failed else ("skipped" if skipped else "success"),
        "requestId": "",
    }


def activities(srv, q):
    kind = q.get("kind")
    limit = _as_int(q.get("limit"), 50)
    hist = srv._history(limit=max(limit * 3, 150))
    items = [_activity(h, i) for i, h in enumerate(reversed(hist))]
    if kind:
        items = [a for a in items if a["kind"] == kind]
    items = items[:limit]
    return {"items": items, "nextCursor": None}
