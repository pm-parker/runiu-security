#!/usr/bin/env python3
"""Runiu Antivirus（儒牛安全） V4 · 扫描任务协调层（契约 /api/v1/scans）。

职责（对应 HANDOFF §3「任务协调 / 调度」）：
- 统一接收手动与定时启动，事务抢占**扫描槽**（同一时间只允许一个非终态任务）
- 持久化任务：ID、来源、范围、配置/库快照、计数、开始/结束时间、终态原因
- 服务重启后重建槽：遗留的 running 显式标记为 failed（不得静默改成成功）
- 控制意图（暂停/继续/停止）只记意图，真实状态以引擎回执为准

状态机（契约七态）：queued → running → paused → stopping → completed | stopped | failed
终态不回到运行；再扫生成新 ID。
"""
import hashlib
import json
import os
import threading
import time
import uuid

TERMINAL = ("completed", "stopped", "failed")
NON_TERMINAL = ("queued", "running", "paused", "stopping")

MAX_TASKS = 200          # 历史保留条数（超出后裁掉最旧的终态任务）
IDEMPOTENCY_TTL = 3600   # 幂等键保留期（秒）


def rfc3339(ts):
    """epoch 秒 → UTC RFC3339（契约要求带时区的 RFC3339；审计用 UTC）。None 原样返回。"""
    if ts is None:
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(ts)))


def new_id(prefix):
    return "%s_%s" % (prefix, uuid.uuid4().hex[:16])


class TaskError(Exception):
    """带稳定业务码的契约错误：code 用于前端分支，http 用于状态码。"""

    def __init__(self, code, message, http=409, retryable=False, details=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.http = http
        self.retryable = retryable
        self.details = details or {}


class ScanStore:
    """扫描任务持久化（scans.json）。只存契约关心的字段；运行期计数由引擎快照合并。"""

    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, "scans.json")
        self.lock = threading.RLock()
        self.tasks = {}        # id -> task dict
        self.order = []        # id 按创建时间升序
        self.load()

    # ---------- 持久化 ----------
    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            return
        items = d.get("tasks") if isinstance(d, dict) else d
        if not isinstance(items, list):
            return
        with self.lock:
            for t in items:
                if isinstance(t, dict) and t.get("id"):
                    self.tasks[t["id"]] = t
                    self.order.append(t["id"])
            self.order.sort(key=lambda i: self.tasks[i].get("created_ts") or 0)

    def save(self):
        with self.lock:
            items = [self.tasks[i] for i in self.order if i in self.tasks]
            tmp = self.path + ".tmp"
            try:
                os.makedirs(os.path.dirname(self.path), exist_ok=True)
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump({"version": 1, "tasks": items}, f, ensure_ascii=False, indent=1)
                os.replace(tmp, self.path)
                return True
            except OSError:
                return False

    # ---------- 查询 ----------
    def get(self, tid):
        with self.lock:
            t = self.tasks.get(tid)
            return dict(t) if t else None

    def active(self):
        """当前占用扫描槽的任务（非终态）。"""
        with self.lock:
            for i in reversed(self.order):
                t = self.tasks.get(i)
                if t and t.get("state") in NON_TERMINAL:
                    return dict(t)
        return None

    def latest_finished(self):
        """最近结束的任务（契约：UI「最后一次扫描」取最近结束的，不假定都是成功）。"""
        with self.lock:
            best = None
            for i in self.order:
                t = self.tasks.get(i)
                if t and t.get("state") in TERMINAL:
                    if best is None or (t.get("finished_ts") or 0) >= (best.get("finished_ts") or 0):
                        best = t
            return dict(best) if best else None

    def page(self, cursor=None, limit=20):
        """游标分页：按创建时间倒序，cursor 为上一页最后一条的 id（不透明）。
        limit 来自查询串，必须容错（非法值回落到默认，不抛 500）。"""
        with self.lock:
            ids = [i for i in reversed(self.order) if i in self.tasks]
            if cursor:
                if cursor in ids:
                    ids = ids[ids.index(cursor) + 1:]
                else:
                    raise TaskError("INVALID_CURSOR", "分页游标无效", http=422)
            try:
                limit = int(limit)
            except (TypeError, ValueError):
                limit = 20
            limit = max(1, min(limit, 100))
            chunk = ids[:limit]
            nxt = ids[limit] if len(ids) > limit else None
            return [dict(self.tasks[i]) for i in chunk], nxt

    # ---------- 变更 ----------
    def create(self, mode, source="manual", schedule_id=None, target_directory_id=None,
               display_paths=None, snapshot=None, paths=None, opts=None):
        """创建 queued 任务并占槽。已有非终态任务 → 409 SCAN_SLOT_BUSY。"""
        with self.lock:
            if self.active():
                raise TaskError("SCAN_SLOT_BUSY", "已有扫描任务在进行中", http=409)
            tid = new_id("scan")
            now = time.time()
            task = {
                "id": tid,
                "state": "queued",
                "mode": mode,
                "source": source,
                "schedule_id": schedule_id,
                "target_directory_id": target_directory_id,
                "resolved_display_paths": list(display_paths or []),
                "paths": list(paths or []),          # 服务端解析出的真实范围（不外泄，仅执行用）
                "opts": dict(opts or {}),            # 启动配置（执行用，不外泄）
                "snapshot": dict(snapshot or {}),
                "created_ts": now,
                "started_ts": None,
                "finished_ts": None,
                "progress_percent": None,
                "scanned_files": 0,
                "skipped_files": 0,
                "detected_files": 0,
                "current_file_path": None,
                "error": None,
                "stop_reason": None,
            }
            self.tasks[tid] = task
            self.order.append(tid)
            self._trim()
            self.save()
            return dict(task)

    def update(self, tid, **kw):
        with self.lock:
            t = self.tasks.get(tid)
            if not t:
                return None
            if t.get("state") in TERMINAL:
                return dict(t)
            if t.get("state") == "stopping" and kw.get("state") in NON_TERMINAL:
                kw.pop("state")
            t.update(kw)
            self.save()
            return dict(t)

    def finish(self, tid, state, error=None, stop_reason=None, counts=None):
        """进入终态（终态不可再变）。"""
        with self.lock:
            t = self.tasks.get(tid)
            if not t or t.get("state") in TERMINAL:
                return dict(t) if t else None
            t["state"] = state
            t["finished_ts"] = time.time()
            t["current_file_path"] = None
            if error:
                t["error"] = error
            if stop_reason:
                t["stop_reason"] = stop_reason
            if counts:
                t.update({k: v for k, v in counts.items() if k in ("scanned_files", "skipped_files", "detected_files", "progress_percent", "engine_stats")})
            self.save()
            return dict(t)

    def _trim(self):
        if len(self.order) <= MAX_TASKS:
            return
        drop = []
        for i in self.order:
            if len(self.order) - len(drop) <= MAX_TASKS:
                break
            t = self.tasks.get(i)
            if t and t.get("state") in TERMINAL:
                drop.append(i)
        for i in drop:
            self.tasks.pop(i, None)
            self.order.remove(i)

    # ---------- 重启对账 ----------
    def reconcile_after_restart(self):
        """服务重启：遗留的非终态任务不能静默改成成功——显式标记 failed（原因：服务重启中断）。"""
        changed = []
        with self.lock:
            for i in self.order:
                t = self.tasks.get(i)
                if t and t.get("state") in NON_TERMINAL:
                    t["state"] = "failed"
                    t["finished_ts"] = time.time()
                    t["current_file_path"] = None
                    t["error"] = {"code": "INTERRUPTED_BY_RESTART", "message": "服务重启，任务被中断", "retryable": True}
                    changed.append(i)
            if changed:
                self.save()
        return changed


class IdempotencyStore:
    """幂等键：同一 (身份, 端点, 键) 绑定请求体摘要；同载荷重发返回同一业务结果，不同载荷拒绝。"""

    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, "idempotency.json")
        self.lock = threading.Lock()
        self.items = {}
        self.load()

    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                now = time.time()
                self.items = {k: v for k, v in d.items() if isinstance(v, dict) and (v.get("ts") or 0) > now - IDEMPOTENCY_TTL}
        except (OSError, ValueError):
            self.items = {}

    def save(self):
        with self.lock:
            tmp = self.path + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(self.items, f, ensure_ascii=False)
                os.replace(tmp, self.path)
            except OSError:
                pass

    @staticmethod
    def _digest(body):
        return hashlib.sha256(json.dumps(body or {}, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()

    def begin(self, scope, key, body):
        """返回 (replayed_result 或 None)。同键不同载荷 → 422 IDEMPOTENCY_KEY_REUSED。"""
        if not key:
            return None
        k = "%s|%s" % (scope, key)
        dg = self._digest(body)
        with self.lock:
            rec = self.items.get(k)
            if rec:
                if rec.get("digest") != dg:
                    raise TaskError("IDEMPOTENCY_KEY_REUSED", "同一幂等键不能用于不同的请求内容", http=422)
                return rec.get("result")
        return None

    def commit(self, scope, key, body, result):
        if not key:
            return
        k = "%s|%s" % (scope, key)
        with self.lock:
            self.items[k] = {"digest": self._digest(body), "result": result, "ts": time.time()}
        self.save()
