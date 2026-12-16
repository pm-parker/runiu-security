#!/usr/bin/env python3
"""儒牛安全中心 V4 · 检出（detection）存储与隔离对象关联（契约 /api/v1/detections + /quarantine）。

不变量（HANDOFF §2/§4）：
- 威胁事件与隔离对象**不是同一资源**：检出不可变、保留历史；处置只改 status 与关联的 quarantineId
- 判定命中早于隔离成功：隔离失败时检出仍存在（quarantine_failed），没有可恢复文件
- 主键不是文件名：id 为服务端发放的不透明标识；同一文件版本的多引擎证据合并进 hits[]
- 永久删除只删隔离存储对象，检出历史变为 deleted，不删除检出记录
"""
import hashlib
import json
import os
import threading
import time

from tasks import TaskError, new_id, rfc3339

MAX_DETECTIONS = 2000

STATUS_NOT_QUARANTINED = "not_quarantined"
STATUS_QUARANTINED = "quarantined"
STATUS_RESTORED = "restored"
STATUS_DELETED = "deleted"
STATUS_FAILED = "quarantine_failed"
# 用户选择「忽略」：不隔离，不计入待处置，记录保留供审计；可再改为隔离。
STATUS_IGNORED = "ignored"
# 待处置集合（总览角标 / health=warn 按此计数）
OPEN_STATUSES = (STATUS_NOT_QUARANTINED, STATUS_FAILED)
# 终态：已处置完（恢复/删除/忽略）。同文件再次检出时不再合并进旧条，视为新问题
TERMINAL_STATUSES = (STATUS_RESTORED, STATUS_DELETED, STATUS_IGNORED)

ALL_STATUS = (STATUS_QUARANTINED, STATUS_RESTORED, STATUS_DELETED, STATUS_FAILED, STATUS_NOT_QUARANTINED, STATUS_IGNORED)

# 内部引擎名 → 契约引擎名。启发式/哈希黑名单是真实检出来源，契约草案的 engine 枚举只有 clamav|yaraX，
# 这里按「扩展枚举」处理（heuri），不丢弃检出；前端需能渲染第三个值。
ENGINE_MAP = {"clamav": "clamav", "yara": "yaraX", "heuristic": "heuri", "hash_blocklist": "heuri", "clamav+yara": "clamav"}


def _as_int(v, default=0):
    """容错转 int：detections.json 可能被手工改坏或来自旧版本，不能因一个字段抛 500。"""
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def engine_name(raw):
    return ENGINE_MAP.get((raw or "").split(":", 1)[0], "heuri")


def quarantine_id(qpath):
    """隔离对象 ID：由隔离文件路径派生，稳定且不透明（不解析、不拼接路径）。"""
    return "q_" + hashlib.sha256(os.path.realpath(qpath).encode("utf-8")).hexdigest()[:16]


class DetectionStore:
    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, "detections.json")
        self.lock = threading.RLock()
        self.items = {}      # id -> detection
        self.order = []      # id 按检出时间升序
        self.load()

    # ---------- 持久化 ----------
    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            return
        items = d.get("detections") if isinstance(d, dict) else d
        if not isinstance(items, list):
            return
        with self.lock:
            for t in items:
                if isinstance(t, dict) and t.get("id"):
                    self.items[t["id"]] = t
                    self.order.append(t["id"])
            self.order.sort(key=lambda i: self.items[i].get("detected_ts") or 0)

    def save(self):
        with self.lock:
            items = [self.items[i] for i in self.order if i in self.items]
            tmp = self.path + ".tmp"
            try:
                os.makedirs(os.path.dirname(self.path), exist_ok=True)
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump({"version": 1, "detections": items}, f, ensure_ascii=False, indent=1)
                os.replace(tmp, self.path)
                return True
            except OSError:
                return False

    # ---------- 写入 ----------
    def record(self, finding, source="scan", scan_id=None, watch_id=None, hits=None):
        """创建不可变检出。同一次扫描/监控对同一文件版本（path+sha256 或 path+size+mtime）只记一条，
        后续引擎证据合并进 hits[]。返回 detection dict。"""
        path = finding.get("path") or ""
        sha = finding.get("sha256") or ""
        fp = (path, sha) if sha else (path, finding.get("size"), finding.get("mtime"))
        now = time.time()
        with self.lock:
            # 同一文件版本（_fp）只记一条，跨扫描/跨来源合并：
            #  - 状态为终态（restored/deleted/ignored）时不复活——文件又检出了说明是新问题，重新建条
            #  - 合并时 hits 去重（同引擎同签名只留一条），last_seen_ts 更新；source 取首次来源
            #  （旧行为按 scan_id/来源分桶导致同文件每次扫描重复建条，威胁页噪音，已在沙箱复现）
            for i in reversed(self.order[-200:]):
                t = self.items.get(i)
                if not t:
                    continue
                if t.get("_fp") != list(fp):
                    continue
                if t.get("status") in TERMINAL_STATUSES:
                    break
                self._merge_hits(t, hits or [self._hit_from(finding)])
                t["last_seen_ts"] = now
                if scan_id:
                    t["scan_id"] = scan_id
                self.save()
                return dict(t)
            det = {
                "id": new_id("det"),
                "source": source,
                "scan_id": scan_id,
                "watch_id": watch_id,
                "quarantine_id": None,
                "status": STATUS_NOT_QUARANTINED,
                "detected_ts": now,
                "last_seen_ts": now,
                "file_name": os.path.basename(path),
                "path": path,                      # 内部字段：不外泄，序列化时按授权转 displayPath
                "size_bytes": _as_int(finding.get("size")),
                "mtime": finding.get("mtime"),
                "sha256": sha,
                "signature": finding.get("signature") or finding.get("rule") or "",
                "engine": engine_name(finding.get("engine")),
                "severity": finding.get("severity") or "medium",
                "description": finding.get("desc") or "",
                "hits": hits or [self._hit_from(finding)],
                "quarantine_error": None,
                "_fp": list(fp),
            }
            self.items[det["id"]] = det
            self.order.append(det["id"])
            self._trim()
            self.save()
            return dict(det)

    @staticmethod
    def _hit_from(finding):
        return {
            "engine": engine_name(finding.get("engine")),
            "signature": finding.get("signature") or finding.get("rule") or "",
            "rule": finding.get("rule") or "",
            "severity": finding.get("severity") or "medium",
            "description": finding.get("desc") or "",
        }

    @staticmethod
    def _merge_hits(det, hits):
        seen = {(h.get("engine"), h.get("signature")) for h in det.get("hits", [])}
        for h in hits:
            k = (h.get("engine"), h.get("signature"))
            if k not in seen:
                det.setdefault("hits", []).append(h)
                seen.add(k)

    def _trim(self):
        while len(self.order) > MAX_DETECTIONS:
            i = self.order.pop(0)
            self.items.pop(i, None)

    # ---------- 状态变更（处置不改检出历史，只改状态与关联） ----------
    def get(self, did):
        with self.lock:
            d = self.items.get(did)
            return dict(d) if d else None

    def set_quarantine(self, did, qid, qpath=None, orig=None):
        with self.lock:
            d = self.items.get(did)
            if not d:
                return None
            d["status"] = STATUS_QUARANTINED
            d["quarantine_id"] = qid
            d["quarantine_error"] = None
            if qpath:
                d["_qpath"] = qpath
            if orig:
                d["_orig"] = orig
            self.save()
            return dict(d)

    def set_status(self, did, status, error=None):
        with self.lock:
            d = self.items.get(did)
            if not d:
                return None
            d["status"] = status
            # 隔离项已不存在（恢复/删除后）→ 清掉关联，否则 by_quarantine_id 命中旧项、且 restored 检出无法再次隔离
            if status in (STATUS_NOT_QUARANTINED, STATUS_FAILED, STATUS_RESTORED, STATUS_DELETED):
                d.pop("quarantine_id", None)
            if error is not None:
                d["quarantine_error"] = error
            self.save()
            return dict(d)

    def by_quarantine_id(self, qid):
        with self.lock:
            for i in reversed(self.order):
                d = self.items.get(i)
                if d and d.get("quarantine_id") == qid:
                    return dict(d)
        return None

    def _reopen_if_item_missing(self, d, by_q, by_orig):
        """检出声称已隔离，隔离区却没这个对象（手工移走/外部删除）→ 状态是假的，退回待处置。"""
        if by_q.get(d.get("quarantine_id")) or by_orig.get(d.get("path") or ""):
            return False
        d["status"] = STATUS_NOT_QUARANTINED
        d["quarantine_error"] = {"code": "quarantine_item_missing", "message": "重启对账：隔离区中找不到对应文件，已退回待处置"}
        d.pop("quarantine_id", None)
        d.pop("_qpath", None)
        return True

    def _link_if_item_exists(self, d, by_orig):
        """待处置 + 隔离区有同路径同内容 = 上次崩溃在 move 之后、set_quarantine 之前，补关联。"""
        it = by_orig.get(d.get("path") or "")
        if it is None:
            return False
        if d.get("sha256") and it.get("sha256") and d["sha256"] != it["sha256"]:
            return False  # 同路径但不同内容：不是同一次隔离，不乱关联
        d["status"] = STATUS_QUARANTINED
        d["quarantine_id"] = quarantine_id(it["qpath"])
        d["_qpath"] = it["qpath"]
        d["_orig"] = it["orig"]
        d["quarantine_error"] = None
        return True

    def reconcile_quarantine(self, items):
        """VA-02：重启后把检出库与隔离区实际内容对账。
        items = quarantine.list_items(roots) 的结果（每项含 qpath/orig/sha256）。
        崩溃窗口：move 已落盘但 set_quarantine 未持久化 → 文件不在原位、检出仍显示待处置；
        反向：检出显示已隔离但隔离区无此文件 → 退回待处置。返回 {linked, reopened} 供审计。"""
        by_q = {quarantine_id(it["qpath"]): it for it in items if it.get("qpath")}
        by_orig = {}
        for it in items:
            if it.get("orig"):
                by_orig.setdefault(it["orig"], it)
        linked, reopened = [], []
        with self.lock:
            for i in list(self.order):
                d = self.items.get(i)
                if not d:
                    continue
                if d.get("status") == STATUS_QUARANTINED:
                    if self._reopen_if_item_missing(d, by_q, by_orig):
                        reopened.append(d["id"])
                elif d.get("status") in OPEN_STATUSES:
                    if self._link_if_item_exists(d, by_orig):
                        linked.append(d["id"])
            if linked or reopened:
                self.save()
        return {"linked": linked, "reopened": reopened}

    def by_path(self, path, sha256=None):
        with self.lock:
            for i in reversed(self.order):
                d = self.items.get(i)
                if not d:
                    continue
                if sha256 and d.get("sha256") == sha256 and d.get("path") == path:
                    return dict(d)
                if d.get("path") == path and d.get("status") in OPEN_STATUSES:
                    return dict(d)
        return None

    # ---------- 查询 ----------
    def query(self, q=None, source=None, status=None, cursor=None, limit=50, visible=None):
        """筛选 + 游标分页。visible(path)->bool 用于按身份裁剪（不可见项不计入 total/filtered）。
        返回 (items, next_cursor, total, filtered)。"""
        with self.lock:
            allv = [self.items[i] for i in self.order if i in self.items]
        vis = [d for d in allv if visible is None or visible(d.get("path") or "")]
        total = len(vis)
        out = vis
        if source:
            out = [d for d in out if d.get("source") == source]
        if status:
            # status 可传单个字符串或集合（如 OPEN_STATUSES 元组）
            allowed = (status,) if isinstance(status, str) else tuple(status)
            out = [d for d in out if d.get("status") in allowed]
        if q:
            ql = q.lower()
            out = [d for d in out if ql in (d.get("file_name") or "").lower()
                   or ql in (d.get("signature") or "").lower()
                   or ql in (d.get("path") or "").lower()]
        filtered = len(out)
        out = list(reversed(out))  # 倒序：最新在前
        if cursor:
            ids = [d["id"] for d in out]
            if cursor not in ids:
                raise TaskError("INVALID_CURSOR", "分页游标无效", http=422)
            out = out[ids.index(cursor) + 1:]
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            limit = 50
        limit = max(1, min(limit, 200))
        chunk = out[:limit]
        nxt = out[limit]["id"] if len(out) > limit else None
        return chunk, nxt, total, filtered


def serialize(det, visible=None):
    """检出 → 契约 Detection。displayPath 按读取者授权裁剪；path/_fp/_qpath 等内部字段不外泄。"""
    path = det.get("path") or ""
    show = bool(path) and (visible is None or visible(path))
    return {
        "id": det["id"],
        "source": det.get("source") or "scan",
        "scanId": det.get("scan_id"),
        "watchId": det.get("watch_id"),
        "quarantineId": det.get("quarantine_id"),
        "status": det.get("status") or STATUS_NOT_QUARANTINED,
        "detectedAt": rfc3339(det.get("detected_ts")),
        "fileName": det.get("file_name") or "",
        "displayPath": path if show else None,
        "sizeBytes": _as_int(det.get("size_bytes")),
        "signature": det.get("signature") or "",
        "engine": det.get("engine") or "heuri",
        "quarantineError": det.get("quarantine_error"),
        "hits": det.get("hits") or [],
    }
