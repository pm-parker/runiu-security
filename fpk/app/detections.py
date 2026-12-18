#!/usr/bin/env python3
"""Runiu Antivirus（儒牛安全） V4 · 检出（detection）存储与隔离对象关联（契约 /api/v1/detections + /quarantine）。

不变量（HANDOFF §2/§4）：
- 威胁事件与隔离对象**不是同一资源**：检出不可变、保留历史；处置只改 status 与关联的 quarantineId
- 判定命中早于隔离成功：隔离失败时检出仍存在（quarantine_failed），没有可恢复文件
- 主键不是文件名：id 为服务端发放的不透明标识；同一文件版本的多引擎证据合并进 hits[]
- 永久删除只删隔离存储对象，检出历史变为 deleted，不删除检出记录
"""
import hashlib
import json
import os
import stat
import threading
import time

from tasks import TaskError, new_id, rfc3339

MAX_DETECTIONS = 2000

# 写盘节流：扫描/监控线程连续记检出时，最多每 N 秒全量写一次盘。
# 真机 detections.json 1882 条 2.5MB，每次 record 全量 dump + fsync → 100 条命中 = 250MB 写盘 + 100 次 fsync。
# 处置动作（隔离/恢复/删除/对账）始终同步落盘——崩溃后不能重复操作文件，见 _persist()。
DETECTIONS_FLUSH_INTERVAL = 1.0

STATUS_NOT_QUARANTINED = "not_quarantined"
STATUS_QUARANTINED = "quarantined"
STATUS_RESTORED = "restored"
STATUS_DELETED = "deleted"
STATUS_FAILED = "quarantine_failed"
# 用户选择「忽略」：不隔离，不计入待处置，记录保留供审计；可再改为隔离。
STATUS_IGNORED = "ignored"
# 用户「信任此文件」（方案 P4 用户层白名单）：sha256 入 allowlist，记录保留；后续同哈希的可疑级检出被压制
STATUS_TRUSTED = "trusted"
# 待处置集合（总览角标 / health=warn 按此计数）
OPEN_STATUSES = (STATUS_NOT_QUARANTINED, STATUS_FAILED)
# 终态：已处置完（恢复/删除/忽略/信任）。同文件再次检出时不再合并进旧条，视为新问题
TERMINAL_STATUSES = (STATUS_RESTORED, STATUS_DELETED, STATUS_IGNORED, STATUS_TRUSTED)

ALL_STATUS = (STATUS_QUARANTINED, STATUS_RESTORED, STATUS_DELETED, STATUS_FAILED, STATUS_NOT_QUARANTINED, STATUS_IGNORED)

# 内部引擎名 → 契约引擎名。启发式/哈希黑名单是真实检出来源，契约草案的 engine 枚举只有 clamav|yaraX，
# heuri 保留为旧客户端兼容值，不代表可配置引擎；具体规则保存在 hits[].rule。
_HEURISTIC_RULES = frozenset(("r_double_ext", "r_ransom_note", "r_autorun", "r_hidden_exe_in_share",
                              "r_script_downloader", "r_windows_binary", "r_malformed_office", "r_linux_persistence"))
ENGINE_MAP = {"clamav": "clamav", "yara": "yaraX", "heuristic": "heuri", "hash_blocklist": "heuri", "clamav+yara": "clamav"}


def _as_int(v, default=0):
    """容错转 int：detections.json 可能被手工改坏或来自旧版本，不能因一个字段抛 500。"""
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def engine_name(raw):
    key = raw.split(":", 1)[0] if isinstance(raw, str) else ""
    if key in _HEURISTIC_RULES or key == "heuri":
        return "heuri"
    return ENGINE_MAP.get(key, "unknown")


def quarantine_id(qpath):
    """隔离对象 ID：由隔离文件路径派生，稳定且不透明（不解析、不拼接路径）。"""
    return "q_" + hashlib.sha256(os.path.realpath(qpath).encode("utf-8")).hexdigest()[:16]


def _object_version(path):
    """Snapshot the quarantined regular file, not its sidecar or source path."""
    if not path or path != os.path.realpath(path):
        return None
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISREG(st.st_mode) and st.st_ino:
        return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]
    return None


class DetectionStore:
    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, "detections.json")
        self.lock = threading.RLock()
        self.items = {}      # id -> detection
        self.order = []      # id 按检出时间升序
        self._last_save = None   # monotonic；None = 从未写过（首次 record 立即落盘。不能假定 monotonic()>interval：新开机 VM 可能 <1s）
        self._dirty = False     # 节流期间攒下的未落盘变更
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
                    # 紧凑序列化：indent=1 实测把同一份数据撑大约 30%（200 条 148KB → 192KB），
                    # 每次写盘都白写这部分
                    json.dump({"version": 1, "detections": items}, f, ensure_ascii=False, separators=(",", ":"))
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, self.path)
                return True
            except OSError:
                return False

    def _persist(self):
        """同步落盘：处置动作（隔离/恢复/删除/对账）必须立即可见，失败必须抛给调用方回滚。"""
        if not self.save():
            raise TaskError("PERSISTENCE_FAILED", "检出数据库保存失败，请核查处置记录，不要重复操作文件", http=500)
        with self.lock:
            self._dirty = False
            self._last_save = time.monotonic()

    def _persist_throttled(self):
        """扫描/监控线程记录检出：最多每 DETECTIONS_FLUSH_INTERVAL 秒写一次盘。
        窗口内的变更只置 _dirty，由 flush()（扫描结束/周期循环/进程退出）或任何一次同步 _persist 兜底。
        不用后台线程：test_reconcile_no_change_no_save 断言无变化时 save 不被调用，线程会让它变 flaky。"""
        with self.lock:
            if self._last_save is not None and time.monotonic() - self._last_save < DETECTIONS_FLUSH_INTERVAL:
                self._dirty = True
                return
        self._persist()

    def flush(self):
        """把节流期间攒下的脏数据写盘。返回是否已落盘（调用方用于记录日志，不抛异常）。"""
        with self.lock:
            if not self._dirty:
                return True
        ok = self.save()
        if ok:
            with self.lock:
                self._dirty = False
                self._last_save = time.monotonic()
        return ok

    # ---------- 写入 ----------
    def record(self, finding, source="scan", scan_id=None, watch_id=None, hits=None):
        """创建不可变检出。同一次扫描/监控对同一文件版本（path+sha256 或 path+size+mtime）只记一条，
        后续引擎证据合并进 hits[]。返回 detection dict。"""
        path = finding.get("path") or ""
        sha = finding.get("sha256") or ""
        fp = (path, sha) if sha else (path, finding.get("size"), finding.get("mtime"))
        identity = {k: finding.get(k) for k in ("size", "mtime_ns", "ctime_ns", "ino", "dev")}
        if not sha and all(v is not None for v in identity.values()):
            fp = (path, *identity.values())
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
                self._persist_throttled()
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
                # 裁决结果（方案《裁决模型》）：四态 + 分数 + 证据 + 理由；白名单命中信息
                "verdict": finding.get("verdict") or None,
                "allow": finding.get("allow") or None,
                "quarantine_error": None,
                "_identity": identity,
                "_fp": list(fp),
            }
            self.items[det["id"]] = det
            self.order.append(det["id"])
            self._trim()
            self._persist_throttled()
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
            self._persist()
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
            self._persist()
            return dict(d)

    def by_quarantine_id(self, qid):
        with self.lock:
            for i in reversed(self.order):
                d = self.items.get(i)
                if d and d.get("quarantine_id") == qid:
                    return dict(d)
        return None

    def begin_action(self, qid, status, transaction=None):
        with self.lock:
            owners = [d for d in self.items.values() if d.get("quarantine_id") == qid]
            if len(owners) > 1 or any(d.get("_pending") for d in owners):
                raise TaskError("DISPOSITION_PENDING", "关联不唯一或处置尚未对账，未重复操作文件", http=409)
            if not owners:
                return None
            d = owners[0]
            d["_pending_version"] = _object_version(d.get("_qpath"))
            d["_pending"] = status
            d["_transaction"] = transaction
            try:
                self._persist()
            except Exception:
                d.pop("_pending_version", None)
                d.pop("_pending", None)
                d.pop("_transaction", None)
                raise
            return d["id"]

    def finish_action(self, did, status=None):
        if not did:
            return
        with self.lock:
            d = self.items[did]
            previous = dict(d)
            d.pop("_pending_version", None)
            d.pop("_transaction", None)
            d.pop("_pending", None)
            if status:
                d["status"] = status
                d.pop("quarantine_id", None)
                d.pop("_qpath", None)
            try:
                self._persist()
            except Exception:
                self.items[did] = previous
                raise

    def reconcile_quarantine(self, items, completed=None):
        by_q = {quarantine_id(it["qpath"]): it for it in items if it.get("qpath")}
        linked, reopened = [], []
        with self.lock:
            claimed = {d.get("quarantine_id") for d in self.items.values()}
            matches = {}
            for qid, it in by_q.items():
                if qid in claimed or it.get("meta_missing"):
                    continue
                candidates = [d for d in self.items.values() if d.get("path") == it.get("orig") and
                              (d.get("id") == it["detection_id"] if it.get("detection_id") else
                               (it.get("sha256") and d.get("sha256") == it["sha256"]))]
                if len(candidates) == 1 and candidates[0].get("status") in OPEN_STATUSES:
                    matches.setdefault(candidates[0]["id"], []).append((qid, it))
            for did, options in matches.items():
                if len(options) == 1:
                    qid, it = options[0]
                    self.set_quarantine(did, qid, it["qpath"], it["orig"])
                    linked.append(did)
            for d in self.items.values():
                qid = d.get("quarantine_id")
                if d.get("status") != STATUS_QUARANTINED:
                    continue
                if d.get("_pending"):
                    tx = d.get("_transaction")
                    receipt = (completed or {}).get((qid, tx))
                    it = by_q.get(qid)
                    if tx and receipt == d["_pending"]:
                        self.finish_action(d["id"], d["_pending"])
                    elif (tx and receipt is None and it and not it.get("meta_missing")
                          and it.get("detection_id") == d["id"] and it.get("orig") == d.get("path")
                          and it["qpath"] == d.get("_qpath") and d.get("_pending_version")
                          and _object_version(it["qpath"]) == d["_pending_version"]):
                        # Cancel only the intent; a new user confirmation is required.
                        self.finish_action(d["id"])
                    continue
                if qid in by_q:
                    continue
                self.set_status(d["id"], STATUS_NOT_QUARANTINED, {"code": "quarantine_item_missing", "message": "未找到对应隔离文件"})
                reopened.append(d["id"])
        return {"linked": linked, "reopened": reopened}

    def by_path(self, path, sha256=None):
        with self.lock:
            matches = [d for d in self.items.values() if d.get("path") == path and
                       d.get("status") in OPEN_STATUSES and (not sha256 or d.get("sha256") == sha256)]
            return dict(matches[0]) if len(matches) == 1 else None

    # ---------- 查询 ----------
    def query(self, q=None, source=None, status=None, cursor=None, limit=50, visible=None, scan_id=None):
        """筛选 + 游标分页。visible(path)->bool 用于按身份裁剪（不可见项不计入 total/filtered）。
        返回 (items, next_cursor, total, filtered)。"""
        with self.lock:
            allv = [self.items[i] for i in self.order if i in self.items]
        vis = [d for d in allv if visible is None or visible(d.get("path") or "")]
        total = len(vis)
        out = [d for d in vis if d.get("scan_id") == scan_id] if scan_id else vis
        if source:
            out = [d for d in out if d.get("source") == source]
        if status:
            # status 可传单个字符串或集合（如 OPEN_STATUSES 元组）
            allowed = (status,) if isinstance(status, str) else tuple(status)
            out = [d for d in out if d.get("status") in allowed]
        if q:
            needle = q.strip().casefold()

            def matches(d):
                fields = [d.get("file_name"), d.get("path")]
                for hit in [d, *(d.get("hits") or [])]:
                    if not isinstance(hit, dict):
                        continue
                    engine = hit.get("engine")
                    label = {"clamav": "ClamAV", "yara": "YARA-X", "yaraX": "YARA-X",
                             "heuri": "内置规则"}.get(str(engine or ""), "未知来源")
                    for key in ("engine", "rule", "signature", "detectionMethod"):
                        rule = str(hit.get(key) or "")
                        fields.append(rule)
                        if rule == "hash_blocklist":
                            fields.append("内置规则 · 哈希黑名单")
                        elif rule in _HEURISTIC_RULES or rule == "heuristic" or rule.startswith("heuristic:"):
                            fields.append("内置规则 · 启发式规则")
                    fields.append(label)
                return any(needle in str(v or "").casefold() for v in fields)

            out = [d for d in out if matches(d)]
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
        nxt = chunk[-1]["id"] if len(out) > limit else None
        return chunk, nxt, total, filtered

    def ids(self, limit=5000, **filters):
        """与 query() 完全相同的筛选，但只返回待处置项 id（不分页）。
        用于「处理全部筛选结果」：服务端枚举 → 客户端在确认框展示数量 → 用户确认后才 POST /detections/actions。
        UX-01 不变：actions 仍只接受客户端显式提交的 ids。超过 limit 抛 TOO_MANY（调用方应提示缩小范围）。"""
        chunk, nxt, _, filtered = self.query(status=OPEN_STATUSES, limit=limit, **filters)
        if nxt or filtered > limit:
            raise TaskError("TOO_MANY", f"筛选结果 {filtered} 项超过单次上限 {limit}，请缩小筛选范围", http=413)
        return [d["id"] for d in chunk]


def serialize(det, visible=None):
    """检出 → 契约 Detection。displayPath 按读取者授权裁剪；path/_fp/_qpath 等内部字段不外泄。"""
    path = det.get("path") or ""
    show = bool(path) and (visible is None or visible(path))
    method = None
    if det.get("engine") == "heuri":
        rule = str(det.get("signature") or "")
        if rule == "hash_blocklist":
            method = "hash_blocklist"
        elif rule in _HEURISTIC_RULES or rule.startswith("heuristic:"):
            method = "heuristic"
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
        "engine": det.get("engine") or "unknown",
        **({"detectionMethod": method} if method else {}),
        "quarantineError": ({"code": "disposition_pending", "message": "处置尚未对账，请勿重复操作文件"}
                            if det.get("_pending") else det.get("quarantine_error")),
        "hits": det.get("hits") or [],
        # 裁决：verdict ∈ malicious|suspicious|clean|unknown|conflict，score，reasons（哪层压制/提升），evidences
        **({"verdict": det["verdict"]} if det.get("verdict") else {}),
        **({"allow": det["allow"]} if det.get("allow") else {}),
    }
