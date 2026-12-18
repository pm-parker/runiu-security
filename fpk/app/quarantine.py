#!/usr/bin/env python3
"""隔离区模块（V3.6.0）—— 用户 m04103 规则：
  ① 隔离区强制放在飞牛「应用访问权限」授权目录下（不碰 /tmp、系统盘、应用私有目录）；
     授权目录不可写 → need_write_permission，前端引导用户去飞牛「应用设置」给读写权限。
  ② 隔离 = 加 .runiu 后缀后 **移动** 到 <root>/儒牛安全中心-隔离区/（目录名沿用历史名，改名会丢失已隔离数据）<相对路径>.runiu（同盘 rename，秒完成）。
  ③ 恢复 = 去后缀移回原路径；原路径已有同名 → 拒绝（不覆盖用户文件）。
  ④ 彻底删除 = confirmed=True 才 unlink；所有动作写 quarantine.log（JSONL）。

所有 IO 都显式捕获：隔离/恢复是用户数据操作，绝不能因为日志或元数据写失败而留下半完成状态。
"""
import errno
import json
import os
import hashlib
import ctypes
import sys
import tempfile
import uuid
import time

# 飞牛 trimacl 下，app(uid=996) 对用户文件的 unlink/move 需要源目录写权（授权目录内通常没有）。
# 实测（3.6.2 测试机取证）：shutil.move 的 copy 段成功但 unlink(src) EACCES。
# 飞牛文件管理的移动走 filestor 服务（root 权限+ACL 检查）：RPC req="file.mv", data={"files": [...], "pathTo": dir}
# → 返回 {sysNotify:taskId}（异步任务）。app 有 apiscope trim.file.* 授权，可直调；失败再退回本地 move。

QUARANTINE_DIRNAME = "儒牛安全中心-隔离区"
# 历史目录名（改名前创建的隔离区仍要能列出/恢复/删除）
LEGACY_QUARANTINE_DIRNAMES = ("飞牛安全中心-隔离区",)
QUARANTINE_DIRNAMES = (QUARANTINE_DIRNAME,) + LEGACY_QUARANTINE_DIRNAMES
SUFFIX = ".runiu"
LOG_NAME = "quarantine.log"
PERM_HINT = "请在飞牛「应用中心 → Runiu Antivirus → 设置 → 应用访问权限」中把该目录权限改为读写"


class QuarantineError(Exception):
    def __init__(self, code, message, need_dir=None):
        super().__init__(message)
        self.code = code  # need_write_permission | not_authorized | exists | io_error | not_found | confirm_required | file_changed
        self.message = message
        self.need_dir = need_dir  # need_write_permission 时：需要用户在飞牛应用设置里授权读写的具体目录


def _is_within(path, root):
    p = os.path.realpath(path)
    r = os.path.realpath(root)
    return p == r or p.startswith(r.rstrip(os.sep) + os.sep)


def _perm_denied(e):
    return isinstance(e, OSError) and e.errno in (errno.EACCES, errno.EROFS, errno.EPERM)


def _qdir(root):
    return os.path.join(root, QUARANTINE_DIRNAME)


def _qdirs(root):
    """root 下所有合法隔离目录（含历史名）。边界校验与列举都用这个。"""
    return [os.path.join(root, d) for d in QUARANTINE_DIRNAMES]


def _append_log(data_dir, event):
    """写审计日志。失败不阻断主流程（主流程已落盘），但把失败原因带回给调用方。"""
    event.setdefault("ts", int(time.time()))
    event.setdefault("kind", "quarantine")
    try:
        with open(os.path.join(data_dir, LOG_NAME), "a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
        return ""
    except (OSError, ValueError, TypeError) as e:
        return str(e)


def _write_meta(qpath, meta):
    tmp = qpath + ".json.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, qpath + ".json")
    except (OSError, ValueError, TypeError) as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise QuarantineError("io_error", "写入隔离元数据失败：%s" % e) from e


def _rollback_move(qpath, orig):
    """meta 写失败后把文件搬回原位，让隔离整体失败而不是留下一个找不回的孤儿。
    返回 None 表示已回滚；返回错误字符串表示回滚也失败（文件留在隔离区，调用方必须把 qpath 带出去）。"""
    try:
        move(qpath, orig)
        return None
    except OSError as e:
        return str(e)


def _read_meta(qpath):
    """读元数据；缺失/损坏返回 {}（列表页要能容忍手工放进隔离区的文件）。"""
    try:
        if os.path.islink(qpath + ".json"):
            return {}
        with open(qpath + ".json", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _stat_safe(path):
    try:
        st = os.stat(path)
        return st.st_size, int(st.st_mtime)
    except OSError:
        return 0, 0


def writable(root):
    """可写探测：真实写一个 probe 文件再删。
    不用 os.access(W_OK)：飞牛 trimacl 内核模块下 access() 与实际 open() 结果可能不一致（实测
    access 报不可写但 open/mkdir 成功，3.6.1 测试机取证），以真实写入为准。"""
    try:
        if not os.path.isdir(root):
            return False
        with tempfile.NamedTemporaryFile(dir=root, prefix=".probe-w-"):
            pass
        return True
    except OSError:
        return False


def _selfheal_dir(path):
    """trimacl 自愈：飞牛重授权会把目录属主权限位清零（真机 4.2.10 实测隔离区根 d------r-x，
    app 自己建的目录自己写不进，隔离全部失败且此前无任何告警）。目录属主是当前 euid 时 chmod u+rwx 一次。
    失败不抛：自愈是 best-effort，退回原来的不可写路径，由 pick_root 抛明确的 not_authorized。"""
    try:
        st = os.stat(path)
        if st.st_uid != os.geteuid():
            return False   # 不是自己的目录：不能动权限
        os.chmod(path, 0o700 | (st.st_mode & 0o077))
        return True
    except OSError as e:
        if os.path.exists(path):
            print("quarantine: 自愈 %s 失败: %s" % (path, e), file=sys.stderr)
        return False


def pick_root(orig_path, roots):
    """优先与威胁文件同一授权目录（同盘 move = rename，不跨盘拷贝大文件）。
    probe 失败且目录属主是自己 → 先自愈一次再试（trimacl 清属主位，修复后不用等用户手 chmod）。"""
    real = os.path.realpath(orig_path)
    for r in roots:
        if _is_within(real, r):
            return r
    for r in roots:
        if writable(r):
            return r
        if _selfheal_dir(r) and writable(r):
            return r
    raise QuarantineError("not_authorized", "威胁文件不在飞牛授权目录内，且没有可写的授权目录可用作隔离区")


def move(src, dst):
    """Atomic no-replace rename. Never fall back to an overwriting rename/copy."""
    libc = ctypes.CDLL(None, use_errno=True)
    src, dst = os.fsencode(src), os.fsencode(dst)
    if sys.platform == "darwin" and hasattr(libc, "renamex_np"):
        rc = libc.renamex_np(src, dst, 4)  # RENAME_EXCL
    elif sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
        rc = libc.renameat2(-100, src, -100, dst, 1)  # AT_FDCWD, RENAME_NOREPLACE
    else:
        raise OSError(errno.ENOTSUP, "文件系统不支持安全移动")
    if rc:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_identity(real, expect):
    """Only evidence recorded for this detection can authorize a move."""
    expect = expect or {}
    try:
        st = os.lstat(real)
    except OSError:
        raise QuarantineError("file_changed", "无法核对文件，请重新扫描") from None
    want_sha = expect.get("sha256") or ""
    if want_sha:
        try:
            changed = None if _sha256_of(real) == want_sha else "文件内容已变化"
        except OSError:
            changed = "无法读取文件"
    elif all(expect.get(k) is not None for k in ("size", "mtime_ns", "ctime_ns", "ino", "dev")):
        changed = None if (st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_dev) == tuple(
            expect[k] for k in ("size", "mtime_ns", "ctime_ns", "ino", "dev")) else "文件版本已变化"
    else:
        changed = "缺少可靠的检出版本信息"
    if changed:
        raise QuarantineError("file_changed", "文件已变化，不是检出时的那个文件（%s）。为避免误伤新文件已取消隔离，请重新扫描" % changed)


def _commit_or_rollback(data_dir, qpath, real, meta):
    """VA-02：move 成功但 meta 写失败 = 文件在隔离区却找不回原位。必须回滚 move 让整体失败；
    回滚也失败时把 qpath 带出去，并写一条带 orig 的审计日志（append-only JSONL 比 meta 更不容易写失败）作为找回线索。"""
    try:
        _write_meta(qpath, meta)
    except QuarantineError:
        rollback_err = _rollback_move(qpath, real)
        if rollback_err is None:
            _append_log(data_dir, {"action": "quarantine_failed", "path": meta["orig"], "qpath": qpath,
                                   "reason": "meta_write_failed", "rolled_back": True})
            raise
        _append_log(data_dir, {"action": "quarantine_failed", "path": meta["orig"], "qpath": qpath,
                               "reason": "meta_write_failed", "rolled_back": False,
                               "rollback_error": rollback_err, "sha256": meta["sha256"], "size": meta["size"]})
        raise QuarantineError("io_error",
                              "隔离元数据写入失败且无法搬回原位（%s）。文件暂存于隔离区：%s，可从隔离区列表找回" % (rollback_err, qpath),
                              ) from None


def quarantine(data_dir, orig_path, roots, finding=None, expect=None):
    real = os.path.realpath(orig_path)
    if not os.path.lexists(real):
        raise QuarantineError("not_found", "文件已不存在（可能已被移动或删除）")
    if not os.path.isfile(real):
        raise QuarantineError("io_error", "只支持隔离普通文件（不支持目录/设备/链接）")
    if real.endswith(SUFFIX) and any(_is_within(real, q) for r in roots for q in _qdirs(r)):
        raise QuarantineError("exists", "文件已在隔离区中")
    if real != os.path.abspath(orig_path) or not any(_is_within(real, r) for r in roots):
        raise QuarantineError("not_authorized", "源文件不在授权范围内或为链接")
    checked = os.lstat(real)
    check_identity(real, expect or finding)

    # 前置校验：move 需要源目录写权（unlink 源条目）。飞牛授权是精确路径语义——
    # 授权条目（如 /vol1、/vol1/1000）本身可写，其下的用户子目录默认不可写，
    # 所以必须单独确认威胁所在目录可写，否则提前报 need_write_permission 并指明 need_dir。
    src_dir = os.path.dirname(real)
    if not writable(src_dir):
        raise QuarantineError(
            "need_write_permission",
            "威胁所在目录未授权读写，隔离需要移动该文件：%s" % src_dir,
            need_dir=src_dir,
        )

    root = pick_root(real, roots)
    rel = os.path.relpath(real, root)
    # 路径穿越防护：rel 必须严格落在 root 之内（pick_root 已保证，但显式再挡一层）
    if rel == ".." or rel.startswith(".." + os.sep) or os.path.isabs(rel):
        raise QuarantineError("not_authorized", "无法计算相对路径")

    qbase = _qdir(root)
    if os.path.realpath(qbase) != os.path.join(os.path.realpath(root), QUARANTINE_DIRNAME):
        raise QuarantineError("not_authorized", "隔离目录不能是链接")
    # 已存在的隔离区根目录属主位被 trimacl 清零 → 先自愈（新建的 makedirs 0o700 没这个问题）
    if os.path.isdir(qbase) and not writable(qbase):
        _selfheal_dir(qbase)
    try:
        os.makedirs(qbase, exist_ok=True)
        qdir = os.path.join(qbase, uuid.uuid4().hex)
        os.mkdir(qdir, 0o700)
        qdir = os.path.join(qdir, os.path.dirname(rel))
        os.makedirs(qdir, mode=0o700, exist_ok=True)
    except OSError as e:
        raise QuarantineError("need_write_permission" if _perm_denied(e) else "io_error", "无法创建独占隔离目录") from e
    qpath = os.path.join(qdir, os.path.basename(rel) + SUFFIX)

    size, mtime = _stat_safe(real)
    f = finding or {}
    meta = {
        "detection_id": f.get("detection_id"), "orig": orig_path, "rel": rel, "root": root, "qpath": qpath,
        "size": size, "mtime": mtime,
        # VA-01：调用方只传了身份（expect）没传 finding 时，隔离区 meta 也要有 sha256，否则恢复/审计对不上
        "sha256": f.get("sha256") or (expect or {}).get("sha256") or None, "signature": f.get("signature") or f.get("rule"),
        "engine": f.get("engine"), "severity": f.get("severity"),
        "quarantined_at": int(time.time()),
    }
    try:
        move(real, qpath)
    except OSError as e:
        if _perm_denied(e):
            raise QuarantineError("need_write_permission", "源目录不可写（飞牛授权是精确路径语义，需把该目录本身授权为读写）：%s" % os.path.dirname(real), need_dir=os.path.dirname(real)) from e
        raise QuarantineError("io_error", "移动文件失败：%s" % e) from e
    try:
        moved = os.lstat(qpath)
        if (not os.path.samestat(checked, moved) or checked.st_mtime_ns != moved.st_mtime_ns
                or checked.st_size != moved.st_size or os.path.islink(qpath)):
            raise QuarantineError("file_changed", "移动期间文件版本变化，请重新扫描")
        if meta["sha256"]:
            check_identity(qpath, {"sha256": meta["sha256"]})
    except (OSError, QuarantineError):
        failure = _rollback_move(qpath, real)
        _append_log(data_dir, {"action": "identity_failed", "path": real, "qpath": qpath, "rollback_error": failure})
        raise QuarantineError("file_changed", "文件版本已变化，请检查隔离记录并重新扫描") from None
    _commit_or_rollback(data_dir, qpath, real, meta)

    log_err = _append_log(data_dir, {"action": "quarantine", "path": orig_path, "to": qpath, "size": size,
                                     "sha256": meta["sha256"], "signature": meta["signature"], "engine": meta["engine"],
                                     "via": "local"})
    out = {"qpath": qpath, "orig": orig_path, "root": root, "size": size, "quarantined_at": meta["quarantined_at"]}
    if log_err:
        out["log_warning"] = "审计日志写入失败：%s" % log_err
    return out


def _original_hint(real, qdir, root):
    rel = os.path.relpath(real, qdir)[:-len(SUFFIX)]
    head, sep, tail = rel.partition(os.sep)
    if sep and len(head) == 32 and all(c in "0123456789abcdef" for c in head):
        rel = tail
    return os.path.join(root, rel)


def list_items(roots):
    items = []
    for r in roots:
        for qdir in _qdirs(r):
            try:
                if os.path.islink(qdir) or not os.path.isdir(qdir):
                    continue
                walk = list(os.walk(qdir))
            except OSError:
                continue
            # 注意缩进：遍历必须属于每个 qdir。原来放在 for qdir 外面 → 无隔离目录时 walk 未绑定直接抛
            # UnboundLocalError，多根目录时只处理最后一个（3.8.x 实测发现的既有 bug）。
            for dp, _dns, fns in walk:
                for fn in fns:
                    if not fn.endswith(SUFFIX):
                        continue
                    qp = os.path.join(dp, fn)
                    if os.path.islink(qp) or not os.path.isfile(qp):
                        continue
                    meta = _read_meta(qp)
                    size, mt = _stat_safe(qp)
                    orig = meta.get("orig") or _original_hint(qp, qdir, r)
                    items.append({
                        "detection_id": meta.get("detection_id"), "qpath": qp, "orig": orig, "name": os.path.basename(orig),
                        "size": meta.get("size") or size, "mtime": meta.get("mtime") or mt,
                        "sha256": meta.get("sha256"), "signature": meta.get("signature"), "engine": meta.get("engine"),
                        "severity": meta.get("severity"), "quarantined_at": meta.get("quarantined_at") or mt, "root": r,
                        # VA-02：meta 缺失 = 隔离中断/写失败的孤儿，orig 是从隔离区位置反推的，恢复前必须让用户确认
                        "meta_missing": not bool(meta.get("orig")),
                    })
    items.sort(key=lambda x: -(x["quarantined_at"] or 0))
    return items


def _require_meta(qpath, roots, allow_derived=False):
    real = os.path.realpath(qpath)
    if (os.path.abspath(qpath) != real or not any(not os.path.islink(q) and _is_within(real, q)
                                                   for r in roots for q in _qdirs(r))):
        raise QuarantineError("not_authorized", "该文件不在隔离区内")
    if not real.endswith(SUFFIX):
        raise QuarantineError("not_found", "不是隔离文件")
    if not os.path.lexists(real):
        raise QuarantineError("not_found", "文件已不存在")
    meta = _read_meta(real)
    if not meta.get("orig"):
        if not allow_derived:
            raise QuarantineError("not_found", "隔离元数据缺失，无法确定原始位置（可能是手工放入隔离区的文件）")
        # VA-02：meta 写失败/中断留下的孤儿。隔离区目录结构 = 原目录结构的镜像，可以从位置反推 orig。
        # 返回的 meta 标 derived=true，调用方必须让用户确认目标后再恢复，不能静默落到推导位置。
        for r, qd in ((r, qd) for r in roots for qd in _qdirs(r)):
            if _is_within(real, qd):
                meta = {"orig": _original_hint(real, qd, r), "derived": True, "qpath": real}
                break
        else:
            raise QuarantineError("not_found", "隔离元数据缺失，且无法从隔离区位置反推原始路径")
    return meta


def restore(data_dir, qpath, roots, orig_override=None, transaction=None):
    """orig_override：meta 缺失时由调用方传入用户确认过的目标路径（VA-02 正式找回入口）。
    有 meta 时忽略 override，以 meta 为准，防止把文件恢复到别处。"""
    meta = _require_meta(qpath, roots, allow_derived=bool(orig_override))
    orig = meta["orig"]
    if meta.get("derived") and orig_override:
        orig = orig_override
    if not any(_is_within(orig, r) for r in roots) or any(_is_within(orig, q) for r in roots for q in _qdirs(r)):
        raise QuarantineError("not_authorized", "恢复目标不在授权范围内")
    if os.path.lexists(orig):
        raise QuarantineError("exists", "原位置已存在同名文件，为避免覆盖用户文件，请先处理后重试：%s" % orig)
    real = os.path.realpath(qpath)
    dst_dir = os.path.dirname(orig)
    if os.path.isdir(dst_dir) and not writable(dst_dir):
        raise QuarantineError(
            "need_write_permission",
            "原目录未授权读写，恢复需要把文件移回：%s" % dst_dir,
            need_dir=dst_dir,
        )
    try:
        os.makedirs(dst_dir, exist_ok=True)
    except OSError as e:
        if _perm_denied(e):
            raise QuarantineError("need_write_permission", "原目录不可写：" + PERM_HINT) from e
        raise QuarantineError("io_error", "无法创建原目录：%s" % e) from e
    try:
        move(real, orig)
    except FileExistsError:
        raise QuarantineError("exists", "目标已存在，未覆盖") from None
    except OSError as e:
        if _perm_denied(e):
            raise QuarantineError("need_write_permission", "原目录不可写（需把该目录授权为读写）：%s" % os.path.dirname(orig), need_dir=os.path.dirname(orig)) from e
        raise QuarantineError("io_error", "恢复文件失败：%s" % e) from e
    try:
        os.unlink(real + ".json")
    except OSError:
        pass
    log_err = _append_log(data_dir, {"action": "restore", "transaction": transaction, "from": real, "path": orig,
                                     "sha256": meta.get("sha256"), "signature": meta.get("signature"),
                                     "via": "local"})
    out = {"orig": orig, "restored_at": int(time.time())}
    if log_err:
        out["log_warning"] = "审计日志写入失败：%s" % log_err
    return out


def delete(data_dir, qpath, roots, confirmed, transaction=None):
    if not confirmed:
        raise QuarantineError("confirm_required", "彻底删除需要二次确认")
    real = os.path.realpath(qpath)
    # 隔离区边界校验（有无 meta 都必须在隔离区内才允许删）
    if (os.path.abspath(qpath) != real or not any(not os.path.islink(q) and _is_within(real, q)
                                                   for r in roots for q in _qdirs(r))):
        raise QuarantineError("not_authorized", "该文件不在隔离区内")
    if not real.endswith(SUFFIX):
        raise QuarantineError("not_found", "不是隔离文件")
    if not os.path.lexists(real):
        raise QuarantineError("not_found", "文件已不存在")
    # meta 缺失（手工放入/异常残留）不阻断删除：按未知来源处理，audit 照记 meta_missing=true
    meta = _read_meta(real)
    orig = meta.get("orig") or real[: -len(SUFFIX)]
    try:
        os.unlink(real)
    except OSError as e:
        if _perm_denied(e):
            raise QuarantineError("need_write_permission", "隔离区不可写：" + PERM_HINT) from e
        raise QuarantineError("io_error", "删除失败：%s" % e) from e
    try:
        os.unlink(real + ".json")
    except OSError:
        pass
    log_err = _append_log(data_dir, {"action": "delete", "transaction": transaction, "path": orig, "qpath": real,
                                     "sha256": meta.get("sha256"), "signature": meta.get("signature"),
                                     "meta_missing": not bool(meta.get("orig"))})
    out = {"deleted": real, "orig": orig, "deleted_at": int(time.time())}
    if log_err:
        out["log_warning"] = "审计日志写入失败：%s" % log_err
    return out


def log_tail(data_dir, limit=200):
    out = []
    try:
        with open(os.path.join(data_dir, LOG_NAME), encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        return []
    return out[-limit:]
