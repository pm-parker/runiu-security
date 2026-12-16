#!/usr/bin/env python3
"""隔离区模块（V3.6.0）—— 用户 m04103 规则：
  ① 隔离区强制放在飞牛「应用访问权限」授权目录下（不碰 /tmp、系统盘、应用私有目录）；
     授权目录不可写 → need_write_permission，前端引导用户去飞牛「应用设置」给读写权限。
  ② 隔离 = 加 .runiu 后缀后 **移动** 到 <root>/儒牛安全中心-隔离区/<相对路径>.runiu（同盘 rename，秒完成）。
  ③ 恢复 = 去后缀移回原路径；原路径已有同名 → 拒绝（不覆盖用户文件）。
  ④ 彻底删除 = confirmed=True 才 unlink；所有动作写 quarantine.log（JSONL）。

所有 IO 都显式捕获：隔离/恢复是用户数据操作，绝不能因为日志或元数据写失败而留下半完成状态。
"""
import errno
import json
import os
import hashlib
import shutil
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
PERM_HINT = "请在飞牛「应用中心 → 儒牛安全中心 → 设置 → 应用访问权限」中把该目录权限改为读写"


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
        probe = os.path.join(root, ".probe-w-%d" % os.getpid())
        with open(probe, "wb"):
            pass
        os.unlink(probe)
        return True
    except OSError:
        return False


def pick_root(orig_path, roots):
    """优先与威胁文件同一授权目录（同盘 move = rename，不跨盘拷贝大文件）。"""
    real = os.path.realpath(orig_path)
    for r in roots:
        if _is_within(real, r):
            return r
    for r in roots:
        try:
            if writable(r):
                return r
        except OSError:
            continue
    raise QuarantineError("not_authorized", "威胁文件不在飞牛授权目录内，且没有可写的授权目录可用作隔离区")


def move(src, dst):
    """本地 move（同盘 rename）。飞牛开放 API 不提供文件移动（网关白名单只有 trash.list/share.*），
    所以隔离/恢复只能靠本地权限：源目录与目标目录都必须可写。"""
    shutil.move(src, dst)


def _sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_identity(real, expect):
    """隔离前核对文件身份（VA-01）：expect 是检出时记下的 {sha256, size, mtime}。
    告警可能已陈旧——用户在检出后可能已把恶意文件换成正常文件，此时按旧告警隔离会误伤新文件。
    有 sha256 时重算现值强校验；没有（YARA 路径未算摘要）则退化为 size+mtime 弱校验。
    expect 为空 = 旧调用方未传身份，保持原行为。"""
    if not expect:
        return
    try:
        st = os.lstat(real)
    except OSError:
        return  # 调用方后面会报 not_found
    want_sha = expect.get("sha256") or ""
    want_size, want_mtime = expect.get("size"), expect.get("mtime")
    if want_sha:
        try:
            changed = None if _sha256_of(real) == want_sha else "文件内容已变化"
        except OSError:
            changed = "无法读取文件"
    elif want_size is not None or want_mtime is not None:
        # 检出记录的 mtime 是整数秒（engine._finding 用 int(st.st_mtime)）， tolerate 截断
        same = (want_size is None or st.st_size == want_size) and \
               (want_mtime is None or int(st.st_mtime) == int(want_mtime))
        changed = None if same else "文件大小或修改时间已变化"
    else:
        return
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
    check_identity(real, expect)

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

    qdir = os.path.join(_qdir(root), os.path.dirname(rel))
    try:
        os.makedirs(qdir, exist_ok=True)
        probe = os.path.join(qdir, ".probe-%d" % os.getpid())
        with open(probe, "wb"):
            pass
        os.unlink(probe)
    except OSError as e:
        if _perm_denied(e):
            raise QuarantineError("need_write_permission", "授权目录不可写：" + PERM_HINT) from e
        raise QuarantineError("io_error", "无法创建/写入隔离区目录：%s" % e) from e

    qpath = os.path.join(_qdir(root), rel + SUFFIX)
    if os.path.lexists(qpath):  # 同名威胁二次隔离：加时间戳，绝不覆盖已有隔离文件
        qpath = os.path.join(_qdir(root), "%s.%d%s" % (rel, int(time.time()), SUFFIX))

    size, mtime = _stat_safe(real)
    f = finding or {}
    meta = {
        "orig": orig_path, "rel": rel, "root": root, "qpath": qpath,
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
    _commit_or_rollback(data_dir, qpath, real, meta)

    log_err = _append_log(data_dir, {"action": "quarantine", "path": orig_path, "to": qpath, "size": size,
                                     "sha256": meta["sha256"], "signature": meta["signature"], "engine": meta["engine"],
                                     "via": "local"})
    out = {"qpath": qpath, "orig": orig_path, "root": root, "size": size, "quarantined_at": meta["quarantined_at"]}
    if log_err:
        out["log_warning"] = "审计日志写入失败：%s" % log_err
    return out


def list_items(roots):
    items = []
    for r in roots:
        for qdir in _qdirs(r):
            try:
                if not os.path.isdir(qdir):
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
                    meta = _read_meta(qp)
                    size, mt = _stat_safe(qp)
                    rel = os.path.relpath(qp, qdir)
                    if rel.endswith(SUFFIX):
                        rel = rel[: -len(SUFFIX)]
                    orig = meta.get("orig") or os.path.join(r, rel)
                    items.append({
                        "qpath": qp, "orig": orig, "name": os.path.basename(orig),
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
    if not any(_is_within(real, q) for r in roots for q in _qdirs(r)):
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
        for r in roots:
            qd = _qdir(r)
            if _is_within(real, qd):
                rel = os.path.relpath(real, qd)[:-len(SUFFIX)]
                meta = {"orig": os.path.join(r, rel), "derived": True, "qpath": real}
                break
        else:
            raise QuarantineError("not_found", "隔离元数据缺失，且无法从隔离区位置反推原始路径")
    return meta


def restore(data_dir, qpath, roots, orig_override=None):
    """orig_override：meta 缺失时由调用方传入用户确认过的目标路径（VA-02 正式找回入口）。
    有 meta 时忽略 override，以 meta 为准，防止把文件恢复到别处。"""
    meta = _require_meta(qpath, roots, allow_derived=bool(orig_override))
    orig = meta["orig"]
    if meta.get("derived") and orig_override:
        orig = orig_override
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
    except OSError as e:
        if _perm_denied(e):
            raise QuarantineError("need_write_permission", "原目录不可写（需把该目录授权为读写）：%s" % os.path.dirname(orig), need_dir=os.path.dirname(orig)) from e
        raise QuarantineError("io_error", "恢复文件失败：%s" % e) from e
    try:
        os.unlink(real + ".json")
    except OSError:
        pass
    log_err = _append_log(data_dir, {"action": "restore", "from": real, "path": orig,
                                     "sha256": meta.get("sha256"), "signature": meta.get("signature"),
                                     "via": "local"})
    out = {"orig": orig, "restored_at": int(time.time())}
    if log_err:
        out["log_warning"] = "审计日志写入失败：%s" % log_err
    return out


def delete(data_dir, qpath, roots, confirmed):
    if not confirmed:
        raise QuarantineError("confirm_required", "彻底删除需要二次确认")
    real = os.path.realpath(qpath)
    # 隔离区边界校验（有无 meta 都必须在隔离区内才允许删）
    if not any(_is_within(real, q) for r in roots for q in _qdirs(r)):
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
    log_err = _append_log(data_dir, {"action": "delete", "path": orig, "qpath": real,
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
