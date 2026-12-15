#!/usr/bin/env python3
"""隔离区模块（V3.6.0）—— 用户 m04103 规则：
  ① 隔离区强制放在飞牛「应用访问权限」授权目录下（不碰 /tmp、系统盘、应用私有目录）；
     授权目录不可写 → need_write_permission，前端引导用户去飞牛「应用设置」给读写权限。
  ② 隔离 = 加 .runiu 后缀后 **移动** 到 <root>/飞牛安全中心-隔离区/<相对路径>.runiu（同盘 rename，秒完成）。
  ③ 恢复 = 去后缀移回原路径；原路径已有同名 → 拒绝（不覆盖用户文件）。
  ④ 彻底删除 = confirmed=True 才 unlink；所有动作写 quarantine.log（JSONL）。

所有 IO 都显式捕获：隔离/恢复是用户数据操作，绝不能因为日志或元数据写失败而留下半完成状态。
"""
import errno
import json
import os
import shutil
import time

QUARANTINE_DIRNAME = "飞牛安全中心-隔离区"
SUFFIX = ".runiu"
LOG_NAME = "quarantine.log"
PERM_HINT = "请在飞牛「应用中心 → 飞牛安全中心 → 设置 → 应用访问权限」中把该目录权限改为读写"


class QuarantineError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code  # need_write_permission | not_authorized | exists | io_error | not_found | confirm_required
        self.message = message


def _is_within(path, root):
    p = os.path.realpath(path)
    r = os.path.realpath(root)
    return p == r or p.startswith(r.rstrip(os.sep) + os.sep)


def _perm_denied(e):
    return isinstance(e, OSError) and e.errno in (errno.EACCES, errno.EROFS, errno.EPERM)


def _qdir(root):
    return os.path.join(root, QUARANTINE_DIRNAME)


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


def pick_root(orig_path, roots):
    """优先与威胁文件同一授权目录（同盘 move = rename，不跨盘拷贝大文件）。"""
    real = os.path.realpath(orig_path)
    for r in roots:
        if _is_within(real, r):
            return r
    for r in roots:
        try:
            if os.path.isdir(r) and os.access(r, os.W_OK):
                return r
        except OSError:
            continue
    raise QuarantineError("not_authorized", "威胁文件不在飞牛授权目录内，且没有可写的授权目录可用作隔离区")


def quarantine(data_dir, orig_path, roots, finding=None):
    real = os.path.realpath(orig_path)
    if not os.path.lexists(real):
        raise QuarantineError("not_found", "文件已不存在（可能已被移动或删除）")
    if not os.path.isfile(real):
        raise QuarantineError("io_error", "只支持隔离普通文件（不支持目录/设备/链接）")
    if real.endswith(SUFFIX) and any(_is_within(real, _qdir(r)) for r in roots):
        raise QuarantineError("exists", "文件已在隔离区中")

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
        "sha256": f.get("sha256"), "signature": f.get("signature") or f.get("rule"),
        "engine": f.get("engine"), "severity": f.get("severity"),
        "quarantined_at": int(time.time()),
    }
    try:
        shutil.move(real, qpath)
    except OSError as e:
        if _perm_denied(e):
            raise QuarantineError("need_write_permission", "授权目录不可写：" + PERM_HINT) from e
        raise QuarantineError("io_error", "移动文件失败：%s" % e) from e
    _write_meta(qpath, meta)

    log_err = _append_log(data_dir, {"action": "quarantine", "path": orig_path, "to": qpath, "size": size,
                                     "sha256": meta["sha256"], "signature": meta["signature"], "engine": meta["engine"]})
    out = {"qpath": qpath, "orig": orig_path, "root": root, "size": size, "quarantined_at": meta["quarantined_at"]}
    if log_err:
        out["log_warning"] = "审计日志写入失败：%s" % log_err
    return out


def list_items(roots):
    items = []
    for r in roots:
        qdir = _qdir(r)
        try:
            if not os.path.isdir(qdir):
                continue
            walk = list(os.walk(qdir))
        except OSError:
            continue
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
                })
    items.sort(key=lambda x: -(x["quarantined_at"] or 0))
    return items


def _require_meta(qpath, roots):
    real = os.path.realpath(qpath)
    if not any(_is_within(real, _qdir(r)) for r in roots):
        raise QuarantineError("not_authorized", "该文件不在隔离区内")
    if not real.endswith(SUFFIX):
        raise QuarantineError("not_found", "不是隔离文件")
    if not os.path.lexists(real):
        raise QuarantineError("not_found", "文件已不存在")
    meta = _read_meta(real)
    if not meta.get("orig"):
        raise QuarantineError("not_found", "隔离元数据缺失，无法确定原始位置（可能是手工放入隔离区的文件）")
    return meta


def restore(data_dir, qpath, roots):
    meta = _require_meta(qpath, roots)
    orig = meta["orig"]
    if os.path.lexists(orig):
        raise QuarantineError("exists", "原位置已存在同名文件，为避免覆盖用户文件，请先处理后重试：%s" % orig)
    real = os.path.realpath(qpath)
    try:
        os.makedirs(os.path.dirname(orig), exist_ok=True)
    except OSError as e:
        if _perm_denied(e):
            raise QuarantineError("need_write_permission", "原目录不可写：" + PERM_HINT) from e
        raise QuarantineError("io_error", "无法创建原目录：%s" % e) from e
    try:
        shutil.move(real, orig)
    except OSError as e:
        if _perm_denied(e):
            raise QuarantineError("need_write_permission", "原目录不可写：" + PERM_HINT) from e
        raise QuarantineError("io_error", "恢复文件失败：%s" % e) from e
    try:
        os.unlink(real + ".json")
    except OSError:
        pass
    log_err = _append_log(data_dir, {"action": "restore", "from": real, "path": orig,
                                     "sha256": meta.get("sha256"), "signature": meta.get("signature")})
    out = {"orig": orig, "restored_at": int(time.time())}
    if log_err:
        out["log_warning"] = "审计日志写入失败：%s" % log_err
    return out


def delete(data_dir, qpath, roots, confirmed):
    if not confirmed:
        raise QuarantineError("confirm_required", "彻底删除需要二次确认")
    meta = _require_meta(qpath, roots)
    real = os.path.realpath(qpath)
    try:
        os.unlink(real)
    except OSError as e:
        raise QuarantineError("io_error", "删除失败：%s" % e) from e
    try:
        os.unlink(real + ".json")
    except OSError:
        pass
    log_err = _append_log(data_dir, {"action": "delete", "path": meta.get("orig"), "qpath": real,
                                     "sha256": meta.get("sha256"), "signature": meta.get("signature")})
    out = {"deleted": real, "orig": meta.get("orig"), "deleted_at": int(time.time())}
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
