#!/usr/bin/env python3
"""Runiu Antivirus（儒牛安全）· 卡巴斯基反病毒引擎层（第三引擎，默认关闭）。

对外名称「Kaspersky Anti-Virus」；底层是 Kaspersky 官方免费便携扫描器 KVRT for Linux
（单文件自解压，引擎 + 病毒库打在一个包里，无安装、无激活、无账号）。

为什么默认关 + 不打进 fpk：
- 许可与分发：KVRT 不随我们的应用包分发，用户开启时才从 Kaspersky 官方直链拉取到应用数据目录，
  落盘 /vol1/@appdata/runiu-security/engines/kvrt/kvrt.run（可随时删除）。
- 体积与网络：整包约 165 MB，NAS 出口实测 190~300 KB/s（整包 GET 40s 超时），所以部署必须是
  后台 + 断点续传（服务端支持 Range/206）+ 进度可见，绝不能同步阻塞请求。

更新模型（KVRT 无独立病毒库更新通道）：
- 引擎和病毒库都在 kvrt.run 里 → 「更新」= 重新下载整包替换。
- 先 HEAD 拿 ETag / Last-Modified，与本地 meta.json 相同则跳过（不浪费 165 MB 带宽）；
  默认包龄 > 7 天才更新（Kaspersky 每天更新多次，但 NAS 场景一周的库差距可接受）。
- 替换必须原子（os.replace），且扫描进行中不替换（避免扫到半个文件）。

设计约束（与 ClamAV / YARA-X 层一致）：
- 非 root：--allowuser 运行；只读不处置（-silent 不加 -processlevel，绝不动用户文件）
- 不常驻：每次扫描 fork 一次，跑完自清理解包目录
- 可关闭：settings.engine_kvrt=False 时本模块完全不参与（不下载、不 fork、不占盘）
- 失败不阻塞其他引擎：任何异常都收敛成 (hits={}, err=...) 返回
"""
import http.client
import json
import os
import re
import socket
import stat
import threading
import time
import urllib.error
import urllib.request

# 官方直链永远指向最新版（x86_64）。ARM64 版在 .../kvrt_linux/latest/arm-64/kvrt.run，本项目不用。
KVRT_URL = "https://devbuilds.s.kaspersky-labs.com/devbuilds/kvrt_linux/latest/kvrt.run"
UA = "fnos-sec/4.2 (+https://github.com/pm-parker/runiu-security)"
# 包龄超过这个天数才重新下载（update() 的默认门槛）
MAX_AGE_DAYS = 7
# 单次读超时（秒）：慢链路下不能按总时长判死，按「一段时间没有任何字节」判死
READ_TIMEOUT = 45
# 断点续传最多尝试次数（每次失败后按已落盘字节续传）
MAX_RESUME = 20
CHUNK = 256 * 1024

_lock = threading.Lock()
_state = {
    "running": False,      # 部署/更新进行中
    "phase": "",           # idle | check | download | verify | install | done | failed
    "received": 0,
    "total": 0,
    "started": 0,
    "finished": None,
    "last_ok": None,
    "error": "",
    "log": [],
}


def kvrt_dir():
    """引擎落盘目录：$TRIM_PKGVAR/engines/kvrt（飞牛上 = /vol1/@appdata/runiu-security/engines/kvrt）。"""
    override = os.environ.get("DEFEND_KVRT_DIR")
    if override:
        return override
    pkgvar = os.environ.get("TRIM_PKGVAR")
    if pkgvar:
        return os.path.join(pkgvar, "engines", "kvrt")
    # dev 模式：与 app 同级的 engines/kvrt
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "engines", "kvrt")


def kvrt_bin():
    return os.path.join(kvrt_dir(), "kvrt.run")


def part_path():
    return kvrt_bin() + ".part"


def meta_path():
    return os.path.join(kvrt_dir(), "meta.json")


def _ensure_dir():
    d = kvrt_dir()
    try:
        os.makedirs(d, exist_ok=True)
    except OSError as e:
        raise RuntimeError("无法创建 Kaspersky 目录 %s：%s" % (d, e)) from e
    return d


def _set(**kw):
    with _lock:
        _state.update(kw)


def _log(msg, on_log=None):
    with _lock:
        _state["log"].append(msg)
        del _state["log"][:-40]
    if on_log:
        try:
            on_log(msg)
        except Exception:
            pass


# ---------------- 本地 / 远端元数据 ----------------

def local_meta():
    try:
        with open(meta_path(), "r", encoding="utf-8") as f:
            m = json.load(f)
        return m if isinstance(m, dict) else {}
    except (OSError, ValueError):
        return {}


def remote_meta(timeout=30, retries=3):
    """HEAD 拿 ETag / Last-Modified / Content-Length。失败抛 RuntimeError。
    用途：① 部署前知道总大小（进度分母）② 更新检查不下载整包。"""
    last = None
    for i in range(retries):
        try:
            req = urllib.request.Request(KVRT_URL, method="HEAD", headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return {
                    "etag": (r.headers.get("ETag") or "").strip(),
                    "last_modified": (r.headers.get("Last-Modified") or "").strip(),
                    "size": int(r.headers.get("Content-Length") or 0),
                }
        except urllib.error.HTTPError as e:
            raise RuntimeError("Kaspersky 下载源返回 HTTP %s" % e.code) from e
        except (OSError, ValueError, http.client.HTTPException) as e:
            last = e
            time.sleep(2 ** (i + 1))
    raise RuntimeError("无法连接 Kaspersky 下载源：%s" % last)


def age_days():
    m = local_meta()
    ts = m.get("downloaded_at")
    if not isinstance(ts, (int, float)):
        return None
    return round((time.time() - ts) / 86400.0, 2)


def needs_update(max_age_days=MAX_AGE_DAYS, timeout=30):
    """只查不下载。返回 {'has_update': bool, 'reason': str, 'remote': {...}, 'local': {...}}。"""
    local = local_meta()
    if not available():
        return {"has_update": True, "reason": "引擎未部署", "remote": {}, "local": local}
    remote = remote_meta(timeout=timeout)
    if local.get("etag") and remote["etag"] and local["etag"] == remote["etag"]:
        return {"has_update": False, "reason": "远端包与本地相同", "remote": remote, "local": local}
    if local.get("last_modified") and remote["last_modified"] and local["last_modified"] == remote["last_modified"]:
        return {"has_update": False, "reason": "远端包与本地相同", "remote": remote, "local": local}
    a = age_days()
    if a is not None and a < max_age_days and local.get("etag"):
        # 远端确实变了，但本地包还新：不为了几小时的库差距再下 165 MB
        return {"has_update": False, "reason": "本地包龄 %.1f 天，未到 %d 天更新门槛" % (a, max_age_days),
                "remote": remote, "local": local}
    return {"has_update": True, "reason": "远端已有新版本", "remote": remote, "local": local}


# ---------------- 可用性 / 版本 ----------------

def available():
    """二进制存在且可执行（普通用户 X_OK）。不跑 --version（每次扫描前再跑代价不必要）。"""
    try:
        p = kvrt_bin()
        return os.path.isfile(p) and os.access(p, os.X_OK) and os.path.getsize(p) > 0
    except OSError:
        return False


# ---- KSN 云引擎连通性 ----
# KVRT 不暴露 KSN 会话状态：stdout 的「Network is unavailable!」在有网/无网两组对照里逐字相同（测试机
# unshare -n 实验），.klr 报告也无引擎来源字段。唯一诚实的证据是：KVRT 实际会连的两个端点 TCP 可达。
# 探测结果缓存 5 分钟：首页每 2s 轮询 /overview，不能每次都连。
# 文案：UI 写「已连接」而不是「可达」——用户不区分这两词（用户 m06709）。本函数的职责是让「已连接」配得上。
KSN_ENDPOINTS = (("click.kaspersky.com", 443), ("ksn.kaspersky-labs.com", 443))
KSN_PROBE_TIMEOUT = 3.0
KSN_CACHE_TTL = 300.0
_ksn_cache = {"ts": 0.0, "ok": False}


def _tcp_reachable(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def ksn_reachable(force=False):
    """任一 KSN 端点 TCP 可达即 True。任何一端点通就算：两个域名指向同一后端的不同入口。"""
    now = time.monotonic()
    if not force and (now - _ksn_cache["ts"]) < KSN_CACHE_TTL:
        return _ksn_cache["ok"]
    ok = False
    for host, port in KSN_ENDPOINTS:
        if _tcp_reachable(host, port, KSN_PROBE_TIMEOUT):
            ok = True
            break
    _ksn_cache["ts"], _ksn_cache["ok"] = now, ok
    return ok


# ---- KVRT 三协议同意（EULA / 隐私政策 / KSN 声明） ----
# 官方命令行文档（support.kaspersky.com/kvrt-for-linux/2026/269475）：
#   -accepteula  Automatically accept the End User License Agreement, the Privacy Policy, and the KSN Statement.
#   silent 模式必须带 -accepteula，三个协议绑定在一起无法拆开拒绝。
# KSN 参与者会把「用户电脑上检测到的对象信息」发给卡巴斯基做分析和信誉库（同站 269465）。
# 所以：未经用户明确同意，本模块不得 fork kvrt。闸放在 scan_paths 入口（单点覆盖手动扫描 / 落地监控补扫 / 任何未来入口）。
# 同意状态由 server 注入（本模块不 import server），避免循环依赖。
_consent_fn = None


def set_consent_fn(fn):
    """注入「是否已同意三协议」的查询函数（返回 bool）。传 None 清除。"""
    global _consent_fn
    _consent_fn = fn


def consent_granted():
    return bool(_consent_fn()) if _consent_fn is not None else False


CONSENT_REQUIRED = "尚未同意 Kaspersky 最终用户许可协议、隐私政策与 KSN 声明"


def version():
    """本地包版本（如 26.0.7.0）。优先 meta.json（部署时记录）；旧 meta 没有时从 kvrt.run 头部 grep：
    Makeself 包的头部是一段 POSIX shell，里面引用 product 目录名（含版本号）；读前 64 KB 不执行、不解包。"""
    m = local_meta()
    v = m.get("version")
    if isinstance(v, str) and v:
        return v
    try:
        with open(kvrt_bin(), "rb") as f:
            head = f.read(65536).decode("utf-8", "replace")
        mm = re.search(r"kvrt[_-]??(\d+\.\d+\.\d+\.\d+)", head, re.I)
        return mm.group(1) if mm else ""
    except OSError:
        return ""


def bases_date():
    """病毒库日期（KVRT 把库打在包里，库日期 = 包的「新鲜度」）。实机：stdout 有 'Databases release date: 17.12.2026 13:09'。
    部署时从 --noexec 探测一次写入 meta.bases_date；没有就空串。"""
    m = local_meta()
    v = m.get("bases_date")
    return v if isinstance(v, str) else ""


def probe_version(timeout=180):
    """部署后探测版本号 + 病毒库日期：--noexec 解包 → 读 bin/ 下的版本标记 → 清理。
    实机验证：解包 263 MB 约 10 秒；KVRT 把版本写在 kvrt_runner.sh 同级的 settings.dat / 二进制 --version 输出。
    省事且不依赖内部文件名：跑一次 -h（无 EULA 不扫，退出码 1 但会打印 compver 行）。"""
    import shutil
    import subprocess
    import tempfile
    workroot = os.path.join(kvrt_dir(), "work")
    try:
        os.makedirs(workroot, exist_ok=True)
    except OSError:
        return {}, ""
    target = tempfile.mkdtemp(prefix="kvp-", dir=workroot)
    try:
        os.rmdir(target)
    except OSError:
        pass
    try:
        proc = subprocess.run([kvrt_bin(), "--allowuser", "--noexec", "--noprogress", "--target", target],
                              capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        unpack_out = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
        mm = re.search(r"Kaspersky Virus Removal Tool (\d+(?:\.\d+)+) for Linux", unpack_out)
        ver = mm.group(1) if mm else ""
        # 病毒库日期：KVRT 把它打印在扫描 stdout；-h 也可能打印。拿不到就留空，首次扫描后补。
        md = re.search(r"Databases release date:\s*([0-9]{2}\.[0-9]{2}\.[0-9]{4}(?:\s+[0-9]{2}:[0-9]{2})?)", unpack_out)
        return {"version": ver, "bases_date": md.group(1) if md else ""}, unpack_out[-300:]
    except (OSError, subprocess.SubprocessError) as e:
        return {}, repr(e)[:200]
    finally:
        shutil.rmtree(target, ignore_errors=True)


# ---------------- 部署 / 更新 ----------------

def _download_resumable(url, dest, total, on_log=None, timeout=READ_TIMEOUT):
    """断点续传下载到 dest。服务端返回 206 时追加，200 时重写（远端包变了）。
    失败按已落盘字节续传，最多 MAX_RESUME 次。"""
    attempts = 0
    while True:
        have = os.path.getsize(dest) if os.path.exists(dest) else 0
        if total and have >= total:
            return have
        headers = {"User-Agent": UA}
        if have:
            headers["Range"] = "bytes=%d-" % have
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                code = r.status
                if have and code != 206:
                    # 服务端忽略了 Range（或包已变）→ 从头重写
                    have = 0
                    mode = "wb"
                else:
                    mode = "ab" if have else "wb"
                with open(dest, mode) as f:
                    while True:
                        chunk = r.read(CHUNK)
                        if not chunk:
                            break
                        f.write(chunk)
                        have += len(chunk)
                        _set(received=have, total=total)
                        if total and have > total:
                            raise RuntimeError("下载字节数超过远端声明大小（%d > %d）" % (have, total))
            got = os.path.getsize(dest)
            if total and got < total:
                raise RuntimeError("连接中断（%d/%d 字节）" % (got, total))
            return got
        except urllib.error.HTTPError as e:
            if e.code == 416:  # Range 不可满足：本地 .part 已超过远端大小 → 作废重下
                try:
                    os.remove(dest)
                except OSError:
                    pass
                attempts += 1
                if attempts >= 3:
                    raise RuntimeError("断点续传被服务端拒绝（HTTP 416）") from e
                continue
            raise RuntimeError("下载失败：HTTP %s" % e.code) from e
        except (OSError, ValueError, http.client.HTTPException) as e:
            attempts += 1
            if attempts >= MAX_RESUME:
                raise RuntimeError("下载失败（已重试 %d 次）：%s" % (attempts, e)) from e
            _log("下载中断（%s），%d 秒后续传…" % (str(e)[:80], min(2 ** min(attempts, 5), 30)), on_log)
            time.sleep(min(2 ** min(attempts, 5), 30))


def deploy(on_log=None, timeout=READ_TIMEOUT):
    """同步：远端拉取 → 校验 → 原子替换。返回 (ok, info)。
    调用方（API）应放到后台线程里跑：165 MB 在 190~300 KB/s 下要 10~15 分钟。"""
    with _lock:
        if _state["running"]:
            return False, {"error": "引擎部署已在进行中"}
        _state.update(running=True, phase="check", received=0, total=0,
                      started=int(time.time()), finished=None, error="", log=[])
    try:
        _ensure_dir()
        _log("检查远端引擎包…", on_log)
        remote = remote_meta(timeout=timeout)
        if not remote["size"]:
            raise RuntimeError("远端未返回 Content-Length，无法校验完整性")
        _set(phase="download", total=remote["size"], received=0)
        _log("开始下载 Kaspersky Anti-Virus（%.0f MB，支持断点续传）…" % (remote["size"] / 1048576), on_log)
        part = part_path()
        got = _download_resumable(KVRT_URL, part, remote["size"], on_log=on_log, timeout=timeout)
        _set(phase="verify")
        if got != remote["size"]:
            raise RuntimeError("下载大小不符（%d != %d）" % (got, remote["size"]))
        _log("校验通过（%.0f MB）" % (got / 1048576), on_log)
        _set(phase="install")
        os.chmod(part, os.stat(part).st_mode | stat.S_IXUSR | stat.S_IXGRP)
        os.replace(part, kvrt_bin())   # 原子替换：扫描中不会读到半个文件
        meta = {
            "etag": remote["etag"],
            "last_modified": remote["last_modified"],
            "size": remote["size"],
            "downloaded_at": int(time.time()),
            "source": KVRT_URL,
        }
        # 探测版本号（26.0.7.0）与病毒库日期：解包 263 MB 约 10 秒，失败不影响部署成功
        _log("读取引擎版本…", on_log)
        probed, perr = probe_version()
        meta.update({k: v for k, v in probed.items() if v})
        with open(meta_path(), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False)
        _log("部署完成" + ("（KVRT %s）" % meta["version"] if meta.get("version") else ""), on_log)
        _set(phase="done", finished=int(time.time()), last_ok=True)
        return True, {"size": remote["size"], "etag": remote["etag"], "secs": round(time.time() - _state["started"], 1),
                      "version": meta.get("version", ""), "bases_date": meta.get("bases_date", "")}
    except Exception as e:  # 任何失败都收敛，绝不让调用方崩
        _log("部署失败：" + str(e), on_log)
        _set(phase="failed", finished=int(time.time()), last_ok=False, error=str(e))
        return False, {"error": str(e)}
    finally:
        _set(running=False)


def update(on_log=None, max_age_days=MAX_AGE_DAYS, timeout=READ_TIMEOUT):
    """按包龄门槛更新：远端未变 / 本地包还新 → 不下载。返回 (ok, info)。"""
    try:
        chk = needs_update(max_age_days=max_age_days, timeout=timeout)
    except RuntimeError as e:
        return False, {"error": str(e)}
    if not chk["has_update"]:
        _log("无需更新：%s" % chk["reason"], on_log)
        return True, {"latest": True, "changed": False, "reason": chk["reason"]}
    ok, info = deploy(on_log=on_log, timeout=timeout)
    info["changed"] = ok
    return ok, info


# ---------------- 状态 ----------------

def status():
    """给 /components、设置页、部署进度轮询用。"""
    with _lock:
        st = dict(_state)
        st["log"] = list(st["log"])[-12:]
    m = local_meta()
    st["available"] = available()
    st["version"] = version()
    st["age_days"] = age_days()
    st["size"] = m.get("size") or (os.path.getsize(kvrt_bin()) if st["available"] else 0)
    st["last_modified"] = m.get("last_modified") or ""
    st["etag"] = m.get("etag") or ""
    st["bases_date"] = bases_date()
    st["path"] = kvrt_bin()
    st["memory_mb"] = 0  # 无常驻进程
    return st


# ---------------- 扫描 ----------------

# 只在定时全盘档跑（方案 P1）；单次超时按文件数线性放大，下限 10 分钟上限 6 小时
SCAN_TIMEOUT_BASE = 600
SCAN_TIMEOUT_PER_FILE = 0.05
SCAN_TIMEOUT_MAX = 6 * 3600
# 单次最多交给 KVRT 的文件数（避免命令行超长；超过就分批）
BATCH = 2000

_scan_lock = threading.Lock()
DIR_BATCH = 256
CUSTOM_BYTES = 64 * 1024


def _custom_budget(workroot):
    # 为固定参数、脚本包装层和临时目录留余量；每个 argv/env 项另计 NUL 和指针。
    try:
        limit = os.sysconf('SC_ARG_MAX')
    except (AttributeError, ValueError, OSError):
        limit = 128 * 1024
    env = sum(len(os.fsencode(k + '=' + v)) + 9 for k, v in os.environ.items())
    fixed = 16384 + len(os.fsencode(kvrt_bin())) + 2 * len(os.fsencode(os.path.abspath(workroot)))
    return min(CUSTOM_BYTES, limit - env - fixed)


CANCELLED = "KVRT 扫描已取消"   # 调用方用 stats["cancelled"] 判定，不做字符串比对（文案可改）


class _DirBudgetError(ValueError):
    """单目录参数超预算：调用方直接透出这条文案，不套「KVRT 扫描失败：」前缀。"""


def _batches(paths, workroot, cancel_event):
    # 按目录分批（默认）。每批给 KVRT 的是目录而非文件，让它自己遍历（C++ 实现，比逐文件快几个量级）。
    #
    # 为什么不用旧的「每 2000 文件一批」：生产机 435k 文件散在大量单文件目录时，一批 2000 文件能横跨
    # 上千个目录，_run_kvrt 每目录一个 -custom → KVRT 每目录一次扫描上下文初始化，再加上每批重新
    # 解包 400MB 二进制 + 加载库。4.2.51 实测 12 分钟/批，218 批推算 23h。
    # 按目录分批后：批内目录数受 DIR_BATCH 和 argv 预算双重约束，每批 KVRT 只初始化一次上下文。
    #
    # 只重排候选文件；不合并祖先，也不解析链接（保持既有约定）。保留每批文件数用于原超时公式。
    # RUNIU_KVRT_DIR_PLAN=0 可退回旧的按文件切批（应急开关，不宣传）。
    if os.environ.get('RUNIU_KVRT_DIR_PLAN') == '0':
        for i in range(0, len(paths), BATCH):
            yield paths[i:i + BATCH]
        return

    groups = {}
    for p in paths:
        if cancel_event is not None and cancel_event.is_set():
            return
        groups.setdefault(os.path.dirname(p), []).append(p)
    budget = _custom_budget(workroot)
    batch, count, used = [], 0, 0
    for directory, files in groups.items():
        cost = len(b'-custom') + len(os.fsencode(directory)) + 2 * 9
        if cost > budget:
            raise _DirBudgetError('KVRT 单目录参数超过安全预算')
        if count >= DIR_BATCH or used + cost > budget:
            yield batch
            batch, count, used = [], 0, 0
        batch.extend(files)
        count += 1
        used += cost
    if batch:
        yield batch


def scan_paths(paths, on_process=None, on_log=None, workroot=None, *, stats=None, cancel_event=None):
    """对给定文件列表跑一次 KVRT（非 root、只读、不处置）。返回 (hits, err)。
    hits: {path: {"name": 威胁名, "sev": "high"|"medium", "detail": str}}
    err:  非空表示引擎级失败（超时 / 不可执行 / 报告不可读）；逐文件失败不进 err。

    实现要点（方案 P1 + 实机验证后修正）：
    - --target 必须指向一个不存在的目录（KVRT 自己创建并自清理），每批一个新目录避免冲突
    - -customonly -custom "<dir>"：只扫指定目录；-silent 只检测不处置；不加 -processlevel 绝不动文件
    - -d 指定报告目录；-dontencrypt 让报告可读；-details 输出明细
    - 超时：按文件数线性放大；超时后 kill 进程树，报告目录留给 parse_report 尽力而为
    - 任何异常收敛成 err 字符串，绝不抛给调用方（引擎失败不阻塞其他引擎）
    """
    # attempted 是已启动进程对应的候选数，不是完成数。报告只提取检出，无法证明逐文件覆盖。
    paths = [p for p in dict.fromkeys(paths or []) if p]
    if stats is None:
        stats = {}
    stats.update(requested=len(paths), attempted=0, verified=0, unknown=len(paths), coverage="unknown")
    if not paths:
        return {}, ""
    if not available():
        return {}, "Kaspersky 未部署"
    if not consent_granted():
        # 未同意就不 fork：-accepteula 会替用户接受 KSN（上传检测对象信息），不能默认代签。
        # 放在 available() 之后：未部署时先报部署问题（部署本身不需要同意，只下载不上传）
        return {}, CONSENT_REQUIRED
    hits = {}
    with _scan_lock:
        try:
            return _scan_locked(paths, stats, cancel_event, on_process, on_log, workroot, hits)
        except _DirBudgetError as e:
            return hits, str(e)
        except Exception as e:  # 后续批准备、解析失败不能抹掉先前批次的证据
            return hits, "KVRT 扫描失败：%s" % e


def _scan_locked(paths, stats, cancel_event, on_process, on_log, workroot, hits_all):
    import shutil
    import tempfile

    workroot = workroot or os.path.join(kvrt_dir(), "work")
    try:
        os.makedirs(workroot, exist_ok=True)
    except OSError as e:
        return {}, "无法创建扫描工作目录：%s" % e
    err_all = ""
    for batch in _batches(paths, workroot, cancel_event):
        if cancel_event is not None and cancel_event.is_set():
            break
        if not available():  # 批间可能被 update 替换/删除
            err_all = err_all or "Kaspersky 在扫描中被移除"
            break
        # KVRT 要求 --target 目录事先不存在
        target = tempfile.mkdtemp(prefix="kvt-", dir=workroot)
        try:
            os.rmdir(target)
        except OSError:
            pass
        rdir = tempfile.mkdtemp(prefix="kvr-", dir=workroot)
        try:
            hits, err = _run_kvrt(batch, target, rdir, on_process=on_process, on_log=on_log,
                                  stats=stats, cancel_event=cancel_event)
            # 目录扫描还可能报告同级未选文件、子目录及其它批次的对象。
            hits_all.update((p, hits[p]) for p in batch if p in hits)
            if err:
                err_all = err_all or err
        finally:
            for d in (target, rdir):
                shutil.rmtree(d, ignore_errors=True)
    if cancel_event is not None and cancel_event.is_set():
        stats["cancelled"] = True
        return hits_all, err_all or CANCELLED
    return hits_all, err_all


def _run_kvrt(batch, target, rdir, on_process=None, on_log=None, *, stats=None, cancel_event=None):
    """跑一批。按目录分组后 -custom 传目录：KVRT **只接受目录**（传文件报「未找到对象」），且
    多目录必须**每个目录一个 -custom**——用分号拼接时 KVRT 静默 ProcessedObjects=0（4.2.0~4.2.4
    全盘扫描多目录时 KVRT 阶段实际失效，2026-12-17 测试机实机复现）。"""
    import subprocess

    dirs = sorted({os.path.dirname(p) for p in batch})
    timeout = min(SCAN_TIMEOUT_MAX, SCAN_TIMEOUT_BASE + SCAN_TIMEOUT_PER_FILE * len(batch))
    cmd = [
        kvrt_bin(),
        "--allowuser",
        "--target", target,
        "--",
        "-accepteula", "-silent", "-customonly",
    ]
    for d in dirs:
        cmd += ["-custom", d]
    cmd += [
        "-d", rdir,
        "-dontencrypt", "-details",
    ]
    _log("KVRT 候选 %d 个文件（%d 个目录），超时 %d 分钟" % (len(batch), len(dirs), timeout // 60), on_log)
    if cancel_event is not None and cancel_event.is_set():
        if stats is not None:
            stats["cancelled"] = True
        return {}, CANCELLED
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, start_new_session=True)
    except OSError as e:
        return {}, "Kaspersky 无法启动（%s）" % e
    if stats is not None:
        stats["attempted"] += len(batch)
    if on_process:
        try:
            on_process(proc)
        except Exception:
            pass
    out = b""
    try:
        deadline = time.monotonic() + timeout
        while True:
            if cancel_event is not None and cancel_event.is_set():
                _kill_tree(proc)
                try:
                    proc.communicate(timeout=10)
                except (OSError, subprocess.TimeoutExpired):
                    pass
                if stats is not None:
                    stats["cancelled"] = True
                return parse_report(rdir), CANCELLED
            try:
                wait = timeout if cancel_event is None else min(1, deadline - time.monotonic())
                out, _ = proc.communicate(timeout=wait)
                break
            except subprocess.TimeoutExpired:
                if cancel_event is None or time.monotonic() >= deadline:
                    raise
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        try:
            out, _ = proc.communicate(timeout=10)
        except Exception:
            pass
        hits = parse_report(rdir)
        return hits, "Kaspersky 扫描超时（%d 分钟），已终止" % (timeout // 60)
    finally:
        if on_process:
            try:
                on_process(None)
            except Exception:
                pass
    rc = proc.returncode
    hits = parse_report(rdir)
    # Control.cancel 可能在 communicate 返回前已 terminate，负退出码不是引擎失败。
    if cancel_event is not None and cancel_event.is_set() and rc < 0:
        if stats is not None:
            stats["cancelled"] = True
        return hits, CANCELLED
    # 实机：KVRT 26.0.7.0 有检出也返回 0（不是 clamscan 的 1 约定）；非 0 才是引擎级错误
    if rc != 0:
        _log("KVRT 退出码 %d：%s" % (rc, out[-400:].decode("utf-8", "replace")), on_log)
        return hits, "Kaspersky 异常退出（码 %d）" % rc
    return hits, ""


def _kill_tree(proc):
    import signal
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=5)
    except Exception:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            pass


def parse_report(rdir):
    """解析 KVRT 报告目录 → {path: {"name", "sev", "detail"}}。

    实机验证（KVRT 26.0.7.0 for Linux，2026-12-17）：-d 目录下 Reports/ 产出两种 .klr（XML，UTF-8 BOM）：
      - details_<ts>.klr：<DetailedReport><Block Type="Scan"><Event Action="Detected" Object="/abs/path" Info="EICAR-Test-File"/>
      - report_<ts>.klr  ：<Report><EventBlocks><Block0><Event1 Action="Detected" Object="..." Info="..."/>
    两者都取；以 Object 为键，Info 为威胁名。Action="Checked"/Info="OK" 是干净文件，不计。
    EICAR 两个都检出、safe.txt 不误报、退出码 0（有检出也是 0，不是 clamscan 的 1 约定）。
    """
    hits = {}
    # 实机：-d 目录下的 Reports/*.klr 才是报告（同级还有 Quarantine/Traces/Anomalies 等非报告子目录）
    for sub in (rdir, os.path.join(rdir, "Reports")):
        try:
            names = sorted(os.listdir(sub))
        except OSError:
            continue
        for name in names:
            if not name.endswith(".klr"):
                continue
            p = os.path.join(sub, name)
            try:
                if not os.path.isfile(p) or os.path.getsize(p) == 0:
                    continue
                with open(p, "rb") as f:
                    data = f.read(16 * 1024 * 1024)
            except OSError:
                continue
            text = _decode(data)
            if text:
                hits.update(_parse_klr_events(text))
    return hits


def _decode(data):
    """KVRT 报告是 UTF-8 BOM；保守兼容 UTF-16LE（Windows 血统）。返回无 NUL 的文本或 None。"""
    for enc in ("utf-8-sig", "utf-16-le", "utf-16"):
        try:
            t = data.decode(enc)
        except UnicodeDecodeError:
            continue
        if t.count("\x00") < max(1, len(t) // 100):
            return t
    return None


def _parse_klr_events(text):
    """从 .klr XML 文本提取 Action="Detected" 的 (Object, Info)。用正则而非 ElementTree：
    KVRT 的 Info 值含 &#x20; 等实体、Object 含中文/空格，ElementTree 对 BOM+非标准实体容错差。"""
    hits = {}
    for m in re.finditer(r'<Event\b([^>]*)/?>', text):
        attrs = m.group(1)
        if not re.search(r'Action="Detected"', attrs):
            continue
        obj = re.search(r'Object="([^"]*)"', attrs)
        info = re.search(r'Info="([^"]*)"', attrs)
        if not obj or not info:
            continue
        path = _xml_unescape(obj.group(1))  # 尾空格可能是文件名的一部分
        name = _xml_unescape(info.group(1)).strip()
        if path.startswith("/") and name and name.lower() != "ok":
            hits[path] = {"name": name, "sev": "high", "detail": "KVRT " + name}
    return hits


def _xml_unescape(s):
    import html
    return html.unescape(s) if s else s
