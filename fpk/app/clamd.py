#!/usr/bin/env python3
"""Runiu Antivirus（儒牛安全） V3 · ClamAV 集成层（Elastic Defend 同款引擎）。

为什么是 ClamAV：Elastic Defend 的 Linux 恶意软件防护（malware protection）底层就是 ClamAV
（Elastic 官方博客 2023 "Defend against malware with Elastic Defend" 明确 "built on ClamAV"）。
直接内嵌 ClamAV = 拿到与 Elastic Security 相同的检测能力，但不带 Fleet/ES/Agent 这层壳。

设计约束：
- 非 root：二进制与签名库都在 $TRIM_PKGVAR/appdata/cav/ 下，证书目录用 CVD_CERTS_DIR 环境变量指向
  （libclamav 用 secure_getenv 读，非 setuid 进程有效）
- 不开放端口：clamd 只监听 unix socket（LocalSocket），Python 用 INSTREAM 协议把文件流过去，
  不用 --fdpass（需要同 uid 且 clamd 以同一用户跑，fdpass 在部分内核配置下会被拒）
- 不联网：只有用户点「更新病毒库」或定时更新时才运行 freshclam，且只访问 database.clamav.net
- 轻量：clamd 常驻 RSS ≈ 1GB（3.6M 签名的固有开销），可选「按需启动」模式：扫描前起、空闲 N 分钟后停
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from perf import dir_fingerprint, mtime_cached  # noqa: E402
from threadname import NamedThread  # noqa: E402

CAV_DIR = os.environ.get("DEFEND_CAV_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "cav")
# 可变数据（签名库 / sock / 日志 / 临时）一律归 $TRIM_PKGVAR/appdata/cav：APPDEST 在升级时会被整个替换，
# 放那里 = 每次升级都重下 100MB+ 病毒库（测试机 3.2.1→3.2.2 实测）。dev 模式下退回 cav/ 同级。
_APPDATA = os.path.join(os.environ.get("TRIM_PKGVAR") or os.path.join(os.path.dirname(CAV_DIR), "var"), "appdata", "cav")
DB_DIR = os.environ.get("DEFEND_CAV_DB") or os.path.join(_APPDATA, "db")
RUN_DIR = os.environ.get("DEFEND_CAV_RUN") or os.path.join(_APPDATA, "run")
TMP_DIR = os.environ.get("DEFEND_CAV_TMP") or os.path.join(_APPDATA, "tmp")
SOCK = os.path.join(RUN_DIR, "clamd.sock")
_CERTS_DIR = os.path.join(CAV_DIR, "certs")
# 包内 certs 目录（ClamAV 1.4 CVD 证书校验）。指向系统二进制（apt 安装）时目录不存在，
# 此时必须不设 CVD_CERTS_DIR，让 clamd 用发行版自带的信任路径，否则启动即失败。
_BASE_ENV = dict(os.environ, LD_LIBRARY_PATH=CAV_DIR)
ENV = dict(_BASE_ENV, CVD_CERTS_DIR=_CERTS_DIR) if os.path.isdir(_CERTS_DIR) else _BASE_ENV
MIRROR = os.environ.get("DEFEND_CAV_MIRROR", "database.clamav.net")

# ---- 第三方签名库（SaneSecurity，免费免账号，HTTPS 镜像 + GPG 签名，freshclam 自动验签）----
# 文档《多引擎整合方案》P0。只列误报低、NAS 场景相关的子集；spam 类不列（NAS 不收邮件）。
# 单个库体积/签名数来自 2026-12-17 ftp.swin.edu.au 实测；mem_mb 是加载进 clamd 后的粗估增量。
THIRD_PARTY_MIRROR = os.environ.get("DEFEND_SS_MIRROR", "https://ftp.swin.edu.au/sanesecurity")
THIRD_PARTY_CATALOG = (
    # (id, 文件名, 设置页文案, 类别, 实测 KB, 签名数, mem_mb)
    ("foxhole", "foxhole_all.ndb", "Foxhole 全部（文档/脚本漏洞利用特征）", "foxhole", 6, 101, 2),
    ("foxhole_js", "foxhole_js.ndb", "Foxhole JS（混淆 JavaScript）", "foxhole", 1, 4, 1),
    ("jurlbla", "jurlbla.ndb", "URL 黑名单 A（钓鱼/挂马站点链接）", "phish", 85, 677, 4),
    ("phish", "phish.ndb", "Phish（钓鱼页面特征）", "phish", 4765, 30000, 60),
    ("scam", "scam.ndb", "Scam（诈骗文案特征）", "phish", 1962, 20000, 30),
    ("badmacro", "badmacro.ndb", "Badmacro（Office 恶意宏）", "malware", 113, 900, 3),
    ("porcupine", "porcupine.ndb", "Porcupine（恶意脚本/下载器）", "malware", 89, 600, 3),
    ("rogue", "rogue.hdb", "Rogue（流氓软件哈希）", "malware", 126, 1156, 2),
    ("ftm", "sanesecurity.ftm", "文件类型魔数补充（配合上面库识别）", "ftm", 12, 186, 0),
)
THIRD_PARTY_BY_ID = {c[0]: c for c in THIRD_PARTY_CATALOG}
# 默认启用：小体积 + 低误报。phish/scam 体积大，默认关（内存 <4GB 机器按需开）
THIRD_PARTY_DEFAULT = ("foxhole", "foxhole_js", "jurlbla", "badmacro", "porcupine", "rogue", "ftm")
# DetectPUA 排除类别（误报多 / NAS 场景无意义）；PUA 命中由 engine 层记 suspicious 不记 malicious
PUA_EXCLUDE = ("Packer", "PWTool", "NetTool", "RemoteAdmin", "Tool", "Archive", "Java")

# 设置读取回调：server.settings 会订阅三方库开关，clamd 不反向 import server（避免循环）
_settings_loader = None


def set_settings_loader(fn):
    """server 启动时注入 settings()，clamd 据此生成 freshclam.conf 的 DatabaseCustomURL。"""
    global _settings_loader
    _settings_loader = fn


def thirdparty_selected():
    """返回当前设置勾选的第三方库 id 列表（过滤掉未知 id）。设置不可用时退回默认子集。"""
    sel = None
    if _settings_loader:
        try:
            sel = _settings_loader().get("av_thirdparty")
        except Exception:  # noqa: BLE001
            sel = None
    if sel is None:
        return list(THIRD_PARTY_DEFAULT)
    return [c[0] for c in THIRD_PARTY_CATALOG if c[0] in set(sel or ())]


def thirdparty_enabled():
    return bool(thirdparty_selected())


def apply_thirdparty_selection(selected):
    """用户改了勾选：把不再勾选的库文件从 DB_DIR 移除（否则 clamd 仍会加载），返回移除列表。
    新勾选的库由下一次 update() 拉取（freshclam.conf 已按新勾选生成）。不 reload clamd：并发任务可能还在用。"""
    removed = []
    keep = {THIRD_PARTY_BY_ID[c][1] for c in selected}
    try:
        names = os.listdir(DB_DIR)
    except OSError:
        return removed
    known = {c[1] for c in THIRD_PARTY_CATALOG}
    for n in names:
        base = n[:-4] if n.endswith(".sig") and n[:-4] in known else n
        if base in known and base not in keep:
            try:
                os.remove(os.path.join(DB_DIR, n))
                removed.append(n)
            except OSError:
                pass
    return removed


def thirdparty_status():
    """每个已勾选库的落盘状态（已下载/签名数/大小），供设置页展示。"""
    out = []
    for cid in thirdparty_selected():
        c = THIRD_PARTY_BY_ID[cid]
        p = os.path.join(DB_DIR, c[1])
        try:
            size = os.path.getsize(p)
            sigs = 0
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                sigs = sum(1 for ln in f if ln.strip() and not ln.startswith("#"))
            out.append({"id": cid, "label": c[2], "file": c[1], "category": c[3], "size": size, "sigs": sigs,
                        "installed": True, "updated": int(os.path.getmtime(p))})
        except OSError:
            out.append({"id": cid, "label": c[2], "file": c[1], "category": c[3], "size": 0, "sigs": 0,
                        "installed": False, "updated": 0})
    return out


def thirdparty_catalog():
    """设置页：全部可选库 + 默认勾选 + 预估内存。"""
    return [{"id": c[0], "label": c[2], "file": c[1], "category": c[3], "size_kb": c[4], "sigs": c[5], "mem_mb": c[6],
             "default": c[0] in THIRD_PARTY_DEFAULT} for c in THIRD_PARTY_CATALOG]


def is_pua(signature):
    """ClamAV PUA 签名形如 'PUA.Win.Trojan.X' 或 'PUA.Pack.Tool.Y'。"""
    return bool(signature) and signature.startswith("PUA.")

# INSTREAM 单次发送块大小与超时
CHUNK = 64 * 1024
INSTREAM_TIMEOUT = 30
MAX_STREAM = int(os.environ.get("DEFEND_CAV_MAX_STREAM", 200 * 1024 * 1024))

# clamd 内部限制（_write_conf 写进 clamd.conf 的就是这几个；precheck_limits 用同一份，两边永不漂移）。
# 这些是 clamd 对「递归展开后」的限制，不是对外层文件大小的限制——撞上后 clamd **静默截断**并返回
# `stream: OK`，与真干净完全不可区分（4.2.48 测试机三样本实测：450MB 展开 / 20 层嵌套 / 15000 条目
# 全部 OK，日志零提示）。所以必须在发送前预判：可能被截断的文件不能进扫描缓存。
CLAM_MAX_SCAN_SIZE = 400 * 1024 * 1024
CLAM_MAX_FILES = 10000
CLAM_MAX_RECURSION = 14
# 预判阈值打 0.9 折：clamd 的计数含内嵌 normalizations，边界附近宁可多标 partial 也不漏
_PRECHECK_SCAN_RATIO = 0.9
_PRECHECK_FILES_RATIO = 0.9
# 首层条目里出现这些扩展名 = 还会再解一层 → 展开大小/深度外层看不到，一律 partial
CONTAINER_EXTS = (".zip", ".rar", ".7z", ".jar", ".docx", ".pptx", ".xlsx", ".apk", ".ipa",
                 ".tar", ".gz", ".tgz", ".bz2", ".xz", ".iso", ".cab", ".msi", ".dmg", ".war", ".ear",
                 ".odt", ".ods", ".odp", ".epub")   # tuple：str.endswith 不接受 frozenset
# rar / 7z 我们没有便宜的办法读目录（需要 unrar/7z 二进制），头部签名命中就标 partial
_RAR_SIG = (b"Rar!\x1a\x07",)
_7Z_SIG = (b"7z\xbc\xaf\x27\x1c",)

_bin_lock = threading.Lock()
_proc = None
_proc_lock = threading.Lock()


def available():
    """二进制是否随包存在。"""
    return all(os.path.exists(os.path.join(CAV_DIR, b)) for b in ("clamd", "clamscan", "freshclam"))


def latest_daily(timeout=6):
    """查上游最新 daily 序号（只查不下载）。freshclam 同款：DNS TXT current.cvd.clamav.net，
    响应形如 "1.4.7:63:28212:..." 第 3 段即最新 daily。失败抛异常，由调用方容错。"""
    # 纯 socket 实现 TXT 查询，避免引入 dnspython 依赖
    q = b"\x00"  # 无问题
    tid = os.urandom(2)
    name = b"".join(bytes([len(l)]) + l.encode() for l in "current.cvd.clamav.net".split(".")) + b"\x00"
    query = tid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + name + b"\x00\x10\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(query, ("223.5.5.5", 53))
        data, _ = s.recvfrom(512)
    finally:
        s.close()
    # 解析 TXT RDATA：跳过 header+question，找 type=16 的 answer
    i = 12
    while data[i]:  # skip question name
        if data[i] & 0xC0:
            i += 2
            break
        i += data[i] + 1
    else:
        i += 1
    # question tail (type+class) + answer name+type+class+ttl
    i += 4
    while True:
        if data[i] & 0xC0:
            i += 2
        else:
            i += data[i] + 1
            continue
        break
    rtype = int.from_bytes(data[i:i + 2], "big")
    i += 10  # type(2)+class(2)+ttl(4)，到 RDLENGTH
    if rtype != 16:
        raise RuntimeError("unexpected record type %d" % rtype)
    rdlen = int.from_bytes(data[i:i + 2], "big")
    i += 2
    raw = data[i:i + rdlen]
    # TXT RDATA：首字节是字符串长度，其后是文本
    slen = raw[0]
    txt = raw[1:1 + slen].decode(errors="replace")
    parts = txt.split(":")
    if len(parts) < 3 or not parts[2].isdigit():
        raise RuntimeError("bad TXT payload: %r" % txt[:80])
    return int(parts[2])



def db_ready():
    """签名库是否已就位（至少 main + daily）。"""
    try:
        return any(n.startswith("main.") for n in os.listdir(DB_DIR)) and any(n.startswith("daily.") for n in os.listdir(DB_DIR))
    except OSError:
        return False


SEED_DIR = os.path.join(CAV_DIR, "db-seed")  # 包内置种子库（只读）：升级后 DB_DIR 为空时拷过来，避免无公网 NAS 升级即失效


def ensure_db_seed():
    """DB_DIR 没有可用签名库但包内有种子 → 拷贝种子（含 freshclam.dat，让 freshclam 能判增量）。
    返回 True 表示做了拷贝。失败不抛（让上层按「库未就绪」处理）。"""
    if db_ready() or not os.path.isdir(SEED_DIR):
        return False
    try:
        os.makedirs(DB_DIR, exist_ok=True)
        n = 0
        with os.scandir(SEED_DIR) as it:
            for e in it:
                if not e.is_file():
                    continue
                shutil.copy2(e.path, os.path.join(DB_DIR, e.name))
                n += 1
        return n > 0
    except OSError as e:
        # 不抛（让上层按「库未就绪」处理），但必须留痕——之前静默失败让新装机排查了很久
        print("ensure_db_seed 失败：%r（SEED_DIR=%s DB_DIR=%s）" % (e, SEED_DIR, DB_DIR), file=sys.stderr)
        return False


def _db_deps():
    # ① DB_DIR 里任何文件被替换/增删（freshclam 换 cvd、第三方库下载/删除）② 设置里勾选的第三方库列表（thirdparty_status 只报勾选的）
    return [lambda: dir_fingerprint(DB_DIR), thirdparty_selected]


def _engine_deps():
    # clamd 二进制被替换（应用升级）才变。运行时优先问 clamd VERSION（零开销），不在这里缓存。
    return [lambda: dir_fingerprint(CAV_DIR)]


def engine_version(timeout=1.0):
    """ClamAV 引擎版本（如 '1.4.2'）。优先 clamd VERSION 命令（已运行时零开销，不走缓存），
    否则 `clamd --version` 一次 fork（按二进制指纹缓存）。拿不到返回 ""。"""
    try:
        out = _cmd(b"zVERSION\0", timeout)
        # 形如 "ClamAV 1.4.2/28215/Thu Dec 18 08:00:00 2025"
        for tok in out.split():
            if tok and tok[0].isdigit() and "." in tok:
                return tok.split("/")[0]
    except OSError:
        pass
    return _engine_version_from_bin()


@mtime_cached(_engine_deps)
def _engine_version_from_bin():
    try:
        r = subprocess.run([os.path.join(CAV_DIR, "clamd"), "--version"], capture_output=True, text=True, timeout=10)
        for tok in (r.stdout or "").split():
            if tok and tok[0].isdigit() and "." in tok:
                return tok.split("/")[0]
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


@mtime_cached(_db_deps)
def db_version():
    """从 CVD 文件头解析版本（ClamAV-VDB: date: version: sigs: ...），避免依赖 freshclam.dat 格式。
    返回 {'daily': 28211, 'main': 63, 'bytecode': 339, 'sigs': N, 'updated': ts, 'size_mb': N,
          'thirdparty': [{id,file,sigs,size}], 'pua': bool} 或 None。

    结果按 DB_DIR 指纹缓存：status() 每 10s 被前端轮询，thirdparty_status 逐行数签名要读完几 MB 的库文件。"""
    out = {}
    sigs_total = 0
    latest = 0
    for name in ("main", "daily", "bytecode"):
        for ext in (".cvd", ".cld"):
            p = os.path.join(DB_DIR, name + ext)
            try:
                with open(p, "rb") as f:
                    head = f.read(256).split(b"\n", 1)[0].decode("ascii", "replace")
                m = re.match(r"ClamAV-VDB:\s*([^:]+?):\s*(\d+):\s*(\d+):", head)
                if not m:
                    continue
                out[name] = int(m.group(2))
                sigs_total += int(m.group(3))
                latest = max(latest, os.path.getmtime(p))
                break
            except OSError:
                continue
    if not out:
        return None
    tp = thirdparty_status()
    if tp:
        out["thirdparty"] = [{"id": t["id"], "file": t["file"], "sigs": t["sigs"], "size": t["size"], "installed": t["installed"]} for t in tp]
        sigs_total += sum(t["sigs"] for t in tp if t["installed"])
    out["sigs"] = sigs_total
    out["updated"] = int(latest)
    try:
        out["size_mb"] = sum(
            os.path.getsize(os.path.join(DB_DIR, n)) for n in os.listdir(DB_DIR) if os.path.isfile(os.path.join(DB_DIR, n))
        ) // 1048576
    except OSError:
        out["size_mb"] = 0
    return out


def _write_conf():
    """生成 clamd.conf / freshclam.conf 到 RUN_DIR。返回 (clamd_conf, fresh_conf)；任何 IO 失败抛 OSError，由调用方处理。"""
    for d in (DB_DIR, RUN_DIR, TMP_DIR):
        try:
            os.makedirs(d, exist_ok=True)
        except OSError:
            pass  # 已存在或无权限：后者会在写配置时显式报错
    clamd_conf = os.path.join(RUN_DIR, "clamd.conf")
    fresh_conf = os.path.join(RUN_DIR, "freshclam.conf")
    user = _current_user()
    # PUA：开启后 PUA.* 命中由 engine 层降级为 suspicious；排除误报多的类别
    pua_lines = ""
    pua_on = True
    if _settings_loader:
        try:
            pua_on = bool(_settings_loader().get("av_pua", True))
        except Exception:  # noqa: BLE001
            pua_on = True
    if pua_on:
        pua_lines = "DetectPUA yes\n" + "".join("ExcludePUA %s\n" % c for c in PUA_EXCLUDE)
    clamd_text = (
        "DatabaseDirectory %s\n"
        "TemporaryDirectory %s\n"
        "LocalSocket %s\n"
        "LocalSocketMode 660\n"
        "FixStaleSocket yes\n"
        "User %s\n"
        "Foreground yes\n"
        "LogFile %s\n"
        "LogVerbose no\n"
        "LogTime yes\n"
        "MaxScanSize %dM\n"
        "MaxFileSize %dM\n"
        "MaxRecursion %d\n"
        "MaxFiles %d\n"
        "MaxEmbeddedPE 40M\n"
        "MaxHTMLNormalize 40M\n"
        "StreamMaxLength %dM\n"
        "ConcurrentDatabaseReload no\n"
        "SelfCheck 1800\n"
        "DisableCache yes\n"
        "%s"
        % (DB_DIR, TMP_DIR, SOCK, user, os.path.join(RUN_DIR, "clamd.log"),
           CLAM_MAX_SCAN_SIZE // (1024 * 1024), MAX_STREAM // (1024 * 1024), CLAM_MAX_RECURSION, CLAM_MAX_FILES,
           CLAM_MAX_SCAN_SIZE // (1024 * 1024), pua_lines)
    )
    # 第三方库：每库一行 DatabaseCustomURL；freshclam 自动拉同目录 <file>.sig 并 GPG 验签
    custom = "".join("DatabaseCustomURL %s/%s\n" % (THIRD_PARTY_MIRROR, THIRD_PARTY_BY_ID[cid][1]) for cid in thirdparty_selected())
    fresh_text = (
        "DatabaseOwner %s\n"
        "DatabaseMirror %s\n"
        "MaxAttempts 3\n"
        "ReceiveTimeout 60\n"
        "ConnectTimeout 30\n"
        "ScriptedUpdates yes\n"
        "%s"
        % (user, MIRROR, custom)
    )
    # 返回「磁盘上是否真的是这份文本」：内容相同不重写（mtime 不动），调用方据此决定要不要重启 clamd。
    # 升级后 server 重启但 clamd 是独立进程不会跟着死 → 若不比对，新配置（并发/PUA/MaxScanSize）
    # 会被存活 clamd 静默吞掉，直到下次冷启动（4.2.40 测试机实测：改 conf 后 40 分钟没生效）。
    same = _file_is(clamd_conf, clamd_text) and _file_is(fresh_conf, fresh_text)
    if not same:
        _write_text(clamd_conf, clamd_text)
        _write_text(fresh_conf, fresh_text)
    return clamd_conf, fresh_conf, same


def _file_is(path, text):
    try:
        with open(path, "rb") as f:
            return f.read() == text.encode("utf-8")
    except OSError:
        return False


def _write_text(path, text):
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    except OSError as e:
        raise OSError("无法写入 %s：%s" % (path, e)) from e


def _current_user():
    try:
        import pwd
        return pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        return "nobody"


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def orphan_pids():
    """找同二进制路径的 clamd 进程（不限 uid），但不是本进程拉起的（_proc）。返回 [(pid, uid), ...]。
    场景：升级/停应用时飞牛发 SIGTERM，老 server 没跑 finally 就退了，clamd 变成 ppid=1 的孤儿；
    它的 sock 文件后来又被新 clamd 删掉，pid_of() 依赖 sock 路径就找不到它了。
    只能按 /proc/<pid>/cmdline 找。**不能限同 uid**（4.1.3 真机实测）：卸载重装后 app 用户会被删重建、uid 变化，
    老 clamd 属主变成已不存在的旧 uid，按 uid 过滤永远找不到它 → clamd.log 锁死 → ClamAV 永久不可用。
    /proc/<pid>/status 的 Uid 行对其他用户进程也可读，这里把 uid 一并返回，让调用方决定杀不杀得了。"""
    binpath = os.path.realpath(os.path.join(CAV_DIR, "clamd"))
    mine = _proc.pid if _proc is not None else None
    # 本应用自己的 clamd.conf（start() 用 --config-file= 它拉起；LocalSocket/LogFile 都写在它里面）
    my_conf = os.path.realpath(os.path.join(RUN_DIR, "clamd.conf"))
    out = []
    try:
        pids = [d for d in os.listdir("/proc") if d.isdigit()]
    except OSError:
        return out
    for d in pids:
        pid = int(d)
        if pid in (os.getpid(), mine):
            continue
        try:
            with open("/proc/%s/cmdline" % d, "rb") as f:
                argv = f.read().split(b"\0")
            if not argv or not argv[0]:
                continue
            if os.path.realpath(argv[0].decode("utf-8", "replace")) != binpath:
                continue
            # 同二进制但 --config-file 不是我们的 → 它的 LocalSocket/LogFile 都在别处，占不到我们的锁，
            # 不是我们的孤儿。不能杀：4.2.38 测试机实测，另一个会话（无 TRIM_PKGVAR）拉起的 clamd
            # 监听 @appcenter/…/var/，本进程对它 EPERM，却因为把它算成孤儿而每次 start() 都报「无权结束」
            # → ClamAV 永久不可用。没有 --config-file 的（老版本/异常）仍算候选，保守处理。
            conf = next((a.split(b"=", 1)[1] for a in argv[1:] if a.startswith(b"--config-file=")), None)
            if conf is not None and os.path.realpath(conf.decode("utf-8", "replace")) != my_conf:
                continue
            uid = None
            with open("/proc/%s/status" % d, "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("Uid:"):
                        uid = int(line.split()[1])
                        break
            out.append((pid, uid))
        except (OSError, ValueError):
            continue
    return out


def ping(timeout=1.0):
    """clamd 是否在应答（PING → PONG）。"""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(SOCK)
            s.sendall(b"zPING\0")
            return s.recv(16).startswith(b"PONG")
    except OSError:
        return False


def start(timeout=180):
    """启动 clamd（阻塞到 PONG 或超时）。返回 (ok, 消息)。幂等。
    整个过程持 _proc_lock（含等 PONG）：两个线程（engine._run 与 server._ensure_av_async）同时
    触发按需启动时，第二个在锁内二次 ping 即返回，不再多拉一个 clamd（4.2.0 真机：双实例抢
    日志锁→先起的退出→engine 侧 poll() 看到退出→av_errors 全量）。"""
    global _proc
    if not available():
        return False, "ClamAV 二进制缺失"
    if ping():
        return True, "已在运行"
    with _proc_lock:
        if ping():
            return True, "已在运行"
        # 先清孤儿：上一代 server 被 SIGTERM 没跑 finally，遗留的 clamd 占着 clamd.log 锁，
        # 新 clamd 会启动即退（真机 3.2.1 实测：41s 后 Stopped）。卸载重装后 uid 变了（4.1.3 真机）
        # 孤儿属主是旧 uid，非 root 杀不了（EPERM）→ 不白跑 180s 等超时，直接报清原因让用户处理。
        orphans = orphan_pids()
        for opid, _ouid in orphans:
            try:
                os.kill(opid, 15)
            except PermissionError:
                return False, ("ClamAV 被上一代进程（pid %d，属主 uid %d）占着日志锁，当前应用用户无权结束它；"
                               "请在飞牛 SSH 终端执行：sudo kill %d" % (opid, _ouid, opid))
            except OSError:
                pass
        if orphans:
            t0o = time.time()
            while time.time() - t0o < 15 and any(_alive(p) for p, _ in orphans):
                time.sleep(0.2)
            for opid, _ in orphans:
                if _alive(opid):
                    try:
                        os.kill(opid, 9)
                    except OSError:
                        pass
            try:
                os.unlink(SOCK)
            except OSError:
                pass
        try:
            clamd_conf, _, _ = _write_conf()
        except OSError as e:
            return False, "无法写入 clamd 配置：%s" % e
        try:
            log = open(os.path.join(RUN_DIR, "clamd.out"), "ab")
        except OSError as e:
            return False, "无法打开日志：%s" % e
        env = dict(ENV)
        # clamd 启动期加载 ~110MB 签名，IONice idle 减少对 NAS IO 的冲击
        _proc = subprocess.Popen(
            [os.path.join(CAV_DIR, "clamd"), "--config-file=" + clamd_conf],
            stdout=log, stderr=subprocess.STDOUT, env=env, cwd=RUN_DIR,
            preexec_fn=lambda: _ionice_idle(),
        )
        log.close()
        # 等待 PONG 仍在锁内：期间其他 start() 调用者阻塞在 _proc_lock 上，进来后 ping 即返回
        t0 = time.time()
        while time.time() - t0 < timeout:
            if _proc is not None and _proc.poll() is not None:
                # 日志锁未释放的竞态（刚 stop 完立即 start）：等锁释放后重试一次
                if time.time() - t0 < 15 and _log_locked():
                    time.sleep(2)
                    if ping():
                        return True, "已在运行"
                    _proc = subprocess.Popen(
                        [os.path.join(CAV_DIR, "clamd"), "--config-file=" + clamd_conf],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, cwd=RUN_DIR,
                        preexec_fn=lambda: _ionice_idle(),
                    )
                    t0 = time.time()
                    continue
                return False, "clamd 启动即退出，请查看 %s" % os.path.join(RUN_DIR, "clamd.out")
            if ping():
                return True, "clamd 就绪（%.0f 秒）" % (time.time() - t0)
            time.sleep(1)
        return False, "clamd 启动超时"


def _log_locked():
    """clamd.log 是否仍被旧进程 flock。"""
    try:
        import fcntl
        with open(os.path.join(RUN_DIR, "clamd.log"), "ab") as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(f, fcntl.LOCK_UN)
            return False
    except OSError:
        return True
    except Exception:
        return False


def stop(settle=True):
    """停 clamd。settle=True 时阻塞等到进程真正退出且日志锁释放（否则紧接着 start 会因 log lock 失败）。"""
    global _proc
    pid = pid_of()
    with _proc_lock:
        if ping():
            try:
                _cmd(b"zSHUTDOWN\0", timeout=5)
            except OSError:
                pass
        if _proc is not None:
            try:
                _proc.wait(timeout=20)
            except Exception:
                try:
                    _proc.kill()
                    _proc.wait(timeout=5)
                except Exception:
                    pass
            _proc = None
    # 等 clamd 真正退出（可能是上一个 server 进程拉起的，_proc 为 None），最多 15s
    t0 = time.time()
    while pid and time.time() - t0 < 15 and _alive(pid):
        time.sleep(0.2)
    try:
        os.unlink(SOCK)
    except OSError:
        pass
    if settle:
        log = os.path.join(RUN_DIR, "clamd.log")
        t0 = time.time()
        while time.time() - t0 < 10:
            try:
                import fcntl
                with open(log, "ab") as f:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(f, fcntl.LOCK_UN)
                return True
            except OSError:
                time.sleep(0.3)
            except Exception:
                return True
    return True


def status():
    """{'available', 'running', 'db': {...}, 'db_ready', 'engine'}"""
    ensure_db_seed()  # 升级后首开 UI 就能看到种子库就绪，不用等首次扫描
    return {
        "available": available(),
        "running": ping(),
        "db": db_version(),
        "db_ready": db_ready(),
        "engine": "clamav",
    }


def pid_of():
    """找到监听 SOCK 的 clamd pid：读 /proc/net/unix 拿 socket inode，再扫各进程 fd 找 socket:[inode]。不需要任何特权（只能看到同 uid 的 fd，clamd 与本进程同 uid）。"""
    inode = None
    try:
        with open("/proc/net/unix", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 8 and parts[-1] == SOCK:
                    inode = parts[6]
                    break
    except OSError:
        return None
    if not inode:
        return None
    target = "socket:[%s]" % inode
    try:
        pids = [d for d in os.listdir("/proc") if d.isdigit()]
    except OSError:
        return None
    for d in pids:
        fddir = "/proc/%s/fd" % d
        try:
            for fd in os.listdir(fddir):
                if os.readlink(os.path.join(fddir, fd)) == target:
                    return int(d)
        except OSError:
            continue
    return None


def rss_mb():
    """clamd 常驻内存（MB），未运行返回 0。"""
    pid = pid_of()
    if not pid:
        return 0
    try:
        with open("/proc/%d/status" % pid, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        return 0
    return 0


def reload():
    """让 clamd 重载签名库（更新后调用）。RELOAD 立即返回，这里轮询直到 clamd 重新应答（最多 5 分钟）。"""
    try:
        _cmd(b"zRELOAD\0", timeout=10)
    except OSError:
        return False
    t0 = time.time()
    while time.time() - t0 < 300:
        if ping():
            return True
        time.sleep(2)
    return False


def reconfigure(only_if_changed=False):
    """clamd.conf 级设置变更后立即生效（用户 m06438 ①）。
    RELOAD 只重读病毒库不重读 clamd.conf，必须重启。clamd 没在跑 → 只重写配置，下次 start 自然生效。
    only_if_changed=True：磁盘配置与应生成的完全一致时不动（不 stop/start，省 ~15s 签名加载 + 400M 内存峰值）；
    用于 ensure_av() 这类「每次扫描前都调」的热路径，让升级后存活的 clamd 也能吃到新配置。"""
    _, _, same = _write_conf()
    if only_if_changed and same:
        return True, "配置未变"
    if not ping():
        return True, "已写入配置，下次启动生效"
    stop()
    return start()


def _cmd(payload, timeout=5.0):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(SOCK)
            s.sendall(payload)
            chunks = []
            while True:
                b = s.recv(65536)
                if not b:
                    break
                chunks.append(b)
            return b"".join(chunks).decode("utf-8", "replace").replace("\0", "")
    except OSError as e:
        raise OSError("clamd 命令失败：%s" % e) from e


def scan_file(path, timeout=None, _retry=1):
    """INSTREAM 扫描单文件。返回 (verdict, signature)：
    verdict ∈ {'clean', 'infected', 'error', 'skipped', 'unavailable'}
    文件内容由本进程读取后流给 clamd（clamd 不需要访问权限，也不用 fdpass）。
    **不再用 ping 门禁**：clamd 忙着扫上一批时，新连接 accept 可能 >1s（实测 2 核机 load 12 时批量出现），
    ping(1.0) 把「忙」误判成「死」→ unavailable → 整段文件被记 av_errors 且不扫（4.2.33/34 真机 1248/1549 个
    av_errors 的根因，clamd 刚重启时为 0）。存活以连接结果说话：socket 没了 → ECONNREFUSED 立刻抛，
    比 ping 更准；连接级瞬断重试一次再报 error。"""
    verdict, sig = _scan_file_after_ping(path, timeout)
    if verdict == "error" and _retry > 0 and _retryable_err(sig):
        time.sleep(0.5)
        return scan_file(path, timeout, _retry - 1)
    if verdict == "unavailable":
        # 留给真正拿不到结论的情形（socket 不在 / 两次都拒连），不在这里再加 ping
        return "unavailable", sig
    return verdict, sig


def _retryable_err(sig):
    """连接级/瞬时错误才重试；内容级错误（大小上限、权限）重试也没用。"""
    if not sig:
        return True   # 空响应 = 连接被断（_scan_fallback 也没拿到结论）
    s = sig.lower()
    return any(k in s for k in ("connection", "reset", "broken", "refused", "timed out", "超时", "loading"))


def _stream_timeout(size):
    """INSTREAM 读超时预算（方案 A，4.2.45）：并发感知。
    实测（16 核 / 12 并发，生产机 4.2.44 首扫）：1.3MB 文件 14MB/s，5.9MB 8.6MB/s，**49MB 0.81MB/s**。
    大文件吞吞不是 1/N 线性下降（签名匹配 + 解压随大小超线性），所以预算不能只靠除 N。
    模型：预算 = size / 单线程基准(2MB/s) × 并发系数，并发系数 = N 的平方根（实测 49MB 在 12 并发下是
    单线程预估的 30/0.81≈37 倍慢——远超 N=12，但对小文件过度宽松；√N 是「大文件够用、小文件不失控」的折中）。
    仍保留 30s 下限（小文件固定开销）与 900s 上限（ clamd ReceiveTimeout 60 的 15 倍，再大也没意义）。
    av_workers() 来自 engine（与 INSTREAM 并发同源）；导入失败回退单线程预算。"""
    solo = size / (2 * 1024 * 1024)              # 单线程估算秒数
    try:
        from engine import av_workers
        n = max(1, int(av_workers()))
    except Exception:
        n = 1
    factor = n ** 0.5 if n > 1 else 1.0
    return max(30.0, min(900.0, solo * factor))


def precheck_limits(path, size=None):
    """INSTREAM 前预判：这个文件会不会撞 clamd 的递归限制（MaxScanSize / MaxFiles / MaxRecursion）？

    返回 None = 可以放心当「干净」缓存；返回原因字符串 = **可能被 clamd 静默截断**，调用方必须把它当 partial
    （不进扫描缓存、计入 coverage 告警）。不替代 clamd 扫描——只是决定「clamd 说 OK 时我们敢不敢信」。

    为什么需要：clamd 撞限制时截断后返回 `stream: OK`，响应文本与真干净零区别（4.2.48 三样本实测）。
    没有这一步，zip 第 401MB 之后的 payload、嵌套第 15 层的 payload、第 10001 个条目都会被记成 clean 永久免检。

    只读头部不解压：zip 走中央目录（zipfile.infolist，不解压），rar/7z 只认签名。任何解析异常 → partial：
    证明不了安全就按不安全处理。"""
    try:
        if size is None:
            size = os.path.getsize(path)
    except OSError:
        return "stat 失败"
    if size < 4:
        return None   # 连签名都放不下，不可能是容器
    # 1) 非 zip 容器：只认签名，不看内容（没有便宜的目录读法）
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except OSError:
        return "read 失败"
    if head.startswith(_RAR_SIG) or head.startswith(_7Z_SIG):
        return "rar/7z 容器"
    # zip 签名（PK\x03\x04 / 空包 PK\x05\x06 / 跨度包 PK\x07\x08）
    if not (head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06") or head.startswith(b"PK\x07\x08")):
        return None   # 不是我们认得的容器 → 交给 clamd，它说干净就干净
    # 2) zip：读中央目录。整个遍历必须在 with 内：z.open(info) 需要活着的 ZipFile（关了就是 ValueError → 全部「不可读」）
    import zipfile  # 延迟导入：只在这条分支需要
    try:
        with zipfile.ZipFile(path, "r") as z:
            infos = z.infolist()
            if len(infos) > CLAM_MAX_FILES * _PRECHECK_FILES_RATIO:
                return "zip 条目数 %d > MaxFiles" % len(infos)
            total = 0
            # 嵌套容器判定看**魔数**不看扩展名（扩展名可以随便改）：zip 内每个条目只读前 8 字节，随机访问很便宜。
            # 故意不收 zlib 头（\x78\x9c / \x78\xda）：任何 zlib 流都是它，普通 XML/资源也会命中，误伤太广；
            # tar.gz 已由 \x1f\x8b 捕。MZ 收：PE 打包器是 ClamAV 会递归解的真实向量。
            for info in infos:
                total += info.file_size
                if total > CLAM_MAX_SCAN_SIZE * _PRECHECK_SCAN_RATIO:
                    return "zip 展开大小 > MaxScanSize"
                if info.filename.lower().endswith(CONTAINER_EXTS):
                    return "zip 内含容器 %s" % info.filename[-40:]
                reason = _entry_head_is_container(z, info)
                if reason:
                    return reason
    except Exception:  # noqa: BLE001 - BadZipFile / 加密 / 截断 / 任何解析失败
        return "zip 解析失败"
    return None


_CONTAINER_SIGS = (b"PK\x03\x04", b"PK\x05\x06", b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c", b"\x1f\x8b", b"ustar",
                   b"MZ", b"\xfd7zXZ\x00", b"BZh", b"MSCF")


def _entry_head_is_container(z, info):
    """zip 单个条目：魔数是不是嵌套容器。小条目（<8B）/目录不算；读不了（加密/损坏）按「是」处理——证明不了不是。"""
    if info.file_size < 8 or info.is_dir():
        return None
    try:
        with z.open(info) as fh:
            head8 = fh.read(8)
    except Exception:  # noqa: BLE001
        return "zip 条目不可读 %s" % info.filename[-40:]
    if head8.startswith(_CONTAINER_SIGS):
        return "zip 内含容器(魔数) %s" % info.filename[-40:]
    return None


def _scan_file_after_ping(path, timeout=None):
    """连 clamd 流式扫单文件。历史上要求调用方先 ping，现在 scan_file 直接调它：
    clamd 不在时 connect() 对 unix socket 立刻 ECONNREFUSED → OSError → 'error'（可重试），语义足够。"""
    try:
        size = os.path.getsize(path)
    except OSError:
        return "error", "stat 失败"
    if size > MAX_STREAM:
        return "skipped", "超过大小上限"
    timeout = timeout or _stream_timeout(size)  # 4.2.45：并发感知预算（原为固定 2MB/s 估算，12 并发下大文件必超时）
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(SOCK)
            s.sendall(b"zINSTREAM\0")
            with open(path, "rb") as f:
                while True:
                    b = f.read(CHUNK)
                    if not b:
                        break
                    s.sendall(len(b).to_bytes(4, "big") + b)
                    # clamd 可能提前回 OK/FOUND 并关闭；用 non-blocking peek 避免Broken pipe 阻塞
            s.sendall(b"\0\0\0\0")
            chunks = []
            while True:
                b = s.recv(65536)
                if not b:
                    break
                chunks.append(b)
            resp = b"".join(chunks).decode("utf-8", "replace").replace("\0", "").strip()
    except (BrokenPipeError, ConnectionResetError):
        # clamd 提前判定并断开：再问一次 VERSION 无意义；用一次 SCAN 兜底拿结论
        return _scan_fallback(path, timeout)
    except (ConnectionRefusedError, FileNotFoundError):
        # unix socket 不在 / 拒连 = clamd 没在跑。这是「unavailable」唯一准确的来源。
        return "unavailable", "clamd 未运行"
    except socket.timeout:
        return "error", "clamd 响应超时"
    except OSError as e:
        return "error", str(e)
    return _parse(resp)


def _scan_fallback(path, timeout):
    """INSTREAM 被提前关闭时的兜底：走 VERSION+PING 确认存活后，按路径 SCAN（clamd 与本进程同 uid）。"""
    try:
        resp = _cmd(b"zSCAN\0" + path.encode() + b"\0", timeout)
    except OSError as e:
        return "error", str(e)
    return _parse(resp)


def _parse(resp):
    # 'stream: Eicar-Test-Signature FOUND' / 'stream: OK' / 'INSTREAM size limit exceeded. ERROR'
    resp = resp.replace("\0", "").strip()
    if resp.endswith(" FOUND"):
        sig = resp.split(": ", 1)[1].rsplit(" FOUND", 1)[0] if ": " in resp else resp
        return "infected", sig.strip()
    if resp.endswith(" OK"):
        return "clean", ""
    if "ERROR" in resp:
        return "error", resp.split(": ", 1)[-1].replace(" ERROR", "").strip()
    return "error", resp[:200] or "空响应"


def update(on_log=None, timeout=900):
    """运行 freshclam 更新签名库（同步阻塞）。返回 (ok, {'main','daily','bytecode','changed', 'log'})。

    超时必须对「不输出」也生效：之前在 `for line in p.stdout` 循环体里查超时，freshclam 网络挂起时不吐任何行，
    循环卡在 readline 永远查不到（timeout=900 形同虚设）。现改为 reader 线程逐行读，主线程 wait(timeout)，到点 kill。"""
    if not available():
        return False, {"error": "ClamAV 二进制缺失"}
    _, fresh_conf, _ = _write_conf()
    cmd = [os.path.join(CAV_DIR, "freshclam"), "--config-file=" + fresh_conf, "--datadir=" + DB_DIR, "--stdout"]
    env = dict(ENV)
    log_lines = []
    t0 = time.time()
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, cwd=RUN_DIR, text=True)
    except OSError as e:
        return False, {"error": str(e)}

    def _reader():
        try:
            for line in p.stdout or []:
                line = line.rstrip()
                log_lines.append(line)
                if on_log:
                    try:
                        on_log(line)
                    except Exception:  # noqa: BLE001 - 回调异常不能杀读线程
                        pass
        except (OSError, ValueError):
            pass   # 主线程超时后 close 了 stdout

    reader = NamedThread(target=_reader, name="freshclam-read", daemon=True)
    reader.start()
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait(timeout=30)
        reader.join(timeout=5)
        return False, {"error": "更新超时（%d 秒内 freshclam 未退出）" % timeout, "log": log_lines[-30:]}
    reader.join(timeout=30)
    if reader.is_alive():   # freshclam 已退但管道没关（孙进程持有）：不等
        log_lines.append("[warn] 输出管道未关闭，日志可能不完整")
    out = _parse_update_log(log_lines, p.returncode)
    out["secs"] = round(time.time() - t0, 1)
    return p.returncode == 0, out


_RE_UPDATED = re.compile(r"(\w+)\.(?:cvd|cld) updated \(version: (\d+)\s*->\s*(\d+)")
_RE_UPTODATE = re.compile(r"(\w+)\.(?:cvd|cld) is up to date \(version: (\d+)")
# 第三方库行：'foxhole_all.ndb updated (version: custom database, sigs: 101)' / '... is up to date (...)'
_RE_THIRD = re.compile(r"([\w-]+\.(?:ndb|hdb|db|ftm)) (updated|is up to date) \(version: custom database, sigs: (\d+)")


def _parse_update_log(log_lines, rc):
    """freshclam 输出 → {'rc','log','changed','dbs','latest'}。解析每个库的结果行，供 UI 展示「更新了什么」：
      daily.cld updated (version: 28211 -> 28215, sigs: 355834 -> 356001, f-level: 90 -> 90)
      main.cvd is up to date (version: 63, sigs: ..., f-level: 90)"""
    changed = sum(1 for l in log_lines if " updated (version" in l)
    dbs = {}
    for l in log_lines:
        m = _RE_UPDATED.match(l)
        if m:
            dbs[m.group(1)] = {"from": int(m.group(2)), "to": int(m.group(3)), "changed": True}
            continue
        m = _RE_UPTODATE.match(l)
        if m:
            dbs.setdefault(m.group(1), {"from": int(m.group(2)), "to": int(m.group(2)), "changed": False})
            continue
        m = _RE_THIRD.match(l)
        if m:
            name = m.group(1).rsplit(".", 1)[0]
            dbs.setdefault("thirdparty", {})[name] = {"changed": m.group(2) == "updated", "sigs": int(m.group(3))}
    return {"rc": rc, "log": log_lines[-30:], "changed": changed, "dbs": dbs, "latest": rc == 0 and changed == 0}


def _ionice_idle():
    try:
        import ctypes
        import ctypes.util
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        libc.syscall(251 if os.uname().machine == "x86_64" else 135, 1, 3, 0)  # IOPRIO_WHO_PROCESS=1, CLASS_IDLE=3
    except Exception:
        pass


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "status":
        print(json.dumps(status(), ensure_ascii=False))
    elif cmd == "start":
        print(start()[1])
    elif cmd == "stop":
        stop(); print("stopped")
    elif cmd == "update":
        ok, out = update(on_log=print)
        print(json.dumps({"ok": ok, **out}, ensure_ascii=False))
    elif cmd == "scan":
        print(scan_file(sys.argv[2]))
