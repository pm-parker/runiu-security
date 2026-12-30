
#!/usr/bin/env python3
"""Runiu Antivirus（儒牛安全） V3 · 本地恶意文件扫描引擎（纯标准库，无出站，无特权）。

设计约束（见 docs/V3-轻量化改造方案.md）：
- 只读文件：永不修改/删除用户文件；处置由用户在 UI 确认后执行
- 流式哈希：单文件分块读取，内存占用与文件大小无关
- 限速：令牌桶控制每秒读取字节数 + 可选 ionice idle，不抢 NAS IO
- 可取消/可暂停：scan() 每 N 个文件检查一次事件
- 规则库：随 fpk 内置的可验证启发式特征 + 管理员导入的哈希清单；不伪造哈希
"""
import hashlib
import json
import os
import re
import stat
import sys
import threading
import time
import traceback
from collections import deque
from typing import Callable, Optional

import clamd
import engine_yara
import engine_kvrt
import scan_cache
import allowlist
import quarantine
from threadname import NamedThread
import verdict as V

# 全盘遍历不进入的目录（快照/回收站/临时区）；隔离区目录名单独从 quarantine 取，保持单一来源
_SKIP_DIRNAMES = {"#recycle", ".snapshot", "@tmp", ".runiu-quarantine"} | set(quarantine.QUARANTINE_DIRNAMES)
# 引擎自身状态文件：出现在扫描根里时直接跳过（scan-cache.json/.tmp、scan-cache.meta）
_ENGINE_STATE_FILES = frozenset({"scan-cache.json", "scan-cache.json.tmp", "scan-cache.meta"})

try:
    import ctypes
    import ctypes.util
    _libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    _has_ionice = hasattr(_libc, "syscall")
except Exception:  # pragma: no cover
    _libc = None
    _has_ionice = False

IOPRIO_CLASS_IDLE = 3
SYS_ioprio_set = 251 if os.uname().machine == "x86_64" else (135 if os.uname().machine == "aarch64" else 0)

# 哈希分块大小：1 MiB，与 openssl/sha256sum 行为无关，仅控制内存
CHUNK = 1024 * 1024

# 文件类型判定用扩展名（小写）
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz"}
EXE_EXT = {".exe", ".scr", ".com", ".bat", ".cmd", ".msi", ".dll", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta", ".lnk", ".iso", ".img"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg", ".png"}
MAC_EXT = {".app", ".dmg", ".pkg", ".command", ".workflow"}
LINUX_EXT = {".sh", ".bin", ".elf", ".ko", ".so"}
SCRIPT_EXT = {".py", ".pl", ".rb", ".php"}

# ---- 规则库 ----
# 启发式：可解释、可验证。每条规则有 id / 说明 / 严重度 / 判定函数
# 说明文字会直接展示给用户，禁止夸大

def _name(path):
    return os.path.basename(path).lower()


def _ext(path):
    i = path.rfind(".")
    return path[i:].lower() if i >= 0 else ""


# 快速扫描只看「可执行类」文件（用户 m06032：排除非可执行文件）。
# 判定：扩展名命中可执行/脚本/宏/压缩包白名单，或 POSIX 可执行位，或 PE/ELF/shebang 魔数。
EXEC_EXTS = frozenset({
    ".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".msi", ".msp", ".jar", ".class", ".sh", ".bash", ".zsh", ".fish", ".py", ".pyc", ".rb", ".pl", ".php",
    ".so", ".o", ".a", ".bin", ".run", ".app", ".apk", ".deb", ".rpm", ".pkg", ".dmg", ".iso", ".img",
    ".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".xll", ".wll", ".doc", ".xls", ".ppt",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab",
    ".lnk", ".url", ".desktop", ".elf", ".ko", ".efi",
})

# 检测能力设置读取回调：server 启动时注入 settings（同 clamd.set_settings_loader 模式；engine 不反向 import server）
_capability_settings_loader = None

# engineStats 唯一白名单：server._on_progress 持久化、api_v1.serialize_scan 输出都从这里取。
# 曾经两处各自手抄一份 → av_error_kinds 加进 snapshot() 却没进两处白名单，实机扫完 kinds=None（4.2.34 两次验证）。
# 只放数值/计数字段。*_error（单条长文本，给人看的）不进：它们在 snapshot()['error'] → task.error，不属数值面板。
STATS_KEYS = (
    "identity_errors",
    "av_checked", "av_errors", "av_skipped", "av_error_kinds", "av_error_files",
    "av_partial", "av_partial_kinds", "av_partial_files",
    "yara_checked", "yara_errors", "yara_skipped",
    "kvrt_checked", "kvrt_errors", "kvrt_requested", "kvrt_attempted",
    "kvrt_unknown", "kvrt_coverage", "kvrt_skipped",
    "cache_checked", "cache_hits", "cache_misses", "timings",
)


def stats_from_snapshot(snap):
    """从 Control.snapshot() 挑出 engineStats 字段（白名单外的内部字段不出）。"""
    return {k: snap[k] for k in STATS_KEYS if k in snap}


def set_capability_settings_loader(fn):
    """server 启动时注入 settings()，供 _cache_capability_settings 生成缓存指纹的设置段。"""
    global _capability_settings_loader
    _capability_settings_loader = fn


def _threat_name(rule, desc):
    """finding.signature（威胁名，展示用）。
    ClamAV：rule='clamav' → 从 desc “ClamAV 检出：<sig>”取 <sig>；
    YARA：rule='yara:<RULE>' → 直接用 <RULE>（不能从 desc 切——desc 尾部带“（另命中 N 条：…）”，
    split(“：”)[-1] 会把右括号带进威胁名，4.1.3 真机 UI 显示为“TRELLIX_ARC_Malw_Eicar）”）；
    启发式/黑名单：rule 是规则 ID，原样返回（UI 另映射中文名）。"""
    if rule and rule.startswith("yara:"):
        return rule.split(":", 1)[1]
    if rule and not rule.startswith("clamav"):
        return rule
    return desc.split("：")[-1].rstrip("）") if "：" in desc else rule


def _lstat_regular(p):
    """常规文件返回 lstat；不存在 / 非普通文件（目录、设备、套接字）返回 None。"""
    try:
        st = os.lstat(p)
    except OSError:
        return None
    return st if stat.S_ISREG(st.st_mode) else None


def _scan_candidate(p, st, opts):
    """目录内文件与单文件 root（右键菜单「用儒牛扫描」）共用的入队过滤：
    隔离区残留、软链、超过单文件上限、executable_only。"""
    if os.path.basename(p).endswith(quarantine.SUFFIX):
        return False
    if stat.S_ISLNK(st.st_mode) and not opts.get("follow_symlinks", False):
        return False
    if st.st_size > int(opts.get("max_file_size", 256 * 1024 * 1024)):
        return False
    if opts.get("executable_only") and not _is_executable_candidate(p, st):
        return False
    return True


def _is_executable_candidate(path, st=None):
    """快速扫描的文件过滤器：扩展名白名单 / 可执行位 / 文件头魔数 任一命中即算可执行类。"""
    if _ext(path) in EXEC_EXTS:
        return True
    try:
        if st is not None and st.st_mode & 0o111:
            return True
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError:
        return False
    return head[:2] in (b"MZ", b"#!") or head == b"\x7fELF"


# AV 并发流水线（4.2.44）。clamd 单线程 INSTREAM 实测 ~15MB/s，每连接固定开销 ~0.25s；
# 主循环串行喂它时 16 核机器只有 1 核在干活，生产机 565k 文件推算 39h。
# 并发上限由 CPU 和内存共同决定：每个在飞的 INSTREAM 让 clamd 占 ~512MB 峰值
# （MaxScanSize 400M + 解压缓冲），MaxThreads 默认 12。RUNIU_AV_WORKERS 环境变量可钳制/覆盖（测试用）。
AV_WORKER_MEM = 512 * 1024 * 1024
AV_WORKERS_MAX = 12

# 大文件限流（4.2.45）：生产机实测（16 核 / 12 并发 / 照片目录）——小文件单流 14MB/s，49MB 文件单流
# 掉到 0.8MB/s；clamd 12 线程里 10 个睡在 S（等解压锁），只有 2 个 R。大文件把线程池占满后吞吐从
# 89 文件/秒退到 2 文件/秒（比串行还慢）。大文件单独限在飞数，小文件照常用满 N。
# 阈值 10MiB：实测 1.3MB / 5.9MB 文件在并发下吞吐几乎不掉，49MB 掉 17×；10MiB 是两者的分水岭。
BIG_AV_BYTES = 10 * 1024 * 1024    # ≥ 此大小的文件视为「大文件」：clamd 单线程 ~15MB/s，大文件互拖显著
BIG_AV_WORKERS_FLOOR = 2
BIG_AV_WORKERS_DIV = 3


def big_av_workers(n_workers: int) -> int:
    """大文件槽位：max(2, ceil(n_workers/3))，但不超过 n_workers（n=1 串行模式实际不走 _fill，返回 1 保持不变量 cap ≤ n）。
    4.2.45 首版固定 2 → 生产机 12 线程时窗口只填到 3 项就 break（42% 文件 ≥10MB 的目录），有效并发 ~3。
    必须向上取整：n//3 在 n≤8 时恒 ≤2，与 FLOOR 相等 → 3..8 核机器和 4.2.45 行为字节级一致，门控形同虚设（review 三轮 #1）。
    实际表：n=1→1, 2→2, 3..4→2, 5..8→2..3（(n+2)//3）, 9..12→3..4。
    n=2 时 cap==n，门控永不触发（2 核机退化为纯并发，与 4.2.44 之前一致）。"""
    return min(n_workers, max(BIG_AV_WORKERS_FLOOR, (n_workers + BIG_AV_WORKERS_DIV - 1) // BIG_AV_WORKERS_DIV))


def _timed_scan(path):
    """worker 侧：只量 clamd.scan_file 本身的墙钟，返回 (verdict, sig, elapsed, partial)。
    4.2.46 之前 timings.av 用「结算时刻 − 提交时刻」，串行下 ≈ 流耗时是对的；12 并发下含线程池排队，Σ 出来是 12× 虚高
    （生产机 10 分钟扫出 av=3645s）。排队时间不是 AV 的成本，不该进这个桶。
    异常也必须把 elapsed 送回去（try/finally）：否则调用方回退到「结算 − 提交」，排在一个 49MB 后面再抛的异常
    会把整段排队时间注进 av 桶（review 三轮 #3）。
    做法是**在原异常对象上挂属性再原样抛**，不用新异常类包一层：调用方靠 `type(e).__name__` / `str(e)` 给
    av_error_kinds 分类，包一层会把分类信息丢成 `_TimedScanError` / "scan_file raised"。
    partial（4.2.49）：clamd.precheck_limits 在 worker 跑（只读 zip 中央目录，有 IO 不占主线程）；非 None 表示
    clamd 的 OK 可能是截断后的 OK，调用方不得把它当 clean 缓存。"""
    t = time.perf_counter()
    try:
        verdict, sig = clamd.scan_file(path)
    except BaseException as e:
        try:
            e._runiu_elapsed = time.perf_counter() - t
        except Exception:   # noqa: BLE001 - 极少数内建异常不让挂属性；那就退回旧行为（调用方读到 None）
            pass
        raise
    elapsed = time.perf_counter() - t
    # 只对 clamd 说 OK 的做预判：skipped/infected/error 本来就不进缓存，白花钱
    partial = clamd.precheck_limits(path) if verdict == "clean" else None
    return verdict, sig, elapsed, partial


def _available_bytes():
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def av_workers():
    """返回 AV 阶段并发 INSTREAM 数，1..12。取 CPU 核数与 MemAvailable//512MB 的较小值。
    环境变量 RUNIU_AV_WORKERS 优先（必须是 ≥1 的整数），供测试与低内存机器手动钳制。"""
    env = os.environ.get("RUNIU_AV_WORKERS")
    if env and env.isascii() and env.isdigit() and int(env) >= 1:   # isascii：'²'.isdigit() 为真但 int() 抛 ValueError
        return min(int(env), AV_WORKERS_MAX)
    try:
        cpu = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        cpu = os.cpu_count() or 1
    mem = _available_bytes()
    if mem is not None:
        cpu = min(cpu, max(1, mem // AV_WORKER_MEM))
    return max(1, min(cpu, AV_WORKERS_MAX))


def r_double_ext(path):
    """双扩展名伪装：发票.pdf.exe / 简历.docx.scr —— 最后一段是可执行，倒数第二段是文档"""
    parts = _name(path).split(".")
    if len(parts) >= 3:
        last = "." + parts[-1]
        prev = "." + parts[-2]
        if last in EXE_EXT and prev in DOC_EXT:
            return True, f"双扩展名伪装：伪装为 {prev} 文档，实为 {last} 可执行文件"
    return False, ""


def _read_head(path, n=4096):
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except OSError:
        return b""


RANSOM_NOTE_NAMES = re.compile(
    r"^(read_?me|how_to_(decrypt|recover|restore)|!!!_?restore|recover_?files|decrypt_?files|"
    r"ransom|您的文件|解密说明|恢复文件|!!!all_?your_?files|!!_?readme|help_?decrypt)[^/]*\.(txt|html|htm|md)$",
    re.I,
)
AUTORUN = re.compile(r"^\s*(open|shellexec|exec)=.*\.(exe|scr|com|bat|cmd|vbs|js|ps1)", re.I | re.M)


RANSOM_NOTE_BODY = re.compile(
    r"(bitcoin|btc|xmr|monero|wallet|tor browser|onion|decrypt|encrypted|rsa|aes|payment|pay|"
    r"比特币|门罗币|钱包|解密|加密|赎金|付款|洋葱|泄漏|泄露|您的文件|重要文件)", re.I,
)


def r_ransom_note(path):
    """勒索信：文件名匹配已知勒索家族的落地说明文件，且正文含勒索关键词（避免对普通 readme 误报）"""
    if not RANSOM_NOTE_NAMES.match(_name(path)):
        return False, ""
    if os.path.getsize(path) > 64 * 1024:
        return True, "勒索信文件名特征：此类文件通常由勒索软件在加密后投放"
    body = _read_head(path, 64 * 1024).decode("utf-8", "ignore")
    hits = len(set(m.group(0).lower() for m in RANSOM_NOTE_BODY.finditer(body)))
    if hits >= 2:
        return True, "勒索信特征：文件名匹配已知勒索家族说明文件，且正文含 " + str(hits) + " 个勒索关键词（解密/付款/钱包等）"
    return False, ""


def r_autorun(path):
    """autorun.inf / .desktop 自启动脚本指向可执行"""
    if _name(path) == "autorun.inf":
        head = _read_head(path, 4096).decode("utf-8", "ignore")
        if AUTORUN.search(head):
            return True, "autorun.inf 内含 open/exec 自启动指令，常被 U 盘蠕虫利用"
    if _name(path).endswith(".desktop") and _ext(path) == ".desktop":
        head = _read_head(path, 4096).decode("utf-8", "ignore")
        m = re.search(r"^\s*Exec\s*=\s*(.+)$", head, re.M)
        if m and ("curl" in m.group(1) or "wget" in m.group(1) or "| sh" in m.group(1) or "| bash" in m.group(1)):
            return True, ".desktop 启动器直接执行远程下载脚本"
    return False, ""


def r_hidden_exe_in_share(path, ctx):
    """共享目录里的隐藏可执行文件（以 . 开头，且非 .htaccess 之类常规文件）"""
    n = _name(path)
    if ctx.get("shared") and n.startswith(".") and _ext(path) in (EXE_EXT | SCRIPT_EXT) and n not in (".profile", ".bashrc"):
        return True, "共享目录内隐藏的可执行/脚本文件"
    return False, ""


BENIGN_EXT = {".txt", ".md", ".nfo"}


def r_script_downloader(path):
    """脚本内容直接拉取远程载荷：powershell -enc / curl|sh / certutil urlcache"""
    if _ext(path) not in (SCRIPT_EXT | {".ps1", ".vbs", ".js", ".bat", ".cmd", ".sh"}):
        return False, ""
    if os.path.getsize(path) > 2 * CHUNK:
        return False, ""
    head = _read_head(path, 256 * 1024).decode("utf-8", "ignore")
    for pat, desc in (
        (r"-enc(odedcommand)?\s+[A-Za-z0-9+/=]{40,}", "PowerShell 编码命令（常见于无文件攻击载荷）"),
        (r"(curl|wget)\s+[^|]*\|\s*(ba)?sh", "脚本内 curl/wget 直接管道执行远程内容"),
        (r"certutil\s+-urlcache\s+-split\s+-f", "certutil 远程下载（常见于载荷投放）"),
        (r"mshta\s+(https?|ftp)://", "mshta 执行远程 HTA"),
        (r"\b[a-z0-9_-]+\.(exe|scr|com|vbs|ps1)\b[^\n]*\s-w\s+(hidden|0)\b", "脚本隐藏窗口启动可执行文件"),
    ):
        if re.search(pat, head, re.I):
            return True, desc
    return False, ""


def r_windows_binary(path):
    """Windows 可执行落在 NAS 共享目录：PE/MSI 头校验。NAS 本身不会运行它们，但常经共享目录传播。仅提示。"""
    if _ext(path) not in EXE_EXT:
        return False, ""
    head = _read_head(path, 64)
    if head[:2] == b"MZ":
        return True, "Windows 可执行文件（PE 头）。NAS 不会运行它，但经共享目录传播是勒索/蠕虫常见途径，建议确认来源"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" and _ext(path) == ".msi":
        return True, "Windows 安装包（MSI/OLE2 头）。建议确认来源"
    return False, ""


def r_malformed_office(path):
    """OLE2 文档（doc/xls/ppt/msi）内嵌宏启动标记：'VBA ThisDocument' + AutoOpen/AutoExec"""
    if _ext(path) not in {".doc", ".xls", ".ppt", ".msi", ".rtf"}:
        return False, ""
    if os.path.getsize(path) > 32 * CHUNK:
        return False, ""
    try:
        with open(path, "rb") as f:
            head = f.read(512 * 1024)
    except OSError:
        return False, ""
    if b"\xd0\xcf\x11\xe0" not in head[:8] and _ext(path) != ".rtf":
        return False, ""
    body = head
    if b"AutoOpen" in body or b"AutoExec" in body or b"Auto_Close" in body or b"Document_Open" in body:
        return True, "Office 文档内含自动执行的宏（AutoOpen/AutoExec）"
    if _ext(path) == ".rtf" and (b"objdata" in body.lower() and b"http" in body.lower()):
        return True, "RTF 内嵌 OLE 对象并引用远程地址（CVE-2017-0199 类利用特征）"
    return False, ""


def r_linux_persistence(path):
    """Linux 侧持久化脚本：/etc 下不该出现的可执行、或 rc.local 里拉远程"""
    if _ext(path) in (".sh", ".service") or _name(path) in ("rc.local",):
        head = _read_head(path, 64 * 1024).decode("utf-8", "ignore")
        if re.search(r"(curl|wget)\s+[^|]*\|\s*(ba)?sh", head, re.I) or re.search(r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", head):
            return True, "脚本内含远程载荷拉取或反弹 shell 特征"
    return False, ""


HEURISTICS = [r_double_ext, r_ransom_note, r_autorun, r_hidden_exe_in_share, r_script_downloader, r_windows_binary, r_malformed_office, r_linux_persistence]
# 严重度：命中即高危的规则；其余默认 medium，r_windows_binary 单独降为 low（仅提示）
HIGH_RULES = (r_ransom_note, r_script_downloader, r_double_ext)
LOW_RULES = (r_windows_binary,)

# 第三方签名库的签名名前缀（用于裁决：第三方库报毒 50 档，非官方 80 档）
THIRDPARTY_SIG_PREFIXES = ("Sanesecurity.", "SaneSecurity.", "SecuriteInfo.", "SI.", "Winnow.", "Foxhole.", "Phish.", "Jurlbl", "URLBl", "Malware.", "Bofhland", "Doppelstern", "Porcupine", "Spear.", "Scam.", "Badmacro", "Junk.", "Lott.", "Rogue.")


def _is_thirdparty_sig(sig):
    """ClamAV 命中签名是否来自第三方库（SaneSecurity/SecuriteInfo 等）。官方库签名无这些前缀。"""
    return bool(sig) and sig.startswith(THIRDPARTY_SIG_PREFIXES)


class Rules:
    """规则库：内置启发式 + 管理员导入的哈希清单（SHA-256，小写）。"""

    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.hash_file = os.path.join(data_dir, "hash_blocklist.json")
        self.hashes = {}      # sha256 -> label
        self.lock = threading.Lock()
        self.load()

    def load(self):
        try:
            with open(self.hash_file, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                self.hashes = {k.lower(): str(v) for k, v in d.items() if re.fullmatch(r"[0-9a-f]{64}", k.lower())}
        except (OSError, ValueError):
            self.hashes = {}

    def import_list(self, text):
        """导入格式：每行 `sha256` 或 `sha256,label`；`#` 开头为注释。返回导入条数（持久化失败返回 -n）。"""
        n = 0
        with self.lock:
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                h, _, label = line.partition(",")
                h = h.strip().lower()
                if re.fullmatch(r"[0-9a-f]{64}", h):
                    self.hashes[h] = label.strip() or "管理员导入的黑名单"
                    n += 1
            tmp = self.hash_file + ".tmp"
            try:
                os.makedirs(self.data_dir, exist_ok=True)
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(self.hashes, f, ensure_ascii=False, indent=1)
                os.replace(tmp, self.hash_file)
            except OSError:
                return -n  # 内存生效但未持久化：调用方据此提示
        return n

    def count(self):
        return len(self.hashes)


class TokenBucket:
    """字节级令牌桶：限制每秒读取量。rate=0 表示不限。"""

    def __init__(self, bytes_per_sec):
        self.rate = max(0, int(bytes_per_sec))
        self.capacity = max(self.rate, 1)
        self.tokens = float(self.capacity)
        self.ts = time.monotonic()
        self.lock = threading.Lock()

    def take(self, n):
        if not self.rate:
            return
        with self.lock:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.ts) * self.rate)
            self.ts = now
            if self.tokens >= n:
                self.tokens -= n
                return
            need = (n - self.tokens) / self.rate
        time.sleep(min(need, 5.0))
        with self.lock:
            self.tokens = max(0.0, self.tokens - n)


def set_io_idle():
    """把当前进程 IO 优先级设为 idle（ioprio_set 对自身进程允许，无需特权）。失败静默。"""
    if _libc is None or not _has_ionice or not SYS_ioprio_set:
        return False
    try:
        who = 1  # IOPRIO_WHO_PROCESS
        pid = 0  # 当前进程
        _libc.syscall(SYS_ioprio_set, who, pid, IOPRIO_CLASS_IDLE << 13)
        return True
    except Exception:
        return False


def sha256_file(path, bucket=None):
    """流式 SHA-256。文件在扫描过程中被删除/无权读取时抛 OSError，调用方必须捕获。"""
    h = hashlib.sha256()
    total = 0
    try:
        f = open(path, "rb")
    except OSError:
        raise
    with f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            if bucket:
                bucket.take(len(b))
            h.update(b)
            total += len(b)
    return h.hexdigest(), total


class ScanAbort(Exception):
    pass


# 哈希黑名单只对不超过这个尺寸的文件算 SHA-256：导入清单后，一个几 GB 的 .doc/.iso 会被全量哈希几分钟，
# 而黑名单本来就是「已知恶意样本的精确哈希」，大文件几乎不可能在里面。
HASH_MAX_SIZE = 64 * 1024 * 1024


def version_key(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def same_version(path, expected):
    try:
        st = os.lstat(path)
        return stat.S_ISREG(st.st_mode) and version_key(st) == version_key(expected)
    except OSError:
        return False


def verified_digest(path, st, bucket, cache=None):
    """文件身份校验前后的 SHA-256。cache（dict，键为 version_key(st)）非空时，同一文件版本在一次扫描内只哈希一次：
    双引擎命中的文件之前会在 ClamAV / 启发式 / 黑名单 / YARA 四处各算一次（每次 2 lstat + 全文件 SHA-256）。"""
    key = version_key(st)
    if cache is not None and key in cache:
        return cache[key]
    if same_version(path, st):
        try:
            digest, _ = sha256_file(path, bucket)
        except OSError:
            return None
        if same_version(path, st):
            if cache is not None:
                cache[key] = digest
            return digest
    return None


class Engine:
    def __init__(self, data_dir):
        self.rules = Rules(data_dir)
        self.active = None     # 当前扫描的 Control
        self.lock = threading.Lock()
        self._updates = 0      # 进行中的病毒库/规则更新数（update_all / av_update / yara_update 各 +1/-1）
        self.av_unavailable = ""   # ClamAV 不可用原因（展示给用户，不夸大）
        self.yara_unavailable = ""  # YARA-X 不可用原因
        # 持久缓存（m11723：已扫过的文件重扫加速）。设计：docs/2026-12-19-scan-cache.md
        # 只存清洁结论；病毒库/规则更新时全清；文件身份 key 含 dev/ino/size/mtime_ns/ctime_ns/x位
        self.scan_cache = scan_cache.ScanCache(os.path.join(data_dir, "scan-cache.json"), loader=self._cache_settings)
        # B1（对抗审查①）：_Meta 指纹纳入检测能力开关位。settings_loader 延迟绑定：
        # Engine 在 server 模块导入期构造，此时 server.settings 尚未定义，运行期按需回调。
        self._cache_meta = scan_cache._Meta(os.path.join(data_dir, "scan-cache.meta"), settings_loader=self._cache_capability_settings)
        self._cache_meta_path = os.path.join(data_dir, "scan-cache.meta")
        self._sync_cache_meta(force=True)
        self._keepalive = None  # 懒创建（start 时启动，_run finally 停）

    def _cache_settings(self):
        return {}

    def _cache_capability_settings(self):
        """B1：检测能力相关设置快照（_Meta 指纹用）。
        server 启动时注入 settings（同 clamd.set_settings_loader 模式）。旧版用 sys.modules.get("server")，
        但 cmd/main 是 `python3 server.py` 起的，进程里它是 __main__ 不是 server → 永远取不到 → 指纹永远无设置段
        → 关 PUA 扫出 clean 缓存后开 PUA 重扫，同一文件仍按缓存 clean 跳过（实机 4.2.34 验证）。"""
        fn = _capability_settings_loader
        if fn is None:
            return {}
        try:
            return fn() or {}
        except Exception:  # noqa: BLE001 - 取不到设置不阻断指纹
            return {}

    def _sync_cache_meta(self, force=False):
        """病毒库/规则指纹比对：变了就全清缓存（旧结论对新库不再成立）。
        force=True（启动时）：meta 文件丢了/损坏也重建，不误清。

        不可信指纹（启动期 clamd 未起 / YARA 未编译 / 设置未注入，见 _Meta.is_trusted）
        既不比对也不落盘：比对会误清（4.2.33–36 真机 cache_hits 全 0 的根因），
        落盘会用降级指纹覆盖好指纹 → 下次可信比对又清一遍（永不命中的循环）。
        跳过即可：开扫前 _run 在 ensure_av/ensure_yara 之后会再调一次（本文件 _run），那时三段都已就绪。"""
        try:
            fp = self._cache_meta.fingerprint()
        except Exception:  # noqa: BLE001 - 指纹失败时保守不清（下次再试）
            return
        if not scan_cache._Meta.is_trusted(fp):
            return
        try:
            if os.path.exists(self._cache_meta_path):
                with open(self._cache_meta_path) as f:
                    old = f.read()
            else:
                old = None
        except OSError:
            old = None
        if old is not None and self._cache_meta.changed(old, fp):
            self.scan_cache.clear()
        if force or old != fp:
            try:
                os.makedirs(os.path.dirname(self._cache_meta_path), exist_ok=True)
                with open(self._cache_meta_path, "w") as f:
                    f.write(fp)
            except OSError:
                pass

    def cache_invalidate(self):
        """病毒库/规则更新后调（api_v1.check_definitions / update_all 路径接线）。"""
        self.scan_cache.clear()
        try:
            os.remove(self._cache_meta_path)
        except OSError:
            pass
        self._sync_cache_meta(force=True)

    def ensure_av(self):
        """扫描前确认 clamd 就绪。返回 (ok, 原因)。不可用不阻塞扫描（降级到启发式+哈希）。"""
        if not clamd.available():
            self.av_unavailable = "ClamAV 引擎未安装（应用包内缺少 clamd/freshclam）"
            return False, self.av_unavailable
        clamd.ensure_db_seed()  # 升级后 DB_DIR 为空 → 从包内种子拷（无公网也能用）
        if not clamd.db_ready():
            self.av_unavailable = "病毒库未下载：请先在「病毒库」页更新"
            return False, self.av_unavailable
        if clamd.ping():
            # 存活的 clamd 可能是上一代 server 留下的，配置已漂移（升级后并发/PUA/MaxScanSize 变更）。
            # 配置一致时零开销；不一致才 stop/start。
            ok, msg = clamd.reconfigure(only_if_changed=True)
            if not ok:
                self.av_unavailable = "ClamAV 重载失败：" + msg
                return False, self.av_unavailable
            self.av_unavailable = ""
            return True, ""
        ok, msg = clamd.start()
        self.av_unavailable = "" if ok else ("ClamAV 启动失败：" + msg)
        return ok, self.av_unavailable

    def ensure_yara(self):
        """扫描前确认 YARA-X 就绪。返回 (ok, 原因)。不可用不阻塞扫描。"""
        if not engine_yara.available():
            self.yara_unavailable = "YARA-X 引擎未安装（应用包内缺少 yr）"
            return False, self.yara_unavailable
        engine_yara.ensure_db_seed()  # 升级后 / 首装无规则 → 从包内种子拷
        if not engine_yara.db_ready():
            self.yara_unavailable = "YARA 规则未下载：请先在「病毒库」页更新"
            return False, self.yara_unavailable
        self.yara_unavailable = ""
        return True, ""

    @property
    def busy(self):
        """有扫描在跑（含 loading / paused / kvrt 阶段，不含已终态）。病毒库/规则更新的唯一互斥依据：
        更新期间 clamd.reload() 会让 clamd 短暂拒服务（ConcurrentDatabaseReload no），扫描中途更新 = 剩余文件全部
        av_errors 静默退化；KVRT deploy 换二进制也会打断在跑的批次。

        互斥的 check-and-set 两边都收口到 Engine 这一把锁：更新方走 begin_update()，扫描方走 start()。
        各自在自己原有的 running 标志锁之外不再单独读 busy（5c65281 的 TOCTOU：busy 在锁外读、running 在另一把锁里设，
        两边都不回头复查，扫描能在更新刚起步时插进去）。"""
        with self.lock:
            ctl = self.active
            return ctl is not None and not ctl.done

    @property
    def updating(self):
        """有病毒库/规则更新在进行（供 UI / start_scan 预检展示用；真正的门控在 start() 里，与 active 同锁原子）。"""
        with self.lock:
            return self._updates > 0

    def begin_update(self):
        """更新方申请互斥。原子：有扫描在跑 → False（不计数）；否则 _updates += 1 → True。
        调用方必须在 finally 里 end_update()。与 start() 共用 self.lock，所以「更新刚起步、扫描同时插进来」
        两个方向都只会有一个赢。"""
        with self.lock:
            ctl = self.active
            if ctl is not None and not ctl.done:
                return False
            self._updates += 1
            return True

    def end_update(self):
        with self.lock:
            self._updates = max(0, self._updates - 1)

    def start(self, roots, opts, on_progress=None, on_finding=None, scan_id=None):
        """启动扫描（非阻塞）。返回 Control；有扫描在跑或有更新在进行 → None。
        更新门控在此与 active 同锁判定，而不是靠 start_scan 预检：预检与真正的 start 之间有几十 ms 的建任务/写盘窗口，
        更新能在这个窗口里 begin_update()，所以最终裁决必须在锁内。"""
        with self.lock:
            if self.active and not self.active.done:
                return None
            if self._updates > 0:
                return None
            ctl = Control(roots, opts, on_progress, on_finding, engine=self, scan_id=scan_id)
            self.active = ctl
        self._keepalive = scan_cache.ClamdKeepalive()
        self._keepalive.start()
        NamedThread(target=self._run, args=(ctl,), daemon=True, name="scan").start()
        return ctl

    def _run(self, ctl):
        set_io_idle()
        try:
            ctl.phase = "loading"
            self._report(ctl)
            ctl.check()
            if ctl.opts.get("use_av", True):
                ok, ctl.av_error = self.ensure_av()
                if ok and self._keepalive is not None:
                    self._keepalive.refresh()  # PONG 刚到手，立即覆盖心跳线程起跑期的旧 False 缓存
                ctl.check()          # 引擎加载（clamd 冷启动可达 10s+）期间不接受暂停；加载完立即兑现暂停意图
            if ctl.opts.get("use_yara", True):
                _, ctl.yara_unavailable = self.ensure_yara()
                ctl.check()
            ctl.phase = "scanning"
            self._sync_cache_meta()   # 开扫前比对病毒库指纹：变了先清旧缓存
            files_all = self._scan(ctl)
            # 收尾：把剩余不足一批的文件也扫掉
            if ctl._yara_pending:
                ctl.phase = "scanning"
                self._flush_yara(ctl, None)
            ctl.check()
            # 卡巴斯基引擎（方案 P1）：独立阶段，在 ClamAV / YARA-X 之后对全量文件跑一遍
            if ctl.opts.get("use_kvrt") and files_all:
                ctl.phase = "kvrt"
                _m = time.perf_counter()
                self._scan_kvrt(ctl, files_all)
                ctl.add_timing("kvrt", time.perf_counter() - _m)
            ctl.check()
            ctl.current = ""
        except ScanAbort:
            ctl.aborted = True
        except Exception as e:  # 引擎内部错误不能让线程死掉
            # repr(e) 只给用户看（"KeyError('x')" 对排查没用）；堆栈必须另走 stderr（飞牛收进 app 日志）。
            # 4.2.22 回归测试正是被这里吞掉 AssertionError 才静默失真——没有堆栈根本看不出哪行出的错。
            ctl.error = repr(e)
            print("engine: scan %s 内部错误（phase=%s current=%r）：%s" % (ctl.scan_id, ctl.phase, ctl.current, e),
                  file=sys.stderr)
            traceback.print_exc()
        finally:
            ctl._yara_pending.clear()
            # 流水线：ScanAbort / 异常 / 取消时可能还有 yr 在飞，不能让它扫完 2048 个文件才退出
            with ctl._process_lock:
                proc = ctl._yara_process
            if proc is not None:
                try:
                    proc.terminate()
                except Exception:
                    pass
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
                ctl.set_yara_process(None)
            ctl.done = True
            ctl.phase = "done"
            ctl.current = ""
            ctl.finished = time.time()
            ctl.timings["total"] = round(time.perf_counter() - ctl._t0, 3)
            if self._keepalive is not None:
                self._keepalive.stop()
                self._keepalive = None
            self.scan_cache.save()   # 扫描收尾：新增清洁结论落盘（中途 maybe_save 增量）
            if ctl.on_progress:
                try:
                    ctl.on_progress(ctl.snapshot())
                except Exception:
                    pass
            with self.lock:
                if self.active is ctl:
                    self.active = None

    def _enumerate(self, ctl, opts):
        """保留列表入口：默认扫描需要精确总量，KVRT 还需要完整名单。"""
        return list(self._iter_files(ctl, opts))

    def _iter_files(self, ctl, opts, streaming=False):
        """两种扫描共用筛选策略。流式不缓存全量路径和 stat，但 inode 去重仍占 O(n)。"""
        max_size = int(opts.get("max_file_size", 256 * 1024 * 1024))
        follow = bool(opts.get("follow_symlinks", False))
        exec_only = bool(opts.get("executable_only"))
        seen_dev_ino = set()
        n = 0
        last_report = time.monotonic()
        for root in ctl.roots:
            root = os.path.realpath(root)
            if not os.path.isdir(root):
                # 单文件 root（右键菜单「用儒牛扫描」）：不经 os.walk，直接走与目录内文件相同的过滤链
                st = _lstat_regular(root)
                if st is not None and _scan_candidate(root, st, opts):
                    yield root, st
                continue
            for dirpath, dirnames, filenames in os.walk(root, followlinks=follow):
                ctl.check()
                # 不进入特殊目录：@appcenter/@docker 等系统目录、快照、回收站、隔离区（防隔离文件被重复扫出）
                dirnames[:] = [d for d in dirnames if not d.startswith("@") and d not in _SKIP_DIRNAMES]
                # 同步目录树过滤规则（防止 os.walk 在 check 之前下钻太深）
                if opts.get("max_depth") is not None:
                    depth = dirpath[len(root):].count(os.sep)
                    if depth >= int(opts["max_depth"]):
                        dirnames[:] = []
                for fn in filenames:
                    # 引擎自身状态文件（扫描缓存/病毒库指纹）不算用户文件，绝不能扫（m11893 真机回归）
                    if fn in _ENGINE_STATE_FILES:
                        continue
                    n += 1
                    if n % 64 == 0:
                        ctl.check()
                        if time.monotonic() - last_report > 0.5:
                            ctl.current = ("正在遍历 " if streaming else "正在统计 ") + dirpath
                            self._report(ctl)
                            last_report = time.monotonic()
                    p = os.path.join(dirpath, fn)
                    try:
                        st = os.lstat(p)
                    except OSError:
                        ctl.skipped += 1
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    if fn.endswith(quarantine.SUFFIX):
                        # 隔离文件（.runiu）：目录名过滤是第一道，这里是第二道——旧名隔离区 / 用户手动挪过的 .runiu 都不能被当成新检出
                        # （真机 4.2.9 全盘：12 条 finding 全是隔离区里的 EICAR 残留被 KVRT 二次检出）
                        ctl.skipped += 1
                        continue
                    if stat.S_ISLNK(st.st_mode) and not follow:
                        continue
                    if st.st_size > max_size:
                        ctl.skipped += 1
                        continue
                    if exec_only and not _is_executable_candidate(p, st):
                        ctl.skipped += 1
                        continue
                    key = (st.st_dev, st.st_ino)
                    if key in seen_dev_ino:
                        continue
                    seen_dev_ino.add(key)
                    yield p, st
                    if streaming:
                        ctl.check()  # 检测期间收到暂停/取消时，不再拉取下一项

    def _scan(self, ctl):
        opts = ctl.opts
        bucket = TokenBucket(opts.get("max_read_bps", 0))
        streaming = not opts.get("use_kvrt") and os.getenv("RUNIU_STREAM_SCAN") == "1"
        if streaming:
            files = self._iter_files(ctl, opts, streaming=True)
            count = size = 0
        else:
            ctl.phase = "enumerate"
            self._report(ctl)
            _m = time.perf_counter()
            files = self._enumerate(ctl, opts)
            ctl.add_timing("enumerate", time.perf_counter() - _m)
            ctl.files_total = len(files)
            ctl.bytes_total = sum(st.st_size for _, st in files)
        ctl.phase = "scanning"
        self._report(ctl)
        last_report: float = time.monotonic()
        inflight = None   # 已 fork 未结算的 YARA 批（单 worker 流水线：yr 在跑时主循环继续做 ClamAV/启发式）
        # AV 并发窗口（4.2.44）：最多 N 个 clamd.scan_file 在飞；预检与归并都在主线程（ctl 计数器单线程安全），
        # 只有 clamd.scan_file 扔进线程池（每次调用自建 socket，无共享状态，线程安全）。
        # 结果按提交顺序归并 → _yara_pending 顺序 / files_scanned 口径与串行完全一致。
        # N=1 退化为串行（旧行为）；RUNIU_AV_WORKERS=1 可强制串行排障。
        n_workers = av_workers() if (opts.get("use_av", True) and not streaming) else 1
        big_cap = big_av_workers(n_workers)   # 4.2.46：随 n_workers 缩放，不再固定 2
        pool = None
        if n_workers > 1:
            from concurrent.futures import ThreadPoolExecutor
            pool = ThreadPoolExecutor(max_workers=n_workers, thread_name_prefix="av")
        it = iter(files)
        held = deque()                # 4.2.47 大文件槽满时暂存的 (p, st, pre) FIFO；it 耗尽后按 cap 排队放行；不进 it，不改 files 形状
        window = []        # [("av", p, st, ctx, future) | ("done", p, st, hit)]，按提交顺序
        exhausted = False

        def _settle(p_cur, hit):
            """结算一个文件：计数 + findings 登记 + stop_on_first + YARA 批推进（与旧循环逐句一致）。"""
            nonlocal inflight
            # 普通二元组等 YARA 返回后才结算；已有 AV 命中立即结算。
            if hit or not ctl._yara_pending or ctl._yara_pending[-1][0] != p_cur:
                ctl.files_scanned += 1
            if hit:
                ctl.findings.append(hit)
                if ctl.on_finding:
                    try:
                        ctl.on_finding(hit)
                    except Exception:
                        pass
                if opts.get("stop_on_first"):
                    raise ScanAbort()
            if len(ctl._yara_pending) >= engine_yara.BATCH:
                # 先结算上一批（最多一个 yr 在飞），再把这批 fork 出去不等——fork 的 0.3s 规则加载被下一批的 AV 盖住
                if inflight:
                    self._yara_settle(ctl, bucket, inflight)
                inflight = self._yara_launch(ctl, bucket)

        def _fill():
            """把窗口填到 n_workers：_inspect_pre 在主线程跑，AV 提交到线程池。
            4.2.47 大文件限流（放宽提交序）：clamd **正在处理**的大文件数 ≤ big_cap（= big_av_workers(n_workers)）。
            遇到「要送 AV、是大文件、大文件槽已满」→ 进 held FIFO 并 **continue 拉下一个**（可能是小文件，填进空槽）；
            it 耗尽后再从 held 排队按 cap 放行。
            4.2.45/46 的 `break` 是整个填窗循环退出：生产机 42% 文件 ≥10MB 的目录，窗口在 4-7 项就停，
            12 槽空 5-8 个，主循环又卡在队头大 future 上 → 实测爆发-停滞、均值 2.9 文件/s。
            放宽的是**提交序**，不是结算序：window 仍是严格 pop 序归并，_inspect_post/_settle 都在主线程按 pop 序跑，
            `_yara_pending[-1][0] != p_cur` 是 per-file 检查，_drain_infected 只看 window —— 全部自洽（oracle 逐条追过）。
            暂存的是**已算好的 pre**，不重跑 _inspect_pre：它有副作用（cache_checked/cache_misses += 1、bucket.take）。
            数的是 future.done()==False 的（clamd 还没返回的），不是 window 里未结算的（审查 §3）。
            **耗尽后 held 队头是大文件且 cap 满 → 必须 break**（没有下一个可拉，continue 会死循环）。
            ScanAbort 时 held 整队丢弃：从未提交，clamd 不知道它们，与 it 里没拉的文件语义一致。"""
            nonlocal exhausted
            big_inflight = sum(1 for w in window if w[0] == "av" and w[2].st_size >= BIG_AV_BYTES and w[4] is not None and not w[4].done())
            while len(window) < n_workers:
                if exhausted:
                    # 排空阶段：只剩 held。队头是大文件且 cap 满 → 没别的可拉，必须 break（不是 continue）
                    if not held:
                        break
                    if held[0][1].st_size >= BIG_AV_BYTES and big_inflight >= big_cap:
                        break
                    p_, st_, pre = held.popleft()
                else:
                    # 拉取阶段：it 还没耗尽就一直从 it 拉，大文件满了进 held、小文件照常填窗。
                    # **不能在这里先看 held**：交替序下第一个被 held 的是大文件，若先看 held 队头 → cap 满 → break，
                    # 窗口就停在 4 大 + 几小（实测 peak=8 而不是 12）——held 排空只在 it 耗尽后才开始。
                    nxt = next(it, None)
                    if nxt is None:
                        exhausted = True
                        continue
                    p_, st_ = nxt
                    pre = self._inspect_pre(p_, st_, bucket, opts, ctl)
                if pre[0] == "av":
                    if st_.st_size >= BIG_AV_BYTES:
                        if big_inflight >= big_cap:
                            held.append((p_, st_, pre))
                            continue    # 拉下一个（可能是小文件）；耗尽后下一轮 while 走排空分支
                        big_inflight += 1
                    window.append(("av", p_, st_, pre[1], pool.submit(_timed_scan, p_), time.perf_counter()))
                else:
                    window.append(("done", p_, st_, pre[1], None, None))

        try:
            if pool is None:
                for p, st in it:
                    ctl.check()
                    ctl.current = p
                    if streaming:
                        count += 1
                        size += st.st_size
                    if time.monotonic() - last_report > 0.5:
                        self._report(ctl)
                        last_report = time.monotonic()
                    _settle(p, self._inspect(p, st, bucket, opts, ctl))
            else:
                while True:
                    ctl.check()   # 取消/暂停时不冉提交新 AV（finally 里 cancel_futures）
                    if time.monotonic() - last_report > 0.5:
                        self._report(ctl)
                        last_report = time.monotonic()
                    _fill()
                    if not window:
                        break
                    kind, p_, st_, a, b, t0_ = window.pop(0)
                    ctl.current = p_
                    if kind == "av":
                        try:
                            verdict_, sig_, av_elapsed_, partial_ = b.result()
                        except Exception as e:  # noqa: BLE001 - scan_file 自身不抛，这里兑的是未来改动/桩的异常
                            # 兜底：单个文件的意外异常不能炸掉整次扫描。只置 verdict='error'，
                            # 计数与 av_error_kinds 由 _inspect_post 统一入账（那里会记 scan:<原文>，不重复计数）
                            verdict_, sig_, av_elapsed_, partial_ = "error", "worker-exception:%s:%s" % (type(e).__name__, str(e)[:80]), getattr(e, "_runiu_elapsed", None), None
                        hit = self._inspect_post(p_, st_, bucket, opts, ctl, verdict_, sig_, a, t0_, av_elapsed=av_elapsed_, partial=partial_)
                    else:
                        hit = a
                    _settle(p_, hit)
            if streaming:
                # 仅自然耗尽后发布分母；中断时沿用 snapshot 的未知进度（None）。
                ctl.bytes_total = size
                ctl.files_total = count
            if inflight:
                self._yara_settle(ctl, bucket, inflight)
            self._report(ctl)
            return None if streaming else files
        finally:
            if pool is not None:
                self._drain_infected(window, bucket, ctl)
                pool.shutdown(wait=False, cancel_futures=True)

    def _drain_infected(self, window, bucket, ctl):
        """取消/暂停收尾：耗干窗口里**已经出结论**的条目，只留有检出的进 findings（审查 (3)+(F2)）。
        直接 shutdown 会把它丢掉：clamd 知道这个文件有毒，但用户永远看不到。串行模式不可能发生（取消在发送
        前就被观察到，没有已知的阳性可丢），所以这是并发窗口独有的守门。
        两类条目都要捞：
        - ('av', …)：clamd 已 done 且 infected → 走完整 _inspect_post（不是只拼 finding）：裁决/信任/缓存剔除这些对一个
          已知阳性文件都是对的，少了 _adjudicate_finding 会把本该被信任规则豁免的东西当检出报。
          t0 传 None：future 在窗口里闲置的时间不是 AV 耗时，不能污染 timings（审查 F5）。
          _queue_yara 会往 _yara_pending 塞一条，但 _run 的 except 跳过 flush → 这条是死状态；中止的扫描本来就不跑
          YARA，finding 以 engine=clamav 单标签上报是对的，不在这里绕 _queue_yara（它还负责 yara_skipped 等计数）。
        - ('done', …)：_inspect_pre 已出 hit（缓存命中 + 哈希黑名单）但没来得及 _settle → 直接进 findings（审查 F2）。
        clean/error 结果跳过：对用户无信息量，且不走 clean 链（缓存 record / _yara_pending 入队）——不能把副作用带进一个
        正在中止的任务。不走 _settle：那会 files_scanned += 1 与主循环口径不一致（中止的扫描 files_scanned 只算完整结算过的）。"""
        for kind, p_, st_, a, b, t0_ in window:
            if kind == "av":
                if b is None or not b.done():
                    continue
                try:
                    verdict_, sig_, _elapsed_, _partial_ = b.result()
                except Exception:  # noqa: BLE001 - 收尾阶段，异常的文件已经不重要
                    continue
                if verdict_ != "infected":
                    continue
                try:
                    # av_elapsed 用 worker 量的纯 scan_file 墙钟（review 三轮 #4）：不含窗口闲置，不会虚高；
                    # t0 仍传 None——它只在未来没带耗时、回退到「结算 − 提交」时才是污染源。
                    hit = self._inspect_post(p_, st_, bucket, ctl.opts, ctl, verdict_, sig_, a, None, av_elapsed=_elapsed_)
                except Exception:  # noqa: BLE001 - 不能让收尾异常盖掉原 ScanAbort
                    continue
            else:
                hit = a
            if hit:
                ctl.findings.append(hit)
                if ctl.on_finding:
                    try:
                        ctl.on_finding(hit)
                    except Exception:  # noqa: BLE001
                        pass
        window.clear()

    def _scan_kvrt(self, ctl, files_all):
        """卡巴斯基引擎阶段（方案 P1）：把枚举到的文件清单交给 KVRT 整体扫一遍，命中合并进 findings。
        - 失败不阻塞：引擎不可用 / 超时 / 报告不可读 → 只记 kvrt_error，不影响已出的 ClamAV/YARA 结论
        - 不重复报：ClamAV/YARA 已命中的文件跳过（同文件多引擎命中由它们自己合并 engine 标签）
        - 裁决走 V.ev_kvrt（SCORES 90，official=True），与方案裁决表一致"""
        already = {f["path"] for f in ctl.findings}
        selected = {p: st for p, st in files_all if p not in already and same_version(p, st)}
        ctl.kvrt_skipped = len(files_all) - len(selected)
        ctl.kvrt_requested = ctl.kvrt_unknown = len(selected)
        ctl.kvrt_attempted = ctl.kvrt_checked = 0
        ctl.kvrt_coverage = "unknown"
        if not selected:
            return
        ctl.current = "卡巴斯基引擎目录扫描（候选 %d 个文件）…" % len(selected)
        self._report(ctl)
        stats = {}

        def process(proc):
            ctl.set_kvrt_process(proc)
            if proc is not None:
                ctl.kvrt_attempted = stats.get("attempted", 0)
                self._report(ctl)

        try:
            hits, err = engine_kvrt.scan_paths(list(selected), on_process=process,
                                               stats=stats, cancel_event=ctl.cancel_ev)
        except Exception as e:  # noqa: BLE001 - 引擎层任何异常都收敛
            hits, err = {}, repr(e)[:200]
        finally:
            ctl.set_kvrt_process(None)
        ctl.kvrt_attempted = stats.get("attempted", 0)
        if err and not stats.get("cancelled"):
            ctl.kvrt_error = err
            ctl.kvrt_errors += 1
        self.kvrt_findings_for(ctl, {p: h for p, h in (hits or {}).items() if p in selected}, selected)
        # 维持 main 语义：kvrt_checked = 候选数（任务行「已扫 N」不能显示命中数），unknown = requested - checked = 0。
        ctl.kvrt_checked = len(selected)
        ctl.kvrt_unknown = 0
        ctl.kvrt_coverage = "verified" if selected else "unknown"
        self._report(ctl)
        ctl.check()

    def kvrt_findings_for(self, ctl, hits, by_path):
        """KVRT 命中 → finding（含 same_version 校验、verified_digest、信任裁决）。扫描与落地监控共用。
        返回新生成的 findings 列表（已 append 到 ctl.findings 并回调 on_finding）。
        by_path: {path: st}，st 为枚举时的 lstat；文件在扫描期间被改写 / 删除 → kvrt_errors 而不是误报。"""
        out = []
        for p, h in (hits or {}).items():
            # 取消只停止新扫描；已取得的命中仍须完成身份复核和登记。
            if not ctl.cancel_ev.is_set():
                try:
                    ctl.check()
                except ScanAbort:
                    pass
            st = by_path.get(p)
            if not st or not same_version(p, st):
                ctl.kvrt_errors += 1
                continue
            digest = verified_digest(p, st, None)
            if not digest:
                ctl.kvrt_errors += 1
                continue
            hit = self._finding(p, st, digest, "kvrt", "卡巴斯基检出：" + h["name"], h.get("sev") or "high")
            if getattr(ctl, "scan_id", None):
                hit["scan_id"] = ctl.scan_id   # 威胁页按 scanId 过滤（落地补扫任务同理）
            tev, allow = self._trust_of(p, digest, st)
            self._adjudicate_finding(hit, [V.ev_kvrt(h["name"], h.get("detail", ""))] + ([tev] if tev else []), allow)
            ctl.findings.append(hit)
            out.append(hit)
            if ctl.on_finding:
                try:
                    ctl.on_finding(hit)
                except Exception:
                    pass
        return out

    def _inspect(self, p, st, bucket, opts, ctl):
        """单文件全流水线（缓存 → ClamAV → 启发式 → 哈希黑名单 → YARA 入队），串行版。
        落地监控 / 测试 / 非并发路径用；全盘主循环 _scan 走 _inspect_pre + 线程池 + _inspect_post 的并发版。"""
        pre = self._inspect_pre(p, st, bucket, opts, ctl)
        if pre[0] != "av":
            return pre[1]
        t0 = time.perf_counter()
        verdict, sig = clamd.scan_file(p)
        partial = clamd.precheck_limits(p) if verdict == "clean" else None   # 与 _timed_scan 同规则（串行路径在主线程跑）
        return self._inspect_post(p, st, bucket, opts, ctl, verdict, sig, pre[1], t0, partial=partial)

    def _inspect_pre(self, p, st, bucket, opts, ctl):
        """AV 之前的全部步骤（主线程）。返回：
        ("done", hit_or_None) —— 缓存命中 / 不需要 AV / 身份已变，调用方直接拿结果；
        ("av", None)        —— 需要送 clamd，调用方并发跑 clamd.scan_file 后把 (verdict, sig) 交给 _inspect_post。"""
        ctx = {"shared": "/共享" in p or "shared" in p.lower() or bool(opts.get("treat_as_shared"))}
        use_av = bool(opts.get("use_av", True)) and not ctl.av_error
        # 0) 持久缓存（m11723）：上次清洁结论 + 文件身份未变 → 跳过 ClamAV/启发/YARA，只留哈希黑名单。
        #    命中也计入 files_scanned（进度口径一致）。实时/重扫路径同样走缓存（scan_cache opts 可关）。
        cache_enabled = bool(opts.get("scan_cache", True)) and ctl.engine is not None
        if cache_enabled:
            ctl.cache_checked += 1
            verdict_c, _why = ctl.engine.scan_cache.lookup(p, st)
            if verdict_c == "hit":
                ctl.cache_hits += 1
                ctl.av_skipped += 1
                ctl.yara_skipped += 1
                ctl.cache_hit_paths.add(p)   # B1-⑭：命中文件 KVRT 阶段照扫（独立引擎不省），但 realtime 队列可剔除省固定开销
                if self.rules.hashes and _ext(p) in (EXE_EXT | DOC_EXT | ARCHIVE_EXT | MAC_EXT | LINUX_EXT | SCRIPT_EXT):
                    digest = None if st.st_size > HASH_MAX_SIZE else verified_digest(p, st, bucket, ctl._digests)
                    if st.st_size > HASH_MAX_SIZE:
                        ctl.hash_skipped += 1
                    elif not digest:
                        ctl.identity_failed(p)
                        return ("done", None)
                    elif digest in self.rules.hashes:
                        hit = self._finding(p, st, digest, "hash_blocklist", self.rules.hashes[digest], "high")
                        self._adjudicate_finding(hit, [V.ev_hash_blocklist(detail=self.rules.hashes[digest])], None)
                        return ("done", hit)
                ctl.files_scanned += 1
                ctl.check()
                return ("done", None)
            ctl.cache_misses += 1
        # 1) ClamAV（权威：Elastic Defend 同款引擎，3.6M 签名 + 勒索/蠕虫/木马家族 + 压缩包内部）
        # 不再用 keepalive.is_live() / ping() 门禁（根因修复，4.2.36）：clamd 忙着扫上一批时新连接 accept
        # 可能 >1s，ping(1.0) 把「忙」误判成「死」→ av_live=False → 文件被记 unavailable 且不扫，
        # 真机 33k 文件扫描 1248/1549 个 av_errors 全是这样产生的（clamd 刚重启时为 0）。
        # 存活由 scan_file 的连接结果说话：socket 不在 → ECONNREFUSED → 'unavailable'（单文件准确计数）。
        # ClamdKeepalive 仍负责它的本职（扫描间隙保活 clamd 不退出），只是不再对单文件有否决权。
        if not use_av:
            # 三种不扫的原因分开计：用户关了 → skipped；引擎整体不可用（没装/标不可用）→ errors（必须计，
            # 否则实时扫描静默退化到启发式+YARA，调用方无从得知 AV 段实际没跑，#3 C1 真机锚点）。
            if opts.get("use_av", True):
                ctl.note_av_error("unavailable", p, st.st_size)
            else:
                ctl.av_skipped += 1
            return ("done", self._inspect_tail(p, st, bucket, opts, ctl, ctx))
        try:
            # 落地监控调用方传 bucket=None（不限速/不算哈希）；其他 bucket 使用点都已做 None 保护，这里之前漏了，
            # 导致每个落地文件在 ClamAV 阶段 AttributeError 崩掉，落地监控实际从未检出过任何文件。
            if bucket:
                bucket.take(min(st.st_size, 4 * CHUNK))
        except ScanAbort:
            raise
        if not same_version(p, st):
            ctl.identity_failed(p, av=True)
            return ("done", None)
        return ("av", ctx)

    def _inspect_post(self, p, st, bucket, opts, ctl, verdict, sig, ctx=None, t0=None, av_elapsed=None, partial=None):
        """AV 之后的全部步骤（主线程）。verdict/sig 来自 clamd.scan_file（可能在工作线程里跑的）。
        所有 ctl 计数器只在这里改，工作线程不碰 ctl。
        计时：av_elapsed 是 worker 量的纯 scan_file 墙钟（4.2.46，并发下才准）；None 时回退「结算 − 提交」
        （串行 / 单文件入口 / 取消收尾：排队≈0，两者等价）。"""
        if ctx is None:
            ctx = {"shared": "/共享" in p or "shared" in p.lower() or bool(opts.get("treat_as_shared"))}
        ctl.add_timing("av", av_elapsed if av_elapsed is not None else time.perf_counter() - (t0 if t0 is not None else time.perf_counter()))
        digest = verified_digest(p, st, bucket, ctl._digests) if verdict == "infected" else None
        if (verdict == "infected" and not digest) or not same_version(p, st):
            ctl.identity_failed(p, av=True)
            return None
        if verdict in ("clean", "infected"):
            ctl.av_checked += 1
        elif verdict == "skipped":
            ctl.av_skipped += 1
        elif verdict == "unavailable":
            # clamd 真没在跑（connect 拒 / socket 不在）——这是「unavailable」唯一准确的来源。
            # 引擎整体不可用（没装/标不可用）不补查，补了也没用；只有「暂时不在」的才进补查队列：
            # 实时路径由 server._av_rescan_enqueue 直接投递；批量路径由 server._on_progress 终态分支从 snapshot['av_pending'] 投递。
            ctl.note_av_error("unavailable", p, st.st_size)
            if not ctl.av_error:
                ctl.av_pending.append(p)
        else:
            # 超时 / INSTREAM 异常等「暂时性」错误：文件可读、引擎在，只是这一轮没拿到结论 → 与 unavailable 对齐进补查队列。
            # 此前只有 unavailable 进队列，超时文件只计数就丢了（生产机 4.2.46/47 两轮「ClamAV 未完成 5 项」是同一批文件
            # 反复超时，路径不落盘无从定位）。av_error 已置位（引擎整体不可用）时不进：补了也没用。
            ctl.note_av_error("scan:" + str(sig), p, st.st_size)
            if not ctl.av_error:
                ctl.av_pending.append(p)
        if verdict == "infected":
            pua = clamd.is_pua(sig)
            thirdparty = (not pua) and _is_thirdparty_sig(sig)
            ev = V.ev_clamav(sig, thirdparty=thirdparty, pua=pua)
            hit = self._finding(p, st, digest, "clamav", ("ClamAV PUA：" if pua else "ClamAV 检出：") + sig,
                                "medium" if pua else "high")
            tev, allow = self._trust_of(p, digest, st)
            self._adjudicate_finding(hit, [ev] + ([tev] if tev else []), allow)
            # 双引擎时也让 YARA 看一眼（家族归属 / 更细规则），但不再重复上报同一条：
            # 把 hit 暂存到 pending 批次的附加上下文，由 _flush_yara 合并 engine 标签。
            ctl._av_clean.discard(p)   # AV 检出：永不缓存
            self._queue_yara(p, st, ctl, hit)
            return hit
        if verdict == "clean" and ctl.engine is not None and ctl.opts.get("scan_cache", True) and not partial:
            ctl._av_clean.add(p)   # AV 权威判清；等启发/YARA 全走完再入持久缓存（防 YARA 才能抓的文件被记 clean）
        elif verdict == "clean" and partial:
            # 4.2.49：clamd 的 OK 可能是撞 MaxScanSize/MaxFiles/MaxRecursion 后的截断 OK（响应文本与真干净零区别）。
            # 证明不了扫完就不缓存、不计入「已完整检查」；单独计数让 coverage 告警能说出来。
            # 计数只在 note_av_partial 内（与 note_av_error 同规则）——调用方再 ++ 就是双计数（测试抓到过）。
            ctl.note_av_partial(partial, p, st.st_size)
        ctl.check()
        return self._inspect_tail(p, st, bucket, opts, ctl, ctx)

    def _inspect_tail(self, p, st, bucket, opts, ctl, ctx):
        """AV 之后的尾部（AV 关闭时直接从这进）：启发式 → 哈希黑名单 → YARA 入队。"""
        # 2) 启发式（便宜，对 ClamAV 覆盖弱的 NAS 场景：勒索信 / 脚本下载器 / 双扩展名）
        #    开关 engine_heuri（用户 m06438 ①：关掉 YARA 后仍见「内置规则」命中，分不清来源；现可单独关）
        if not same_version(p, st):
            ctl.identity_failed(p)
            return None
        for rule in (HEURISTICS if opts.get("use_heuri", True) else ()):
            try:
                res = rule(p) if rule.__code__.co_argcount == 1 else rule(p, ctx)
            except OSError:
                continue
            if res and res[0]:
                digest = verified_digest(p, st, bucket, ctl._digests)
                if not digest:
                    ctl.identity_failed(p)
                    return None
                ctl.yara_skipped += 1
                ctl._av_clean.discard(p)   # 启发式命中：不缓存（下次仍要全流水线复核）
                sev = "high" if rule in HIGH_RULES else "low" if rule in LOW_RULES else "medium"
                hit = self._finding(p, st, digest, rule.__name__, res[1], sev)
                tev, allow = self._trust_of(p, digest, st)
                self._adjudicate_finding(hit, [V.ev_heuristic(rule.__name__, res[1])] + ([tev] if tev else []), allow)
                return hit
            ctl.check()
        if not same_version(p, st):
            ctl.identity_failed(p)
            return None
        # 3) 哈希黑名单（管理员导入；只对可执行/文档/脚本/压缩包类型做，避免给媒体算哈希；
        #    超过 HASH_MAX_SIZE 的不算——黑名单是精确样本哈希，大文件不在里面，全量哈希纯浪费）
        if self.rules.hashes and _ext(p) in (EXE_EXT | DOC_EXT | ARCHIVE_EXT | MAC_EXT | LINUX_EXT | SCRIPT_EXT):
            digest = None if st.st_size > HASH_MAX_SIZE else verified_digest(p, st, bucket, ctl._digests)
            if st.st_size > HASH_MAX_SIZE:
                ctl.hash_skipped += 1
            elif not digest:
                ctl.identity_failed(p)
                return None
            elif digest in self.rules.hashes:
                ctl.yara_skipped += 1
                hit = self._finding(p, st, digest, "hash_blocklist", self.rules.hashes[digest], "high")
                self._adjudicate_finding(hit, [V.ev_hash_blocklist(detail=self.rules.hashes[digest])], None)
                return hit
        # 4) YARA-X（批量：攒够一批再 fork，见 _flush_yara）
        self._queue_yara(p, st, ctl)
        return None

    def _queue_yara(self, p, st, ctl, prior=None):
        if not ctl.opts.get("use_yara", True):
            ctl.yara_skipped += 1
            # YARA 被用户关闭：AV 判清 + 启发式、哈希都没命中 → 这就是最终结论，直接入持久缓存。
            # 之前只走 _yara_settle 里的 record()，而 YARA 关闭时文件根本不进 _yara_pending → record() 永不调用
            # → 生产机（engine_yara=False）全盘扫完 scan-cache.json 不存在，每次都全量重扫（4.2.44 根因）。
            # 安全语义不变：用户明确关闭 YARA 等于放弃 YARA 才能抓的威胁，AV 判清即为终局。
            if prior is None and p in ctl._av_clean:
                self._record_clean(ctl, p, st)
        elif st.st_size > engine_yara.MAX_FILE:
            # 超限文件：YARA 本来就不看它，但这**不是**终局——用户调大 DEFEND_YARA_MAX_FILE 后它应该被重新过一遍。
            # 所以只计 skipped，不入缓存（审查 (5a)：OR 条件让「YARA 开着且健康」的超限文件也被记 clean）。
            ctl.yara_skipped += 1
            if p in ctl._av_clean:
                ctl._av_clean.discard(p)
        elif ctl.yara_unavailable:
            ctl.yara_failed(p, ctl.yara_unavailable)
            # 不入缓存：用户开着 YARA 只是此刻引擎坏了，恢复后这些文件仍需 YARA 过一遍；记 clean 会让它们被缓存命中永久跳过。
            # 只有「用户明确关闭 YARA」才是终局（第一分支）。_yara_settle 的批次失败分支同理不记。
            if p in ctl._av_clean:
                ctl._av_clean.discard(p)
        else:
            ctl._yara_pending.append((p, st, prior) if prior else (p, st))

    def _record_clean(self, ctl, p, st):
        """AV 判清且下游全部走完 → 入持久缓存 + 增量落盘。失败不能影响扫描主流程。
        必须跟 _yara_settle 一样守新鲜度门（审查 (5b)）：realtime 路径 mtime 距 now < cache_skip_fresh_sec 的文件
        可能仍在写入，只扫不缓存。_yara_settle 守了，这里不守 = YARA 关闭的机器上 realtime 把写了一半的文件记 clean。"""
        if ctl.engine is None or not ctl.opts.get("scan_cache", True):
            return
        ctl._av_clean.discard(p)   # 无论是否 record 都剔除：_yara_settle 两个分支都剔，这里不剔 = 留个「该入缓存了」的假暗示（审查 F3）
        skip_fresh = ctl.opts.get("cache_skip_fresh_sec", 0) or 0
        if skip_fresh > 0 and (time.time() - st.st_mtime) < skip_fresh:
            return   # 不 record：等写入稳定后由后续扫描入库
        try:
            ctl.engine.scan_cache.record(p, st, "clean")
            ctl.engine.scan_cache.maybe_save()
        except Exception:  # noqa: BLE001 - 缓存是加速层，写不进去只是下次重扫
            pass

    def _flush_yara(self, ctl, bucket):
        """把 pending 的文件交给 engine_yara.scan_batch（一次 fork，路径走 stdin），同步等结果并结算。
        落地监控用这个：批次小（2s drain），并行没有收益，同步更简单。全盘扫描走 _scan 里的 launch/settle 流水线。"""
        job = self._yara_launch(ctl, bucket)
        if job:
            self._yara_settle(ctl, bucket, job)

    def _yara_launch(self, ctl, bucket):
        """把 pending 的文件 fork 给 yr 后立即返回（不等）。返回 job（None = 没东西可扫）。
        调用方必须在发起下一批前 _yara_settle(job)，否则两个 yr 同时跑会把内存翻倍（yr RSS ≈ 150MB）。"""
        batch, ctl._yara_pending = ctl._yara_pending, []
        if not batch:
            return None
        ctl.check()
        ctl.phase = "yara"
        # 元素可能是 (path, st) 或 (path, st, 已有 hit)：后者表示 ClamAV 已报过，YARA 命中只补 engine 标签
        prior = {b[0]: b[2] for b in batch if len(b) > 2}
        stable = {}
        for path, st, *_ in batch:
            if same_version(path, st):
                stable[path] = st
            else:
                if path not in prior:
                    ctl.files_scanned += 1
                ctl.yara_failed(path, "文件在扫描前已变化")
        ctl.yara_batches += 1
        ctl.current = "YARA-X 批量扫描 %d 个文件…" % len(stable)
        self._report(ctl)
        proc, err = None, ""
        if stable:
            try:
                proc, err = engine_yara.launch_batch(list(stable), on_process=ctl.set_yara_process)
            except Exception as exc:  # noqa: BLE001 - 引擎层任何异常都收敛
                err = repr(exc)[:200]
            if proc is None:
                ctl.set_yara_process(None)
        return {"job": proc, "err": err, "stable": stable, "prior": prior}

    def _yara_settle(self, ctl, bucket, job):
        """等 _yara_launch 发出的 yr 结束并结算（命中/失败/身份复核）。"""
        stable, prior = job["stable"], job["prior"]
        hits, err, failed = {}, job["err"], set()
        proc = job["job"]
        _y_t0 = time.perf_counter()
        if proc is not None:
            try:
                res = engine_yara.collect_batch(proc, list(stable))
                # 真实 collect_batch 返回 (hits, err, failed_paths)；旧 stub/分支可能仍是 2 元组
                hits, err = res[0], res[1]
                failed = res[2] if len(res) > 2 else set()
            except Exception as exc:  # noqa: BLE001
                err = repr(exc)[:200]
            finally:
                ctl.set_yara_process(None)
        ctl.add_timing("yara", time.perf_counter() - _y_t0)
        ctl.check()
        for path, st in stable.items():
            ctl.check()
            if path not in prior:
                ctl.files_scanned += 1
            # S4：err 非空 = 整批失败；err 空但 path 在 failed = yr 单文件没扫成（不可读/不存在），只记这一个
            if err or path in failed or not same_version(path, st):
                ctl.yara_failed(path, err or ("yr 无法读取文件" if path in failed else "文件在扫描中已变化"))
                continue
            rules = hits.get(path)
            if not rules:
                ctl.yara_checked += 1
                # 全流水线走完且 AV 判清 → 入持久缓存（m11723）。maybe_save 节流 30s。
                # B1-⑬：realtime 路径 mtime 距 now < skip_fresh 秒 = 可能仍在写入，只扫不缓存
                # （扫描时 stat 与此刻的 stat 一致不代表写入者不会紧接着再写同长度内容）。
                if path in ctl._av_clean and ctl.engine is not None and ctl.opts.get("scan_cache", True):
                    skip_fresh = ctl.opts.get("cache_skip_fresh_sec", 0) or 0
                    fresh = skip_fresh > 0 and (time.time() - st.st_mtime) < skip_fresh
                    if fresh:
                        ctl._av_clean.discard(path)   # 不 record：等写入稳定后由后续扫描入库
                    else:
                        ctl._av_clean.discard(path)
                        ctl.engine.scan_cache.record(path, st, "clean")
                        ctl.engine.scan_cache.maybe_save()
                continue
            # 一个文件可能命中多条规则；只报最严重的一条，其余写进 desc
            rules.sort(key=lambda r: ({"high": 0, "medium": 1, "low": 2}[r["sev"]], r["rule"]))
            top = rules[0]
            desc = "YARA-X 检出：" + top["rule"]
            if top["desc"]:
                desc += " — " + top["desc"][:120]
            if len(rules) > 1:
                desc += "（另命中 %d 条：%s）" % (len(rules) - 1, "、".join(r["rule"] for r in rules[1:4]))
            digest = verified_digest(path, st, bucket, ctl._digests)
            if not digest:
                ctl.yara_failed(path, "无法确认扫描文件身份")
                continue
            ctl.yara_checked += 1
            pre = prior.get(path)
            if pre is not None:
                # ClamAV 已上报过这个文件：把 YARA 家族名补进去，并用完整证据重新裁决（不重复记一条）
                pre["engine"] = "clamav+yara"
                pre["yara_rule"] = top["rule"]
                pre["desc"] += "；YARA：" + desc
                evs = [V.Evidence(**{k: v for k, v in e.items() if k in ("source", "kind", "label", "score", "engine", "detail", "official")})
                       for e in (pre.get("verdict") or {}).get("evidences", [])]
                evs.append(V.ev_yara(top["rule"], top["sev"], desc))
                allow = pre.get("allow")
                self._adjudicate_finding(pre, evs, allowlist.AllowHit(allow["source"], allow["label"], allow["kind"]) if allow else None)
                continue
            hit = self._finding(path, st, digest, "yara:" + top["rule"], desc, top["sev"])
            hit["namespace"] = top.get("namespace", "")
            tev, allow = self._trust_of(path, digest, st)
            self._adjudicate_finding(hit, [V.ev_yara(top["rule"], top["sev"], desc)] + ([tev] if tev else []), allow)
            ctl.findings.append(hit)
            if ctl.on_finding:
                try:
                    ctl.on_finding(hit)
                except Exception:
                    pass
            if ctl.opts.get("stop_on_first"):
                raise ScanAbort()
        ctl.phase = "scanning"
        self._report(ctl)

    @staticmethod
    def _engine_of(rule):
        """rule 形如 'clamav' / 'heuristic:DoubleExt' / 'hash_blocklist' / 'yara:Malware_X' → 归一到引擎名，供 UI 分组。"""
        return rule.split(":", 1)[0] if rule else ""

    def _trust_of(self, p, digest, st):
        """查白名单（dpkg 路径+md5 / fpk sha256 / 用户 sha256）→ (Evidence|None, AllowHit|None)。
        只对可执行/脚本/库类文件查（方案 P4：信任在包层，文档/媒体无意义）。系统路径文件哈希不符 → tampered 证据。"""
        ext = _ext(p)
        if ext not in (EXE_EXT | LINUX_EXT | SCRIPT_EXT) and not _is_executable_candidate(p, st):
            return None, None
        rp = os.path.realpath(p)
        md5 = None
        # dpkg 索引里有这个路径才算 md5（省 CPU）；md5 是 dpkg md5sums 的格式要求
        if allowlist._ensure_dpkg().get(rp):
            md5 = allowlist.md5_of(p)
        hit = allowlist.lookup(p, sha256=digest, md5=md5)
        if not hit:
            return None, None
        if hit.kind == "tampered":
            return V.ev_tampered(rp), hit
        if hit.source == "user":
            return V.ev_allow_user(hit.detail), hit
        if hit.source.startswith("dpkg:"):
            return V.ev_allow_dpkg(hit.source[5:]), hit
        if hit.source.startswith("fpk:"):
            return V.ev_allow_fpk(hit.source[4:]), hit
        return None, hit

    def _adjudicate_finding(self, hit, evidences, allow=None):
        """把证据裁决结果写进 finding：verdict/score/evidences/reasons/allow。
        severity 保持原语义（UI 分级用），但 malicious→high、suspicious→medium、clean/unknown→low。"""
        r = V.adjudicate(evidences)
        hit["verdict"] = r.to_dict()
        hit["allow"] = {"source": allow.source, "label": allow.label, "kind": allow.kind} if allow else None
        # severity 由裁决结果决定（UI 分级/总览角标用）：恶意 high、可疑/冲突 medium、干净/未知 low
        hit["severity"] = {V.VERDICT_MALICIOUS: "high", V.VERDICT_SUSPICIOUS: "medium", V.VERDICT_CONFLICT: "medium"}.get(r.verdict, "low")
        return hit

    def _finding(self, p, st, digest, rule, desc, sev):
        f = {
            # name=文件名（人类可读）；signature=检测签名（威胁名，如 Eicar-Test-Signature）
            "path": p, "name": os.path.basename(p),
            # signature = 威胁名（展示用）：ClamAV 用签名名；YARA 用主规则名（不从 desc 切——desc 尾部带“（另命中 N 条：…）”，
            # split(“：”)[-1] 会把右括号带进威胁名，4.1.3 真机 UI 显示为“TRELLIX_ARC_Malw_Eicar）”）；其它用规则中文名
            "signature": _threat_name(rule, desc),
            "dev": st.st_dev, "ino": st.st_ino, "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns,
            "size": st.st_size, "mtime": int(st.st_mtime),
            "sha256": digest, "rule": rule, "desc": desc, "severity": sev, "ts": int(time.time()),
            "engine": self._engine_of(rule),
        }
        return f

    def _report(self, ctl):
        if ctl.on_progress:
            try:
                ctl.on_progress(ctl.snapshot())
            except Exception:
                pass


class Control:
    STATE_RUNNING, STATE_PAUSED, STATE_CANCELLED, STATE_DONE = "running", "paused", "cancelled", "done"

    def __init__(self, roots, opts, on_progress, on_finding, engine: "Engine | None" = None, scan_id=None):
        self.scan_id = scan_id
        self.roots = list(roots)
        self.opts = dict(opts or {})
        self.engine: "Engine | None" = engine      # 用于 cancel() 时打断正在跑的 yr 子进程
        self.on_progress = on_progress
        self.on_finding = on_finding
        self.pause_ev = threading.Event()
        self.cancel_ev = threading.Event()
        # 暂停意图（契约：服务确认前 UI 显示「正在暂停」，不能伪造为已暂停）。
        # pause() 只置意图；扫描循环在文件安全边界调用 check() 时才真正进入 paused（置 pause_ev 并回调 on_pause）。
        self.pause_intent = False
        self.stopping = False            # 已请求停止、尚未到终态（契约 stopping 态）
        self.on_pause: Optional[Callable[["Control", bool], None]] = None   # 进入/离开 paused 时回调 (ctl, paused: bool)
        self.done = False
        self.aborted = False
        self.error = None
        self.files_scanned = 0
        self.files_total = 0      # 阶段 1 统计出的待扫文件总数（进度条分母）
        self.skipped = 0
        self.bytes_total = 0
        self.findings = []
        self.current = ""
        self.started = time.time()
        self.finished = None
        self.phase = "scanning"      # loading（等待 clamd 就绪）/ scanning / yara（批量规则扫描中）
        self.identity_errors = 0
        self._digests = {}            # version_key(st) -> sha256，一次扫描内复用（见 verified_digest）
        self.hash_skipped = 0         # 因超过 HASH_MAX_SIZE 跳过哈希黑名单的文件数
        self.av_checked = 0           # 经 ClamAV 检查的文件数
        self.av_errors = 0
        self.av_error = ""
        # av_errors 的错误类型直方图（sig 前 60 字）。没有它 av_errors 只是个数字，实机 1248 个错全靠猜。
        self.av_error_kinds = {}   # {kind: count}
        self.av_error_files = []  # 最近 N 个出错文件 [(kind, path尾160, size)]，只留尾 20：诊断用，不进 UI 主面板
        self.av_partial = 0          # clamd 说 OK 但可能是截断 OK（撞 MaxScanSize/MaxFiles/MaxRecursion），未入缓存（4.2.49）
        self.av_partial_kinds = {}   # {原因: count}，原因来自 clamd.precheck_limits
        self.av_partial_files = []   # 尾 20，同 av_error_files 格式
        self.av_pending = []          # clamd 不在而没跑 AV 段的路径（文件可读，引擎冷启动窗口落地）→ AV 就绪后补查
        self.av_skipped = 0
        self.yara_skipped = 0
        self.yara_unavailable = ""
        self._yara_pending = []
        self._process_lock = threading.Lock()
        self._yara_process = None
        self.yara_checked = 0         # 经 YARA-X 检查的文件数
        self.yara_errors = 0
        self.yara_batches = 0
        self.yara_error = ""
        self.kvrt_requested = self.kvrt_attempted = self.kvrt_skipped = 0
        self.kvrt_checked = self.kvrt_unknown = 0
        self.kvrt_coverage = "not_requested"
        self.kvrt_errors = 0
        self.kvrt_error = ""
        self.cache_checked = self.cache_hits = self.cache_misses = 0   # m11723 持久缓存计数
        self.cache_hit_paths = set()   # B1-⑭：命中缓存的路径（KVRT realtime 队列剔除用）
        self._av_clean = set()        # AV 判清、等待全流水线走完再入持久缓存的路径
        self._kvrt_process = None
        # 阶段计时（秒，float）：定位性能瓶颈用。enumerate = 枚举/统计；av = ClamAV INSTREAM 累计（含连接/读文件）；
        # yara = 等待 yr 子进程累计；kvrt = 卡巴斯基阶段；total = 整个扫描。AV 与 YARA 在主循环里交织，
        # 所以 av/yara 是各自代码段的累计墙钟时间，二者之和可大于 total（流水重叠）。
        self.timings = {"enumerate": 0.0, "av": 0.0, "yara": 0.0, "kvrt": 0.0, "total": 0.0}
        self._t0 = time.perf_counter()

    @staticmethod
    def _elapsed_since(mark):
        """返回 (now, 距 mark 的秒数)。用于阶段计时累加。"""
        now = time.perf_counter()
        return now, now - mark

    def add_timing(self, key, seconds):
        # 不在这里 round：4.2.46 起 av 桶是纯 scan_file 墙钟，小文件常 <1ms（socket 往返），
        # 逐次 round(…,3) 会把每个 0.0004 截成 0，33k 文件累计能凭空丢 ~16s（review 三轮 #2）。
        # 累加保持全精度，输出时在 snapshot() 统一 round。
        if key in self.timings:
            self.timings[key] = self.timings[key] + seconds

    def note_av_error(self, kind, path=None, size=None):
        """记一次 AV 段错误及其类型。kind 用 clamd 响应原文前缀，便于直方图聚合。
        path/size 可选：给了就追加到 av_error_files（尾 20，FIFO），让「5 项超时」能定位到具体文件。
        4.2.47 之前只记计数不记路径，实机连续三轮只能看到数字查不到原因。"""
        self.av_errors += 1
        k = (kind or "").strip()[:60] or "(空)"
        self.av_error_kinds[k] = self.av_error_kinds.get(k, 0) + 1
        if path is not None:
            self.av_error_files.append((k, str(path)[-160:], int(size) if size is not None else -1))
            del self.av_error_files[:-20]

    def note_av_partial(self, reason, path=None, size=None):
        """记一次「clamd OK 但不敢信」。与 note_av_error 分开计：这不是失败，是覆盖不完整——
        不进补查队列（补也是同样截断），不进缓存，只进 coverage 告警。"""
        self.av_partial += 1
        k = (reason or "").strip()[:60] or "(空)"
        self.av_partial_kinds[k] = self.av_partial_kinds.get(k, 0) + 1
        if path is not None:
            self.av_partial_files.append((k, str(path)[-160:], int(size) if size is not None else -1))
            del self.av_partial_files[:-20]

    def identity_failed(self, path, av=False):
        self.identity_errors += 1
        if av:
            self.note_av_error("identity_changed")
        self.yara_skipped += 1

    def yara_failed(self, path, reason):
        self.yara_errors += 1
        self.yara_error = reason

    def set_yara_process(self, process):
        with self._process_lock:
            self._yara_process = process
            if process is not None and self.cancel_ev.is_set():
                process.terminate()

    def set_kvrt_process(self, process):
        """与 set_yara_process 同语义：登记卡巴斯基子进程，取消时 terminate。"""
        with self._process_lock:
            self._kvrt_process = process
            if process is not None and self.cancel_ev.is_set():
                try:
                    process.terminate()
                except Exception:
                    pass

    def check(self):
        """文件处理安全边界：有暂停意图 → 真正进入 paused（阻塞到 resume）；有取消 → 抛 ScanAbort。"""
        if self.pause_intent and not self.cancel_ev.is_set() and not self.done:
            self.pause_ev.set()
            self._notify_pause(True)
        while self.pause_ev.is_set() and not self.cancel_ev.is_set():
            time.sleep(0.2)
        if self.cancel_ev.is_set():
            raise ScanAbort()

    def _notify_pause(self, paused):
        if self.on_pause:
            try:
                self.on_pause(self, paused)
            except Exception:
                pass

    def pause(self):
        """请求暂停：只置意图，不立即生效；下一次 check()（文件边界）才进入 paused。"""
        if self.done or self.cancel_ev.is_set():
            return False, "任务已结束"
        if self.is_paused():
            return True, "already_paused"
        self.pause_intent = True
        return True, "pausing"

    def resume(self):
        if self.done or self.cancel_ev.is_set():
            return False, "任务已结束"
        self.pause_intent = False
        if self.pause_ev.is_set():
            self.pause_ev.clear()
            self._notify_pause(False)
        return True, "ok"

    def cancel(self):
        if self.done:
            return False, "任务已结束"
        self.stopping = True
        self.cancel_ev.set()
        self.pause_ev.clear()
        self.pause_intent = False
        # 立刻打断正在跑的 yr 批次（否则要等它扫完最多 512 个文件才会回到 check()）
        with self._process_lock:
            if self._yara_process is not None:
                self._yara_process.terminate()
        return True, "stopping"

    def is_paused(self):
        return self.pause_ev.is_set() and not self.done

    def is_pausing(self):
        """已请求暂停但尚未到文件边界确认。"""
        return self.pause_intent and not self.pause_ev.is_set() and not self.done and not self.cancel_ev.is_set()

    def state(self):
        """契约七态：queued / running / paused / stopping / completed / stopped / failed（queued 由上层在启动前使用）"""
        if self.done:
            if self.error:
                return "failed"
            if self.cancel_ev.is_set() or self.aborted:
                return "stopped"
            return "completed"
        if self.cancel_ev.is_set():
            return "stopping"
        if self.is_paused():
            return "paused"
        return "running"

    def snapshot(self):
        files = self.files_scanned
        st = self.state()
        # 进度：枚举未结束（files_total=0）且未终态 → None（契约：分母未知不得伪造百分比）
        progress = (round(files * 100.0 / self.files_total, 1) if self.files_total else (100.0 if st == "completed" else None))
        return {
            # 兼容旧 UI 的 state：paused / running / done / cancelled
            "state": {"completed": "done", "stopped": "cancelled", "failed": "done"}.get(st, st),
            "task_state": st,
            "scan_id": self.scan_id,
            "pausing": self.is_pausing(),
            "phase": self.phase,
            "files": files, "files_total": self.files_total, "skipped": self.skipped, "bytes": self.bytes_total,
            "findings": len(self.findings), "current": self.current,
            # 真实进度：枚举阶段按 None（未知），扫描阶段按已处理/总量
            "progress": progress,
            "progress_known": progress is not None,
            "av_skipped": self.av_skipped, "yara_skipped": self.yara_skipped, "av_error": self.av_error,
            "identity_errors": self.identity_errors,
            "av_checked": self.av_checked, "av_errors": self.av_errors, "av_error_kinds": dict(self.av_error_kinds),
            "av_error_files": list(self.av_error_files),
            "av_partial": self.av_partial, "av_partial_kinds": dict(self.av_partial_kinds), "av_partial_files": list(self.av_partial_files),
            # 补查队列（暂时性 AV 错误的路径）：server 终态分支消费后清空，engine 不自己投递（分层同 _capability_settings_loader）
            "av_pending": list(self.av_pending),
            "yara_checked": self.yara_checked, "yara_errors": self.yara_errors, "yara_error": self.yara_error,
            "kvrt_requested": self.kvrt_requested, "kvrt_attempted": self.kvrt_attempted,
            "kvrt_unknown": self.kvrt_unknown, "kvrt_coverage": self.kvrt_coverage, "kvrt_skipped": self.kvrt_skipped,
            "kvrt_checked": self.kvrt_checked, "kvrt_errors": self.kvrt_errors, "kvrt_error": self.kvrt_error,
            "cache_checked": self.cache_checked, "cache_hits": self.cache_hits, "cache_misses": self.cache_misses,
            "timings": {k: round(v, 3) for k, v in self.timings.items()},
            "elapsed": int((self.finished or time.time()) - self.started), "error": self.error,
            "roots": self.roots,
        }
