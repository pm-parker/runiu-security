#!/usr/bin/env python3
"""Runiu Antivirus（儒牛安全） V3 · YARA-X 引擎层（第二引擎，与 ClamAV 独立开关）。

为什么是 YARA-X：VirusTotal 官方 Rust 重写，静态链接单二进制（飞牛上零依赖），规则沙箱防死循环，
Aho-Corasick 预筛极快（11873 条规则扫 4634 文件 63MB 约 0.8s，瞬时内存 ~50MB，ClamAV 同集合 46s/~1GB）。
规则源 YARA-Forge（YARAHQ，每日发版）：把 20+ 厂商（Elastic/Trellix/ESET/FireEye/Sekoia…）的规则去重、
编译验证、误报筛选后打成单文件；规则描述的是行为特征而非哈希，大量 GENERIC/HACK/PUP 规则针对无样本新家族。

设计约束（与 ClamAV 层一致）：
- 非 root：yr 二进制 + 编译后的 .yarc 全在应用数据目录
- 不开放端口：每次扫描 fork 一次 yr CLI，stdout 收 JSON；无常驻进程（零常驻内存）
- 不联网：只有用户点「更新规则」或定时更新时才下载 GitHub Release（可关）
- 可关闭：settings.engine_yara=False 时本模块完全不参与（不 fork、不下载、不占盘）
"""
import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from perf import mtime_cached  # noqa: E402

YARA_DIR = os.environ.get("DEFEND_YARA_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "yara")
DATA_DIR = os.environ.get("DEFEND_YARA_DATA")  # 默认 cav 同级：$PKGVAR/appdata/yara
YR_BIN = os.path.join(YARA_DIR, "yr")
FORGE_REPO = "YARAHQ/yara-forge"
FORGE_ASSET = "yara-forge-rules-full.zip"
UA = "fnos-sec/3.2 (+https://github.com/pm-parker/runiu-security)"
# 单文件大小上限：YARA 规则对超大媒体文件既慢又无意义
MAX_FILE = int(os.environ.get("DEFEND_YARA_MAX_FILE", 256 * 1024 * 1024))
# 一批最多塞给 yr 多少文件（路径列表走 stdin --scan-list -，无 argv 长度限制；取 512 平衡进度反馈粒度）
BATCH = 512
# 每批 yr 自己的硬超时（秒）；-a 由 yr 内部保证，到时主动退出而不是被我们 kill
BATCH_TIMEOUT = 900

_lock = threading.Lock()
_state = {"running": False, "started": 0, "finished": None, "last_ok": None, "log": [], "error": ""}


def available():
    """yr 二进制是否随包存在（静态链接，无需检查依赖）。"""
    try:
        return os.path.isfile(YR_BIN) and os.access(YR_BIN, os.X_OK)
    except OSError:
        return False


def rules_path():
    return os.path.join(data_dir(), "rules.yarc")


def data_dir():
    # 规则库是可变数据，归 $TRIM_PKGVAR/appdata/yara（APPDEST 升级时会被整个替换）；dev 模式退回 cav 同级
    pkgvar = os.environ.get("TRIM_PKGVAR")
    if DATA_DIR:
        return DATA_DIR
    if pkgvar:
        return os.path.join(pkgvar, "appdata", "yara")
    return os.path.join(os.path.dirname(YARA_DIR.rstrip(os.sep)) or ".", "appdata", "yara")


def db_ready():
    return os.path.exists(rules_path()) and os.path.getsize(rules_path()) > 0


SEED_YARC = os.path.join(YARA_DIR, "seed.yarc")  # 包内置种子规则（只读）
SEED_META = os.path.join(YARA_DIR, "seed.json")


def ensure_db_seed():
    """规则库不在（升级后 APPDATA 保留但首装/被清）且包内有种子 → 拷种子 + meta。
    返回 True 表示做了拷贝。在线更新时 meta.version 与远端 tag 比较，种子版本旧就会正常走更新。"""
    if db_ready() or not os.path.exists(SEED_YARC):
        return False
    try:
        d = _ensure_dir()
        shutil.copy2(SEED_YARC, rules_path())
        meta = {"version": "seed", "rules": 0, "created": int(time.time()), "size_mb": round(os.path.getsize(SEED_YARC) / 1048576, 1), "source": "builtin-seed"}
        if os.path.exists(SEED_META):
            with open(SEED_META, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                meta.update(loaded)
        with open(os.path.join(d, "meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f)
        return True
    except (OSError, ValueError):
        return False


@mtime_cached(lambda: [os.path.join(data_dir(), "meta.json")])
def db_version():
    """读 rules.yarc 旁的 meta.json：{'version': '20261213', 'rules': 11873, 'created': ts, 'size_mb': n}
    按 meta.json 指纹缓存：status()/components() 每次轮询都读。"""
    p = os.path.join(data_dir(), "meta.json")
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _ensure_dir():
    d = data_dir()
    try:
        os.makedirs(d, exist_ok=True)
    except OSError as e:
        raise RuntimeError("无法创建 YARA 数据目录 %s：%s" % (d, e)) from e
    return d


def _set(**kw):
    with _lock:
        _state.update(kw)


def status():
    with _lock:
        st = dict(_state)
    st["available"] = available()
    st["db_ready"] = db_ready()
    st["db"] = db_version()
    st["memory_mb"] = 0  # 无常驻进程
    st["update"] = dict(running=st["running"], log=list(st["log"])[-12:], finished=st["finished"], last_ok=st["last_ok"], error=st["error"])
    return st


# ---------------- 扫描 ----------------

def _parse_json(blob, paths):
    """yr scan --output-format json -m -e 的实测输出（扁平结构，非按文件分组）：
    {"version": "1.25.0", "matches": [{"rule": "X", "file": "/abs/p", "meta": {...}, "namespace": "..."}]}
    无命中时 matches 为 []。返回 ({path: [hit, ...]}, 命中条数)。
    注：tags 不在输出里，严重度靠 meta.score + 规则名前缀判断。"""
    out = {}
    n = 0
    d = json.loads(blob)
    allowed = set(paths)
    ms = d.get("matches") if isinstance(d, dict) else None
    if not isinstance(ms, list):
        raise ValueError("matches 不是列表")
    for x in ms:
        if not isinstance(x, dict):
            raise ValueError("无效的命中记录")
        rule = x.get("rule") or ""
        fp = x.get("file") or x.get("path") or ""
        if not isinstance(rule, str) or not rule or not isinstance(fp, str) or fp not in allowed:
            raise ValueError("无效的命中规则或文件")
        meta = x.get("meta")
        if not isinstance(meta, dict):
            meta = {}
        n += 1
        out.setdefault(fp, []).append({
            "rule": rule,
            "desc": str(meta.get("description") or ""),
            "author": str(meta.get("author") or ""),
            "namespace": str(x.get("namespace") or ""),
            "sev": _severity(rule, meta),
        })
    return out, n


def _severity(rule, meta):
    """映射到本应用的 high/medium/low。yara-forge 规则 meta 带 score（20-100）；无 meta 时退化为按规则名前缀猜。"""
    try:
        score = int(meta.get("score"))
    except (TypeError, ValueError):
        score = 0
    name = (rule or "").upper()
    desc = str(meta.get("description") or "").lower()
    if score >= 80 or any(k in name for k in ("RANSOM", "BACKDOOR", "TROJAN", "WIPER", "ROOTKIT")) \
            or any(k in desc for k in ("ransomware", "backdoor", "trojan", "wiper")):
        return "high"
    if name.startswith(("PUP_", "HACK_", "TOOL_", "SUS_", "ADWARE", "RISKWARE")) or "pup" in desc or "hacktool" in desc:
        return "low"
    return "medium"


def scan_batch(paths, on_spawn=None, *, on_process=None):
    """同步扫描一批文件。返回 ({path: [hit, ...]}, error_str)。
    实测要点（yr 1.25.0）：
    - 退出码恒为 0（命中/无命中/文件不存在都是 0），命中只能靠 JSON 输出判断，不能看返回码；
    - TARGET_PATH 只接受一个，多文件必须走 --scan-list 从 stdin 读路径（- 表示 stdin）；
    - -m 才输出 meta（description/score/author），-e 输出 namespace；tags 不输出。"""
    if any("\n" in p or "\r" in p for p in paths):
        return {}, "路径无法用 scan-list 表示"
    if not available() or not db_ready():
        return {}, "YARA-X 引擎未就绪（二进制或规则缺失）"
    rp = rules_path()
    cmd = [YR_BIN, "scan", "-C", "-w", "-f", "-m", "-e",
           "--scan-list", "--output-format", "json",
           "--skip-larger", str(MAX_FILE), "--timeout", str(BATCH_TIMEOUT), rp, "-"]
    stdin_data = ("\n".join(paths) + "\n").encode("utf-8", "surrogateescape")
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=_env(), cwd=data_dir())
    except OSError as e:
        return {}, "无法启动 yr：%s" % e
    if on_process:
        on_process(p)
    if on_spawn:
        on_spawn(p.pid)   # 让调用方在用户取消时能 kill 它（yr 收到 SIGTERM 会退出）
    try:
        out, err = p.communicate(input=stdin_data, timeout=BATCH_TIMEOUT + 30)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        return {}, "YARA-X 扫描超时（%ds）" % (BATCH_TIMEOUT + 30)
    if p.returncode != 0:
        err_txt = (err or b"").decode("utf-8", "replace").strip().splitlines()
        return {}, "yr 退出码 %d：%s" % (p.returncode, err_txt[-1][:200] if err_txt else "")
    if (err or b"").strip():
        return {}, "YARA-X 未确认完整扫描：" + err.decode("utf-8", "replace")[-200:]
    try:
        hits, _ = _parse_json((out or b"").decode("utf-8"), paths)
    except ValueError as exc:
        return {}, "YARA-X 输出无效：" + str(exc)[:200]
    return hits, ""


def _env():
    e = dict(os.environ)
    # yr 不需要 HOME；不继承可能触发网络代理的变量
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"):
        e.pop(k, None)
    return e


# ---------------- 规则更新 ----------------

def _http_open(req, timeout=30, retries=3):
    """urlopen 带瞬态错误重试。NAS 出口对 github/CDN 的 TLS 偶发 EOF（_ssl.c:992 = 对端关闭）
    或 ConnectionReset，属瞬态，重试 3 次（2s/4s/8s）即可；403/404 等 HTTP 错误不重试。"""
    import http.client

    def _once():
        return urllib.request.urlopen(req, timeout=timeout)

    for i in range(retries):
        try:
            return _once()
        except urllib.error.HTTPError:
            raise  # 明确的 HTTP 状态码，重试无意义
        except (OSError, ValueError, http.client.IncompleteRead, http.client.RemoteDisconnected):
            time.sleep(2 ** (i + 1))
    return _once()  # 最后一次：失败就抛，不再吞


def _download(url, dest, timeout=180, on_log=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with _http_open(req, timeout) as r, open(dest, "wb") as f:
            shutil.copyfileobj(r, f)
    except (OSError, ValueError) as e:
        raise RuntimeError("下载失败 %s：%s" % (url.rsplit("/", 1)[-1], e)) from e
    if on_log:
        on_log("已下载 %s（%.1f MB）" % (os.path.basename(dest), os.path.getsize(dest) / 1048576))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _latest_asset_url():
    """解析 yara-forge 最新 release 的资产直链。
    走 https://github.com/<repo>/releases/latest/download/<asset> 而不是 api.github.com：
    API 匿名 60 次/小时，NAS 共享出口 IP 必撞 403（测试机实测）。
    只取第一跳 302 的 Location（github.com/.../releases/download/<tag>/<asset>，带 tag），
    下载时再跟随到 CDN 签名 URL。"""
    url = "https://github.com/%s/releases/latest/download/%s" % (FORGE_REPO, FORGE_ASSET)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    opener = urllib.request.build_opener(_NoRedirect)
    loc = ""
    for i in range(4):  # 瞬态 TLS EOF / reset 重试 3 次（2s/4s/8s）
        try:
            with opener.open(req, timeout=30) as r:
                loc = r.headers.get("Location") or ""
            break
        except urllib.error.HTTPError as e:
            loc = (e.headers.get("Location") or "") if e.code in (301, 302, 303, 307, 308) else ""
            break
        except (OSError, ValueError, http.client.RemoteDisconnected) as e:
            if i == 3:
                raise RuntimeError("查询 yara-forge 最新版本失败：%s（已重试 %d 次）" % (e, i)) from e
            time.sleep(2 ** (i + 1))
    m = re.search(r"/releases/download/([^/]+)/([^/?#]+)", loc)
    if not m:
        raise RuntimeError("yara-forge 重定向地址里没有 tag（%s）" % (loc or url)[:120])
    tag = urllib.parse.unquote(m.group(1))
    loc = loc.split("?", 1)[0]
    if loc.startswith("/"):
        loc = "https://github.com" + loc
    return tag, loc, 0


def check_latest(timeout=30):
    """只查不下载：返回 {'current': 本地 tag|None, 'latest': 远端 tag, 'has_update': bool}；查询失败抛异常。"""
    tag, _url, _size = _latest_asset_url()
    cur = db_version().get("version") if db_ready() else None
    return {"current": cur, "latest": tag, "has_update": cur != tag}


def update(on_log=None, timeout=600, skip_if_latest=True):
    """同步：下载 yara-forge full → yr compile → 原子替换 rules.yarc。返回 (ok, info)。
    skip_if_latest=True 时先查远端 tag，与本地相同则不下载（返回 info['latest']=True）。"""
    if not available():
        return False, {"error": "YARA-X 二进制未随包安装"}
    with _lock:
        if _state["running"]:
            return False, {"error": "规则更新已在进行中"}
        _state.update(running=True, started=int(time.time()), finished=None, log=[], error="")
    log = _state["log"]

    def say(s):
        log.append(s)
        if on_log:
            try:
                on_log(s)
            except Exception:
                pass

    t0 = time.time()
    try:
        d = _ensure_dir()
        tag, url, size = _latest_asset_url()
        cur = db_version().get("version")
        if skip_if_latest and cur == tag and db_ready():
            say("远端规则包 %s 与本地相同" % tag)
            _set(finished=int(time.time()), last_ok=True, error="")
            return True, {"version": tag, "latest": True, "changed": False, "secs": round(time.time() - t0, 1)}
        say("远端规则包 %s（%.1f MB）%s" % (tag, size / 1048576, "" if cur != tag else "· 与本地相同，重新编译"))
        zp = os.path.join(d, "rules.zip")
        _download(url, zp, on_log=say)
        with zipfile.ZipFile(zp) as z:
            yars = [n for n in z.namelist() if n.endswith(".yar") or n.endswith(".yara")]
            if not yars:
                raise RuntimeError("规则包里没有 .yar 文件")
            z.extract(yars[0], os.path.join(d, "src"))
        src = os.path.join(d, "src", yars[0])
        n_rules = _count_rules(src)
        yarc = os.path.join(d, "rules.yarc.new")
        say("编译 %d 条规则…" % n_rules)
        p = subprocess.run([YR_BIN, "compile", "-w", "--output", yarc, src], capture_output=True, text=True, timeout=timeout, env=_env(), cwd=d)
        if p.returncode != 0 or not os.path.exists(yarc):
            raise RuntimeError("yr compile 失败：" + (p.stderr or p.stdout).strip()[-300:])
        os.replace(yarc, rules_path())
        with open(os.path.join(d, "meta.json"), "w", encoding="utf-8") as f:
            json.dump({"version": tag, "rules": n_rules, "created": int(time.time()), "size_mb": round(os.path.getsize(rules_path()) / 1048576, 1), "source": FORGE_REPO + "/" + tag}, f)
        try:
            os.remove(zp)
            shutil.rmtree(os.path.join(d, "src"), ignore_errors=True)
        except OSError:
            pass
        ok_info = {"version": tag, "rules": n_rules, "secs": round(time.time() - t0, 1), "size_mb": round(os.path.getsize(rules_path()) / 1048576, 1), "latest": False, "changed": True}
        say("完成：%d 条规则，%.1f MB，用时 %.0fs" % (n_rules, ok_info["size_mb"], ok_info["secs"]))
        _set(finished=int(time.time()), last_ok=True, error="")
        return True, ok_info
    except Exception as e:
        say("失败：" + str(e))
        _set(finished=int(time.time()), last_ok=False, error=str(e))
        return False, {"error": str(e)}
    finally:
        _set(running=False)


def _count_rules(path):
    n = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if re.match(r"^\s*(private\s+|global\s+)?rule\s+\w+", line):
                    n += 1
    except OSError:
        pass
    return n
