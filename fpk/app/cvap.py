"""CVAP（国家计算机病毒协同分析平台）文件信誉 / 多引擎报告查询（Issue #99）。

定位：**独立的只读复核模块**。本地引擎（ClamAV / KVRT / YARA）结论不一致或需要第二意见时，
由用户显式触发，用 SHA-256 查询平台**已有**分析报告；不是触发云端扫描。

硬约束（Issue #99 验收，勿在后续迭代中放宽）：
- 只传哈希。禁止上传文件内容、文件名、路径（本模块根本没有接收文件参数的入口）。
- 固定官方 HTTPS 地址，不跟随重定向（防密钥被 3xx 带到第三方）。
- API Key 只在调用栈内存活：不写盘、不进日志、不出现在异常文本里。
- 失败 / 空结果 / trust=unknown 一律**不作安全判定**，只原样返回给调用方自行解读。
- 不接入默认扫描、后台任务、自动处置。未来接 UI 时另行处理用户同意 / 配额 / 隐私说明。

接口依据（官方文档 https://virus.cverc.org.cn/#/api/info ，2026-12 抓取）：
- POST {BASE}/v1/file/report           body {"hash": "<md5|sha1|sha256>"}  header X-API-Key
- POST {BASE}/v1/file/multiscan/report body 同上
- 响应 {"code": 0, "msg": "", "data": {...}|[...]}；code 非 0 见 CODE_TABLE
- 信誉报告 data：sha256/md5/sha1/file_name/format/malware_name/size/tags/trust/upload_time/
  start_time/end_time/total_multiscan/positives_multiscan
- 多引擎 data：[{"name": "ESET-NOD32", "malname": "Undetected", "trust": "unknown"}, ...]
- trust ∈ yes(可信) / no(恶意) / unknown / suspicious
"""
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = "https://virus.cverc.org.cn/api"
PATH_REPUTATION = "/v1/file/report"
PATH_MULTISCAN = "/v1/file/multiscan/report"
TIMEOUT = 20
MAX_BODY = 2 * 1024 * 1024  # 响应体上限，防异常大包
USER_AGENT = "runiu-security-cvap/1.0"

# 官方「响应 Code 和 Msg 对照表」
CODE_TABLE = {
    0: "成功",
    2: "未检索到数据",
    3: "任务进行中",
    4: "文件等待扫描",
    5: "文件扫描超时/无结果",
    -1: "权限受限，或依赖的外部服务不可用",
    -2: "请求无效",
    -3: "请求参数错误（缺失/格式错误/超出数量限制）",
    -4: "超出系统限制（如文件大小超限）",
    -5: "系统错误",
}

# 不作安全判定的 trust 取值；只有 yes/no/suspicious 才算平台有明确结论
INCONCLUSIVE_TRUST = ("unknown", None, "")
# 多引擎报告里的「非病毒名」占位词，出现这些不算检出
_PLACEHOLDER_MALNAME = ("undetected", "clean", "timeout", "not scanned", "error", "n/a", "-")

_HEX256 = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX64 = re.compile(r"^[0-9a-fA-F]{32}$")
_HEX40 = re.compile(r"^[0-9a-fA-F]{40}$")


class CvapError(Exception):
    """查询未能完成（网络 / 协议 / 鉴权 / 参数）。异常文本不含 API Key。"""

    def __init__(self, kind, message, http_status=None, code=None):
        super().__init__(message)
        self.kind = kind          # invalid | network | http | auth | protocol | api
        self.http_status = http_status
        self.code = code          # 平台 code（kind == "api" 时有值）


def sha256_file(path):
    """流式计算文件 SHA-256。这是本模块唯一接触文件的入口——只产出哈希，不读入内存整体。"""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError as e:
        raise CvapError("invalid", "无法读取文件计算哈希：%s" % type(e).__name__) from None
    return h.hexdigest()


def _validate_hash(h):
    if not isinstance(h, str):
        raise CvapError("invalid", "hash 必须是字符串")
    h = h.strip().lower()
    if _HEX256.match(h):
        return h, "sha256"
    if _HEX40.match(h):
        return h, "sha1"
    if _HEX64.match(h):
        return h, "md5"
    raise CvapError("invalid", "hash 必须是 md5 / sha1 / sha256 十六进制字符串")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # 密钥只允许发往 BASE_URL 这一个 host；任何 3xx 都视为错误而非跟随
        return None


_OPENER = urllib.request.build_opener(
    _NoRedirect,
    urllib.request.HTTPSHandler(context=ssl.create_default_context()),
)


def _validate_api_key(key):
    if not isinstance(key, str) or not key.strip():
        raise CvapError("invalid", "缺少 API Key")
    if "\n" in key or "\r" in key:
        raise CvapError("invalid", "API Key 含非法字符")
    return key.strip()


def _post(path, api_key, hash_hex, timeout=TIMEOUT):
    """发一次查询，返回解析后的 JSON dict。失败统一抛 CvapError（不带 key）。"""
    body = json.dumps({"hash": hash_hex}).encode("utf-8")
    req = urllib.request.Request(
        BASE_URL + path,
        data=body,
        method="POST",
        headers={
            "X-API-Key": api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            raw = r.read(MAX_BODY + 1)
            status = r.status
    except urllib.error.HTTPError as e:
        # 401/403 → 鉴权；400 实测也是 key 无效/缺失（2026-12 对官方端点冒烟）；429 → 配额；其余按 HTTP 状态归类。
        # e.read() 可能回显请求头，不透传
        try:
            e.read(4096)
        except Exception:
            pass
        kind = "auth" if e.code in (400, 401, 403) else "http"
        raise CvapError(kind, "CVAP 返回 HTTP %d%s" % (e.code, "（API Key 无效或缺失）" if kind == "auth" else ""),
                        http_status=e.code) from None
    except urllib.error.URLError as e:
        # 只报类型名：e.reason 文本可能回显请求细节（含密钥），不透传
        raise CvapError("network", "无法连接 CVAP：%s" % type(e.reason).__name__) from None
    except (socket.timeout, TimeoutError):
        raise CvapError("network", "CVAP 请求超时") from None
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise CvapError("network", "CVAP 连接失败：%s" % type(e).__name__) from None

    if status != 200:
        raise CvapError("http", "CVAP 返回 HTTP %d" % status, http_status=status)
    if len(raw) > MAX_BODY:
        raise CvapError("protocol", "CVAP 响应体过大")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise CvapError("protocol", "CVAP 响应不是合法 JSON") from None
    if not isinstance(data, dict):
        raise CvapError("protocol", "CVAP 响应结构异常")
    return data


def _contains_secret(obj, secret, depth=0):
    """递归检查响应数据里是否有字符串包含 API Key（服务端回显请求头的异常情况）。
    深度上限防深层嵌套炸弹；只比较 str，数字/布尔不参与。"""
    if depth > 8:
        return True  # 嵌套过深按可疑处理
    if isinstance(obj, str):
        return secret in obj
    if isinstance(obj, dict):
        return any(_contains_secret(v, secret, depth + 1) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_secret(v, secret, depth + 1) for v in obj)
    return False


def _check_envelope(data, api_key=None):
    """校验 {code, msg, data}。code==0 返回 data；否则抛 CvapError(kind='api')。
    传入 api_key 时，额外拒绝 data 中同显了密钥的响应（不透传到 UI / 日志）。"""
    code = data.get("code")
    if not isinstance(code, int):
        # 平台声明 code 为 string，实际返回 int；兼容 "0"
        if isinstance(code, str) and code.strip().lstrip("-").isdigit():
            code = int(code.strip())
        else:
            raise CvapError("protocol", "CVAP 响应缺少 code")
    if code != 0:
        msg = data.get("msg") or CODE_TABLE.get(code, "未知返回码")
        # 失败信封的 msg 同样不得回显密钥：命中则只报 code，不透传 msg
        if api_key and _contains_secret(msg, api_key):
            raise CvapError("api", "CVAP: code=%d（响应消息已屏蔽）" % code, code=code)
        raise CvapError("api", "CVAP: code=%d %s" % (code, msg), code=code)
    payload = data.get("data")
    if api_key and _contains_secret(payload, api_key):
        raise CvapError("protocol", "CVAP 响应疑似回显密钥，已丢弃")
    return payload


def _inconclusive(reason):
    return {"conclusive": False, "reason": reason}


def reputation(api_key, hash_hex, timeout=TIMEOUT):
    """文件信誉报告。返回 dict：
      conclusive=True  → trust ∈ {yes,no,suspicious}，含 platform 结论字段
      conclusive=False → 平台无结论（未收录 / unknown / 空数据），**不得**据此判定安全
    任何失败抛 CvapError（也**不得**据此判定安全）。
    """
    h, algo = _validate_hash(hash_hex)
    key = _validate_api_key(api_key)
    data = _check_envelope(_post(PATH_REPUTATION, key, h, timeout), api_key=key)
    if not isinstance(data, dict) or not data:
        return _inconclusive("empty")
    trust = (data.get("trust") or "").strip().lower()
    if trust in INCONCLUSIVE_TRUST:
        return _inconclusive("trust=%s" % (trust or "unknown"))
    out = dict(data)
    out["trust"] = trust
    out["query_hash"] = h
    out["query_algo"] = algo
    out["conclusive"] = True
    return out


def _is_detected(trust, malname):
    """单引擎是否算「检出」。两种情况任一成立即算：
    ① 引擎 trust 明确 no / suspicious；
    ② 给出了真实病毒名（排除 Undetected / Clean / TimeOut 等占位词）。
       官方示例里大量条目 trust 都是 unknown，trust 字段不能单独作为依据，病毒名更可信。
    """
    if trust in ("no", "suspicious"):
        return True
    return bool(malname) and malname.lower() not in _PLACEHOLDER_MALNAME


def multiscan(api_key, hash_hex, timeout=TIMEOUT):
    """多引擎检测报告。返回 dict：
      {"conclusive": bool, "engines": [...], "detected": [...], "undetected": [...],
       "positives": int, "total": int}
    conclusive 仅当 ≥1 个引擎真正检出；否则 False（**不得**判定安全）。
    """
    h, _ = _validate_hash(hash_hex)
    key = _validate_api_key(api_key)
    data = _check_envelope(_post(PATH_MULTISCAN, key, h, timeout), api_key=key)
    if not isinstance(data, list):
        return {"conclusive": False, "reason": "empty", "engines": [], "detected": [],
                "undetected": [], "positives": 0, "total": 0}
    engines, detected, undetected = [], [], []
    for item in data:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        trust = str(item.get("trust") or "").strip().lower()
        malname = str(item.get("malname") or "").strip()
        row = {"name": name, "malname": malname, "trust": trust or None}
        engines.append(row)
        (detected if _is_detected(trust, malname) else undetected).append(row)
    out = {
        "conclusive": bool(detected),
        "engines": engines,
        "detected": detected,
        "undetected": undetected,
        "positives": len(detected),
        "total": len(engines),
    }
    if not out["conclusive"]:
        out["reason"] = "no_engine_verdict"
    return out


def lookup(api_key, hash_hex, timeout=TIMEOUT):
    """一次拉两份报告。运行期失败（网络/鉴权/平台 code）单条不拖垮另一条：对应字段置 {"error": {...}}，
    整体永远可序列化。参数不合法（hash/key 格式错）属调用方 bug，直接抛 CvapError。
    返回 dict 不含 API Key。"""
    result = {}
    for name, fn in (("reputation", reputation), ("multiscan", multiscan)):
        try:
            result[name] = fn(api_key, hash_hex, timeout)
        except CvapError as e:
            if e.kind == "invalid":
                raise
            result[name] = {"error": {"kind": e.kind, "message": str(e),
                                      "http_status": e.http_status, "code": e.code}}
    return result


def summarize(result):
    """给人看的结论行。只描述平台说了什么，不给"安全/不安全"的最终判定。"""
    rep = result.get("reputation") or {}
    ms = result.get("multiscan") or {}
    if "error" in rep and "error" in ms:
        return "CVAP 查询失败：%s" % rep["error"].get("message")
    parts = []
    if "error" in rep:
        parts.append("信誉报告失败（%s）" % rep["error"].get("message"))
    elif rep.get("conclusive"):
        parts.append("平台信誉 trust=%s%s" % (
            rep.get("trust"), "，病毒名 %s" % rep["malware_name"] if rep.get("malware_name") else ""))
    else:
        parts.append("平台信誉无结论（%s）" % rep.get("reason"))
    if "error" in ms:
        parts.append("多引擎失败（%s）" % ms["error"].get("message"))
    elif ms.get("conclusive"):
        parts.append("多引擎 %d/%d 检出" % (ms.get("positives", 0), ms.get("total", 0)))
    else:
        parts.append("多引擎 %d 家无检出结论" % ms.get("total", 0))
    return "；".join(parts)


# ---------------- CLI 示例 / 自检 ----------------
# 用法：python3 cvap.py <sha256>   （API Key 从环境变量 CVAP_API_KEY 读，不接受命令行参数——避免进入 shell history / ps）
if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        print("用法: CVAP_API_KEY=xxx python3 cvap.py <md5|sha1|sha256>")
        sys.exit(2)
    key = os.environ.get("CVAP_API_KEY", "")
    try:
        res = lookup(key, sys.argv[1])
    except CvapError as e:
        print("错误：%s" % e)
        sys.exit(1)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    print(summarize(res))
