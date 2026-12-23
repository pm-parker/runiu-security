"""fnOS 开放 API 客户端（应用目录授权）。

飞牛在启动 FPK 时注入 TRIM_API_SOCKET / TRIM_API_TOKEN，应用经 unix socket 调
/api/v1/trimapp 读取「用户授权给本应用的目录」。协议自 /vol1/@appcenter/cloud189 实机逆向确认：
    POST /api/v1/trimapp   Authorization: Bearer <TRIM_API_TOKEN>
    {"reqId": uuid, "req": "trim.file.xxx", "appName": "<appid>", "data": {...}}
    → {"code": 0, "msg": "ok", "data": {...}}   code != 0 即失败
需要在 config/resource 声明 api-scope（trim.file.userAccess / sharedAccess / path）才会放行。
"""
import json
import os
import socket
import time
import uuid

APP_NAME = "runiu-security"
SOCKET = os.environ.get("TRIM_API_SOCKET", "/var/run/trim_open_gateway_apiscope.socket")
TOKEN = os.environ.get("TRIM_API_TOKEN", "")


class FnOsError(Exception):
    pass


def available():
    return bool(TOKEN) and os.path.exists(SOCKET)


def call(req, data=None, timeout=8.0):
    """返回 response.data；失败抛 FnOsError。"""
    if not available():
        raise FnOsError("fnOS 开放 API 不可用（未注入 TRIM_API_TOKEN 或 socket 不存在）")
    body = json.dumps({"reqId": str(uuid.uuid4()), "req": req,
                       "appName": APP_NAME, "data": data or {}}).encode("utf-8")
    req_raw = ("POST /api/v1/trimapp HTTP/1.1\r\n"
               "Host: fnos\r\n"
               "Content-Type: application/json\r\n"
               "Content-Length: %d\r\n"
               "Authorization: Bearer %s\r\n"
               "Connection: close\r\n\r\n" % (len(body), TOKEN)).encode("utf-8") + body
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(SOCKET)
        s.sendall(req_raw)
        chunks = []
        while True:
            try:
                b = s.recv(65536)
            except socket.timeout:
                raise FnOsError("fnOS 开放 API 超时")
            if not b:
                break
            chunks.append(b)
    except OSError as e:
        raise FnOsError("fnOS 开放 API 连接失败：%s" % e)
    finally:
        s.close()
    raw = b"".join(chunks).decode("utf-8", "replace")
    if "\r\n\r\n" not in raw:
        raise FnOsError("fnOS 开放 API 返回格式异常")
    head, _, payload = raw.partition("\r\n\r\n")
    status = int(head.split(" ")[1]) if " " in head else 0
    # 兼容 chunked：JSON 以 { 开头、} 结尾截取
    i, j = payload.find("{"), payload.rfind("}")
    if i < 0 or j < 0:
        raise FnOsError("fnOS 开放 API 返回非 JSON（HTTP %s）" % status)
    try:
        obj = json.loads(payload[i:j + 1])
    except ValueError:
        raise FnOsError("fnOS 开放 API 返回 JSON 解析失败")
    if status != 200 or obj.get("code", 0) != 0:
        raise FnOsError("%s 失败：%s" % (req, obj.get("msg") or ("HTTP %s" % status)))
    d = obj.get("data")
    return d if d is not None else obj


def user_folders(uid):
    """用户在文件管理里「授权应用访问」的目录 → data.paths: list[str]"""
    d = call("trim.file.getUserAccessibleFolders", {"uid": int(uid)})
    return list((d or {}).get("paths") or [])


def shared_folders():
    """管理员「共享授权设置」授权给所有用户的目录 → data.paths: list[str]"""
    d = call("trim.file.getSharedAccessibleFolders", {})
    return list((d or {}).get("paths") or [])


def check_acl(uid, paths):
    """[{path,readable,writable,deletable}]"""
    return call("trim.file.checkUserACL", {"uid": int(uid), "path": list(paths)})


_platform_cache = {"ts": 0.0, "data": None}
_PLATFORM_TTL = 3600.0  # 系统版本/语言不会热变，1h 内不重复打 socket


def platform_config():
    """飞牛权威的 {systemLanguage, systemVersion}（需 api-scope trim.system.getPlatformConfig）。
    TRIM_SYS_VERSION 环境变量要 fnOS ≥ 1.2.1200 才有；老系统靠这个补。失败返回 None（调用方降级，不报错）。"""
    now = time.time()
    if _platform_cache["data"] is not None and now - _platform_cache["ts"] < _PLATFORM_TTL:
        return _platform_cache["data"]
    try:
        d = call("trim.system.getPlatformConfig", {}) or {}
    except FnOsError:
        return _platform_cache["data"]
    out = {"language": d.get("systemLanguage") or None, "version": d.get("systemVersion") or None}
    if out["language"] or out["version"]:
        _platform_cache.update(ts=now, data=out)
        return out
    return _platform_cache["data"]  # 空结果：不缓存，有过期缓存就兜底，否则 None


def semantic_paths(paths, language="zh-CN"):
    """内部路径 → 展示路径 map {path: semanticPath}；失败返回空 map 降级用原路径"""
    try:
        d = call("trim.file.convertPath", {"path": list(paths), "language": language})
        out = {}
        # 实测 fnOS 返回 data 直接是 list[{path, semanticPath}]；兼容 {result:[...]} 包装
        items = d if isinstance(d, list) else ((d or {}).get("result") or [])
        for it in items:
            if isinstance(it, dict) and it.get("path"):
                out[it["path"]] = it.get("semanticPath") or it["path"]
        return out
    except FnOsError:
        return {}


def list_dir(path, limit=500):
    """列子目录（只返回目录），供授权目录树展开。本进程以 root 运行直接读文件系统；
    授权边界由飞牛下发的目录列表保证（只列出已授权根目录之下的内容）。"""
    out = []
    try:
        with os.scandir(path) as it:
            for e in it:
                try:
                    if e.is_dir(follow_symlinks=False) and not e.name.startswith("."):
                        out.append(e.path)
                except OSError:
                    continue
                if len(out) >= limit:
                    break
    except OSError:
        pass
    out.sort(key=lambda p: os.path.basename(p).lower())
    return out
