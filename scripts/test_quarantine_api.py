#!/usr/bin/env python3
"""隔离区 API 端到端冒烟（沙箱 server + unix socket）。用法：python3 scripts/test_quarantine_api.py"""
import json
import os
import shutil
import subprocess
import sys
import time

SB = "/tmp/qsrv"
APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fpk", "app")
SOCK = os.path.join(SB, "s.sock")
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def call(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    """走 curl --unix-socket（HTTP/1.1 由 curl 处理，避免自写客户端的分块/边界问题）。"""
    cmd = ["curl", "-s", "-o", "/tmp/qsrv/resp.json", "-w", "%{http_code}", "--unix-socket", SOCK, "-X", method]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    # 中文路径（隔离区目录名）必须 URL 编码，否则 http.server 报 400 Bad request syntax
    from urllib.parse import quote
    safe = quote(path, safe="/?=&%")
    cmd.append("http://localhost" + safe)
    st = int(subprocess.run(cmd, capture_output=True, text=True, check=False).stdout or 0)
    try:
        with open("/tmp/qsrv/resp.json", encoding="utf-8") as f:
            return st, json.load(f)
    except (OSError, ValueError):
        return st, {}


def items(d: dict) -> list[dict]:
    """findings 接口三种可能形态统一成 list[dict]。"""
    v = d.get("items") or d.get("findings") or []
    return [x for x in v if isinstance(x, dict)]


def main():
    shutil.rmtree(SB, ignore_errors=True)
    root = os.path.join(SB, "root")
    os.makedirs(os.path.join(root, "docs"))
    os.makedirs(os.path.join(SB, "data"))
    for n in ("eicar.com", "11.exe"):
        with open(os.path.join(root, "docs", n), "wb") as f:
            f.write(EICAR)
    with open("/tmp/outside.exe", "wb") as f:
        f.write(EICAR)
    env = dict(os.environ, DEFEND_DEV="1", DEFEND_DEV_ROOTS=root, DEFEND_SOCKET=SOCK,
               TRIM_PKGVAR=os.path.join(SB, "data"), TRIM_APPDEST=APP)
    log = open(os.path.join(SB, "server.log"), "wb")
    srv = subprocess.Popen([sys.executable, os.path.join(APP, "server.py")], env=env, stdout=log, stderr=log, cwd=SB)
    try:
        for _ in range(30):
            time.sleep(0.3)
            if os.path.exists(SOCK):
                break
        st, h = call("GET", "/api/health")
        print("health", st, h.get("v"), "euid=", h.get("euid"))
        assert st == 200, h

        st, r0 = call("POST", "/api/scan/start", {"mode": "custom", "paths": [root]})
        print("scan/start", st, r0)
        assert st == 200, r0
        for _ in range(40):
            time.sleep(0.5)
            st, s = call("GET", "/api/scan/status")
            if s.get("state") in ("done", "idle", "error", "cancelled") or s.get("finished"):
                print("scan/status", s.get("state"), s.get("phase"), "files", s.get("files"), "findings", s.get("findings"), "yara_err", s.get("yara_error"))
                break
        st, f = call("GET", "/api/findings")
        lst = items(f)
        print("findings", len(lst), [(x["path"].rsplit("/", 1)[-1], x.get("signature"), x.get("engine")) for x in lst[:4]])
        assert lst, "扫描没检出"
        p = [x["path"] for x in lst if x["path"].endswith("11.exe")][0]

        # 1 隔离
        st, r = call("POST", "/api/quarantine", {"path": p})
        print("1 quarantine", st, r.get("ok"), r.get("qpath", "").rsplit("/", 1)[-1], r.get("message", ""))
        assert st == 200 and r["ok"]
        assert not os.path.exists(p), "原文件未移走"
        assert r["qpath"].endswith(".runiu") and "儒牛安全中心-隔离区/docs/" in r["qpath"]

        # 2 列表
        st, l = call("GET", "/api/quarantine")
        print("2 list", st, "count", l["count"], "any_writable", l["any_writable"],
              [(i["name"], i["signature"], i["engine"], i["can_restore"]) for i in l["items"]])
        assert l["count"] == 1 and l["items"][0]["name"] == "11.exe"

        # 3 findings：history 是追加日志，条目保留但打标 quarantined=True / exists=False
        st, f2 = call("GET", "/api/findings")
        it11 = [x for x in items(f2) if x["path"].endswith("11.exe")]
        print("3 findings 11.exe:", [(x.get("quarantined"), x.get("exists")) for x in it11])
        assert it11 and all(x.get("quarantined") is True and x.get("exists") is False for x in it11)

        qp = l["items"][0]["qpath"]
        # 4 恢复
        st, rr = call("POST", "/api/quarantine/restore", {"path": qp})
        print("4 restore", st, rr.get("ok"), "| 原文件回来:", os.path.exists(p), "| 元数据已清:", not os.path.exists(qp + ".json"))
        assert st == 200 and rr["ok"] and os.path.exists(p)

        # 5 再隔离 → 删除（未确认拒绝 / confirm=1 成功）
        call("POST", "/api/quarantine", {"path": p})
        st, d0 = call("DELETE", "/api/quarantine?path=" + qp)
        print("5a delete 未确认", st, d0.get("code"))
        assert d0.get("code") == "confirm_required" and os.path.exists(qp)
        st, d1 = call("DELETE", "/api/quarantine?path=" + qp + "&confirm=1")
        print("5b delete confirm=1", st, d1.get("ok"), "| 文件已删:", not os.path.exists(qp))
        assert st == 200 and d1["ok"] and not os.path.exists(qp)

        # 6 授权目录外
        st, o = call("POST", "/api/quarantine", {"path": "/tmp/outside.exe"})
        print("6 授权目录外", st, o.get("code"))
        assert o.get("code") == "not_authorized"

        # 7 审计
        st, h = call("GET", "/api/history")
        acts = [(e.get("action"), (e.get("path") or "").rsplit("/", 1)[-1]) for e in (h.get("items") or h.get("history") or []) if e.get("kind") == "quarantine"]
        print("7 history 审计", acts)
        assert [a for a, _ in acts] == ["quarantine", "restore", "quarantine", "delete"], acts
        st, l2 = call("GET", "/api/quarantine")
        print("  quarantine.log:", [e["action"] for e in l2["log"]])
        print("\nALL PASS")
    finally:
        srv.terminate()
        try:
            srv.wait(5)
        except subprocess.TimeoutExpired:
            srv.kill()
        os.unlink("/tmp/outside.exe")


if __name__ == "__main__":
    main()
