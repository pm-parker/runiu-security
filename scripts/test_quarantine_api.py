#!/usr/bin/env python3
"""隔离区 API 端到端冒烟（沙箱 server + unix socket）。用法：python3 scripts/test_quarantine_api.py"""
from __future__ import annotations
import hashlib
import json
import os
import tempfile
import re
from pathlib import Path
import subprocess
import sys
import time


APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fpk", "app")
SOCK = "s.sock"  # relative to the private sandbox (AF_UNIX path length limit)
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def call(sb, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    """走 curl --unix-socket（HTTP/1.1 由 curl 处理，避免自写客户端的分块/边界问题）。"""
    cmd = ["curl", "-s", "-o", os.path.join(sb, "resp.json"), "-w", "%{http_code}", "--unix-socket", SOCK, "-X", method]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    # 中文路径（隔离区目录名）必须 URL 编码，否则 http.server 报 400 Bad request syntax
    from urllib.parse import quote
    safe = quote(path, safe="/?=&%")
    cmd.append("http://localhost" + safe)
    st = int(subprocess.run(cmd, cwd=sb, capture_output=True, text=True, check=False).stdout or 0)
    try:
        with open(os.path.join(sb, "resp.json"), encoding="utf-8") as f:
            return st, json.load(f)
    except (OSError, ValueError):
        return st, {}


def items(d: dict) -> list[dict]:
    """findings 接口三种可能形态统一成 list[dict]。"""
    v = d.get("items") or d.get("findings") or []
    return [x for x in v if isinstance(x, dict)]


def scan(SB, root):
    st, r0 = call(SB, "POST", "/api/scan/start", {"mode": "custom", "paths": [root]})
    print("scan/start", st, r0)
    assert st == 200, r0
    for _ in range(120):
        time.sleep(0.5)
        st, s = call(SB, "GET", "/api/scan/status")
        if s.get("state") in ("done", "idle", "error", "cancelled") or s.get("finished"):
            print("scan/status", s.get("state"), s.get("phase"), "files", s.get("files"), "findings", s.get("findings"), "yara_err", s.get("yara_error"))
            break
    assert st == 200 and s.get("state") == "done", s
    st, f = call(SB, "GET", "/api/findings")
    lst = items(f)
    # clamd 冷启动时检出文件会走 _av_rescan 异步补扫（#61），主扫描先置 done。
    # 给补扫留最多 60s 窗口，避免「done 但检出还没插入」的竞态误报（CI flake 真踩两次）。
    deadline = time.time() + 60
    while not lst and time.time() < deadline:
        time.sleep(2)
        st, f = call(SB, "GET", "/api/findings")
        lst = items(f)
    print("findings", len(lst), [(x["path"].rsplit("/", 1)[-1], x.get("signature"), x.get("engine")) for x in lst[:4]])
    if not lst:
        # CI 排障：扫完 0 检出时把引擎计数、可用性、clamd 版本与日志、server.log 一起打出来
        st, s2 = call(SB, "GET", "/api/scan/status")
        print("scan/status full:", json.dumps(s2, ensure_ascii=False)[:1200])
        try:
            cv = subprocess.run([os.path.join(SB, "cav", "clamd"), "--version"], capture_output=True, text=True, timeout=15)
            print("clamd --version:", (cv.stdout or cv.stderr).strip()[:200])
        except Exception as e:
            print("clamd --version fail:", e)
        try:
            log = open(os.path.join(SB, "server.log"), "rb").read().decode("utf-8", "replace")
            print("server.log tail:\n", "\n".join(log.splitlines()[-40:]))
        except OSError as e:
            print("server.log read fail:", e)
        try:
            cout = open(os.path.join(SB, "data", "appdata", "cav", "run", "clamd.out"), "rb").read().decode("utf-8", "replace")
            print("clamd.out tail:\n", "\n".join(cout.splitlines()[-25:]))
        except OSError as e:
            print("clamd.out read fail:", e)
        raise AssertionError("扫描没检出（engine_stats/server.log 见上方）")
    assert lst, "扫描没检出"
    p = [x["path"] for x in lst if x["path"].endswith("11.exe")][0]
    return p


def main(SB):
    stub = "--hash-fixture" in sys.argv
    payload = b"ordinary quarantine fixture" if stub else EICAR
    outside = Path(SB, "outside.exe")
    root = os.path.join(SB, "root")
    os.makedirs(os.path.join(root, "docs"))
    os.makedirs(os.path.join(SB, "data"))
    for n in ("eicar.com", "11.exe"):
        with open(os.path.join(root, "docs", n), "wb") as f:
            f.write(payload)
    with open(outside, "wb") as f:
        f.write(payload)
    env = dict(os.environ, DEFEND_DEV="1", DEFEND_DEV_ROOTS=root, DEFEND_SOCKET=SOCK,
               TRIM_PKGVAR=os.path.join(SB, "data"), TRIM_APPDEST=APP)
    if stub:
        # Keep scan admission unchanged: YARA is configured but has no binary.
        # Only the imported hash rule produces findings.
        env.update(DEFEND_CAV_DIR=SB, DEFEND_YARA_DIR=SB)
        Path(SB, "data", "settings.json").write_text(json.dumps(dict(engine_av=False, engine_yara=True, yara_auto_update=False)))
    if os.path.exists("/usr/trim"):
        raise RuntimeError("E2E 仅允许在非飞牛测试环境运行")
    log = open(os.path.join(SB, "server.log"), "wb")
    srv = subprocess.Popen([sys.executable, os.path.join(APP, "server.py")], env=env, stdout=log, stderr=log, cwd=SB)
    try:
        for _ in range(30):
            time.sleep(0.3)
            if srv.poll() is not None:
                raise RuntimeError(f"E2E server exited during startup (code {srv.returncode})")
            if os.path.exists(os.path.join(SB, SOCK)):
                break
        else:
            raise RuntimeError("E2E server socket not ready after 9s")
        st, h = call(SB, "GET", "/api/health")
        print("health", st, h.get("v"), "euid=", h.get("euid"))
        assert st == 200, h

        if stub:
            st, r = call(SB, "POST", "/api/rules/import", {"text": hashlib.sha256(payload).hexdigest()})
            assert st == 200 and r["persisted"], r
        p = scan(SB, root)

        # 1 隔离
        st, r = call(SB, "POST", "/api/quarantine", {"path": p})
        print("1 quarantine", st, r.get("ok"), r.get("qpath", "").rsplit("/", 1)[-1], r.get("message", ""))
        assert st == 200 and r["ok"]
        assert not os.path.exists(p), "原文件未移走"
        assert re.fullmatch(r"儒牛安全中心-隔离区/[0-9a-f]{32}/docs/11\.exe\.runiu", os.path.relpath(r["qpath"], root))

        # 2 列表
        st, l = call(SB, "GET", "/api/quarantine")
        print("2 list", st, "count", l["count"], "any_writable", l["any_writable"],
              [(i["name"], i["signature"], i["engine"], i["can_restore"]) for i in l["items"]])
        assert l["count"] == 1 and l["items"][0]["name"] == "11.exe"

        # 3 findings：history 是追加日志，条目保留但打标 quarantined=True / exists=False
        st, f2 = call(SB, "GET", "/api/findings")
        it11 = [x for x in items(f2) if x["path"].endswith("11.exe")]
        print("3 findings 11.exe:", [(x.get("quarantined"), x.get("exists")) for x in it11])
        assert it11 and all(x.get("quarantined") is True and x.get("exists") is False for x in it11)

        qp = l["items"][0]["qpath"]
        # 4 恢复
        st, rr = call(SB, "POST", "/api/quarantine/restore", {"path": qp})
        print("4 restore", st, rr.get("ok"), "| 原文件回来:", os.path.exists(p), "| 元数据已清:", not os.path.exists(qp + ".json"))
        assert st == 200 and rr["ok"] and os.path.exists(p)

        # 5 再隔离 → 删除（未确认拒绝 / confirm=1 成功）
        st, stale = call(SB, "POST", "/api/quarantine", {"path": p})
        assert st == 409 and stale.get("code") == "identity_required" and Path(p).read_bytes() == payload
        assert scan(SB, root) == p
        st, again = call(SB, "POST", "/api/quarantine", {"path": p})
        assert st == 200 and again["ok"] and again["qpath"] != qp, again
        qp = again["qpath"]
        st, d0 = call(SB, "DELETE", "/api/quarantine?path=" + qp)
        print("5a delete 未确认", st, d0.get("code"))
        assert d0.get("code") == "confirm_required" and os.path.exists(qp)
        st, d1 = call(SB, "DELETE", "/api/quarantine?path=" + qp + "&confirm=1")
        print("5b delete confirm=1", st, d1.get("ok"), "| 文件已删:", not os.path.exists(qp))
        assert st == 200 and d1["ok"] and not os.path.exists(qp)

        # 6 授权目录外
        st, o = call(SB, "POST", "/api/quarantine", {"path": str(outside)})
        print("6 授权目录外", st, o.get("code"))
        assert st == 403 and o.get("code") == "not_authorized" and outside.read_bytes() == payload

        # 7 审计
        st, h = call(SB, "GET", "/api/history")
        acts = [(e.get("action"), (e.get("path") or "").rsplit("/", 1)[-1]) for e in (h.get("items") or h.get("history") or []) if e.get("kind") == "quarantine"]
        print("7 history 审计", acts)
        assert [a for a, _ in acts] == ["quarantine", "restore", "quarantine", "delete"], acts
        st, l2 = call(SB, "GET", "/api/quarantine")
        print("  quarantine.log:", [e["action"] for e in l2["log"]])
        assert [e["action"] for e in l2["log"]] == [a for a, _ in acts]
        records = json.loads(Path(SB, "data", "detections.json").read_text())["detections"]
        visits = [d for d in records if d["path"] == p]
        assert [d["status"] for d in visits] == ["restored", "deleted"], visits
        assert [d["id"] for d in visits] == [e["detection_id"] for e in h["items"] if e.get("action") == "quarantine"]
        print("\nALL PASS")
    except Exception:
        # Report the known startup failure without publishing raw subprocess logs.
        out = Path(SB, "data/appdata/cav/run/clamd.out")
        if out.is_file():
            with out.open("rb") as f:
                if any(b"Failed to open log file" in line and b"Permission denied" in line for line in f):
                    print("clamd: permission denied opening log file", file=sys.stderr)
        raise
    finally:
        srv.terminate()
        try:
            srv.wait(5)
        except subprocess.TimeoutExpired:
            srv.kill()
            srv.wait()
        log.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="qsrv-", dir=os.environ.get("QUARANTINE_E2E_TMPDIR") or Path(APP).parents[1]) as sandbox:
        main(os.path.realpath(sandbox))
