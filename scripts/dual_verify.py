#!/usr/bin/env python3
"""双引擎真机验证：EICAR 两引擎各检出 + 开关三种组合 + 状态文案。
在测试机上以 ssh 用户跑。测试目录用飞牛已授权给应用的目录。
用法: python3 dual_verify.py [sock] [testdir]"""
import json
import os
import socket
import sys
import time

SOCK = sys.argv[1] if len(sys.argv) > 1 else "/vol1/@appcenter/elastic-defend/app.sock"
TESTDIR = sys.argv[2] if len(sys.argv) > 2 else "/vol1/1000/safe-test/dual-test"
# 标准 EICAR-Test-File（必须精确 68 字节：ClamAV 签名是整文件匹配，拼接/重复都会漏报）
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
assert len(EICAR) == 68, len(EICAR)


def call(method: str, path: str, body=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(120)
    s.connect(SOCK)
    payload = json.dumps(body).encode() if body is not None else b""
    s.sendall(("%s %s HTTP/1.0\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (method, path, len(payload))).encode() + payload)
    buf = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        buf += c
    s.close()
    head, _, data = buf.partition(b"\r\n\r\n")
    code = int(head.split()[1])
    parsed: dict = {}
    try:
        if data:
            obj = json.loads(data)
            if isinstance(obj, dict):
                parsed = obj
            else:
                parsed = {"_raw": str(obj)[:200]}
    except ValueError:
        parsed = {"_raw": data[:200].decode("utf-8", "replace")}
    return code, parsed


def set_engines(av, yara):
    _, r = call("POST", "/api/settings", {"engine_av": av, "engine_yara": yara})
    return r


def scan_and_wait(label):
    code, r = call("POST", "/api/scan/start", {"mode": "custom", "paths": [TESTDIR]})
    if code != 200 or not r.get("ok"):
        print("  [%s] 扫描被拒: http=%s %s" % (label, code, json.dumps(r, ensure_ascii=False)[:200]))
        return None
    st: dict = {}
    for _ in range(180):
        _, st = call("GET", "/api/scan/status")
        snap = st.get("scan") or st
        if not isinstance(snap, dict):
            break
        if snap.get("state") not in ("running", "queued", "pending", None) and not snap.get("running"):
            break
        time.sleep(1)
    return st


def main():
    try:
        os.makedirs(TESTDIR, exist_ok=True)
        with open(os.path.join(TESTDIR, "eicar.txt"), "wb") as f:
            f.write(EICAR)
        with open(os.path.join(TESTDIR, "clean.txt"), "w", encoding="utf-8") as f:
            f.write("hello " * 200)
    except OSError as e:
        print("测试目录不可写（应用未获授权？）：%s" % e)
        return 2
    _, h = call("GET", "/api/health")
    print("health:", h)
    _, e0 = call("GET", "/api/engines")
    print("engines:", json.dumps(e0, ensure_ascii=False)[:500])

    results = {}
    for av, yara, label in ((True, True, "双开"), (True, False, "仅 ClamAV"), (False, True, "仅 YARA"), (False, False, "全关(应拒)")):
        print("\n== %s ==" % label)
        set_engines(av, yara)
        time.sleep(1.0)
        _, ys = call("GET", "/api/yara/status")
        _, asv = call("GET", "/api/av/status")
        print("  yara enabled=%s db_ready=%s unavailable_reason=%r" % (ys.get("enabled"), ys.get("db_ready"), ys.get("unavailable_reason")))
        print("  av   available=%s running=%s db_ready=%s sigs=%s" % (asv.get("available"), asv.get("running"), bool((asv.get("db") or {}).get("sigs")), (asv.get("db") or {}).get("sigs")))
        st = scan_and_wait(label)
        if st is None:
            results[label] = "rejected"
            continue
        snap = st.get("scan") or st
        if not isinstance(snap, dict):
            snap = {}
        fs = snap.get("findings_detail") or []
        by_engine: dict = {}
        for f in fs:
            if not isinstance(f, dict):
                continue
            by_engine.setdefault(str(f.get("engine", "?")), []).append(f.get("name") or f.get("rule") or f.get("sig") or f.get("signature"))
        print("  state=%s files=%s av_checked=%s yara_checked=%s findings=%s" % (snap.get("state"), snap.get("files"), snap.get("av_checked"), snap.get("yara_checked"), len(fs)))
        print("  by_engine:", json.dumps(by_engine, ensure_ascii=False))
        results[label] = {"files": snap.get("files"), "av_checked": snap.get("av_checked"), "yara_checked": snap.get("yara_checked"), "by_engine": by_engine}
    set_engines(True, True)
    print("\nrestored: both on")
    print("\nSUMMARY:", json.dumps(results, ensure_ascii=False))


if __name__ == "__main__":
    main()
