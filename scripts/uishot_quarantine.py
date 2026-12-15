#!/usr/bin/env python3
"""隔离区 UI 端到端冒烟（playwright 真实点击流）：扫描 → 威胁页「隔离」→ 隔离区页「恢复」→「彻底删除」(手敲文件名)。
前置：沙箱 server 已在 DEFEND_SOCKET 上运行（由本脚本拉起）。"""
import http.server
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import threading
import time

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
UI = ROOT / "fpk" / "app" / "ui"
APP = ROOT / "fpk" / "app"
SB = "/tmp/qusrv"
SOCK = os.path.join(SB, "s.sock")
OUT = ROOT / "dist" / "截图-隔离区"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _unix(method, path, body=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(60)
    s.connect(SOCK)
    data = body or b""
    req = f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\nConnection: close\r\n\r\n".encode() + data
    s.sendall(req)
    buf = b""
    while True:
        try:
            c = s.recv(65536)
        except socket.timeout:
            break
        if not c:
            break
        buf += c
    s.close()
    head, _, payload = buf.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    code = int(lines[0].split()[1])
    return code, [tuple(x.split(b": ", 1)) for x in lines[1:] if b": " in x], payload


class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(UI), **kw)

    def log_message(self, format, *args):  # noqa: A002
        return

    def _proxy(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        code, headers, data = _unix(method, self.path, raw)
        self.send_response(code)
        for k, v in headers:
            if k.lower() in (b"content-type", b"cache-control"):
                self.send_header(k.decode(), v.decode())
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = lambda self: self._proxy(self.command)  # noqa: E731


def start_server():
    # 沙箱目录准备：全部显式捕获，环境问题直接带原因退出，不让 traceback 淹没真正问题
    try:
        shutil.rmtree(SB, ignore_errors=True)
        root = os.path.join(SB, "root")
        os.makedirs(os.path.join(root, "docs"))
        os.makedirs(os.path.join(SB, "data"))
        for n in ("eicar.com", "11.exe", "setup_x64.exe"):
            with open(os.path.join(root, "docs", n), "wb") as f:
                f.write(EICAR)
        log = open(os.path.join(SB, "server.log"), "wb")  # noqa: SIM115 - 父进程持有到 finally
    except OSError as e:
        print("sandbox setup failed:", e, file=sys.stderr)
        sys.exit(2)
    env = dict(os.environ, DEFEND_DEV="1", DEFEND_DEV_ROOTS=root, DEFEND_SOCKET=SOCK,
               TRIM_PKGVAR=os.path.join(SB, "data"), TRIM_APPDEST=str(APP))
    p = subprocess.Popen([sys.executable, str(APP / "server.py")], env=env, stdout=log, stderr=log, cwd=SB)  # noqa: S603
    for _ in range(40):
        time.sleep(0.25)
        if os.path.exists(SOCK):
            break
    return p, root


def main():
    srv_proc, root = start_server()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    OUT.mkdir(parents=True, exist_ok=True)
    errors = []
    vals = {}
    try:
        # 先跑扫描产生威胁
        _unix("POST", "/api/scan/start", json.dumps({"mode": "custom", "paths": [root]}).encode())
        for _ in range(60):
            time.sleep(0.5)
            code, _, body = _unix("GET", "/api/scan/status")
            if json.loads(body).get("state") == "done":
                break
        with sync_playwright() as p:
            b = p.chromium.launch(args=["--no-sandbox"])
            pg = b.new_page(viewport={"width": 1280, "height": 860})
            pg.on("pageerror", lambda e: errors.append("pageerror: " + str(e)))
            pg.on("console", lambda m: errors.append(m.type + ": " + m.text[:200]) if m.type == "error" else None)
            pg.on("response", lambda r: errors.append("http%d: %s" % (r.status, r.url[-60:])) if r.status >= 400 else None)
            pg.goto(f"http://127.0.0.1:{port}/", wait_until="networkidle", timeout=30000)
            pg.wait_for_timeout(2200)

            def shot(name):
                pg.screenshot(path=str(OUT / f"{name}.png"))

            def nav(label):
                pg.click(f'.el-menu-item:has-text("{label}")')
                pg.wait_for_timeout(1100)

            # 1 威胁页
            nav("威胁")
            shot("01-威胁-未处理")
            vals["threat_rows"] = pg.locator(".el-table__body tr").count()
            vals["untreated_tags"] = pg.locator(".el-table__body .el-tag:has-text('未处理')").count()

            # 2 隔离第一行
            pg.locator(".el-table__body .el-button:has-text('隔离')").first.click()
            pg.wait_for_timeout(500)
            shot("02-隔离-确认弹窗")
            pg.click(".el-message-box .el-button--primary")
            pg.wait_for_timeout(1500)
            shot("03-威胁-已隔离")
            vals["quarantined_tags"] = pg.locator(".el-table__body .el-tag:has-text('已隔离')").count()
            vals["toast_quarantine"] = pg.locator(".el-message:has-text('已隔离')").count() > 0

            # 3 隔离区页
            nav("隔离区")
            shot("04-隔离区")
            vals["q_rows"] = pg.locator(".el-card").first.locator(".el-table__body tr").count()
            vals["q_log_rows"] = pg.locator(".el-card").nth(1).locator(".el-table__body tr").count()
            vals["nav_quarantine"] = pg.locator('.el-menu-item:has-text("隔离区")').count() == 1

            # 4 恢复
            pg.locator(".el-button:has-text('恢复')").first.click()
            pg.wait_for_timeout(400)
            pg.click(".el-message-box .el-button--primary")
            pg.wait_for_timeout(1500)
            shot("05-隔离区-恢复后")
            vals["q_rows_after_restore"] = pg.locator(".el-card").first.locator(".el-table__body tr").count()

            # 5 再隔离 → 彻底删除（手敲文件名二次确认）
            nav("威胁")
            pg.locator(".el-table__body .el-button:has-text('隔离')").first.click()
            pg.wait_for_timeout(400)
            pg.click(".el-message-box .el-button--primary")
            pg.wait_for_timeout(1500)
            nav("隔离区")
            pg.locator(".el-button:has-text('彻底删除')").first.click()
            pg.wait_for_timeout(500)
            shot("06-彻底删除-二次确认")
            # 先输错名字：应被拒
            pg.fill(".el-message-box input", "wrong-name")
            pg.wait_for_timeout(300)
            vals["delete_validator_blocks"] = bool(pg.locator(".el-message-box .el-button--primary.is-disabled, .el-message-box .el-button--primary[disabled], .el-message-box__errormsg").count())
            shot("07-彻底删除-名字不匹配被拒")
            name = pg.evaluate("() => document.querySelector('.el-message-box__message')?.textContent.match(/「(.+?)」/)?.[1] || ''")
            pg.fill(".el-message-box input", name)
            pg.wait_for_timeout(300)
            pg.click(".el-message-box .el-button--primary")
            pg.wait_for_timeout(1500)
            shot("08-隔离区-删除后")
            vals["deleted_name"] = name
            vals["q_rows_after_delete"] = pg.locator(".el-card").first.locator(".el-table__body tr").count()
            vals["log_actions"] = pg.locator(".el-card").nth(1).locator(".el-table__body .el-tag").all_inner_texts()
            # 深色
            pg.click(".app-topbar .el-button")
            pg.wait_for_timeout(600)
            shot("09-隔离区-深色")
            b.close()
        print(json.dumps(vals, ensure_ascii=False, indent=1))
        print("errors:", errors or "none")
        bad = [e for e in errors if "pageerror" in e or e.startswith("http")]
        ok = (vals.get("threat_rows", 0) >= 1 and vals.get("quarantined_tags", 0) >= 1
              and vals.get("q_rows", 0) == 1 and vals.get("q_rows_after_restore") == 0
              and vals.get("q_rows_after_delete") == 0 and vals.get("delete_validator_blocks") and not bad)
        print("\nUI QUARANTINE", "PASS" if ok else "FAIL")
        sys.exit(0 if ok else 1)
    finally:
        srv.shutdown()
        srv_proc.terminate()
        try:
            srv_proc.wait(5)
        except subprocess.TimeoutExpired:
            srv_proc.kill()


if __name__ == "__main__":
    main()
