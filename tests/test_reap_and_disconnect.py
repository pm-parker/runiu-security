#!/usr/bin/env python3
"""S3：僵尸子进程 + BrokenPipe 栈刷屏。

真机 fnos-testbox 实测：旧 server 名下 2 个 defunct python 子进程（watcher），
defend.log 367KB 大半是 BrokenPipeError 栈（前端 fetch 8s 超时断开 → _send 的 wfile.write 抛 →
ThreadingMixIn 请求线程带异常退出 + stderr 打栈）。

根因①：_stop_watcher 发 SIGKILL 后立即 _reap_watcher()（非阻塞 poll）——进程还没死，poll 返回 None；
       随后 _watch_proc=None 覆盖，这个 Popen 再也没人 wait → defunct。
根因②：_send / handle 没有 catch 客户端断开。
"""
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-s3-")
os.environ.setdefault("DEFEND_DATA_DIR", _CACHE)

import server  # noqa: E402


def _zombie(pid):
    try:
        with open("/proc/%d/status" % pid, encoding="utf-8") as f:
            for line in f:
                if line.startswith("State:"):
                    return "Z" in line.split()[1]
    except OSError:
        return False  # 进程没了 = 已被 reap，不是僵尸
    return False


class ReapAfterSigkill(unittest.TestCase):
    """用真实子进程：SIGKILL 后 _stop_watcher 必须真的 wait 到。"""

    def _spawn_stub_watcher(self, hold=0.3):
        """起一个忽略 SIGTERM、hold 秒后退出的 python 子进程，假装 watcher。"""
        p = subprocess.Popen([sys.executable, "-c",
                              "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(%r)" % hold],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        return p

    def test_stop_watcher_reaps_sigkilled_child(self):
        server._watch_state.pop("manual_stop", None)
        p = self._spawn_stub_watcher(hold=5.0)
        server._watch_proc = p
        with open(server.WATCH_PID, "w", encoding="utf-8") as f:
            f.write(str(p.pid))
        try:
            server._stop_watcher()
            # 子进程此时应已退出且被 wait（不是 zombie）
            deadline = time.time() + 2
            while time.time() < deadline and _zombie(p.pid):
                time.sleep(0.05)
            self.assertFalse(_zombie(p.pid), "SIGKILL 后子进程不能是 defunct")
            self.assertIsNotNone(p.returncode, "Popen 必须 wait 到（returncode 已置）")
            self.assertIsNone(server._watch_proc)
        finally:
            if p.poll() is None:
                p.kill()
            p.wait()
            try:
                os.unlink(server.WATCH_PID)
            except OSError:
                pass

    def test_reap_watcher_wait_blocks_until_exit(self):
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"], stdout=subprocess.DEVNULL, start_new_session=True)
        server._watch_proc = p
        t0 = time.time()
        server._reap_watcher(wait=2.0)
        self.assertGreaterEqual(time.time() - t0, 0.25, "wait>0 必须阻塞到子进程退出")
        self.assertIsNotNone(p.returncode)
        server._watch_proc = None

    def test_reap_watcher_wait_timeout_does_not_raise(self):
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"], stdout=subprocess.DEVNULL, start_new_session=True)
        try:
            server._watch_proc = p
            t0 = time.time()
            server._reap_watcher(wait=0.2)
            self.assertLess(time.time() - t0, 1.0, "超时必须按时返回，不能挂")
            self.assertIsNone(p.returncode)
        finally:
            p.kill()
            p.wait()
            server._watch_proc = None


class ClientDisconnect(unittest.TestCase):
    """真实 unix socket：客户端 RST 后 server 请求线程不能带异常退出。"""

    @classmethod
    def setUpClass(cls):
        cls.sock_path = os.path.join(_CACHE, "t-s3.sock")
        try:
            os.unlink(cls.sock_path)
        except OSError:
            pass
        cls.srv = server.Server(cls.sock_path, server.Handler)
        cls.th = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.th.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        try:
            os.unlink(cls.sock_path)
        except OSError:
            pass

    def _get_and_reset(self, path):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(self.sock_path)
        # SO_LINGER=0 → close() 发 RST 而非 FIN，服务端 write 必 BrokenPipe/ConnectionReset
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
        s.sendall(("GET %s HTTP/1.1\r\nHost: x\r\n\r\n" % path).encode())
        # 不读响应直接 RST；服务端此时多半还在生成 body
        s.close()

    def test_broken_pipe_no_thread_exception(self):
        errs = []
        orig = threading.excepthook

        def hook(args):
            errs.append(args)
        threading.excepthook = hook
        try:
            for _ in range(5):
                self._get_and_reset("/api/health")
            time.sleep(0.5)
        finally:
            threading.excepthook = orig
        self.assertEqual([e for e in errs if e.thread is not self.th and e.thread.name != "shutdown"], [],
                         "客户端断开不能让请求线程带异常退出：%s" % [repr(e.exc_value) for e in errs])

    def test_normal_request_still_works_after_resets(self):
        for _ in range(3):
            self._get_and_reset("/api/health")
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(self.sock_path)
        s.sendall(b"GET /api/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        buf = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        s.close()
        self.assertIn(b"200", buf.split(b"\r\n")[0])


if __name__ == "__main__":
    unittest.main()
