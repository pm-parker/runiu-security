#!/usr/bin/env python3
"""#47：升级后旧 server 不死，两个 server 同时 LISTEN app.sock（真机：孤儿跑了 7 小时）。

三层防御：
  1. server.py 启动时 _retire_stale_server()：找同二进制路径的其他 server.py → SIGTERM → 等 8s → SIGKILL。
  2. server.py 收 SIGTERM 时 srv.shutdown() 跑 3s 还没退就 os._exit(0)（stop_app 只等 10s）。
  3. cmd/main stop_app 不再只信 defend.pid，按「同用户 + 同二进制路径」pgrep 兜底。
"""
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
_CACHE = os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-t47-")
os.environ.setdefault("DEFEND_DATA_DIR", _CACHE)

import server  # noqa: E402


def _fake_proc(root, pid, argv, uid=992):
    """造一个假的 /proc/<pid>（cmdline + status），让 _stale_server_pidges 能像真机那样扫到它。"""
    d = os.path.join(root, str(pid))
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "cmdline"), "wb") as f:
        f.write(b"\0".join(a.encode() for a in argv) + b"\0")
    with open(os.path.join(d, "status"), "w") as f:
        f.write("Name:\tpython3\nState:\tS (sleeping)\nUid:\t%d\t%d\t%d\t%d\n" % (uid, uid, uid, uid))


class StaleServerScan(unittest.TestCase):
    def _scan(self, fake_root):
        real_listdir = os.listdir
        with mock.patch.object(server, "_PROC_ROOT", fake_root), \
             mock.patch.object(server.os, "getpid", return_value=1):
            return server._stale_server_pids()

    def test_finds_other_server_same_binary_and_reports_uid(self):
        with tempfile.TemporaryDirectory(dir=_CACHE) as root:
            _fake_proc(root, 335087, ["/usr/bin/python3", os.path.join(server.APP_DEST, "server.py")], uid=992)
            _fake_proc(root, 7, ["/usr/bin/python3", "/vol1/@appcenter/runiu-cleaner/server.py"], uid=992)  # 别的 app
            _fake_proc(root, 8, ["/bin/bash", "-c", "grep server.py"], uid=992)  # 只是参数里提到
            _fake_proc(root, 1, ["/usr/bin/python3", os.path.join(server.APP_DEST, "server.py")], uid=992)  # 自己
            out = self._scan(root)
        self.assertEqual([p for p, _ in out], [335087], "只认 argv[0]/argv[1] 是同路径 server.py 的，且排除自己")
        self.assertEqual(out[0][1], 992)

    def test_unreadable_uid_still_reported_with_none(self):
        with tempfile.TemporaryDirectory(dir=_CACHE) as root:
            d = os.path.join(root, "55")
            os.makedirs(d)
            with open(os.path.join(d, "cmdline"), "wb") as f:
                f.write(b"/usr/bin/python3\0" + os.path.join(server.APP_DEST, "server.py").encode() + b"\0")
            out = self._scan(root)
        self.assertEqual(out, [(55, None)])


class StaleServerRetire(unittest.TestCase):
    def test_sigterm_then_gone_is_terminated(self):
        kills = []

        def fake_kill(pid, sig):
            kills.append((pid, sig))
            if sig != 0:
                return None
            raise ProcessLookupError(pid)  # SIGTERM 后立刻「死」

        with mock.patch.object(server, "_stale_server_pids", return_value=[(335087, 992)]), \
             mock.patch.object(server.os, "geteuid", return_value=992), \
             mock.patch.object(server.os, "kill", side_effect=fake_kill), \
             mock.patch.object(server.time, "monotonic", side_effect=[0.0, 0.1, 0.1]):
            done = server._retire_stale_server(wait=0.3)
        self.assertEqual(done, [(335087, 992, "terminated")])
        self.assertEqual(kills[0], (335087, signal.SIGTERM))
        self.assertNotIn((335087, signal.SIGKILL), kills, "退了就不该 SIGKILL")

    def test_timeout_escalates_to_sigkill(self):
        kills = []
        with mock.patch.object(server, "_stale_server_pids", return_value=[(335087, 992)]), \
             mock.patch.object(server.os, "geteuid", return_value=992), \
             mock.patch.object(server.os, "kill", side_effect=lambda p, s: kills.append((p, s))), \
             mock.patch.object(server.time, "monotonic", side_effect=[0.0, 0.0, 0.0, 5.0]), \
             mock.patch.object(server.time, "sleep"):
            done = server._retire_stale_server(wait=1.0)
        self.assertEqual(done, [(335087, 992, "timeout-sigkill")])
        self.assertEqual(kills[0], (335087, signal.SIGTERM))
        self.assertEqual(kills[-1], (335087, signal.SIGKILL))

    def test_other_uid_is_skipped_not_killed(self):
        kills = []
        with mock.patch.object(server, "_stale_server_pids", return_value=[(335087, 0)]), \
             mock.patch.object(server.os, "geteuid", return_value=992), \
             mock.patch.object(server.os, "kill", side_effect=lambda p, s: kills.append((p, s))):
            done = server._retire_stale_server()
        self.assertEqual(done, [(335087, 0, "skipped:other-uid")])
        self.assertEqual(kills, [], "零特权：别人的进程不碰")

    def test_nothing_stale_returns_empty(self):
        with mock.patch.object(server, "_stale_server_pids", return_value=[]):
            self.assertEqual(server._retire_stale_server(), [])


class GracefulExitE2E(unittest.TestCase):
    """真子进程：server.py 收 SIGTERM 后必须在 stop_app 的 10s 窗口内退出，即使有 handler 卡着。"""

    def test_sigterm_exits_within_5s_even_with_stuck_handler(self):
        sock = os.path.join(_CACHE, "t47-%d.sock" % os.getpid())
        env = dict(os.environ, DEFEND_SOCKET=sock, TRIM_PKGVAR=_CACHE, TRIM_APPDEST=APP, DEFEND_DEV="1")
        p = subprocess.Popen([sys.executable, os.path.join(APP, "server.py")], env=env,
                             stdout=subprocess.DEVNULL, stderr=open(os.path.join(_CACHE, "t47-server.log"), "wb"))
        try:
            deadline = time.time() + 20
            while time.time() < deadline and not os.path.exists(sock):
                if p.poll() is not None:
                    break
                time.sleep(0.1)
            self.assertTrue(os.path.exists(sock), "server 没起来")
            # 一个卡住的 handler：发请求但不读响应（HTTP/1.1 keep-alive 下 server 线程会阻塞写）
            import socket
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(sock)
            s.sendall(b"GET /api/health HTTP/1.1\r\nHost: x\r\n\r\n")
            time.sleep(0.5)
            t0 = time.time()
            p.send_signal(signal.SIGTERM)
            rc = p.wait(timeout=5)
            self.assertLess(time.time() - t0, 4.5, "SIGTERM 后 3s 兜底没生效")
            self.assertEqual(rc, 0, "os._exit(0) 兜底")
            s.close()
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()


class CmdMainStop(unittest.TestCase):
    def test_stop_app_has_pgrep_fallback_for_server(self):
        """cmd/main stop_app 不能只信 defend.pid：真机孤儿跑 7 小时。"""
        with open(os.path.join(os.path.dirname(APP), "cmd", "main")) as f:
            src = f.read()
        stop = src[src.index("stop_app() {"):src.index("\ncase \"$1\"")]
        self.assertEqual(stop.count("pgrep -u"), 4, "server + clamd 各 SIGTERM/SIGKILL 两轮")
        self.assertEqual(stop.count("SERVER_PY"), 2, "兜底必须针对 server.py（SERVER_PY）")
        self.assertIn("kill -9", stop)


class ServerTransport(unittest.TestCase):
    """#47 顺带：HTTP/1.0 每请求建连+建线程，2s 轮询 backlog=5 会拒连。"""

    def test_http11_and_backlog_and_timeout(self):
        self.assertEqual(server.Handler.protocol_version, "HTTP/1.1")
        self.assertEqual(server.Server.request_queue_size, 32)
        self.assertEqual(server.Handler.timeout, 60)


if __name__ == "__main__":
    unittest.main()


class ServerHeaderVersion(unittest.TestCase):
    """启动日志/Server 头不能写死 "3.0"：真机 defend.log 53 行 "fnos-sec 3.0 listening" 无法分辨是哪一代。"""

    def test_server_header_matches_package_version(self):
        # 不读 APP/VERSION：别的测试可能把 APP_DEST 指到沙箱目录；只锁「头 = 当前 _pkg_version()」这个关系
        self.assertEqual(server.Handler.server_version, "fnos-sec/" + server._pkg_version())
        self.assertNotEqual(server.Handler.server_version, "fnos-sec/3.0", "不能写死旧版本")
        self.assertEqual(server.Handler.sys_version, "")
