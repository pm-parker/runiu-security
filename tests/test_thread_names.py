#!/usr/bin/env python3
"""P3-1：线程名只存在 Python 层，内核 comm 全是 python3。

真机 fnos-testbox（Python 3.11）：/proc/<pid>/task/*/comm 四个线程全是 "python3"，ps/top -H/gdb 看不出
哪个是 watch-drain、哪个卡在请求里。Thread(name=...) 在 3.13 之前不会写到内核。

修复：threadname.NamedThread + set_thread_name（prctl(PR_SET_NAME)，不用 pthread_setname_np——传 0 在子线程 segfault）。
"""
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)
os.environ.setdefault("DEFEND_DATA_DIR", os.environ.get("DEFEND_TEST_CACHE") or tempfile.mkdtemp(prefix="runiu-p31-"))

import threadname  # noqa: E402

_LINUX = sys.platform.startswith("linux") and os.path.exists("/proc/thread-self/comm")


class SetThreadName(unittest.TestCase):
    def test_sets_kernel_comm(self):
        if not _LINUX:
            self.skipTest("需要 Linux /proc/thread-self")
        self.assertTrue(threadname.set_thread_name("unit-test"))
        self.assertEqual(threadname.current_comm(), "unit-test")
        threadname.set_thread_name("python3")

    def test_truncates_to_15(self):
        if not _LINUX:
            self.skipTest("需要 Linux /proc/thread-self")
        threadname.set_thread_name("x" * 40)
        self.assertEqual(threadname.current_comm(), "x" * 15)
        threadname.set_thread_name("python3")

    def test_empty_name_is_noop(self):
        if not _LINUX:
            self.skipTest("需要 Linux /proc/thread-self")
        threadname.set_thread_name("keep")
        self.assertFalse(threadname.set_thread_name(""))
        self.assertEqual(threadname.current_comm(), "keep")
        threadname.set_thread_name("python3")

    def test_no_libc_is_safe(self):
        with mock.patch.object(threadname, "_libc", None):
            self.assertFalse(threadname.set_thread_name("x"))

    def test_prctl_failure_is_swallowed(self):
        with mock.patch.object(threadname, "_libc") as libc:
            libc.prctl.side_effect = OSError("EPERM")
            self.assertFalse(threadname.set_thread_name("x"))


class NamedThread(unittest.TestCase):
    def test_name_visible_in_kernel(self):
        if not _LINUX:
            self.skipTest("需要 Linux /proc/thread-self")
        got = {}
        ev = threading.Event()

        def work():
            got["comm"] = threadname.current_comm()
            got["py"] = threading.current_thread().name
            ev.set()
        t = threadname.NamedThread(target=work, name="kvrt-watch", daemon=True)
        t.start()
        self.assertTrue(ev.wait(2))
        t.join()
        self.assertEqual(got["py"], "kvrt-watch", "Python 层名字不变")
        self.assertEqual(got["comm"], "kvrt-watch", "内核 comm 必须同步")

    def test_unnamed_thread_keeps_default(self):
        if not _LINUX:
            self.skipTest("需要 Linux /proc/thread-self")
        got = {}
        ev = threading.Event()

        def work():
            got["comm"] = threadname.current_comm()
            ev.set()
        t = threadname.NamedThread(target=work, daemon=True)
        t.start()
        self.assertTrue(ev.wait(2))
        t.join()
        self.assertTrue(t.name.startswith("Thread-"))
        self.assertEqual(got["comm"], "python3", "未命名线程不动 comm")

    def test_exception_in_target_still_propagates(self):
        """NamedThread 不能吞异常：和 Thread 一样由 threading.excepthook 处理。"""
        errs = []
        orig = threading.excepthook
        threading.excepthook = lambda a: errs.append(a.exc_value)
        try:
            t = threadname.NamedThread(target=lambda: (_ for _ in ()).throw(RuntimeError("boom")), name="t", daemon=True)
            t.start()
            t.join()
        finally:
            threading.excepthook = orig
        self.assertEqual(len(errs), 1)
        self.assertIsInstance(errs[0], RuntimeError)

    def test_is_subclass_of_thread(self):
        self.assertIsInstance(threadname.NamedThread(name="x"), threading.Thread)


class AllThreadsNamed(unittest.TestCase):
    """源码级约束：fpk/app 里不允许再出现裸 threading.Thread(（防止回退）。"""

    def test_no_bare_thread_ctor(self):
        import glob
        offenders = []
        for p in glob.glob(os.path.join(APP, "*.py")):
            if p.endswith("threadname.py"):
                continue
            with open(p, encoding="utf-8") as f:
                for i, line in enumerate(f, 1):
                    if "threading.Thread(" in line and not line.strip().startswith("#"):
                        offenders.append("%s:%d" % (os.path.basename(p), i))
        self.assertEqual(offenders, [], "请用 threadname.NamedThread： %s" % offenders)

    def test_server_names_request_threads(self):
        import server
        self.assertTrue(hasattr(server.Server, "process_request_thread"))


if __name__ == "__main__":
    unittest.main()
