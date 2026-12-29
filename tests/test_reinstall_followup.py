"""4.1.3 真机验收发现的三个问题（fnos-testbox 卸载重装后）：
① clamd 孤儿按 uid 过滤 → 重装后 uid 变化找不到 → clamd.log 锁死 → ClamAV 永久不可用
② 信任压制为 clean 的 finding 仍落 not_quarantined 待处置 → 用户信任形同虚设
③ YARA 威胁名从 desc 切分带上右括号 → UI 显示“TRELLIX_ARC_Malw_Eicar）”
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_CACHE = os.path.expanduser("~/.cache")
os.makedirs(_CACHE, exist_ok=True)
os.environ.setdefault("TRIM_APPDEST", tempfile.mkdtemp(prefix="reinstall-app-", dir=_CACHE))
os.environ.setdefault("TRIM_PKGVAR", tempfile.mkdtemp(prefix="reinstall-var-", dir=_CACHE))
os.environ.setdefault("DEFEND_SOCKET", os.path.join(os.environ["TRIM_PKGVAR"], "app.sock"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fpk" / "app"))
import clamd  # noqa: E402
import engine  # noqa: E402

TMP = os.environ.get("TMPDIR", "/tmp")


class _FakeFile:
    """读 /proc/<pid>/{cmdline,status} 的桩。"""

    def __init__(self, data):
        self._d = data.encode() if isinstance(data, str) else data

    def read(self, *a):
        return self._d

    def __iter__(self):
        return iter(self._d.decode().splitlines(True))

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class OrphanAcrossUid(unittest.TestCase):
    """① 卸载重装后 runiu-security 用户被删重建、uid 变化；老 clamd 属主是旧 uid。"""

    def _fake_proc(self, procs):
        """procs: {pid: (argv0, uid)} 或 {pid: (argv0, uid, extra_argv)}；模拟 /proc 布局。"""
        def open_patch(path, *a, **kw):
            p = str(path)
            if "/cmdline" in p:
                pid = int(p.split("/")[2])
                if pid not in procs:
                    raise OSError("no such process")
                argv0, _uid, *extra = procs[pid]
                blob = os.fsencode(argv0) + b"\0" + b"".join(os.fsencode(a) + b"\0" for a in extra)
                return _FakeFile(blob)
            if "/status" in p:
                pid = int(p.split("/")[2])
                if pid not in procs:
                    raise OSError("no such process")
                return _FakeFile("Name:\tclamd\nUid:\t%d\t%d\t%d\t%d\n" % ((procs[pid][1],) * 4))
            raise OSError("unexpected " + p)
        return open_patch

    def test_own_conf_orphan_is_found(self):
        """同二进制 + 我们的 --config-file → 是我们的孤儿（占我们的 LocalSocket/LogFile）。"""
        me = os.getuid()
        binpath = os.path.realpath(os.path.join(clamd.CAV_DIR, "clamd"))
        my_conf = os.path.join(clamd.RUN_DIR, "clamd.conf")
        with patch.object(os, "listdir", return_value=["4242"]), \
             patch("builtins.open", side_effect=self._fake_proc({4242: (binpath, me + 999, "--config-file=" + my_conf)})), \
             patch.object(clamd, "_proc", None):
            self.assertEqual(clamd.orphan_pids(), [(4242, me + 999)])

    def test_other_conf_clamd_is_not_orphan(self):
        """同二进制但 --config-file 指向别处 → 监听别的 sock / 占别的日志锁，不是我们的孤儿，不能算。
        4.2.38 测试机实测：另一会话无 TRIM_PKGVAR 拉起的 clamd 监听 @appcenter/…/var/，本进程 EPERM，
        被误算成孤儿后 start() 永远报「无权结束」→ ClamAV 永久不可用。"""
        me = os.getuid()
        binpath = os.path.realpath(os.path.join(clamd.CAV_DIR, "clamd"))
        with patch.object(os, "listdir", return_value=["4242"]), \
             patch("builtins.open", side_effect=self._fake_proc({4242: (binpath, me + 999, "--config-file=/elsewhere/clamd.conf")})), \
             patch.object(clamd, "_proc", None):
            self.assertEqual(clamd.orphan_pids(), [])

    def test_orphan_with_different_uid_is_found(self):
        me = os.getuid()
        binpath = os.path.realpath(os.path.join(clamd.CAV_DIR, "clamd"))
        with patch.object(os, "listdir", return_value=["1", "2", "4242"]), \
             patch("builtins.open", side_effect=self._fake_proc({4242: (binpath, me + 999)})), \
             patch.object(clamd, "_proc", None):
            self.assertEqual(clamd.orphan_pids(), [(4242, me + 999)])

    def test_other_binary_same_uid_not_orphan(self):
        me = os.getuid()
        with patch.object(os, "listdir", return_value=["77"]), \
             patch("builtins.open", side_effect=self._fake_proc({77: ("/usr/sbin/clamd", me)})), \
             patch.object(clamd, "_proc", None):
            self.assertEqual(clamd.orphan_pids(), [])

    def test_own_child_not_orphan(self):
        binpath = os.path.realpath(os.path.join(clamd.CAV_DIR, "clamd"))
        child = type("P", (), {"pid": 555})()
        with patch.object(os, "listdir", return_value=["555"]), \
             patch("builtins.open", side_effect=self._fake_proc({555: (binpath, os.getuid())})), \
             patch.object(clamd, "_proc", child):
            self.assertEqual(clamd.orphan_pids(), [])

    def test_start_reports_permission_denied_instead_of_180s_timeout(self):
        """杀不了别人的孤儿 → 立即报清楚原因（含 pid / uid / 怎么处理），不让用户等 180s 超时。"""
        with patch.object(clamd, "available", return_value=True), \
             patch.object(clamd, "ping", return_value=False), \
             patch.object(clamd, "orphan_pids", return_value=[(4242, 12345)]):
            def kill(pid, sig):
                raise PermissionError(1, "Operation not permitted")
            with patch.object(os, "kill", side_effect=kill):
                ok, msg = clamd.start()
        self.assertFalse(ok)
        self.assertIn("4242", msg)
        self.assertIn("12345", msg)
        self.assertIn("sudo kill 4242", msg)




class TrustSuppressesClean(unittest.TestCase):
    """② 裁决 clean（信任压制成功）不建检出。"""

    def test_suppressed_only_when_clean(self):
        import server
        f = self.assertTrue
        f(server._suppressed_by_trust({"verdict": {"verdict": "clean"}}))
        f(not server._suppressed_by_trust({"verdict": {"verdict": "unknown"}}))
        f(not server._suppressed_by_trust({"verdict": {"verdict": "suspicious"}}))
        f(not server._suppressed_by_trust({"verdict": {"verdict": "conflict"}}))
        f(not server._suppressed_by_trust({}))
        f(not server._suppressed_by_trust({"verdict": None}))

    def test_monitor_clean_finding_not_recorded(self):
        import server
        with patch.object(server._dets, "record") as rec:
            server._record_monitor_detection({"path": "/x", "verdict": {"verdict": "clean"}})
            rec.assert_not_called()
            server._record_monitor_detection({"path": "/x", "verdict": {"verdict": "suspicious", "score": 20}})
            rec.assert_called_once()


class ThreatName(unittest.TestCase):
    """③ 威胁名不带 desc 的“（另命中…）”尾巴。"""

    def test_yara_uses_main_rule_name(self):
        desc = "YARA-X 检出：BINARYALERT_Eicar_Av_Test — test（另命中 3 条：A、B、C）"
        self.assertEqual(engine._threat_name("yara:BINARYALERT_Eicar_Av_Test", desc), "BINARYALERT_Eicar_Av_Test")

    def test_clamav_strips_paren(self):
        self.assertEqual(engine._threat_name("clamav", "ClamAV 检出：Eicar-Test-Signature"), "Eicar-Test-Signature")
        self.assertEqual(engine._threat_name("clamav", "ClamAV PUA：Win.Tool.Linux"), "Win.Tool.Linux")

    def test_heuristic_rule_id_passthrough(self):
        self.assertEqual(engine._threat_name("r_double_ext", "启发式：双扩展名"), "r_double_ext")


if __name__ == "__main__":
    unittest.main()
