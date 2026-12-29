"""clamd.conf 守门：①写出来的每个键必须是 clamd 真认识的（不存在键在包内 clamd 上 = 启动即退出）；
②升级后配置漂移能被存活 clamd 吃到（ConfFreshness）；③ensure_av 走 reconfigure。

为什么有 ①：4.2.40–4.2.42 三个版本往 clamd.conf 写了一个 ClamAV 根本没有的 `StreamConcurrency`（我凭印象编的），
CI 的 clamd 1.5.5 报 `Parse error: Unknown option` 但我没看见，三个版本全部发到了两台机器上。
包内 clamd 实测对未知键是硬提（不是忽略），只要 clamd 冷启动就会死。"""
import contextlib
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpk" / "app"))
import clamd  # noqa: E402

# clamd 真认识的配置键。从 tests/fixtures/clamd_keys.txt 读（来源/再生成命令写在该文件头部），不在这里手抄。
# 为什么不手抄：4.2.40–4.2.42 往 clamd.conf 写了个 ClamAV 根本没有的 StreamConcurrency（凭印象编的），
# 手抄名单一样会漏/会编。文件缺失/为空直接让测试挂——守门不能静默变成空集。
_KEYS_FILE = Path(__file__).resolve().parent / "fixtures" / "clamd_keys.txt"


def _load_known_keys():
    keys = {l.strip() for l in _KEYS_FILE.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")}
    assert len(keys) > 100, "clamd_keys.txt 不像一份完整的键表（%d 条）" % len(keys)
    return frozenset(keys)


CLAMD_KNOWN_KEYS = _load_known_keys()


class ConfKeysAreReal(unittest.TestCase):
    """_write_conf() 写出的每个键都必须在 CLAMD_KNOWN_KEYS 里。一个不认识 = clamd 启动即退出 = 全机无 AV。"""

    def setUp(self):
        self.run_dir = tempfile.mkdtemp(prefix="runiu-keys-test-")
        self.addCleanup(shutil.rmtree, self.run_dir, ignore_errors=True)

    def _conf_text(self):
        with _conf_env(self.run_dir):
            conf, _, _ = clamd._write_conf()
        with open(conf, encoding="utf-8") as f:
            return f.read()

    def test_every_key_is_a_real_clamd_option(self):
        unknown = []
        for line in self._conf_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            key = re.split(r"[ \t]", line, 1)[0]
            if key not in CLAMD_KNOWN_KEYS:
                unknown.append(key)
        self.assertEqual(unknown, [], "clamd.conf 里出现了 ClamAV 不认识的键（clamd 会 Parse error 退出）： %r" % unknown)

    def test_no_hallucinated_key_comes_back(self):
        # 直接钉死那次幻觉的键：即使将来有人把它加回 CLAMD_KNOWN_KEYs，这里也会拦住
        self.assertNotIn("StreamConcurrency", self._conf_text())

    def test_conf_has_the_load_bearing_keys(self):
        # 反向：守门不能守成空——关键键必须都在
        text = self._conf_text()
        for k in ("DatabaseDirectory", "LocalSocket", "User", "MaxScanSize", "MaxFileSize", "ConcurrentDatabaseReload"):
            self.assertRegex(text, r"(?m)^%s " % k, "clamd.conf 缺 %s" % k)


@contextlib.contextmanager
def _conf_env(run_dir):
    """_write_conf() 的环境补丁。reconfigure() 内部也会调 _write_conf()，比对双方必须是同一环境。
    run_dir 由调用方（TestCase.setUp）创建并负责清理：_write() 返回后测试体还要读/改配置文件，不能在这里 rmtree。"""
    with mock.patch.object(clamd, "_settings_loader", None), \
         mock.patch.object(clamd, "_current_user", return_value="u"), \
         mock.patch.object(clamd, "thirdparty_selected", return_value=[]), \
         mock.patch.object(clamd, "RUN_DIR", run_dir), \
         mock.patch.object(clamd, "DB_DIR", run_dir), \
         mock.patch.object(clamd, "TMP_DIR", run_dir):
        yield


class ConfFreshness(unittest.TestCase):
    """升级后 server 重启但 clamd 是独立进程不会跟着死 → 新配置必须能被存活 clamd 吃到。"""

    def setUp(self):
        self.run_dir = tempfile.mkdtemp(prefix="runiu-conf-test-")
        self.addCleanup(shutil.rmtree, self.run_dir, ignore_errors=True)

    def _env(self):
        return _conf_env(self.run_dir)

    def _write(self):
        with self._env():
            return clamd._write_conf()

    def test_unchanged_conf_reports_same_and_skips_write(self):
        conf, fresh, same = self._write()
        self.assertFalse(same)  # 首次：文件不存在 → 写了 → 不是 same
        mtime = os.stat(conf).st_mtime_ns
        _, _, same2 = self._write()
        self.assertTrue(same2)
        self.assertEqual(os.stat(conf).st_mtime_ns, mtime, "内容未变不应重写")

    def test_changed_conf_reports_not_same(self):
        conf, _, _ = self._write()
        with open(conf, "a", encoding="utf-8") as f:
            f.write("# drifted\n")
        _, _, same = self._write()
        self.assertFalse(same)

    def test_reconfigure_only_if_changed_skips_restart_when_same(self):
        self._write()
        with self._env(), mock.patch.object(clamd, "ping", return_value=True), \
             mock.patch.object(clamd, "stop") as stop, \
             mock.patch.object(clamd, "start", return_value=(True, "ok")) as start:
            ok, msg = clamd.reconfigure(only_if_changed=True)
        self.assertTrue(ok)
        self.assertEqual(msg, "配置未变")
        stop.assert_not_called()
        start.assert_not_called()

    def test_reconfigure_restarts_when_drifted(self):
        conf, _, _ = self._write()
        with open(conf, "a", encoding="utf-8") as f:
            f.write("# drifted\n")
        with self._env(), mock.patch.object(clamd, "ping", return_value=True), \
             mock.patch.object(clamd, "stop") as stop, \
             mock.patch.object(clamd, "start", return_value=(True, "ok")) as start:
            ok, _ = clamd.reconfigure(only_if_changed=True)
        self.assertTrue(ok)
        stop.assert_called_once()
        start.assert_called_once()

    def test_reconfigure_unconditional_always_restarts(self):
        self._write()
        with self._env(), mock.patch.object(clamd, "ping", return_value=True), \
             mock.patch.object(clamd, "stop") as stop, \
             mock.patch.object(clamd, "start", return_value=(True, "ok")):
            clamd.reconfigure()
        stop.assert_called_once()


class EnsureAvUsesReconfigure(unittest.TestCase):
    """engine.ensure_av 对存活 clamd 必须走 reconfigure(only_if_changed)，不能 ping→True 直接返回。"""

    def test_live_clamd_gets_reconfigure(self):
        import engine
        e = engine.Engine.__new__(engine.Engine)
        with mock.patch.object(engine.clamd, "available", return_value=True), \
             mock.patch.object(engine.clamd, "ensure_db_seed"), \
             mock.patch.object(engine.clamd, "db_ready", return_value=True), \
             mock.patch.object(engine.clamd, "ping", return_value=True), \
             mock.patch.object(engine.clamd, "reconfigure", return_value=(True, "配置未变")) as rec, \
             mock.patch.object(engine.clamd, "start") as start:
            ok, why = e.ensure_av()
        self.assertTrue(ok)
        self.assertEqual(e.av_unavailable, "")
        rec.assert_called_once_with(only_if_changed=True)
        start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
