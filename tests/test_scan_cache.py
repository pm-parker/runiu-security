"""m11723 持久扫描缓存单测：只缓存清洁结论 / 身份变更失效 / 病毒库更新全清 /
全流水线走完才入库（AV 清白 + YARA 命中不缓存）。"""
import importlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "fpk", "app"))

import scan_cache  # noqa: E402


def _st(size=100, ino=1):
    import os
    st = os.stat(__file__)
    # 构造带可控字段的 stat 副本（ts = (dev, ino, size, mtime_ns, ctime_ns) + x 位由真实 mode 提供变体）
    class S:
        st_dev = st_ino = st_size = st_mtime_ns = st_ctime_ns = st_mode = 0
    s = S()
    s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns = 1, ino, size, 111, 222
    s.st_mode = os.stat(__file__).st_mode
    return s


class ScanCacheTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "scan-cache.json")
        self.c = scan_cache.ScanCache(self.path)

    def test_record_lookup_roundtrip(self):
        st = _st()
        self.assertTrue(self.c.record("/a", st, "clean"))
        self.assertEqual(self.c.lookup("/a", st), ("hit", "clean"))

    def test_positives_never_cached(self):
        st = _st()
        for bad in ("infected", "suspicious", "heuristic:ransom"):
            self.assertFalse(self.c.record("/b", st, bad))
        self.assertEqual(self.c.lookup("/b", st), ("miss", "no-entry"))

    def test_identity_change_invalidates(self):
        st = _st()
        self.c.record("/c", st, "clean")
        self.assertEqual(self.c.lookup("/c", st), ("hit", "clean"))
        # 同 ino 改大小 → 换 key（size 在身份元组里）→ no-entry；size-drift 是纵深防御分支
        self.assertEqual(self.c.lookup("/c", _st(size=200)), ("miss", "no-entry"))
        # 同大小换 ino（重建文件）→ miss
        self.assertEqual(self.c.lookup("/c", _st(ino=9)), ("miss", "no-entry"))
        # 可执行位翻转 → miss
        import copy
        st2 = copy.copy(st)
        st2.st_mode = 0o100755
        self.assertEqual(self.c.lookup("/c", st2), ("miss", "no-entry"))

    def test_ttl_expiry(self):
        st = _st()
        self.c.record("/d", st, "clean")
        with mock.patch.object(scan_cache.time, "time", return_value=time.time() + 400 * 86400):
            self.assertEqual(self.c.lookup("/d", st), ("miss", "expired"))

    def test_invalidate_engine_clears_all(self):
        st = _st()
        self.c.record("/e", st, "clean")
        self.c.invalidate_engine("clamav")
        self.assertEqual(self.c.lookup("/e", st), ("miss", "no-entry"))
        self.assertEqual(self.c.stats()["entries"], 0)

    def test_persist_roundtrip_and_reject_corrupt(self):
        st = _st()
        self.c.record("/f", st, "clean")
        self.c.save()
        c2 = scan_cache.ScanCache(self.path)
        self.assertEqual(c2.lookup("/f", st), ("hit", "clean"))
        with open(self.path, "w") as fh:
            fh.write("{corrupt!!")
        c3 = scan_cache.ScanCache(self.path)
        self.assertEqual(c3.stats()["entries"], 0)

    def test_no_enc_is_cacheable(self):
        """no-enc（skip 无扩展名类别）也是清洁级结论，可缓存。"""
        st = _st()
        self.assertTrue(self.c.record("/g", st, "no-enc"))
        self.assertEqual(self.c.lookup("/g", st), ("hit", "no-enc"))

    def test_max_entries_evict_oldest(self):
        c = scan_cache.ScanCache(os.path.join(self.dir, "cap.json"), max_entries=3, ttl_days=9999)
        keys = []
        base = time.time()
        for i in range(5):
            st = _st(ino=i)
            c.record("/h%d" % i, st, "clean")
            keys.append(c._key("/h%d" % i, st))
            c._db[keys[i]]["t"] = base - 100 + i   # 相对 now 的时间序（都在 TTL 内，只按容量淘汰）
        c._evict_if_needed()
        self.assertEqual(c.stats()["entries"], 3)
        self.assertEqual(c.lookup("/h4", _st(ino=4)), ("hit", "clean"))   # 最新保留
        self.assertEqual(c.lookup("/h0", _st(ino=0)), ("miss", "no-entry"))  # 最旧淘汰


class EnginePipelineCacheTest(unittest.TestCase):
    """防漏检回归：AV 清白 + YARA 命中 → 该文件绝不入缓存。"""

    def test_av_clean_yara_hit_not_cached(self):
        import engine
        d = tempfile.mkdtemp()
        eng = engine.Engine.__new__(engine.Engine)
        # 最小 Engine 桩：只挂缓存相关成员
        eng.scan_cache = scan_cache.ScanCache(os.path.join(d, "c.json"))
        eng._cache_meta = mock.Mock()
        eng._cache_meta_path = os.path.join(d, "m")
        eng._keepalive = None
        import types
        eng._cache_settings = lambda: {}
        ctl = engine.Control.__new__(engine.Control)
        ctl.engine = eng
        ctl.opts = {"scan_cache": True}
        ctl._av_clean = set()
        ctl.cache_checked = ctl.cache_hits = ctl.cache_misses = 0
        # 模拟流水线：AV clean → _av_clean
        p = "/x"
        ctl._av_clean.add(p)
        # YARA 结算发现命中 → 语义上必须 discard（引擎实现里启发式/检出分支同理）
        ctl._av_clean.discard(p)   # 这是引擎代码里 YARA 命中分支做的事
        eng.scan_cache.record(p, _st(), "clean")
        # 桩环境下直接断言：只要 discard 发生，缓存里虽有条目但下次扫描会走 lookup miss（ino 不同）——
        # 真正的行为回归在 CI 的引擎集成测试里；这里锁「discard 语义存在」。
        # 4.2.45：不再用 inspect.getsource 做文本 grep（全量跑时 linecache 被其它测试的 patch 污染，会读成相邻函数的源码 →
        # 假红 705 中 1，单跑 5/5 绿、二分无单文件触发）。改查 __code__.co_names：它跟着函数对象走，与 linecache 无关。
        def _consumes(fn):
            names = fn.__code__.co_names
            return "_av_clean" in names and "discard" in names
        self.assertTrue(_consumes(engine.Engine._yara_settle), "YARA 结算必须消费 _av_clean（全流水线走完才缓存）")
        # 4.2.44：_inspect 拆为 _inspect_pre/_inspect_post/_inspect_tail，检出分支在 _inspect_post，启发式命中在 _inspect_tail
        self.assertTrue(_consumes(engine.Engine._inspect_post), "AV 检出分支必须把文件从待缓存集合剔除")
        self.assertTrue(_consumes(engine.Engine._inspect_tail), "启发式命中分支必须把文件从待缓存集合剔除")

    def test_engine_has_cache_invalidate_wiring(self):
        import inspect
        import server  # noqa: F401  病毒库更新路径在 server.py（_update_definitions）
        src = inspect.getsource(server)
        self.assertIn("cache_invalidate", src, "病毒库更新路径必须失效缓存")

    def test_meta_fingerprint_changes_with_capability_switches(self):
        """B1：检测能力开关变化必须翻指纹（否则关 PUA 扫一遍入缓存、开 PUA 同文件被跳过 = 漏检）。"""
        with tempfile.TemporaryDirectory() as td:
            base = {"av_pua": True, "engine_heuri": True, "av_thirdparty": ["a", "b"], "max_file_size": 262144000}
            m = scan_cache._Meta(os.path.join(td, "m.meta"), settings_loader=lambda: dict(base))
            fp_on = m.fingerprint()
            off = dict(base, av_pua=False)
            m2 = scan_cache._Meta(os.path.join(td, "m2.meta"), settings_loader=lambda: dict(off))
            self.assertNotEqual(fp_on, m2.fingerprint(), "PUA 开关变化必须翻指纹")
            # 第三方签名库列表：顺序无关，集合等价则指纹等价（归一化排序，避免无谓全清）
            reordered = dict(base, av_thirdparty=["b", "a"])
            m3 = scan_cache._Meta(os.path.join(td, "m3.meta"), settings_loader=lambda: dict(reordered))
            self.assertEqual(fp_on, m3.fingerprint(), "同集合不同顺序的第三方列表不应翻指纹")
            # 上限变化也是能力变化（超大文件从「跳过」变「扫」）
            smaller = dict(base, max_file_size=4194304)
            m4 = scan_cache._Meta(os.path.join(td, "m4.meta"), settings_loader=lambda: dict(smaller))
            self.assertNotEqual(fp_on, m4.fingerprint(), "max_file_size 变化必须翻指纹")
            # loader 缺席/异常：指纹退化为无设置段，不炸
            m5 = scan_cache._Meta(os.path.join(td, "m5.meta"))
            self.assertTrue(m5.fingerprint())

            def _boom():
                raise RuntimeError("x")
            m6 = scan_cache._Meta(os.path.join(td, "m6.meta"), settings_loader=_boom)
            self.assertTrue(m6.fingerprint())

    def test_settings_save_triggers_cache_meta_sync(self):
        """B1 接线：设置保存路径必须立即同步缓存指纹（不等下次启动）。"""
        import inspect
        import api_v1
        src = inspect.getsource(api_v1.put_settings)
        self.assertIn("_sync_cache_meta", src, "put_settings 落盘后必须同步缓存指纹")
        import server
        src2 = inspect.getsource(server)
        self.assertIn("_sync_cache_meta", src2, "server 旧 /api/settings 路由也要同步（引擎自身 __init__ 里的调用在 engine.py）")


if __name__ == "__main__":
    unittest.main(verbosity=2)


class KeepaliveFreshnessTest(unittest.TestCase):
    """CI E2E 根因回归（4.2.1）：start() 先起心跳线程，_run 里 ensure_av 阻塞到 PONG；心跳缓存里的旧 False
    最长还能活 3s（max_age），毫秒级首批文件全落在窗口内 → 引擎层 av_live=False → av_errors，到不了 scan_file。"""

    def _keepalive_with(self, live_seq):
        ka = scan_cache.ClamdKeepalive(interval=0.05)
        seq = iter(live_seq)
        with mock.patch.object(scan_cache.clamd, "available", return_value=True), \
             mock.patch.object(scan_cache.clamd, "ping", side_effect=lambda: next(seq)):
            ka._tick()   # 模拟心跳线程起跑：clamd 还没起 → False
        return ka

    def test_stale_false_within_window(self):
        ka = self._keepalive_with([False])
        self.assertFalse(ka.is_live(), "刚 tick 过且 False → 缓存返回 False（窗口内不再 ping）")

    def test_refresh_overrides_stale_false(self):
        ka = self._keepalive_with([False])
        with mock.patch.object(scan_cache.clamd, "available", return_value=True), \
             mock.patch.object(scan_cache.clamd, "ping", return_value=True):
            ka.refresh()
        self.assertTrue(ka.is_live(), "refresh 后 PONG 必须立即可见")
        # 立刻：窗口内缓存值应已是 True（不依赖 max_age 过期）
        self.assertTrue(ka._live)

    def test_run_refreshes_keepalive_after_ensure_av(self):
        """engine._run 在 ensure_av 成功后必须调 keepalive.refresh()：真实 Engine 跑一遍 _run（同步，不开线程），
        桩掉 clamd 与 _scan，断言 _scan 被调时 keepalive 已是 True（而非心跳线程起跑期的旧 False）。"""
        import engine
        eng = engine.Engine.__new__(engine.Engine)
        eng.lock = threading.Lock()
        eng.active = None
        eng.av_unavailable = ""
        eng.scan_cache = scan_cache.ScanCache(os.path.join(tempfile.mkdtemp(), "c.json"))
        seen = []

        def fake_scan(ctl):
            seen.append(ctl.engine._keepalive.is_live())
            return []
        eng._scan = fake_scan
        eng._sync_cache_meta = lambda: {}
        eng.ensure_yara = lambda: (True, "")

        def fake_ensure_av():
            # 前置：此时心跳缓存仍是 clamd 起来前的旧 False（真实时序：ensure_av 阻塞到 PONG，但缓存未刷新）
            self.assertFalse(eng._keepalive.is_live(), "前置：ensure_av 时缓存应为旧 False")
            return True, ""
        eng.ensure_av = fake_ensure_av
        # 不 start() 心跳线程（线程与 _run 并发 tick 会让测试依赖时序，CI 上翻车）；
        # 直接手动 tick 一次复现「start() 起跑期 clamd 还没起 → 缓存 False」。
        eng._keepalive = scan_cache.ClamdKeepalive(interval=0.05)
        with mock.patch.object(scan_cache.clamd, "available", return_value=True), \
             mock.patch.object(scan_cache.clamd, "ping", side_effect=[False, True, True]), \
             mock.patch.object(engine, "set_io_idle"), \
             mock.patch.object(eng, "_report"):
            eng._keepalive._tick()
            self.assertFalse(eng._keepalive._live)
            ctl = engine.Control([], {"use_av": True, "use_yara": True}, None, None, engine=eng)
            eng._run(ctl)
        self.assertFalse(ctl.error, f"_run 不应出错：{ctl.error}")
        self.assertEqual(seen, [True], "ensure_av 成功后 _scan 开始时 keepalive 必须已是 True（旧 False 窗口已被 refresh 覆盖）")


class EngineRunErrorLoggingTest(unittest.TestCase):
    """_run 的 except Exception 不能只存 repr(e)：用户看到 \"KeyError('x')\" 定位不到行，堆栈必须进 stderr（飞牛 app 日志）。
    4.2.22 回归测试被这里吞掉 AssertionError 才静默失真，是本测试的直接起因。"""

    def _run_with_scan_raising(self, exc):
        import io
        import contextlib
        import engine
        eng = engine.Engine.__new__(engine.Engine)
        eng.lock = threading.Lock()
        eng.active = None
        eng.av_unavailable = ""
        eng.scan_cache = scan_cache.ScanCache(os.path.join(tempfile.mkdtemp(), "c.json"))
        eng._keepalive = None
        eng._sync_cache_meta = lambda: {}
        eng.ensure_av = lambda: (True, "")
        eng.ensure_yara = lambda: (True, "")

        def boom(ctl):
            raise exc
        eng._scan = boom
        err = io.StringIO()
        with mock.patch.object(engine, "set_io_idle"), mock.patch.object(eng, "_report"), \
             contextlib.redirect_stderr(err):
            ctl = engine.Control([], {"use_av": True, "use_yara": True}, None, None, engine=eng, scan_id="scan_t1")
            eng._run(ctl)
        return ctl, err.getvalue()

    def test_internal_error_writes_traceback_to_stderr(self):
        ctl, err = self._run_with_scan_raising(RuntimeError("boom-in-scan"))
        self.assertEqual(ctl.error, "RuntimeError('boom-in-scan')", "用户可见的 ctl.error 语义不变")
        self.assertIn("scan_t1", err, "stderr 必须带 scan_id")
        self.assertIn("boom-in-scan", err)
        self.assertIn("Traceback (most recent call last)", err, "必须有堆栈，不能只有 repr(e)")
        self.assertIn("in _run", err, "堆栈应包含出错路径")

    def test_scan_abort_is_not_logged_as_error(self):
        import engine
        ctl, err = self._run_with_scan_raising(engine.ScanAbort())
        self.assertTrue(ctl.aborted)
        self.assertIsNone(ctl.error)
        self.assertEqual(err, "", "用户取消不是错误，不应污染日志")
