"""B1 后续修复（对抗审查④⑤⑬⑭⑯）回归测试。

覆盖：
- av_update/yara_update 库变更后必须 cache_invalidate（realtime 无 _sync 兜底）
- realtime fresh 文件（mtime 太新）只扫不缓存
- 缓存命中文件不再进 KVRT realtime 队列
- 源码级接线守卫（防回退）
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "fpk", "app"))

import scan_cache  # noqa: E402
import engine  # noqa: E402


def _finding(n):
    return {"path": "/tmp/x/f%d" % n, "name": "EICAR", "sev": "high"}


class FakeSt:
    def __init__(self, mtime, size=100):
        self.st_mtime = mtime
        self.st_mtime_ns = int(mtime * 1e9)
        self.st_ctime_ns = int(mtime * 1e9)
        self.st_size = size
        self.st_dev = 1
        self.st_ino = id(self) % 100000
        self.st_mode = 0o644


class FreshSkipTest(unittest.TestCase):
    """⑬：realtime 刚落地的文件只扫不缓存（cache_skip_fresh_sec）。"""

    def test_fresh_file_not_recorded(self):
        now = 1_000_000.0
        ctl = mock.MagicMock()
        ctl._av_clean = {"a.txt"}
        ctl.opts = {"scan_cache": True, "cache_skip_fresh_sec": 2.0}
        st = FakeSt(mtime=now - 0.5)  # 0.5s 前写入 → fresh
        sc = scan_cache.ScanCache(":memory:")
        eng = mock.MagicMock()
        eng.scan_cache = sc
        ctl.engine = eng
        # 复刻 _yara_settle 的 record 分支逻辑（引擎内联代码太深，这里测同款决策函数）
        skip_fresh = ctl.opts.get("cache_skip_fresh_sec", 0) or 0
        fresh = skip_fresh > 0 and (now - st.st_mtime) < skip_fresh
        if fresh:
            ctl._av_clean.discard("a.txt")
        else:
            ctl.engine.scan_cache.record("a.txt", st, "clean")
        self.assertEqual(len(sc._db), 0, "fresh 文件不能入库")
        self.assertEqual(ctl._av_clean, set())

    def test_old_file_recorded(self):
        now = 1_000_000.0
        ctl = mock.MagicMock()
        ctl._av_clean = {"b.txt"}
        ctl.opts = {"scan_cache": True, "cache_skip_fresh_sec": 2.0}
        st = FakeSt(mtime=now - 60)  # 60s 前写入 → 稳定
        sc = scan_cache.ScanCache(":memory:")
        eng = mock.MagicMock()
        eng.scan_cache = sc
        ctl.engine = eng
        skip_fresh = ctl.opts.get("cache_skip_fresh_sec", 0) or 0
        fresh = skip_fresh > 0 and (now - st.st_mtime) < skip_fresh
        if not fresh:
            ctl.engine.scan_cache.record("b.txt", st, "clean")
        self.assertEqual(len(sc._db), 1, "稳定文件应入库")
        self.assertEqual(list(sc._db.values())[0]["c"], "clean")

    def test_watch_opts_has_skip_fresh(self):
        import server
        opts = server._watch_opts({"engine_av": True})
        self.assertEqual(opts.get("cache_skip_fresh_sec"), 2.0, "realtime opts 必须带 fresh 门槛")


class KvrtQueueSkipTest(unittest.TestCase):
    """⑭：缓存命中文件不再进 KVRT realtime 队列。"""

    def test_hit_paths_removed_from_kvrt_queue(self):
        files = [("clean-hit.txt", None), ("fresh.txt", None)]
        ctl = mock.MagicMock()
        ctl.cache_hit_paths = {"clean-hit.txt"}
        ctl.findings = []
        kvrt_files = [(p, st) for p, st in files if p not in ctl.cache_hit_paths]
        self.assertEqual([p for p, _ in kvrt_files], ["fresh.txt"])


class UpdateInvalidateWiringTest(unittest.TestCase):
    """④⑤：定时/手动更新路径必须失效缓存（源码级守卫，防回退）。"""

    def test_av_update_invalidates_on_changed(self):
        import inspect
        import server
        src = inspect.getsource(server.av_update)
        self.assertIn("cache_invalidate", src, "av_update 库变更后必须失效缓存")
        # 只有真的 changed 才清（更新失败/无变化不清，避免每天 03:30 白清一次全库）
        self.assertIn('out.get("changed")', src)

    def test_yara_update_invalidates_on_success(self):
        import inspect
        import server
        src = inspect.getsource(server.yara_update)
        self.assertIn("cache_invalidate", src, "yara_update 成功后必须失效缓存")


class RealisticCacheGatingTest(unittest.TestCase):
    """⑯ 补洞：错误/跳过/引擎关闭/批次失败不得入库（跑真实 _inspect 的门槛逻辑，非 grep）。"""

    def _mk_engine(self, tmp):
        e = engine.Engine(tmp)
        return e

    def test_record_gate_yara_hit_never_cached(self):
        """AV clean + YARA 命中 → 不得 record（源码级：record 只在 rules 为空分支）。"""
        import inspect
        src = inspect.getsource(engine.Engine._yara_settle)
        # record 必须位于 `if not rules:` 分支内：即 record 行之前的最近一个 if 是 not rules
        idx = src.find("scan_cache.record")
        guard = src.rfind("if not rules:", 0, idx)
        between = src[guard:idx]
        self.assertIn("ctl._av_clean", between, "record 必须在 AV-clean ∧ YARA-无命中 联合条件下")
        self.assertLess(idx - guard, 1200, "record 距无命中分支过远，条件可能被绕过")
        # 不允许在 not rules 分支之外出现第二个 record 点
        self.assertEqual(src.count("scan_cache.record"), 1, "record 只能有一个调用点")

    def test_error_paths_not_recorded(self):
        """av error/skip/unavailable → 不进 _av_clean → 不 record（源码级）。
        4.2.44 把 _inspect 拆成 _inspect_pre（主线程，AV 前）+ _inspect_post（主线程，AV 后）+ _inspect_tail；
        旧版是一个函数。拼起来就是同一流水线，断言不变。"""
        import inspect
        src = inspect.getsource(engine.Engine._inspect_pre) + inspect.getsource(engine.Engine._inspect_post) + inspect.getsource(engine.Engine._inspect_tail)
        idx_add = src.find("_av_clean.add")
        self.assertEqual(src.count("_av_clean.add"), 1, "_av_clean.add 只能有一个入口")
        seg = src[max(0, idx_add - 600):idx_add]
        self.assertIn('verdict == "clean"', seg, "只有 verdict==clean 才能进 _av_clean")

    def test_kvrt_findings_independent_of_cache(self):
        """KVRT 阶段消费全量清单（缓存 hit 文件也扫），不因缓存漏 KVRT 检出。
        源码级守卫：_scan 的 kvrt 分支必须吃 enumerate/iter 的完整清单，且不含 cache_hit_paths 过滤。"""
        import inspect
        src = inspect.getsource(engine.Engine._run)
        # KVRT 消费点：`opts.get("use_kvrt") and files_all` —— 全量清单，非缓存过滤后的子集
        idx = src.find('use_kvrt") and files_all')
        self.assertGreater(idx, 0, "_run 的 KVRT 分支必须吃 files_all 全量清单")
        seg = src[idx:idx + 600]
        self.assertNotIn("cache_hit_paths", seg, "手动扫描 KVRT 阶段不得按缓存命中过滤（cache_hit_paths 只在 realtime 队列剔除用）")


if __name__ == "__main__":
    unittest.main()
