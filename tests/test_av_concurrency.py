"""AV 并发流水线（4.2.44）+ YARA 关闭时缓存写入修复。

锁三件事：
1. av_workers() 的 CPU/内存/环境变量裁决
2. 并发窗口下 ctl 计数 / findings / _yara_pending 顺序与串行**逐字一致**（这是改造的安全边界）
3. YARA 关闭时 AV 判清文件必须进持久缓存（之前只走 _yara_settle 的 record，YARA 关着就永不调用）
"""
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
# 必须在 import engine 之前：clamd.py 在模块导入时就读 TRIM_PKGVAR 算 RUN_DIR/DB_DIR。
# 不设 → 锁到真实 app 目录 → 同会话后续 test_watch_batch 的 clamd.ping() 指向不存在的 sock，history 写不进去
# （全量 discover 时 test_watch_batch 红、单跑绿，4.2.44 排查过）。跟 test_scan_cache / test_watch_batch 同一套约定。
_CACHE = os.path.expanduser("~/.cache")
os.makedirs(_CACHE, exist_ok=True)
os.environ.setdefault("TRIM_APPDEST", tempfile.mkdtemp(prefix="avcc-app-", dir=_CACHE))
os.environ.setdefault("TRIM_PKGVAR", tempfile.mkdtemp(prefix="avcc-var-", dir=_CACHE))
os.environ.setdefault("DEFEND_SOCKET", os.path.join(os.environ["TRIM_PKGVAR"], "app.sock"))
sys.path.insert(0, str(ROOT / 'fpk/app'))
import engine


def _cleanup_dir(d):
    """临时目录清理：测试目录里只有平铺文件，unlink 失败不能影响后续用例。"""
    for p in Path(d).iterdir():
        try:
            p.unlink()
        except OSError:
            pass
    try:
        os.rmdir(d)
    except OSError:
        pass


def _meminfo(available_kb):
    return "MemTotal:       10000000 kB\nMemFree:         1000000 kB\nMemAvailable:    %d kB\nBuffers:          0 kB\n" % available_kb


class AvWorkersTest(unittest.TestCase):
    def test_env_overrides_everything(self):
        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": "3"}):
            self.assertEqual(engine.av_workers(), 3)

    def test_env_capped_at_12(self):
        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": "99"}):
            self.assertEqual(engine.av_workers(), engine.AV_WORKERS_MAX)

    def test_env_invalid_falls_through(self):
        # 非数字 / 0 / 负数都忽略，走 CPU+内存裁决（这里 cpu 钳 4）
        for bad in ("", "abc", "0", "-2", "1.5"):
            with self.subTest(env=bad), patch.dict(os.environ, {"RUNIU_AV_WORKERS": bad}), \
                 patch.object(engine.os, "sched_getaffinity", return_value=set(range(4)), create=True), \
                 patch.object(engine, "_available_bytes", return_value=64 * 1024 ** 3):
                self.assertEqual(engine.av_workers(), 4)

    def test_cpu_caps_workers(self):
        with patch.dict(os.environ, {}, clear=False), patch.dict(os.environ, {"RUNIU_AV_WORKERS": ""}), \
             patch.object(engine.os, "sched_getaffinity", return_value=set(range(2)), create=True), \
             patch.object(engine, "_available_bytes", return_value=64 * 1024 ** 3):
            self.assertEqual(engine.av_workers(), 2, "2 核机器不该超过 2 个并发")

    def test_memory_caps_workers(self):
        # 1.5 GiB 可用 → 1.5G // 512M = 3；16 核也要被钳到 3
        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": ""}), \
             patch.object(engine.os, "sched_getaffinity", return_value=set(range(16)), create=True), \
             patch.object(engine, "_available_bytes", return_value=1536 * 1024 ** 2):
            self.assertEqual(engine.av_workers(), 3, "内存下限：每 512M 一个并发")

    def test_memory_floor_is_one(self):
        # 100 MB 可用：100M // 512M = 0 → max(1, 0) = 1，不能是 0
        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": ""}), \
             patch.object(engine.os, "sched_getaffinity", return_value=set(range(8)), create=True), \
             patch.object(engine, "_available_bytes", return_value=100 * 1024 ** 2):
            self.assertEqual(engine.av_workers(), 1, "内存极少时退化为串行而不是 0")

    def test_no_affinity_falls_back_to_cpu_count(self):
        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": ""}), \
             patch.object(engine.os, "sched_getaffinity", side_effect=AttributeError, create=True), \
             patch.object(engine.os, "cpu_count", return_value=6), \
             patch.object(engine, "_available_bytes", return_value=None):
            self.assertEqual(engine.av_workers(), 6, "无 affinity 用 cpu_count；meminfo 不可读不钳")

    def test_available_bytes_parses_meminfo(self):
        import io
        with patch("builtins.open", return_value=io.StringIO(_meminfo(2048))):
            self.assertEqual(engine._available_bytes(), 2048 * 1024)

    def test_available_bytes_unreadable_returns_none(self):
        with patch("builtins.open", side_effect=OSError):
            self.assertIsNone(engine._available_bytes())


def _make_engine(d):
    """构造测试用 Engine，并 stub 掉 ensure_yara。
    ensure_yara → engine_yara.ensure_db_seed() 会把 20MB seed.yarc 拷进 $TRIM_PKGVAR/appdata/yara。
    本文件 setdefault 的 PKGVAR 和同会话其他测试（test_watch_batch）是同一个（谁先 import 谁赢），
    种子一落盘，人家的 _yara_launch 就真的 fork yr 并成功 collect → failed_paths=[] → receipt 不写 → 红。
    全量 discover 红、单跑绿；4.2.44 排查过，别再踩。"""
    e = engine.Engine(d)
    e.rules.hashes = {}
    e.ensure_yara = lambda: (True, "")
    return e


class _CountingScan:
    """mock clamd.scan_file：按路径给 verdict，记录调用线程与并发峰值。
    4.2.45 加 big_peak：同时在飞的 st_size ≥ BIG_AV_BYTES 文件数峰值（大文件限流断言用）。"""

    def __init__(self, verdicts=None, delay=0.0, big_bytes=None):
        self.verdicts = verdicts or {}
        self.delay = delay
        self.big_bytes = engine.BIG_AV_BYTES if big_bytes is None else big_bytes
        self.calls = []
        self.lock = threading.Lock()
        self.inflight = 0
        self.peak = 0
        self.big_inflight = 0
        self.big_peak = 0

    def __call__(self, path, timeout=None, _retry=1):
        is_big = os.path.getsize(path) >= self.big_bytes
        with self.lock:
            self.calls.append((path, threading.current_thread().name))
            self.inflight += 1
            self.peak = max(self.peak, self.inflight)
            if is_big:
                self.big_inflight += 1
                self.big_peak = max(self.big_peak, self.big_inflight)
        try:
            if self.delay:
                time.sleep(self.delay)
            return self.verdicts.get(path, ("clean", ""))
        finally:
            with self.lock:
                self.inflight -= 1
                if is_big:
                    self.big_inflight -= 1


class ConcurrencyParityTest(unittest.TestCase):
    """同一组文件、同一组 verdict，串行与并发跑出来的 ctl 状态必须逐字一致。"""

    def _setup(self, n_files, infected_idx=(), unavailable_idx=(), yara=False):
        d = tempfile.mkdtemp(dir=ROOT)
        self.addCleanup(_cleanup_dir, d)
        paths = []
        for i in range(n_files):
            p = Path(d) / ("f%03d.txt" % i)
            p.write_bytes(b"x" * 16)
            paths.append(str(p))
        verdicts = {}
        for i, p in enumerate(paths):
            if i in infected_idx:
                verdicts[p] = ("infected", "Eicar-Test-Signature")
            elif i in unavailable_idx:
                verdicts[p] = ("unavailable", "")
        return d, paths, verdicts

    def _run(self, d, scan_mock, workers):
        e = _make_engine(d)
        ctl = engine.Control([d], {"use_yara": False, "scan_cache": False, "use_heuri": False}, None, None)
        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": str(workers)}), \
             patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", side_effect=scan_mock), \
             patch.object(engine.Engine, "ensure_av", return_value=(True, None)):
            e._run(ctl)
        return ctl

    def _state(self, ctl):
        return {
            "files_scanned": ctl.files_scanned,
            "av_checked": ctl.av_checked, "av_errors": ctl.av_errors, "av_skipped": ctl.av_skipped,
            "cache_misses": ctl.cache_misses,
            "findings": sorted((f["path"], f["engine"]) for f in ctl.findings),
            "av_pending": sorted(ctl.av_pending),
        }

    def test_counts_identical_serial_vs_parallel(self):
        d, paths, verdicts = self._setup(40, infected_idx=(3, 4, 5), unavailable_idx=(10, 11, 12))
        s = self._run(d, _CountingScan(verdicts), workers=1)
        p = self._run(d, _CountingScan(verdicts), workers=6)
        self.assertEqual(self._state(s), self._state(p), "并发窗口改变了计数或 findings")
        self.assertEqual(p.av_checked, 37, "40 - 3 unavailable")
        self.assertEqual(p.av_errors, 3)
        self.assertEqual(len(p.findings), 3)

    def test_parallel_actually_overlaps(self):
        d, paths, verdicts = self._setup(12)
        mock = _CountingScan(verdicts, delay=0.05)
        t0 = time.time()
        self._run(d, mock, workers=4)
        wall = time.time() - t0
        self.assertGreaterEqual(mock.peak, 2, "4 并发 12 个 50ms 文件，峰值并发应 >1（实际 %d）" % mock.peak)
        self.assertLess(wall, 12 * 0.05, "并发墙钟应明显低于串行 0.6s（实际 %.2fs）" % wall)
        self.assertGreaterEqual(wall, 0.1, "但不可能低于 3 批 × 50ms")

    def test_serial_mode_runs_on_main_thread_only(self):
        d, paths, verdicts = self._setup(8)
        mock = _CountingScan(verdicts)
        self._run(d, mock, workers=1)
        self.assertEqual(mock.peak, 1)
        self.assertTrue(all(t == "MainThread" for _, t in mock.calls), "串行模式 scan_file 在主线程")

    def test_every_file_scanned_exactly_once_in_order(self):
        d, paths, verdicts = self._setup(30)
        mock = _CountingScan(verdicts, delay=0.005)
        self._run(d, mock, workers=5)
        self.assertEqual(sorted(p for p, _ in mock.calls), sorted(paths), "并发下有文件漏扫或重扫")
        self.assertEqual(len(mock.calls), 30)

    def test_yara_pending_order_preserved_under_parallel(self):
        """_scan 依赖 _yara_pending[-1][0] 判定文件是否已结算；顺序乱了 files_scanned 口径就错。
        这里不真跑 YARA，只验证 _queue_yara 被调用的顺序 == 文件枚举顺序。"""
        d, paths, verdicts = self._setup(20)
        queued = []
        e = _make_engine(d)
        ctl = engine.Control([d], {"use_yara": True, "scan_cache": False, "use_heuri": False}, None, None)
        ctl.yara_unavailable = "test: no yr"
        orig = engine.Engine._queue_yara

        def spy(self_, p, st, ctl_, prior=None):
            queued.append(p)
            return orig(self_, p, st, ctl_, prior)

        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": "4"}), \
             patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", side_effect=_CountingScan(verdicts, delay=0.005)), \
             patch.object(engine.Engine, "ensure_av", return_value=(True, None)), \
             patch.object(engine.Engine, "_queue_yara", spy):
            e._run(ctl)
        # 期望值是 _enumerate 的真实输出顺序，不是 paths 创建顺序：
        # os.walk → scandir 返回的是目录物理顺序（ext4 htree 哈希序 / tmpfs 创建序），从来没承诺过创建序。
        # CI(overlayfs) 首元素是 f007，本地(tmpfs) 是 f000——不是实现 bug，是测试假设错（run 52511219940 取证）。
        # _scan 的归并保的就是「收到的顺序」：pre branches 与 queued 逐项一致即证明。
        expected = [p for p, _st in e._enumerate(ctl, {"use_yara": True, "scan_cache": False, "use_heuri": False})]
        if queued != expected:
            self.maxDiff = None
            self.fail("YARA 入队顺序必须等于 _enumerate 输出顺序（并发归并保证）\nqueued[:8]=%s\nexpected[:8]=%s\nlen=%d/%d" % (
                [os.path.basename(x) for x in queued[:8]], [os.path.basename(x) for x in expected[:8]], len(queued), len(expected)))
        self.assertEqual(queued, expected, "YARA 入队顺序必须等于 _enumerate 输出顺序（并发归并保证）")

    def test_stop_midway_does_not_submit_new_files(self):
        d, paths, verdicts = self._setup(60)
        mock = _CountingScan(verdicts, delay=0.02)
        e = _make_engine(d)
        ctl = engine.Control([d], {"use_yara": False, "scan_cache": False, "use_heuri": False}, None, None)
        stop_after = 10
        real_scan = mock.__call__

        def scan_then_stop(path, timeout=None, _retry=1):
            r = real_scan(path, timeout, _retry)
            if len(mock.calls) >= stop_after and not ctl.cancel_ev.is_set():
                ctl.cancel_ev.set()
            return r

        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": "4"}), \
             patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", side_effect=scan_then_stop), \
             patch.object(engine.Engine, "ensure_av", return_value=(True, None)):
            e._run(ctl)   # cancel 不抛：_run 捕 ScanAbort 后置 ctl.aborted=True
        self.assertTrue(ctl.aborted, "取消后 ctl.aborted 必须为 True")
        # 停止后允许窗口里已在飞的几个完成，但不能把 60 个全扫完
        self.assertLess(len(mock.calls), 60, "停止后不应继续提交新文件")
        self.assertGreaterEqual(len(mock.calls), stop_after)

    def test_worker_exception_is_classified_not_fatal(self):
        """scan_file 在工作线程里抛（桩/未来改动）→ 该文件记 error + av_error_kinds，整次扫描继续而不是炸掉。"""
        d, paths, verdicts = self._setup(12)
        boom = paths[5]

        def sometimes_raises(path, timeout=None, _retry=1):
            if path == boom:
                raise RuntimeError("socket imploded")
            return ("clean", "")

        ctl = self._run(d, sometimes_raises, workers=4)
        self.assertEqual(ctl.files_scanned, 12, "所有文件都要有结局")
        self.assertEqual(ctl.av_errors, 1, "抛异常的那 1 个记为 error，且只记一次（不走 _inspect_post 的重复计数）")
        kinds = list(ctl.av_error_kinds)
        self.assertEqual(len(kinds), 1)
        self.assertTrue(kinds[0].startswith("scan:worker-exception:RuntimeError:"), "av_error_kinds 要看得见异常类名：%s" % kinds[0])
        self.assertEqual(len(ctl.findings), 0, "异常不是检出")

    def test_cancel_preserves_completed_infected_verdict(self):
        """审查 (3)：clamd 已返回 infected 的文件，取消落在它被消费前——必须进 findings。
        构造：f00 infected 在工作线程立即返回；主线程在 _fill 预检 f01 时触发 cancel；
        下一轮顶部 ctl.check() 抛 ScanAbort 时 f00 还在窗口里未消费 → finally _drain_infected 必须把它捞回来。"""
        d, paths, verdicts = self._setup(6)
        infected = paths[0]
        verdicts[infected] = ("infected", "Eicar-Test-Signature")
        e = engine.Engine(d)
        e.rules.hashes = {}
        ctl = engine.Control([d], {"use_yara": False, "scan_cache": False, "use_heuri": False}, None, None)
        real_scan = _CountingScan(verdicts).__call__
        pre_orig = engine.Engine._inspect_pre
        state = {"pre_calls": 0}

        def pre_and_cancel(self_, p, st, bucket, opts, ctl_):
            state["pre_calls"] += 1
            r = pre_orig(self_, p, st, bucket, opts, ctl_)
            # f00 已提交到窗口（且 infected 已就绪），第二次预检（f01）时拉闸
            if state["pre_calls"] == 2 and not ctl_.cancel_ev.is_set():
                ctl_.cancel_ev.set()
            return r

        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": "4"}), \
             patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", side_effect=real_scan), \
             patch.object(engine.Engine, "ensure_av", return_value=(True, None)), \
             patch.object(engine.Engine, "_inspect_pre", pre_and_cancel):
            e._run(ctl)   # cancel 不抛：_run 捕 ScanAbort 后置 ctl.aborted=True
        self.assertTrue(ctl.aborted)
        self.assertEqual(len(ctl.findings), 1, "已完成的 infected 结果不能被取消丢掉（实际 %d）" % len(ctl.findings))
        self.assertEqual(ctl.findings[0]["path"], infected)
        self.assertEqual(ctl.findings[0]["engine"], "clamav")

    def test_cancel_drops_uncompleted_results_silently(self):
        """取消时还在飞（未 done）的 future 直接丢，不报成 error 也不炸——它们没有结论。"""
        d, paths, verdicts = self._setup(20)
        mock = _CountingScan(verdicts, delay=0.05)
        e = engine.Engine(d)
        e.rules.hashes = {}
        ctl = engine.Control([d], {"use_yara": False, "scan_cache": False, "use_heuri": False}, None, None)

        def scan_then_cancel(path, timeout=None, _retry=1):
            r = mock(path, timeout, _retry)
            if len(mock.calls) >= 6:
                ctl.cancel_ev.set()
            return r

        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": "4"}), \
             patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", side_effect=scan_then_cancel), \
             patch.object(engine.Engine, "ensure_av", return_value=(True, None)):
            e._run(ctl)   # cancel 不抛：_run 捕 ScanAbort 后置 ctl.aborted=True
        self.assertTrue(ctl.aborted)
        self.assertEqual(ctl.av_errors, 0, "未完成的 future 不是 error")
        self.assertEqual(ctl.av_error_kinds, {})

    def test_cancel_preserves_done_entry_with_hit(self):
        """审查 F2：_inspect_pre 已出 hit（缓存命中 + 哈希黑名单）但没来得及 _settle 就被取消 → 也要进 findings。
        构造：f00 是 done-entry 且带 hit；f01 预检时拉闸；f00 还在窗口里。"""
        d, paths, verdicts = self._setup(6)
        target = paths[0]
        e = engine.Engine(d)
        e.rules.hashes = {}
        ctl = engine.Control([d], {"use_yara": False, "scan_cache": False, "use_heuri": False}, None, None)
        fake_hit = {"path": target, "engine": "hash_blocklist", "name": "Test.Block", "score": 100, "official": True}
        pre_orig = engine.Engine._inspect_pre
        state = {"n": 0}

        def pre_and_cancel(self_, p, st, bucket, opts, ctl_):
            state["n"] += 1
            if p == target:
                return ("done", fake_hit)          # 已出结论，不需要 AV
            r = pre_orig(self_, p, st, bucket, opts, ctl_)
            if not ctl_.cancel_ev.is_set():
                ctl_.cancel_ev.set()                  # f01 预检时拉闸
            return r

        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": "4"}), \
             patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", side_effect=_CountingScan(verdicts)), \
             patch.object(engine.Engine, "ensure_av", return_value=(True, None)), \
             patch.object(engine.Engine, "_inspect_pre", pre_and_cancel):
            e._run(ctl)
        self.assertTrue(ctl.aborted)
        self.assertEqual([f["path"] for f in ctl.findings], [target], "done-entry 的 hit 不能被取消丢掉")
        self.assertEqual(ctl.findings[0]["engine"], "hash_blocklist")

    def test_drain_does_not_inflate_av_timing(self):
        """审查 F5：drain 的 future 在窗口里闲置的时间不算 AV 耗时（t0 传 None → add_timing 加 0）。
        构造：f01 infected（worker 立即返回，done 后在窗口里闲置）；f00 clean 但 worker 睡 0.3s 后拉闸 →
        主线程在 f00 的 b.result() 上等 0.3s（真实 AV 等待，应计入）→ 消费 f00 → 下一轮 ctl.check() 抛 → drain 捞 f01。
        f01 的 t0 是提交时刻，距 drain 已过 ~0.3s；若 drain 错传 t0 就会把这 0.3s 再记一次。"""
        d, paths, verdicts = self._setup(4)
        infected = paths[1]
        verdicts[infected] = ("infected", "Eicar-Test-Signature")
        e = engine.Engine(d)
        e.rules.hashes = {}
        ctl = engine.Control([d], {"use_yara": False, "scan_cache": False, "use_heuri": False}, None, None)
        real_scan = _CountingScan(verdicts).__call__

        def scan_then_cancel(path, timeout=None, _retry=1):
            r = real_scan(path, timeout, _retry)
            if path == paths[0]:
                time.sleep(0.3)          # f00 慢，让 f01 在窗口里闲置 0.3s
                ctl.cancel_ev.set()
            return r

        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": "4"}), \
             patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", side_effect=scan_then_cancel), \
             patch.object(engine.Engine, "ensure_av", return_value=(True, None)):
            e._run(ctl)
        self.assertTrue(ctl.aborted)
        self.assertEqual([f["path"] for f in ctl.findings], [infected], "f01 由 drain 捞回")
        # f00 真实等待 ~0.3s 计入；f01 若被错记会再加 ~0.3s → >0.55。宽裕阈值 0.45。
        self.assertLess(ctl.timings["av"], 0.45, "drain 不应把 future 闲置时间记进 timings.av（实际 %.3f）" % ctl.timings["av"])
        self.assertGreaterEqual(ctl.timings["av"], 0.25, "f00 的真实 AV 等待应计入")


class AvWorkersEnvTest(unittest.TestCase):
    """审查 F6：RUNIU_AV_WORKERS 非常规数字不能让 _scan 在循环前就炸。"""

    def test_unicode_digit_falls_through(self):
        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": "²"}):
            n = engine.av_workers()        # 不抛，走 cpu/mem 推导
        self.assertGreaterEqual(n, 1)
        self.assertLessEqual(n, engine.AV_WORKERS_MAX)

    def test_plain_digits_still_win(self):
        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": "7"}):
            self.assertEqual(engine.av_workers(), 7)


class OversizeCacheTest(unittest.TestCase):
    """审查 (5a)：超限文件 YARA 开着且健康时不得入缓存。"""

    def test_oversize_not_recorded_when_yara_enabled(self):
        d = tempfile.mkdtemp(dir=ROOT)
        self.addCleanup(_cleanup_dir, d)
        big = Path(d) / "big.bin"
        big.write_bytes(b"0" * 64)
        recorded = []

        class FakeCache:
            def record(self, p, st, c):
                recorded.append(p)

            def maybe_save(self, interval=30.0):
                pass

        e = engine.Engine(d)
        e.rules.hashes = {}
        e.scan_cache = FakeCache()
        ctl = engine.Control([d], {"use_yara": True, "scan_cache": True, "use_heuri": False}, None, None, engine=e)
        ctl.engine = e
        st = big.stat()
        ctl._av_clean.add(str(big))
        with patch.object(engine.engine_yara, "MAX_FILE", 8):
            e._queue_yara(str(big), st, ctl)
        self.assertEqual(recorded, [], "YARA 开着时超限文件不是终局，不得记 clean")
        self.assertEqual(ctl.yara_skipped, 1)
        self.assertEqual(ctl._av_clean, set(), "但要从未缓存集合剔除")

    def test_oversize_recorded_when_yara_disabled(self):
        """YARA 关闭 = 用户明确放弃 YARA → 超限与否无关，AV 判清即终局，正常入缓存。"""
        d = tempfile.mkdtemp(dir=ROOT)
        self.addCleanup(_cleanup_dir, d)
        big = Path(d) / "big.bin"
        big.write_bytes(b"0" * 64)
        recorded = []

        class FakeCache:
            def record(self, p, st, c):
                recorded.append(p)

            def maybe_save(self, interval=30.0):
                pass

        e = engine.Engine(d)
        e.rules.hashes = {}
        e.scan_cache = FakeCache()
        ctl = engine.Control([d], {"use_yara": False, "scan_cache": True, "use_heuri": False}, None, None, engine=e)
        ctl.engine = e
        st = big.stat()
        ctl._av_clean.add(str(big))
        with patch.object(engine.engine_yara, "MAX_FILE", 8):
            e._queue_yara(str(big), st, ctl)
        self.assertEqual(recorded, [str(big)], "YARA 关闭时超限文件也该入缓存")


class FreshnessGuardTest(unittest.TestCase):
    """审查 (5b)：_record_clean 必须跟 _yara_settle 一样守 cache_skip_fresh_sec。"""

    def _engine_with_fake_cache(self, d):
        e = engine.Engine(d)
        e.rules.hashes = {}
        recorded = []

        class FakeCache:
            def record(self, p, st, c):
                recorded.append(p)

            def maybe_save(self, interval=30.0):
                pass

        e.scan_cache = FakeCache()
        return e, recorded

    def test_fresh_file_not_recorded(self):
        d = tempfile.mkdtemp(dir=ROOT)
        self.addCleanup(_cleanup_dir, d)
        f = Path(d) / "just-written.bin"
        f.write_bytes(b"x")
        e, recorded = self._engine_with_fake_cache(d)
        ctl = engine.Control([d], {"scan_cache": True, "cache_skip_fresh_sec": 2.0}, None, None, engine=e)
        ctl.engine = e
        e._record_clean(ctl, str(f), f.stat())   # mtime = now → < 2s → 新鲜
        self.assertEqual(recorded, [], "mtime 距 now < skip_fresh 的文件可能仍在写，不得记 clean")
        self.assertEqual(ctl._av_clean, set(), "新鲜度跳过也要从 _av_clean 剔除（审查 F3：与 _yara_settle 对称）")

    def test_stale_file_recorded(self):
        d = tempfile.mkdtemp(dir=ROOT)
        self.addCleanup(_cleanup_dir, d)
        f = Path(d) / "old.bin"
        f.write_bytes(b"x")
        past = time.time() - 3600
        os.utime(f, (past, past))
        e, recorded = self._engine_with_fake_cache(d)
        ctl = engine.Control([d], {"scan_cache": True, "cache_skip_fresh_sec": 2.0}, None, None, engine=e)
        ctl.engine = e
        e._record_clean(ctl, str(f), f.stat())
        self.assertEqual(recorded, [str(f)], "1 小时前的文件应正常入缓存")

    def test_no_guard_when_setting_absent(self):
        """全盘扫描路径没有 cache_skip_fresh_sec → 不守（与 _yara_settle 行为一致）。"""
        d = tempfile.mkdtemp(dir=ROOT)
        self.addCleanup(_cleanup_dir, d)
        f = Path(d) / "fresh.bin"
        f.write_bytes(b"x")
        e, recorded = self._engine_with_fake_cache(d)
        ctl = engine.Control([d], {"scan_cache": True}, None, None, engine=e)
        ctl.engine = e
        e._record_clean(ctl, str(f), f.stat())
        self.assertEqual(recorded, [str(f)])


class YaraOffCacheTest(unittest.TestCase):
    """YARA 关闭 → AV 判清文件必须进持久缓存（4.2.44 根因修复）。"""

    def _run_with_yara(self, yara_on):
        d = tempfile.mkdtemp(dir=ROOT)
        self.addCleanup(_cleanup_dir, d)
        for i in range(5):
            (Path(d) / ("c%d.txt" % i)).write_bytes(b"clean" * 4)
        (Path(d) / "bad.txt").write_bytes(b"bad" * 4)
        e = _make_engine(d)
        recorded = []
        rc = engine.Control([d], {"use_yara": yara_on, "scan_cache": True, "use_heuri": False}, None, None, engine=e)
        rc.engine = e

        class FakeCache:
            def lookup(self, p, st):
                return "miss", "no-entry"

            def record(self, p, st, conclusion):
                recorded.append((p, conclusion))

            def maybe_save(self, interval=30.0):
                pass

            def save(self):
                pass

        e.scan_cache = FakeCache()
        verdicts = {str(Path(d) / "bad.txt"): ("infected", "Eicar-Test-Signature")}
        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": "2"}), \
             patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", side_effect=_CountingScan(verdicts)), \
             patch.object(engine.Engine, "ensure_av", return_value=(True, None)), \
             patch.object(engine.Engine, "ensure_yara", return_value=(False, "test: no yr")):
            # 注意：_run 自己调 ensure_yara() 决定 yara_unavailable，会覆盖调用方预设的 ctl.yara_unavailable。
            # 所以 yara_on=True 走的是 ensure_yara 返回 (False, reason) → ctl.yara_unavailable 被置位的路径。
            e._run(rc)
        return d, recorded, rc

    def test_yara_off_records_clean_files(self):
        d, recorded, rc = self._run_with_yara(False)
        recorded_paths = [p for p, _ in recorded]
        self.assertEqual(len(recorded_paths), 5, "5 个 AV 判清文件都应入缓存（实际 %d）" % len(recorded_paths))
        self.assertNotIn(str(Path(d) / "bad.txt"), recorded_paths, "AV 检出文件永不缓存")
        self.assertTrue(all(c == "clean" for _, c in recorded))

    def test_yara_unavailable_does_not_record(self):
        """YARA 开着但引擎不可用（坏 / 无规则）→ 文件不进缓存。
        不是终局：YARA 恢复后这些文件仍要过一遍；记 clean 会让它们被缓存命中永久跳过 YARA。
        这条断言锁的是安全语义，不是实现细节（4.2.44 曾错把这一分支也 record，审査时拦下）。"""
        d, recorded, rc = self._run_with_yara(True)
        self.assertEqual(len(recorded), 0, "YARA 开着但不可用时不得写缓存（实际 %d）" % len(recorded))
        self.assertEqual(rc.yara_errors, 6, "6 = 5 个 AV-clean + 1 个 AV 检出（检出文件也要 YARA 合并标签，不可用同样记未完成）")
        self.assertEqual(len(rc.findings), 1, "AV 检出照常上报")

    def test_infected_never_recorded(self):
        d, recorded, rc = self._run_with_yara(False)
        self.assertEqual(len(rc.findings), 1)
        self.assertEqual(rc.findings[0]["engine"], "clamav")


class BigFileThrottleTest(unittest.TestCase):
    """4.2.45 大文件限流：窗口里 ≥ BIG_AV_BYTES 的在飞数 ≤ big_av_workers(N)；小文件照常用满 N。
    生产机实测（照片目录 / 12 并发）：大文件把池占满后 clamd 10/12 线程睡在解压锁上，吞吐 89→2 文件/秒。
    4.2.46：槽位从固定 2 改为 N//3（下限 2）——固定 2 在 42% 大文件目录让 12 线程窗口只填到 3 项就 break，有效并发 ~3。"""

    BIG = engine.BIG_AV_BYTES + 1
    SMALL = 4096

    def _setup(self, n_small, n_big):
        d = tempfile.mkdtemp(dir=ROOT)
        self.addCleanup(_cleanup_dir, d)
        paths = []
        for i in range(n_big):
            p = Path(d) / ("big%02d.bin" % i)
            with open(p, "wb") as f:
                f.truncate(self.BIG)      # 稀疏文件：不占磁盘，st_size 真实
            paths.append(str(p))
        for i in range(n_small):
            p = Path(d) / ("small%02d.txt" % i)
            p.write_bytes(b"c" * self.SMALL)
            paths.append(str(p))
        return d, paths

    def _run(self, d, scan_mock, workers):
        e = _make_engine(d)
        ctl = engine.Control([d], {"use_yara": False, "scan_cache": True, "use_heuri": False}, None, None, engine=e)
        with patch.dict(os.environ, {"RUNIU_AV_WORKERS": str(workers)}), \
             patch.object(engine.clamd, "ping", return_value=True), \
             patch.object(engine.clamd, "scan_file", side_effect=scan_mock), \
             patch.object(engine.Engine, "ensure_av", return_value=(True, None)):
            e._run(ctl)
        return ctl

    def test_big_inflight_capped_but_small_fill_pool(self):
        d, paths = self._setup(n_small=12, n_big=8)
        mock = _CountingScan(delay=0.03)
        ctl = self._run(d, mock, workers=12)
        cap = engine.big_av_workers(12)
        self.assertEqual(cap, 4, "12 线程 → 4 大文件槽")
        self.assertLessEqual(mock.big_peak, cap, "大文件同时在飞 %d > cap %d" % (mock.big_peak, cap))
        # 4.2.46 核心：窗口必须真填满——固定 2 时 peak 只有 3（break 终止整个填窗）；N//3 时 4 大 + 8 小 = 12
        # peak 是 12 个线程同时落在 mock.sleep 里的瞬时值，受 os.walk 顺序和调度影响，用下限 8 而不是 ==12（review 三轮 #5）
        self.assertGreaterEqual(mock.peak, 8, "12 线程窗口应基本填满（peak=%d），否则限流把整个池卡住了" % mock.peak)
        if mock.peak != 12:
            import sys as _sys; print("\n  [diag] peak=%d (非满窗，看枚举顺序)" % mock.peak, file=_sys.stderr)
        self.assertEqual(ctl.files_scanned, 20, "所有文件都要被扫，限流不是跳过")

    def test_held_file_not_double_counted(self):
        """被暂存的大文件下轮重提时不得重跑 _inspect_pre：cache_checked/cache_misses 必须等于文件数。"""
        d, paths = self._setup(n_small=6, n_big=6)
        ctl = self._run(d, _CountingScan(delay=0.02), workers=4)
        self.assertEqual(ctl.cache_checked, 12, "held 重提不得重跑 _inspect_pre（cache_checked 双计数）")
        self.assertEqual(ctl.cache_misses, 12)

    def test_submit_covers_all_exactly_once_no_double_pre(self):
        """4.2.47：限流靠 held FIFO 暂存重提，**放宽提交序**（4.2.45/46 的严格 FIFO 是实现不变量，不是用户承诺——
        oracle 逐条追过 _yara_pending/取消清理/files_scanned，全部自洽；而 break 保 FIFO 的代价是生产机 12 槽空 5-8 个）。
        真正要保的：①每文件恰好扫一次 ②held 重提不重跑 _inspect_pre（cache_checked == 文件数）。
        不能用 mock.calls 量提交序（worker 线程里 append，量的是线程启动序——审查 §D 50% 假红）；这里只用它量无丢失/无重复。"""
        d, paths = self._setup(n_small=5, n_big=5)
        mock = _CountingScan(delay=0.02)
        ctl = self._run(d, mock, workers=3)
        called = [p for p, _ in mock.calls]
        self.assertEqual(len(called), len(paths), "有文件被扫了两次或丢了：%d vs %d" % (len(called), len(paths)))
        self.assertEqual(set(called), set(paths), "有文件丢了")
        self.assertEqual(ctl.cache_checked, len(paths), "held 重提不得重跑 _inspect_pre（cache_checked 双计数）")
        self.assertEqual(ctl.files_scanned, len(paths))

    def test_alternating_big_small_fills_window(self):
        """**生产机卡死的真实形状**：os.walk 物理序是大/小交替，不是大文件在前。
        4.2.46 的 break 在交替序下：4 大 → 第 5 个大 break → 窗口 4 项；8 小文件永远进不来，
        主循环又卡在队头大 future 上 → 爆发-停滞，均值 2.9 文件/s。
        夹具：交替 big/small，每个 scan 睡 0.03s，12 线程；peak 必须 ≥ n_workers - big_cap（小文件槽全部被用上）。"""
        d, _ = self._setup(n_small=0, n_big=0)
        paths = []
        for i in range(16):      # 16 对 = 32 文件
            b = Path(d) / ("%02d_big.bin" % (2 * i))
            with open(b, "wb") as f:
                f.truncate(self.BIG)
            s = Path(d) / ("%02d_small.txt" % (2 * i + 1))
            s.write_bytes(b"c" * self.SMALL)
            paths += [str(b), str(s)]
        mock = _CountingScan(delay=0.03)
        ctl = self._run(d, mock, workers=12)
        cap = engine.big_av_workers(12)
        self.assertEqual(cap, 4)
        self.assertLessEqual(mock.big_peak, cap, "大文件在飞 %d > cap %d" % (mock.big_peak, cap))
        # 交替序下正确行为：每轮 4 大在飞 + 小文件川流不息，峰值应接近 12。
        # 用 ≥10 留调度余量。实测：旧 break 语义 peak=9（4 大 + 5 小，每轮 _fill 重新进入时多填几个就又 break），
        # 新语义 peak=12。阈 ≥10 刚好分开两者（已用旧语义实跑验证，不是推理）。
        self.assertGreaterEqual(mock.peak, 10, "交替序下窗口没填满（peak=%d）：break 又把填窗停了" % mock.peak)
        self.assertEqual(ctl.files_scanned, 32, "所有文件都要被扫")
        self.assertEqual(ctl.cache_checked, 32, "held 重提不得重跑 _inspect_pre")
        self.assertGreaterEqual(len(mock.calls), 32)

    def test_held_drain_breaks_when_it_exhausted_and_cap_full(self):
        """oracle Q2 的坑：it 耗尽后 held 队头是大文件且 cap 满 → 必须 break，不能 continue（没下一个可拉，死循环）。
        夹具：末尾连续多个大文件，workers=3 → cap=2；耗尽后 held 里堆 ≥3 个大文件，必须逐轮按 cap 放行而不是死循环。
        用超时保护：死循环会让 unittest 挂死而不是失败。"""
        import signal
        d, _ = self._setup(n_small=2, n_big=0)
        paths = []
        for i in range(6):     # 6 个大文件连续排在末尾（os.walk 下 xx_ 前缀排在 small 之后）
            b = Path(d) / ("zz%02d_big.bin" % i)
            with open(b, "wb") as f:
                f.truncate(self.BIG)
            paths.append(str(b))
        mock = _CountingScan(delay=0.02)
        def _timeout(signum, frame):
            raise AssertionError("_fill 在耗尽 + cap 满时死循环（break 写成了 continue）")
        old = signal.signal(signal.SIGALRM, _timeout)
        signal.alarm(15)
        try:
            ctl = self._run(d, mock, workers=3)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
        self.assertEqual(engine.big_av_workers(3), 2)
        self.assertEqual(ctl.files_scanned, 8, "held 里的大文件必须全部被扫掉")
        self.assertLessEqual(mock.big_peak, 2, "排空阶段 big_inflight 也要计入 cap")
        self.assertEqual(ctl.cache_checked, 8)

    def test_held_flushed_on_exhaustion(self):
        """最后一个文件是大文件且槽满 → 必须被 held 并最终扫掉，不能丢。
        4.2.46：workers 要 > big_cap 才会触发 held（workers=3 → cap=2，第 3 个大文件必被 held）。"""
        d, paths = self._setup(n_small=3, n_big=3)
        # 把一个额外大文件放到末尾
        tail = Path(d) / "zz_tail_big.bin"
        with open(tail, "wb") as f:
            f.truncate(self.BIG)
        paths.append(str(tail))
        ctl = self._run(d, _CountingScan(delay=0.02), workers=3)
        self.assertEqual(engine.big_av_workers(3), 2, "夹具自检：3 线程 → cap 2，才会 held")
        self.assertEqual(ctl.files_scanned, 7, "held 的大文件在迭代器耗尽后必须被消费")
        self.assertEqual(ctl.av_checked, 7)

    def test_single_big_does_not_block_small(self):
        """只有 1 个大文件时槽未满，小文件应与它并发而不是排队等它。"""
        d, paths = self._setup(n_small=10, n_big=1)
        mock = _CountingScan(delay=0.05)
        self._run(d, mock, workers=4)
        self.assertGreaterEqual(mock.peak, 3, "1 大 + 小文件应并发（peak=%d）" % mock.peak)

    def test_timings_av_excludes_queue_wait(self):
        """4.2.46：timings.av 必须是纯 scan_file 墙钟之和，不含线程池排队。
        旧算法「结算 − 提交」在 12 并发下 Σ 出 12× 虚高（生产机 10 分钟扫出 av=3645s）。
        夹具：workers=2，每个 scan 睡 0.05s，6 文件 → 纯 AV 总量 ≈ 6×0.05=0.30s；旧算法会接近 6×0.15=0.9s（第 N 个文件等前面 N-1 个）。"""
        d, paths = self._setup(n_small=6, n_big=0)
        mock = _CountingScan(delay=0.05)
        ctl = self._run(d, mock, workers=2)
        av = ctl.timings["av"]
        self.assertLess(av, 0.6, "timings.av=%.3f 含了排队时间（纯 AV 应 ≈0.30s）" % av)
        self.assertGreater(av, 0.2, "timings.av=%.3f 太小，计时丢了" % av)

    def test_add_timing_does_not_truncate_sub_ms(self):
        """review 三轮 #2：add_timing 逐次 round(…,3) 会把每个 <0.5ms 的贡献截成 0，33k 文件累计丢 ~16s。
        累加必须全精度，只在 snapshot() 输出时 round。"""
        ctl = engine.Control([], {}, None, None)
        for _ in range(1000):
            ctl.add_timing("av", 0.0004)
        self.assertGreaterEqual(ctl.timings["av"], 0.39, "累加值 %.4f 被逐次 round 截断了" % ctl.timings["av"])
        snap = ctl.snapshot()
        self.assertEqual(snap["timings"]["av"], 0.4, "snapshot 输出应 round 到 3 位")

    def test_worker_exception_carries_elapsed(self):
        """review 三轮 #3：worker 抛异常时 elapsed 不能丢，否则 _inspect_post 回退到「结算 − 提交」
        （含排队），排在大文件后面再抛的异常会把排队时间注进 av 桶。
        同时必须保留原异常类型/原文（av_error_kinds 靠它们分类），不能包成新类。"""
        d, paths = self._setup(n_small=4, n_big=0)
        class _Boom(_CountingScan):
            def __call__(self, path, timeout=None, _retry=1):
                time.sleep(0.05)
                raise OSError("boom-" + path.rsplit("/", 1)[-1])
        ctl = self._run(d, _Boom(), workers=2)
        self.assertEqual(ctl.av_errors, 4, "4 个都应是 av error")
        kinds = ctl.av_error_kinds
        self.assertTrue(all(k.startswith("scan:worker-exception:OSError:boom-") for k in kinds), "分类必须保留原类型：%r" % kinds)
        # 纯 AV ≈ 4×0.05 = 0.20s；含排队会到 ~0.4s（workers=2）
        self.assertLess(ctl.timings["av"], 0.35, "timings.av=%.3f 含了排队" % ctl.timings["av"])
        self.assertGreater(ctl.timings["av"], 0.12, "timings.av=%.3f 异常路径的耗时丢了" % ctl.timings["av"])

    def test_current_advances_during_window_scan(self):
        """4.2.46：ctl.current 在并发循环里必须随结算推进。之前只有 _iter_files 写它（「正在统计 …」），
        非流式扫描整个过程 UI 卡在最后一个枚举路径上。"""
        seen = []
        orig = engine.Engine._report
        def spy(self_, c):
            if c.current and not str(c.current).startswith("正在"):
                seen.append(c.current)
            return orig(self_, c)
        d, paths = self._setup(n_small=8, n_big=0)
        with patch.object(engine.Engine, "_report", spy):
            self._run(d, _CountingScan(delay=0.02), workers=3)
        # _run 结束会把 current 清空（终态不显示「当前文件」是对的），所以要断言过程中 _report 看到的值
        self.assertTrue(seen, "扫描过程中 _report 从未看到一个真实文件路径（current 没推进）")
        for c in seen:
            self.assertIn(c, paths, "current 必须是真实文件路径之一：%r" % c)


class BigFileConstantsTest(unittest.TestCase):

    def test_threshold_matches_production_finding(self):
        """10MiB 分水岭：实测 5.9MB 并发不掉速、49MB 掉 17×。常量被人改坏时这里红。"""
        self.assertEqual(engine.BIG_AV_BYTES, 10 * 1024 * 1024)
        self.assertGreaterEqual(engine.BIG_AV_BYTES, 6 * 1024 * 1024, "阈值不得低于 6MiB：5.9MB 文件实测并发下安全")
        self.assertLess(engine.BIG_AV_BYTES, 20 * 1024 * 1024, "阈值不得高于 20MiB：再大就放过实测掉速的区间")
        self.assertEqual(engine.big_av_workers(1), 1, "串行模式：cap=n=1（不变量 cap ≤ n 对所有 n 成立）")
        self.assertEqual(engine.big_av_workers(2), 2, "2 核：槽 = 总数，门控几乎不触发（退化为纯并发）")
        # 全表钉死（review 三轮 #1/#6）：n//3 向下取整时 n≤8 全是 2，和 4.2.45 的固定 2 字节级一致，门控形同虚设。
        # 向上取整 (n+2)//3 后：3..6 → 2，7..8 → 3，9..11 → 3，12 → 4。
        for n, exp in [(1, 1), (2, 2), (3, 2), (4, 2), (5, 2), (6, 2), (7, 3), (8, 3), (9, 3), (10, 4), (11, 4), (12, 4)]:
            self.assertEqual(engine.big_av_workers(n), exp, "n=%d → 期望 cap %d" % (n, exp))
        self.assertEqual(engine.big_av_workers(12), 4, "12 线程 → 4（生产机）")
        # 回归守门：8 核机器必须有 >2 的槽，否则 42% 大文件的目录会卡在 2 项窗口（就是 4.2.45 生产机的病）
        self.assertGreater(engine.big_av_workers(8), 2, "8 核：cap 必须 >2，否则与 4.2.45 无异")
        for n in range(2, engine.AV_WORKERS_MAX + 1):
            cap = engine.big_av_workers(n)
            self.assertGreaterEqual(cap, 2, "大文件槽下限 2（n=%d）" % n)
            self.assertLessEqual(cap, n, "大文件槽不得超过总线程数（n=%d）" % n)


if __name__ == "__main__":
    unittest.main()
