"""Local accounting and evidence regressions; no scanner binaries or samples."""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'fpk/app'))
import engine
import engine_yara


class FollowupTests(unittest.TestCase):
    def test_report_validation(self):
        for blob in ('', '{}', 'null', '{', '{"matches":null}', '{"matches":[{}]}'):
            with self.subTest(blob=blob), self.assertRaises(ValueError):
                engine_yara._parse_json(blob, ['p'])
        self.assertEqual(engine_yara._parse_json('{"matches":[]}', ['p']), ({}, 0))

    def test_av_outcomes(self):
        for verdict, expected in [('unavailable', (0, 1, 0)), ('error', (0, 1, 0)),
                                  ('skipped', (0, 0, 1)), ('clean', (1, 0, 0))]:
            with self.subTest(verdict=verdict), tempfile.TemporaryDirectory(dir=ROOT) as d:
                p = Path(d) / 'plain.txt'
                p.write_text('plain text')
                e = engine.Engine(d)
                ctl = engine.Control([d], {'use_yara': False}, None, None)
                with patch.object(engine.clamd, 'ping', return_value=True), patch.object(engine.clamd, 'scan_file', return_value=(verdict, '')):
                    e._scan(ctl)
                self.assertEqual((ctl.av_checked, ctl.av_errors, ctl.av_skipped), expected)
                self.assertEqual(ctl.files_scanned, 1)

    def test_process_ownership(self):
        a, b = [engine.Control([], {}, None, None) for _ in range(2)]
        pa, pb = Mock(), Mock()
        b.set_yara_process(pb)
        a.cancel()
        a.set_yara_process(pa)
        pa.terminate.assert_called_once()
        pb.terminate.assert_not_called()
        self.assertIsNot(a._yara_pending, b._yara_pending)

    def test_yara_only_and_changed_version(self):
        for change in (False, True):
            with self.subTest(change=change), tempfile.TemporaryDirectory(dir=ROOT) as d:
                p = Path(d) / 'document.txt'
                p.write_text('ordinary document')
                e = engine.Engine(d)
                ctl = engine.Control([d], {'use_av': False}, None, None)

                def launch(paths, on_spawn=None, *, on_process=None):
                    if change:
                        p.write_text('different document')
                    return (object(), None), ''

                def collect(job, paths):
                    return {str(p): [{'rule': 'fixture', 'desc': '', 'sev': 'low'}]}, ''

                with patch.object(e, 'ensure_yara', return_value=(True, '')), \
                     patch.object(engine_yara, 'launch_batch', side_effect=launch), \
                     patch.object(engine_yara, 'collect_batch', side_effect=collect):
                    e._run(ctl)
                snap = ctl.snapshot()
                self.assertIsNone(snap['error'])
                self.assertEqual((snap['files'], snap['progress']), (1, 100))
                self.assertEqual(snap['findings'], int(not change))
        self.assertEqual(snap['yara_errors'], int(change))
        if not change:
            self.assertEqual(len(ctl.findings[0]['sha256']), 64)

    def test_phase_timings_accumulate(self):
        """阶段计时：AV 时间是逐文件累加的墙钟（不是计数）；未知 key 忽略；snapshot 透传；total 由 _run 收尾写入。
        定位性能瓶颈用（4.2.33）：没这个数据之前所有优化都是猜。串行模式（RUNIU_AV_WORKERS=1）下 total ≥ av。"""
        with tempfile.TemporaryDirectory(dir=ROOT) as d:
            for i in range(3):
                (Path(d) / ('f%d.txt' % i)).write_text('x' * 10)
            e = engine.Engine(d)
            ctl = engine.Control([d], {'use_yara': False, 'scan_cache': False}, None, None)
            self.assertEqual(ctl.timings, {"enumerate": 0.0, "av": 0.0, "yara": 0.0, "kvrt": 0.0, "total": 0.0},
                             "新任务各阶段从 0 起")

            def slow_scan(path, timeout=None, _retry=1):
                time.sleep(0.02)
                return 'clean', ''

            # ensure_av 必须 mock：CI 没有 clamd，真实调用返回 (False, 'ClamAV 未安装') → ctl.av_error 置位
            # → _inspect 跳过 AV 段 → timings['av'] 永远 0.0（本地有 clamd 才碰巧绿）。计时测试只测计时管道。
            # RUNIU_AV_WORKERS=1 锁串行：并发窗口下 3 个 20ms 的 AV 重叠，av 累计 60ms 但 total 墙钟只 ~21ms，
            # 「total ≥ av」在并发下本来就不成立（见 Control.timings 注释：流水重叠时二者之和可大于 total）。
            with patch.dict(os.environ, {"RUNIU_AV_WORKERS": "1"}), \
                 patch.object(engine.clamd, 'ping', return_value=True), \
                 patch.object(engine.clamd, 'scan_file', side_effect=slow_scan), \
                 patch.object(engine.Engine, 'ensure_av', return_value=(True, None)):
                e._run(ctl)
            t = ctl.timings
            self.assertGreaterEqual(t['enumerate'], 0.0)
            self.assertGreaterEqual(t['av'], 0.06, "3 个文件 × 20ms 模拟 AV，累计至少 60ms")
            self.assertGreaterEqual(t['total'], t['av'] + t['enumerate'], "total 覆盖所有阶段")
            self.assertEqual(t['yara'], 0.0, "YARA 关着，不应有时间")
            self.assertEqual(t['kvrt'], 0.0, "KVRT 关着，不应有时间")
            snap_t = ctl.snapshot()['timings']
            # 4.2.46 起 add_timing 全精度累加（逐次 round 会把 <0.5ms 的小文件贡献截成 0，33k 文件累计丢 ~16s），
            # snapshot() 输出时统一 round 到 3 位。所以这里是「透传并 round」，不是字节级相等。
            self.assertEqual(snap_t, {k: round(v, 3) for k, v in t.items()}, "snapshot 必须 round 到 3 位后透传全部 timings")
            # sleep(0.02)×3 实际 ≥60ms（调度抖动，实测 0.061），只断言下界和量级，不断言 == 0.06（那是个假红）
            self.assertGreaterEqual(snap_t['av'], 0.06, "3×20ms 的 av 输出不应少于 0.06")
            self.assertLess(snap_t['av'], 0.2, "3×20ms 的 av 输出不应被放大（串行 RUNIU_AV_WORKERS=1）")
            self.assertEqual(snap_t is ctl.timings, False, "snapshot 给副本，外部改不污染内部状态")
            ctl.add_timing('nonexistent', 1.0)
            self.assertEqual(ctl.timings, t, "未知 key 不得新建条目")
