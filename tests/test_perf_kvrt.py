"""Only synthetic names and mocked processes; never execute KVRT."""
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, 'fpk/app')
import engine
import engine_kvrt as k


class DirectoryPlan(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        self.stats = {}
        self.proc = Mock(returncode=0)
        self.proc.communicate.return_value = (b'', None)
        self.popen = Mock(return_value=self.proc)
        for ctx in (patch.dict(os.environ, RUNIU_KVRT_DIR_PLAN='1', DEFEND_KVRT_DIR=self.root),
                    patch.object(k, 'available', return_value=True),
                    patch.object(k, 'consent_granted', return_value=True),
                    patch.object(subprocess, 'Popen', self.popen)):
            ctx.start()
            self.addCleanup(ctx.stop)

    def scan(self, paths, **kwargs):
        return k.scan_paths(paths, stats=self.stats, **kwargs)

    def dirs(self):
        commands = [call.args[0] for call in self.popen.call_args_list]
        return [[cmd[i+1] for i, arg in enumerate(cmd) if arg == '-custom'] for cmd in commands]

    def test_cross_batch_start_count(self):
        paths = ['/stub/a/%d' % i for i in range(4001)]
        # 旧语义（按文件切批）现在是显式开关 RUNIU_KVRT_DIR_PLAN=0；默认已改为按目录
        os.environ['RUNIU_KVRT_DIR_PLAN'] = '0'
        self.assertEqual(self.scan(paths), ({}, ''))
        self.assertEqual(self.dirs(), [['/stub/a']] * 3)
        self.popen.reset_mock()
        os.environ['RUNIU_KVRT_DIR_PLAN'] = '1'
        self.assertEqual(self.scan(paths + paths[:1]), ({}, ''))
        self.assertEqual(self.dirs(), [['/stub/a']])
        self.proc.communicate.assert_called_with(timeout=600 + 4001 * .05)
        self.assertEqual(self.stats, dict(requested=4001, attempted=4001, verified=0,
                                          unknown=4001, coverage='unknown'))

    def test_default_is_directory_plan(self):
        # 默认（变量缺失）必须走按目录分批：4001 个同目录文件 → 1 次启动，不是 3 次。
        # 这是 4.2.51 生产机 23h 事故的直接回归锚点（旧默认按 2000 文件切 → 218 批）。
        del os.environ['RUNIU_KVRT_DIR_PLAN']
        paths = ['/stub/a/%d' % i for i in range(4001)]
        self.assertEqual(self.scan(paths), ({}, ''))
        self.assertEqual(self.dirs(), [['/stub/a']])

    @patch.object(k, 'DIR_BATCH', 2)
    def test_exact_dirs_and_batch_hits(self):
        paths = ['/stub/a/x', '/stub/b b/y', '/stub/a/sub/z', '/stub/a/t']
        report = {p: {} for p in paths + ['/stub/a/other', '/outside/file']}
        with patch.object(k, 'parse_report', side_effect=[report, {}]):
            hits, err = self.scan(paths)
        self.assertFalse(err)
        self.assertEqual(self.dirs(), [['/stub/a', '/stub/b b'], ['/stub/a/sub']])
        self.assertEqual(set(hits), {paths[0], paths[1], paths[3]})
        self.assertIn('/stub/a/x ', k._parse_klr_events(
            '<Event Action="Detected" Object="/stub/a/x " Info="Mock"/>'))

    @patch.object(k, 'DIR_BATCH', 3)
    def test_disjoint_coverage(self):
        dirs = ['/stub/d%d' % i for i in range(8)]
        paths = [d + '/' + name for name in ('one', 'two') for d in dirs]
        self.assertFalse(self.scan(paths)[1])
        self.assertEqual([len(batch) for batch in self.dirs()], [3, 3, 2])
        self.assertCountEqual([d for batch in self.dirs() for d in batch], dirs)

    def test_utf8_budget(self):
        dirs = ['/stub/目录甲', '/stub/目录乙']
        cost = len(dirs[0].encode()) + len(b'-custom') + 2 + 16
        with patch.object(k, 'CUSTOM_BYTES', cost * 2 - 1):
            self.assertFalse(self.scan([d + '/a' for d in dirs])[1])
        self.assertEqual(self.dirs(), [[d] for d in dirs])
        with patch.object(k, 'CUSTOM_BYTES', cost - 1):
            self.assertIn('预算', self.scan([dirs[0] + '/a'])[1])
        self.assertEqual(self.popen.call_count, 2)
        self.assertEqual(self.stats['attempted'], 0)

    @patch.object(k, 'DIR_BATCH', 1)
    def test_partial_start_failure(self):
        self.popen.side_effect = [self.proc, OSError('mock')]
        self.assertIn('无法启动', self.scan(['/a/x', '/b/y'])[1])
        self.assertEqual(self.stats, dict(requested=2, attempted=1, verified=0,
                                          unknown=2, coverage='unknown'))

    @patch.object(k, '_kill_tree')
    def test_timeout_and_exit(self, kill):
        self.proc.communicate.side_effect = [subprocess.TimeoutExpired('mock', 600), (b'', None)]
        self.assertIn('超时', self.scan(['/a/x'])[1])
        kill.assert_called_once_with(self.proc)
        self.assertEqual(self.stats['verified'], 0)
        self.proc.communicate.side_effect = None
        self.proc.returncode = 2
        self.assertIn('异常退出', self.scan(['/a/x'])[1])
        self.assertEqual(self.stats['verified'], 0)

    @patch.object(k, 'DIR_BATCH', 1)
    @patch.object(k, '_kill_tree')
    def test_cancel(self, kill):
        ev = threading.Event()
        seen = []
        def interrupt(timeout):
            ev.set()
            raise subprocess.TimeoutExpired('mock', timeout)
        self.proc.communicate.side_effect = interrupt
        paths = ['/a/x', '/b/y']
        self.assertIn('取消', self.scan(paths, cancel_event=ev, on_process=seen.append)[1])
        self.assertEqual(seen, [self.proc, None])
        kill.assert_called_once_with(self.proc)
        self.assertEqual(self.stats['attempted'], 1)
        self.assertIn('取消', self.scan(paths, cancel_event=ev)[1])
        self.assertEqual(self.stats['attempted'], 0)
        self.assertEqual(self.popen.call_count, 1)

    def test_engine_selected_only(self):
        ctl = Mock(findings=[{'path': '/a/old'}], kvrt_errors=0, cancel_ev=threading.Event())
        scanner = Mock()
        with patch.object(engine, 'same_version', side_effect=[True, False]), \
             patch.object(k, 'scan_paths', return_value=({'/a/old': {}, '/a/new': {}, '/a/x': {}}, 'failed')):
            engine.Engine._scan_kvrt(scanner, ctl, [('/a/old', 1), ('/a/x', 2), ('/a/new', 3)])
        scanner.kvrt_findings_for.assert_called_once_with(ctl, {'/a/x': {}}, {'/a/x': 2})
        # checked 维持 main 语义 = 候选数（1），不是命中数（0）；err='failed' 记 1 个错误。
        self.assertEqual((ctl.kvrt_requested, ctl.kvrt_checked, ctl.kvrt_errors), (1, 1, 1))
        self.assertEqual(ctl.kvrt_coverage, 'verified')
