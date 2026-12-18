"""流式扫描契约：本地无害文件，外部引擎全部关闭或模拟。"""
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fpk/app"))
import engine


class StreamingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "scan"
        self.root.mkdir()
        self.eng = engine.Engine(tmp.name)

    def control(self, **opts):
        settings = dict(use_av=False, use_heuri=False, use_yara=False)
        settings.update(opts)
        return engine.Control([str(self.root)], settings, None, None)

    def scan(self, ctl, flag="1", expected="completed"):
        with patch.dict(os.environ), patch.object(engine, "set_io_idle"):
            if flag is None:
                os.environ.pop("RUNIU_STREAM_SCAN", None)
            else:
                os.environ["RUNIU_STREAM_SCAN"] = flag
            self.eng._run(ctl)
        snap = ctl.snapshot()
        self.assertEqual(snap["task_state"], expected, snap)
        self.assertEqual(snap["phase"], "done")
        return snap

    def test_first_finding_before_walk_finishes_only_when_enabled(self):
        payload = b"ordinary text"
        self.eng.rules.hashes[hashlib.sha256(payload).hexdigest()] = "fixture"
        for name in ("a.exe", "b.exe"):
            (self.root / name).write_bytes(payload)
        walk = os.walk

        def tracked_walk(*args, **kwargs):
            yield from walk(*args, **kwargs)
            events.append("exhausted")

        for flag in (None, "0", "true", "1"):
            with self.subTest(flag=flag), patch.object(engine.os, "walk", tracked_walk):
                events = []
                ctl = self.control()
                ctl.on_finding = lambda hit: events.append(ctl.snapshot())
                end = self.scan(ctl, flag)
                self.assertEqual(end["findings"], 2)
                self.assertEqual(events.index("exhausted"), 2 if flag == "1" else 0)
                if flag == "1":
                    for snap in events[:2]:
                        self.assertIsNone(snap["progress"])
                        self.assertFalse(snap["progress_known"])
                        self.assertEqual(snap["files_total"], 0)
                else:
                    self.assertEqual(events[1]["progress"], 50)
                self.assertEqual(end["progress"], 100)

    def test_coverage_and_counts(self):
        for name in ("a.exe", "plain.txt", "sub/b.exe", "sub/deep/c.exe", "@tmp/x.exe",
                     ".snapshot/x.exe", "old.runiu", "large.exe", "magic.bin"):
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(b"large" if name == "large.exe" else b"MZ" if name == "magic.bin" else b"ok")
        os.link(self.root / "a.exe", self.root / "alias.exe")
        (self.root / "link.exe").symlink_to(self.root / "a.exe")
        for quick in (False, True):
            expected = {"a.exe", "sub/b.exe", "magic.bin"}
            if not quick:
                expected.add("plain.txt")
            for flag in ("0", "1"):
                with self.subTest(quick=quick, flag=flag):
                    ctl = self.control(max_depth=1, max_file_size=3, executable_only=quick)
                    with patch.object(self.eng, "_inspect", wraps=self.eng._inspect) as inspect:
                        snap = self.scan(ctl, flag)
                    paths = [str(Path(call.args[0]).relative_to(self.root)) for call in inspect.call_args_list]
                    self.assertCountEqual(["a.exe" if p == "alias.exe" else p for p in paths], expected)
                    self.assertEqual((snap["files"], snap["files_total"], snap["bytes"], snap["skipped"]),
                                     (len(expected), len(expected), 2 * len(expected), 2 + int(quick)))

    def test_cancel_pause_and_error_at_file_boundary(self):
        for name in ("one", "two"):
            (self.root / name).touch()
        for action, state in (("cancel", "stopped"), ("pause", "completed"), ("error", "failed")):
            ctl = self.control()
            events = []

            def inspect(*args):
                events.append("inspect")
                if len(events) == 1:
                    if action == "error":
                        raise RuntimeError("fixture")
                    getattr(ctl, action)()

            def paused(control, active):
                events.append(control.state())
                if active:
                    control.resume()

            ctl.on_pause = paused
            with self.subTest(action=action), patch.object(self.eng, "_inspect", inspect):
                snap = self.scan(ctl, expected=state)
                if action == "pause":
                    self.assertEqual(events, ["inspect", "paused", "running", "inspect"])
                else:
                    self.assertEqual(events, ["inspect"])
                    self.assertIsNone(snap["progress"])
                    self.assertEqual(snap["files"], int(action == "cancel"))

    def test_kvrt_requires_list_even_when_stream_requested(self):
        paths = [self.root / name for name in ("one", "two")]
        for path in paths:
            path.touch()
        with patch.object(self.eng, "_enumerate", wraps=self.eng._enumerate) as enumerate_files, \
             patch.object(engine.engine_kvrt, "available", return_value=True), \
             patch.object(engine.engine_kvrt, "scan_paths", return_value=({}, "")) as scan_paths:
            end = self.scan(self.control(use_kvrt=True))
        enumerate_files.assert_called_once()
        self.assertCountEqual(scan_paths.call_args.args[0], list(map(str, paths)))
        self.assertEqual((end["files_total"], end["files"], end["kvrt_errors"]), (2, 2, 0))

    def test_yara_pipeline_and_tail(self):
        for i in range(5):
            (self.root / str(i)).touch()
        events = []
        ctl = self.control(use_yara=True)

        def launch(paths, **kwargs):
            events.append(("launch", len(paths)))
            return object(), ""

        def collect(proc, paths):
            events.append(("collect", len(paths)))
            return {}, ""

        with patch.object(self.eng, "ensure_yara", return_value=(True, "")), \
             patch.multiple(engine.engine_yara, BATCH=2, launch_batch=launch, collect_batch=collect):
            end = self.scan(ctl)
        self.assertEqual(events, [(op, n) for n in (2, 2, 1) for op in ("launch", "collect")])
        self.assertEqual((end["files"], end["files_total"], end["yara_checked"]), (5, 5, 5))
        self.assertEqual(end["progress"], 100)


if __name__ == "__main__":
    unittest.main()
