import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'fpk/app'
sys.path.insert(0, str(APP))
import watcher
import watch_queue as queue


class WatchQueueTests(unittest.TestCase):
    def setUp(self):
        tmp = ROOT / 'tmp'
        tmp.mkdir(exist_ok=True)
        folder = tempfile.TemporaryDirectory(dir=tmp)
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = str(self.root / 'watch-queue.jsonl')

    def test_same_watcher_across_drains(self):
        roots = self.root / 'roots.json'
        roots.write_text(json.dumps([str(self.root)]))
        ino = Mock(wd_paths={1: str(self.root)})
        ino.add.return_value = 1
        seen = []

        def events(fd):
            for name in ['first.pdf', 'second.pdf']:
                yield 1, watcher.IN_CREATE, name
                queue.drain(self.path, seen.extend)
            raise KeyboardInterrupt

        with patch.object(watcher, 'Inotify', return_value=ino), patch.object(watcher, '_event_iter', events), patch.object(sys, 'argv', ['watcher.py', str(roots), self.path, str(self.root / 'pid')]):
            self.assertEqual(watcher.main(), 0)
        self.assertEqual([Path(e['path']).name for e in seen], ['first.pdf', 'second.pdf'])

    def test_fifo_legacy_backlog_and_new_append(self):
        count = queue.BATCH_SIZE + 3
        with open(self.path, 'w') as f:
            for i in range(count):
                print(json.dumps({'ts': i}), file=f)
        seen = []
        queue.drain(self.path, seen.extend)
        self.assertEqual(len(seen), queue.BATCH_SIZE)
        queue.append(self.path, {'ts': count})
        queue.drain(self.path, seen.extend)
        queue.drain(self.path, seen.extend)
        self.assertEqual([e['ts'] for e in seen], list(range(count + 1)))

    def test_process_exit_before_ack_and_parallel_reader(self):
        queue.append(self.path, {'ts': 1})
        code = '''import os, sys, watch_queue

def process(events):
    print(events[0]['ts'], flush=True)
    input()
    os._exit(9)

watch_queue.drain(sys.argv[1], process)
'''
        with subprocess.Popen([sys.executable, '-B', '-c', code, self.path], cwd=APP,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
            try:
                self.assertTrue(select.select([child.stdout], [], [], 5)[0], 'reader did not claim batch')
                self.assertEqual(child.stdout.readline().strip(), '1')
                queue.append(self.path, {'ts': 2})
                self.assertEqual(queue.drain(self.path, self.fail), 0)
                child.communicate('\n', timeout=5)
                self.assertEqual(child.returncode, 9)
            finally:
                child.kill()
        seen = []
        queue.drain(self.path, seen.extend)
        queue.drain(self.path, seen.extend)
        self.assertEqual(seen, [{'ts': 1}, {'ts': 2}])
        self.assertEqual(queue.drain(self.path, self.fail), 0)

    def test_incomplete_record_is_retained(self):
        # A torn tail is never parsed or dropped: complete records before it are
        # delivered, the raw bytes are parked verbatim, and nothing is acked past them.
        Path(self.path).write_bytes(b'{"ts":1}\n{"ts":')
        seen = []
        queue.drain(self.path, seen.extend)
        self.assertEqual(seen, [{'ts': 1}])
        parked = list(self.root.glob('watch-queue.jsonl.pending.corrupt-*'))
        self.assertEqual([p.read_bytes() for p in parked], [b'{"ts":'])
        self.assertFalse(Path(self.path + '.pending').exists())

    def test_torn_tail_after_complete_records_does_not_block_stream(self):
        # Old watcher crashed mid-write after two good records. Both good records must
        # still be delivered, the torn bytes parked verbatim, and the next append must
        # not be refused behind the bad tail.
        Path(self.path).write_bytes(b'{"ts":1}\n{"ts":2}\n{"ts":')
        seen = []
        queue.drain(self.path, seen.extend)
        self.assertEqual(seen, [{'ts': 1}, {'ts': 2}])
        self.assertFalse(Path(self.path + '.pending').exists())
        parked = list(self.root.glob('watch-queue.jsonl.pending.corrupt-*'))
        self.assertEqual([p.read_bytes() for p in parked], [b'{"ts":'])
        queue.append(self.path, {'ts': 3})
        seen2 = []
        queue.drain(self.path, seen2.extend)
        self.assertEqual(seen2, [{'ts': 3}])

    def test_append_parks_torn_tail_in_active_queue(self):
        # Torn tail in the ACTIVE file (no drain yet): producer must heal it itself.
        Path(self.path).write_bytes(b'{"ts":1}\n{"ts":2}\n{"ts":')
        queue.append(self.path, {'ts': 3})
        self.assertEqual(Path(self.path).read_bytes(), b'{"ts":1}\n{"ts":2}\n{"ts": 3}\n')
        parked = list(self.root.glob('watch-queue.jsonl.corrupt-*'))
        self.assertEqual([p.read_bytes() for p in parked], [b'{"ts":'])
        seen = []
        queue.drain(self.path, seen.extend)
        self.assertEqual(seen, [{'ts': 1}, {'ts': 2}, {'ts': 3}])

    def test_oversized_record_is_parked_not_dropped(self):
        big = b'{"pad":"' + b'x' * (queue.MAX_LINE + 10) + b'"}\n'
        Path(self.path).write_bytes(b'{"ts":1}\n' + big + b'{"ts":3}\n')
        seen = []
        queue.drain(self.path, seen.extend)
        self.assertEqual(seen, [{'ts': 1}])
        parked = list(self.root.glob('watch-queue.jsonl.pending.corrupt-*'))
        # Everything from the oversized record onward is parked together; ts=3 is
        # after a known-bad boundary so it is not trusted as a clean record.
        self.assertEqual(len(parked), 1)
        self.assertTrue(parked[0].read_bytes().startswith(b'{"pad":"'))
        self.assertFalse(Path(self.path + '.pending').exists())

    def test_torn_record_at_cursor_is_explicit_failure(self):
        # Cursor itself points at a bad record: cannot know what was acked, must fail loud.
        Path(self.path + '.pending').write_bytes(b'{"ts":1}\n{"ts":')
        Path(self.path + '.pending.offset').write_text('8')
        with self.assertRaises(ValueError):
            queue.drain(self.path, self.fail)
        self.assertTrue(Path(self.path + '.pending').exists())


if __name__ == '__main__':
    unittest.main()
