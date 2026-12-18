#!/usr/bin/env python3
"""Run from a trusted repository root with the scan changes in this branch. No real daemon or NAS data.
Measure real traversal/reads and INSTREAM framing against a local in-memory stub.
Use separate, untimed tracemalloc passes. Never extrapolate to a real engine.
"""
import argparse
import gc
import json
import os
from pathlib import Path
import platform
import socket
from statistics import median
import sys
import tempfile
from time import perf_counter_ns
import tracemalloc
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path.cwd().resolve()
SIZE = 128
MODES = {'off': ('0', '0'), 'probe': ('1', '0'),
         'stream': ('0', '1'), 'both': ('1', '1')}


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def payload(i):
    return ('fixture-%010d' % i).encode('ascii').ljust(SIZE, b'.')


class Wire:
    """No real socket. Count once per valid operation, not per call to the wrapper."""
    def __init__(self, n):
        self.seen = bytearray(n)
        self.pings = self.streams = self.volume = 0

    def connect(self, *args):
        return StubConnection(self)


class StubConnection:
    def __init__(self, wire):
        self.wire, self.state = wire, 'new'

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def settimeout(self, value):
        pass

    def connect(self, path):
        pass

    def sendall(self, data):
        w = self.wire
        if self.state == 'new' and data == b'zPING\0':
            w.pings += 1
            self.state = 'ping'
        elif self.state == 'new' and data == b'zINSTREAM\0':
            self.state = 'data'
        elif self.state == 'data':
            check(len(data) == 4 + SIZE and int.from_bytes(data[:4], 'big') == SIZE, 'bad frame length')
            i = int(data[12:22])
            check(0 <= i < len(w.seen) and not w.seen[i] and data[4:] == payload(i), 'duplicate or invalid fixture')
            w.seen[i] = 1
            w.volume += SIZE
            self.state = 'end'
        elif self.state == 'end' and data == bytes(4):
            w.streams += 1
            self.state = 'result'
        else:
            raise RuntimeError('unexpected protocol input')

    def recv(self, size):
        check(self.state in ('ping', 'result', 'done'), 'incomplete operation')
        state, self.state = self.state, 'done'
        return {'ping': b'PONG\0', 'result': b'stream: OK\0', 'done': b''}[state]


def run_once(engine, root, n, mode, trace=False):
    ping, stream = MODES[mode]
    flags = dict(RUNIU_SINGLE_PING=ping, RUNIU_STREAM_SCAN=stream, RUNIU_KVRT_DIR_PLAN='0')
    options = dict(use_av=True, use_heuri=False, use_yara=False, use_kvrt=False)
    wire = Wire(n)
    ctl = engine.Control([str(root)], options, None, None)
    scanner = engine.Engine(str(root.parent))
    original = scanner._inspect
    first = None

    def measured(*args):
        nonlocal first
        result = original(*args)
        if first is None:
            first = perf_counter_ns()
        return result

    scanner._inspect = measured
    stub = SimpleNamespace(socket=wire.connect, AF_UNIX=socket.AF_UNIX,
                           SOCK_STREAM=socket.SOCK_STREAM, timeout=socket.timeout)
    with patch.dict(os.environ, flags), patch.object(engine.clamd, 'socket', stub):
        gc.collect()
        if trace:
            tracemalloc.start()
        try:
            start = perf_counter_ns()
            scanner._scan(ctl)  # no ensure_av/start, no real engines
            stop = perf_counter_ns()
            peak = tracemalloc.get_traced_memory()[1] if trace else None
        finally:
            if trace:
                tracemalloc.stop()
    check(first is not None and first >= start, 'first completion not observed')
    check(ctl.files_total == ctl.files_scanned == ctl.av_checked == wire.streams == n, 'coverage mismatch')
    check(ctl.bytes_total == wire.volume == n * SIZE and all(wire.seen), 'byte or identity mismatch')
    check(not (ctl.av_errors or ctl.av_skipped or ctl.identity_errors or ctl.findings or ctl.skipped), 'unexpected error/skip')
    check(wire.pings == n * (1 if ping == '1' else 2), 'wrong PING count; is patch 01 applied?')
    return {'first_ms': (first - start) / 1e6, 'total_ms': (stop - start) / 1e6,
            'peak_python_bytes': peak, 'ping': wire.pings, 'instream': wire.streams, 'bytes_sent': wire.volume}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--files', type=int, default=4001)
    parser.add_argument('--repeats', type=int, default=5)
    args = parser.parse_args()
    if not (1 <= args.files <= 50000 and 1 <= args.repeats <= 30):
        parser.error('files: 1..50000; repeats: 1..30')
    app = ROOT / 'fpk' / 'app'
    if not (app / 'engine.py').is_file():
        parser.error('run in the trusted repository root, on the scan optimization branch')
    sys.path.insert(0, str(app))
    import engine
    check(Path(engine.__file__).resolve() == (app / 'engine.py').resolve(), 'wrong module')
    check(hasattr(engine.Engine, '_iter_files') and hasattr(engine.clamd, '_scan_file_after_ping'), 'check out the scan optimization branch first')
    timings = {m: [] for m in MODES}
    summary = {}
    with tempfile.TemporaryDirectory(prefix='.runiu-bench-', dir=ROOT) as tmp:
        root = Path(tmp) / 'data'
        root.mkdir()
        for i in range(args.files):
            folder = root / ('part-%05d' % (i // 128))
            if i % 128 == 0:
                folder.mkdir()
            (folder / ('%07d.txt' % i)).write_bytes(payload(i))
        order = list(MODES)
        for key in order:  # exclude warmup
            run_once(engine, root, args.files, key)
        for i in range(args.repeats):
            shift = i % len(order)
            for key in order[shift:] + order[:shift]:
                r = run_once(engine, root, args.files, key)
                timings[key].append([round(r['first_ms'], 6), round(r['total_ms'], 6)])
        for key in order:
            r = run_once(engine, root, args.files, key, trace=True)
            summary[key] = {k: r[k] for k in ('ping', 'instream', 'bytes_sent', 'peak_python_bytes')}
            summary[key].update(first_ms=round(median(row[0] for row in timings[key]), 4),
                                total_ms=round(median(row[1] for row in timings[key]), 4))
    print(json.dumps({'benchmark': 'warm synthetic fixtures + stub clamd; not NAS throughput',
                      'platform': [platform.system(), platform.machine(), platform.python_version()],
                      'files': args.files, 'bytes_per_file': SIZE, 'repeats': args.repeats,
                      'summary': summary, 'runs_first_total_ms': timings}, indent=2))


if __name__ == '__main__':
    main()
