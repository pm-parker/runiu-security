"""Local, fixed-fixture protocol smoke test. No input files or shell."""
from pathlib import Path
import os
import struct
import subprocess
import sys

# Match Cargo's build directory; never search PATH for a worker.
TARGET = Path(os.environ.get('CARGO_TARGET_DIR') or (Path(__file__).resolve().parent / 'target'))
WORKER = TARGET.resolve() / 'debug' / 'runiu-demo-worker'
LIMIT = 65536
MARKER = b'RUNIU_DEMO_MARKER'


def frame(body):
    if len(body) > LIMIT:
        raise ValueError('oversize input')
    return struct.pack('>I', len(body)) + body


def cases():
    hit = frame(b'\x00' + MARKER + b'\xff')
    yield ('reuse', hit + frame(b'hello') + frame(b'') + hit,
           b'hit\nno_match\nno_match\nhit\n', 0)
    yield ('limit', frame(b'x' * LIMIT), b'no_match\n', 0)
    # A plausible frame after an invalid length must not get a reply.
    yield ('oversize', struct.pack('>I', LIMIT + 1) + frame(b''), b'unknown\n', 1)
    yield ('short header', b'\x00\x00', b'unknown\n', 1)
    yield ('short body', hit + frame(MARKER)[:-1], b'hit\nunknown\n', 1)


def check(data, expected, code):
    # communicate() closes stdin after the batch, making truncated EOF testable.
    result = subprocess.run([str(WORKER)], input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=15, check=False)
    if (result.returncode, result.stdout) != (code, expected):
        raise RuntimeError('unexpected exit or response; verdict unknown')
    return result.stdout.decode('ascii').splitlines()


def main():
    for name, data, expected, code in cases():
        try:
            replies = check(data, expected, code)
        except (OSError, subprocess.TimeoutExpired, RuntimeError) as exc:
            print(f'{name}: unknown ({exc})', file=sys.stderr)
            return 1
        print(f'{name}:', ', '.join(replies))
    return 0


if __name__ == '__main__':
    sys.exit(main())
