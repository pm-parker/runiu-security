"""Local POSIX JSONL spool. Upgrade with the old watcher stopped (it ignores locks).

Only complete, fsynced appends are accepted. One immutable segment is drained
before rotating another. A crash between scan side effects and checkpoint can
replay a batch; this is at-least-once handoff, not exactly-once detection.

A torn or oversized record is never parsed and never silently dropped: its raw
bytes are parked in a sibling ``<name>.corrupt-<ts>`` file and every complete
record before it is still delivered, so one bad tail cannot block the stream.
"""
import fcntl
import json
import os
import sys
import time

BATCH_SIZE = 2000
MAX_LINE = 64 * 1024  # fits a JSON-escaped Linux pathname plus metadata


def _sync_dir(path):
    fd = os.open(os.path.dirname(path) or '.', os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _last_newline(path):
    """Offset just past the last b'\\n' in `path`, or 0 when there is none."""
    with open(path, 'rb') as f:
        data = f.read()
    i = data.rfind(b'\n')
    return i + 1 if i >= 0 else 0


def _park_tail(path, offset, why):
    """Move bytes [offset:] of `path` into a sibling .corrupt file; keep the head.
    Caller must hold the writer lock so the producer never observes a half-state."""
    with open(path, 'rb') as f:
        f.seek(offset)
        tail = f.read()
    if not tail:
        return
    bad = f'{path}.corrupt-{int(time.time())}'
    with open(bad, 'xb') as out:
        out.write(tail)
        out.flush()
        os.fsync(out.fileno())
    with open(path, 'r+b') as f:
        f.truncate(offset)
        f.flush()
        os.fsync(f.fileno())
    print(f'watch_queue: {why}; parked {len(tail)} bytes at {bad}', file=sys.stderr, flush=True)


def append(path, event):
    line = (json.dumps(event) + '\n').encode('ascii')
    if len(line) > MAX_LINE:
        raise ValueError('watch event exceeds record limit')
    with open(path + '.writer.lock', 'ab') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        # Never retain an fd across rotation. Do not append to a torn record.
        with open(path, 'a+b') as out:
            if out.tell():
                out.seek(-1, os.SEEK_END)
                if out.read(1) != b'\n':
                    # _park_tail truncates the same inode under this writer lock.
                    # Append mode always writes at the new EOF; keep just one owned fd.
                    _park_tail(path, _last_newline(path), 'torn tail in active queue')
            out.write(line)
            out.flush()
            os.fsync(out.fileno())
        _sync_dir(path)


def drain(path, process):
    """Run process(events) under an exclusive consumer claim; ack on return only.

    Returns process()'s result (0 when nothing was deliverable). Events appended
    while a pending segment is still being drained wait for the next call; the
    2s poll loop in the server covers that within one cycle."""
    pending = path + '.pending'
    cursor = pending + '.offset'
    with open(path + '.reader.lock', 'ab') as reader:
        try:
            fcntl.flock(reader, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        if not os.path.exists(pending):
            with open(path + '.writer.lock', 'ab') as writer:
                fcntl.flock(writer, fcntl.LOCK_EX)
                try:
                    os.rename(path, pending)
                except FileNotFoundError:
                    return 0
                _sync_dir(path)

        try:
            with open(cursor, 'rb') as f:
                offset = int(f.read(32))
        except FileNotFoundError:
            offset = 0
        events = []
        with open(pending, 'r+b') as f:
            size = os.fstat(f.fileno()).st_size
            if not 0 <= offset <= size:
                raise ValueError('invalid watch queue cursor: ' + cursor)
            f.seek(offset)
            end = offset
            while f.tell() < size and len(events) < BATCH_SIZE:
                start = f.tell()
                line = f.readline(MAX_LINE + 1)
                if len(line) > MAX_LINE or not line.endswith(b'\n'):
                    # Torn or oversized bytes at `start`. If complete records precede
                    # them they are still delivered; the bad bytes are parked so the
                    # segment can finish and the active queue can rotate next round.
                    if start == offset:
                        raise ValueError(f'invalid watch queue record at cursor: {pending}:{start}')
                    with open(path + '.writer.lock', 'ab') as writer:
                        fcntl.flock(writer, fcntl.LOCK_EX)
                        _park_tail(pending, start, 'bad record in pending segment')
                    size = start  # segment now ends at the parked boundary
                    break
                events.append(json.loads(line))
                end = f.tell()

        result = process(events) if events else 0
        if end == size:
            # Clear the OLD cursor durably before another segment can use its name.
            if os.path.exists(cursor):
                os.unlink(cursor)
                _sync_dir(path)
            os.unlink(pending)
        else:
            with open(cursor + '.tmp', 'wb') as f:
                f.write(str(end).encode('ascii'))
                f.flush()
                os.fsync(f.fileno())
            os.replace(cursor + '.tmp', cursor)
        _sync_dir(path)
        return result
