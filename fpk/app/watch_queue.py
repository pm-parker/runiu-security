"""Local POSIX JSONL spool. Upgrade with the old watcher stopped (it ignores locks).

Only complete, fsynced appends are accepted. One immutable segment is drained
before rotating another. A crash between scan side effects and checkpoint can
replay a batch; this is at-least-once handoff, not exactly-once detection.
"""
import fcntl
import json
import os

BATCH_SIZE = 2000
MAX_LINE = 64 * 1024  # fits a JSON-escaped Linux pathname plus metadata


def _sync_dir(path):
    fd = os.open(os.path.dirname(path) or '.', os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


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
                    raise ValueError('incomplete watch queue tail: ' + path)
            out.write(line)
            out.flush()
            os.fsync(out.fileno())
        _sync_dir(path)


def drain(path, process):
    """Run process(events) under an exclusive consumer claim; ack on return only."""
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
        with open(pending, 'rb') as f:
            size = os.fstat(f.fileno()).st_size
            if not 0 <= offset <= size:
                raise ValueError('invalid watch queue cursor: ' + cursor)
            f.seek(offset)
            while f.tell() < size and len(events) < BATCH_SIZE:
                start = f.tell()
                line = f.readline(MAX_LINE + 1)
                if len(line) > MAX_LINE or not line.endswith(b'\n'):
                    raise ValueError(f'invalid watch queue record: {pending}:{start}')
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
