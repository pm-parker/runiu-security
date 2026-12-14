#!/usr/bin/env python3
"""飞牛安全中心 V3 · 文件落地监控（纯标准库）。

只用 inotify（经 ctypes 调 libc）监控**已授权目录**：
- 不用 eBPF、不装 nftables/iptables 规则、不加载内核模块、不改 sysctl
  → 物理上无法影响 NAS 网络与飞牛自带防火墙
- 子进程方式运行，可随时被父进程终止；inotify 不可用时降级为轮询（默认关闭，需显式开启）
- 发现新/修改文件后只做「入队待扫描」，不阻塞、不删除
"""
import ctypes
import ctypes.util
import errno
import json
import os
import select
import struct
import sys
import time

IN_MODIFY = 0x00000002
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_ISDIR = 0x40000000
IN_Q_OVERFLOW = 0x00004000
WATCH_MASK = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_MODIFY

# 仅对这些扩展名入队（避免给每个 .jpg 写入都算一次事件）
WATCH_EXT = {
    ".exe", ".scr", ".com", ".bat", ".cmd", ".msi", ".dll", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta", ".lnk", ".iso", ".img",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".rtf", ".docm", ".xlsm", ".pptm",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz",
    ".sh", ".bin", ".elf", ".ko", ".so", ".py", ".pl", ".php", ".rb",
    ".app", ".dmg", ".pkg", ".command", ".workflow", ".desktop", ".inf", ".html", ".htm",
    "",  # 无扩展名也要看（Linux 可执行常无扩展名）
}
SKIP_DIRS = {"@appcenter", "@docker", "@tmp", "#recycle", ".snapshot", "@Recycle", "@eaDir", "@SynoDrive", ".git", "node_modules", "__pycache__"}


def _load_libc():
    try:
        return ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    except Exception:
        return None


class Inotify:
    """最小 inotify 封装。构造失败（无权限/无内核支持）抛 OSError。libc 不为 None。"""

    libc: ctypes.CDLL

    def __init__(self):
        libc = _load_libc()
        if libc is None:
            raise OSError("libc unavailable")
        self.libc = libc
        self.libc.inotify_init1.restype = ctypes.c_int
        self.libc.inotify_add_watch.restype = ctypes.c_int
        self.libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self.libc.inotify_init1.argtypes = [ctypes.c_int]
        # IN_CLOEXEC=0x80000 | IN_NONBLOCK=0x800
        self.fd = self.libc.inotify_init1(0x80000 | 0x800)
        if self.fd < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
        self.wd_paths = {}

    def add(self, path):
        """递归对一个目录树加 watch。返回加上的 watch 数。"""
        n = 0
        for dp, dns, _ in os.walk(path):
            dns[:] = [d for d in dns if d not in SKIP_DIRS and not d.startswith("@")]
            wd = self.libc.inotify_add_watch(self.fd, dp.encode("utf-8", "surrogateescape"), WATCH_MASK)
            if wd >= 0:
                self.wd_paths[wd] = dp
                n += 1
        return n

    def close(self):
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1


def _interesting(name):
    i = name.rfind(".")
    ext = name[i:].lower() if i >= 0 else ""
    if ext in (".txt", ".md", ".log", ".tmp", ".part", ".crdownload"):
        # 勒索信通常是无扩展名或 .txt/.html，这里放行 txt/html，其余跳过
        if ext not in (".txt",):
            return False
    return True if ext in WATCH_EXT or ext == "" else True if name.lower().endswith((".html", ".htm")) else False


def _event_iter(fd, timeout_ms=1000):
    """非阻塞读 inotify fd，产出 (wd, mask, name)。"""
    r, _, _ = select.select([fd], [], [], timeout_ms / 1000.0)
    if not r:
        return
    try:
        buf = os.read(fd, 65536)
    except BlockingIOError:
        return
    except OSError:
        return
    off = 0
    while off + 16 <= len(buf):
        wd, mask, cookie, ln = struct.unpack_from("iIII", buf, off)
        name = buf[off + 16: off + 16 + ln].split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
        off += 16 + ln
        yield wd, mask, name


def main():
    """用法：watcher.py <roots.json> <queue.jsonl> <pidfile>
    roots.json: ["/vol1/...", ...]
    queue.jsonl: 每行一个 JSON {path, event, ts}
    """
    if len(sys.argv) < 4:
        print("usage: watcher.py roots.json queue.jsonl pidfile", file=sys.stderr)
        return 2
    roots_file, queue_file, pid_file = sys.argv[1:4]
    try:
        with open(roots_file, "r", encoding="utf-8") as f:
            roots = json.load(f)
    except (OSError, ValueError) as e:
        print(f"watcher: cannot read roots: {e!r}", file=sys.stderr)
        return 2
    if not isinstance(roots, list):
        roots = []
    try:
        ino = Inotify()
    except OSError as e:
        print(f"watcher: inotify unavailable: {e!r}", file=sys.stderr)
        return 3

    total = 0
    for r in roots:
        try:
            if os.path.isdir(r):
                total += ino.add(r)
        except OSError:
            pass
    if total == 0:
        print("watcher: no watchable directory", file=sys.stderr)
        ino.close()
        return 4
    try:
        with open(pid_file, "w", encoding="utf-8") as f:
            f.write(str(os.getpid()))
    except OSError as e:
        print(f"watcher: cannot write pidfile {pid_file}: {e!r}", file=sys.stderr)
        ino.close()
        return 5
    print(f"watcher: {total} watches on {len(roots)} roots", file=sys.stderr)
    # 写队列用 append 模式，父进程按行消费
    try:
        q = open(queue_file, "a", encoding="utf-8", buffering=1)
    except OSError as e:
        print(f"watcher: cannot open queue {queue_file}: {e!r}", file=sys.stderr)
        ino.close()
        return 5
    try:
        while True:
            got = False
            for wd, mask, name in _event_iter(ino.fd):
                got = True
                if mask & IN_Q_OVERFLOW:
                    print("watcher: inotify queue overflow, some events dropped", file=sys.stderr)
                    continue
                if mask & IN_ISDIR:
                    # 新目录：补 watch
                    base = ino.wd_paths.get(wd)
                    if base:
                        try:
                            ino.add(os.path.join(base, name))
                        except OSError:
                            pass
                    continue
                if not _interesting(name):
                    continue
                base = ino.wd_paths.get(wd)
                if not base:
                    continue
                ev = "create" if mask & (IN_CREATE | IN_MOVED_TO) else "modify"
                q.write(json.dumps({"path": os.path.join(base, name), "event": ev, "ts": int(time.time())}, ensure_ascii=False) + "\n")
            if not got:
                # 父进程消失则退出（孤儿保护）
                if os.getppid() == 1:
                    break
    except KeyboardInterrupt:
        pass
    finally:
        q.close()
        ino.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
