#!/usr/bin/env python3
"""Runiu Antivirus（儒牛安全） V3 · 文件落地监控（纯标准库）。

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

import watch_queue

# 隔离区目录名与 quarantine.QUARANTINE_DIRNAME 保持一致；历史名 .runiu-quarantine 也跳，防残留目录自激
QUARANTINE_DIRNAMES = {"儒牛安全中心-隔离区", "飞牛安全中心-隔离区", ".runiu-quarantine"}

IN_MODIFY = 0x00000002
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_ISDIR = 0x40000000
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_MOVE_SELF = 0x00000800
WATCH_MASK = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_MODIFY | IN_MOVE_SELF

# 仅对这些扩展名入队（避免给每个 .jpg 写入都算一次事件）
WATCH_EXT = {
    ".exe", ".scr", ".com", ".bat", ".cmd", ".msi", ".dll", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta", ".lnk", ".iso", ".img",
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".rtf", ".docm", ".xlsm", ".pptm",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz",
    ".sh", ".bin", ".elf", ".ko", ".so", ".py", ".pl", ".php", ".rb",
    ".app", ".dmg", ".pkg", ".command", ".workflow", ".desktop", ".inf", ".html", ".htm",
    ".txt", ".md",   # 勒索信 / EICAR 标准样本都是 .txt；真机验收实测 .txt 被过滴 → EICAR 落地永不入队
    "",  # 无扩展名也要看（Linux 可执行常无扩展名）
}
# 明确不入队的写入噪声（日志、下载中间态）：类型 = 勒索信/测试样本之外的纯文本
WATCH_SKIP_EXT = {".log", ".tmp", ".part", ".crdownload", ".download", ".swp", ".bak"}
SKIP_DIRS = {"@appcenter", "@docker", "@tmp", "#recycle", ".snapshot", "@Recycle", "@eaDir", "@SynoDrive", ".git", "node_modules", "__pycache__"}
QUARANTINE_DIR = "儒牛安全中心-隔离区"  # 兼容旧引用；实际判定用 QUARANTINE_DIRNAMES


def _write_exit(state_file, reason, code=None):
    """退出前把原因写进 server 的守护状态文件（只改自己的字段，不覆盖 server 写的其他字段）。
    server 发现 pid 没了就会读这个字段展示给用户，并在连续失败后停止重启。"""
    if not state_file:
        return
    try:
        with open(state_file, "r", encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d, dict):
            d = {}
    except (OSError, ValueError):
        d = {}
    d["last_exit_reason"] = reason
    if code is not None:
        d["last_exit_code"] = code
    d["last_exit_ts"] = int(time.time())
    try:
        with open(state_file + ".tmp", "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False)
        os.replace(state_file + ".tmp", state_file)
    except OSError:
        pass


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
        self.failures = 0

    def _failed(self, _error=None):
        self.failures += 1

    def add(self, path):
        """递归对一个目录树加 watch。返回加上的 watch 数。隔离区目录整棵跳过。"""
        n = 0
        for dp, dns, _ in os.walk(path, onerror=self._failed):
            dns[:] = [d for d in dns if d not in SKIP_DIRS and not d.startswith("@")
                      and d not in QUARANTINE_DIRNAMES]
            wd = self.libc.inotify_add_watch(self.fd, dp.encode("utf-8", "surrogateescape"), WATCH_MASK)
            if wd >= 0:
                self.wd_paths[wd] = dp
                n += 1
            else:
                self._failed()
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
    ext = name[i:].lower() if i > 0 else ""   # i==0 是 dotfile（.bashrc），不是扩展名
    if ext in WATCH_SKIP_EXT:
        return False
    return ext in WATCH_EXT or name.lower().endswith((".html", ".htm"))


def _event_iter(fd, timeout_ms=1000):
    """非阻塞读 inotify fd，产出 (wd, mask, name)。"""
    r, _, _ = select.select([fd], [], [], timeout_ms / 1000.0)
    if not r:
        return
    try:
        buf = os.read(fd, 65536)
    except BlockingIOError:
        return
    off = 0
    while off + 16 <= len(buf):
        wd, mask, cookie, ln = struct.unpack_from("iIII", buf, off)
        name = buf[off + 16: off + 16 + ln].split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
        off += 16 + ln
        yield wd, mask, name


def main():
    """用法：watcher.py <roots.json> <queue.jsonl> <pidfile> [state.json]
    roots.json: ["/vol1/...", ...]
    queue.jsonl: 每行一个 JSON {path, event, ts}
    state.json: 退出原因写回这里（server 守护读）
    """
    if len(sys.argv) < 4:
        print("usage: watcher.py roots.json queue.jsonl pidfile [state.json]", file=sys.stderr)
        return 2
    roots_file, queue_file, pid_file = sys.argv[1:4]
    state_file = sys.argv[4] if len(sys.argv) > 4 else ""
    try:
        with open(roots_file, "r", encoding="utf-8") as f:
            roots = json.load(f)
    except (OSError, ValueError) as e:
        msg = f"cannot read roots: {e!r}"
        print("watcher: " + msg, file=sys.stderr)
        _write_exit(state_file, "无法读取监控目录列表：" + str(e)[:120], 2)
        return 2
    if not isinstance(roots, list):
        roots = []
    try:
        ino = Inotify()
    except OSError as e:
        msg = f"inotify unavailable: {e!r}"
        print("watcher: " + msg, file=sys.stderr)
        errno_val = getattr(e, "errno", None)
        detail = os.strerror(errno_val) if isinstance(errno_val, int) else str(e)[:160]
        _write_exit(state_file, "inotify 不可用：" + detail, 3)
        return 3

    coverage = {}
    last_report = 0

    def report(force=False):
        nonlocal last_report
        now = time.monotonic()
        if not state_file or (not force and now - last_report < 5):
            return
        path = state_file + ".coverage"
        tmp = path + ".%d.tmp" % os.getpid()
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"schema": 1, "pid": os.getpid(), "mono": now, "roots": coverage}, f)
        os.replace(tmp, path)
        last_report = now

    def register(path):
        before = ino.failures
        try:
            n = ino.add(path)
        except OSError:
            return 0, "failed"
        return n, ("failed" if not n else "partial" if ino.failures != before else "registered")

    total = 0
    for root in roots:
        n, coverage[root] = register(root)
        total += n
    report(True)
    if total == 0:
        print("watcher: no watchable directory", file=sys.stderr)
        _write_exit(state_file, "授权目录没有可监控的子目录（可能已被移除或无读取权限）", 4)
        ino.close()
        return 4
    try:
        with open(pid_file, "w", encoding="utf-8") as f:
            f.write(str(os.getpid()))
    except OSError as e:
        print(f"watcher: cannot write pidfile {pid_file}: {e!r}", file=sys.stderr)
        _write_exit(state_file, "无法写入 pid 文件：%s" % e, 5)
        ino.close()
        return 5
    print(f"watcher: {total} watches on {len(roots)} roots", file=sys.stderr)
    exit_code = 0
    exit_reason = ""
    try:
        while True:
            report()
            got = False
            for wd, mask, name in _event_iter(ino.fd):
                got = True
                report()
                if mask & IN_Q_OVERFLOW:
                    for root in coverage:
                        if coverage[root] == "registered":
                            coverage[root] = "partial"
                    report(True)
                    print("watcher: inotify queue overflow, some events dropped", file=sys.stderr)
                    # P7：丢弃的事件不会回来。写一条 overflow 给 server，由它对授权目录做近期 mtime 增量补扫。
                    # 只标 partial 的话，这批文件永远不会被扫（真机大批量拷贝可复现）。队列满时 append 会 raise → 进程退出重拉，可接受。
                    watch_queue.append(queue_file, {"event": "overflow", "ts": int(time.time())})
                    continue
                base = ino.wd_paths.get(wd)
                if mask & (IN_IGNORED | IN_MOVE_SELF):
                    for root in coverage:
                        if base and (root == base or base.startswith(root.rstrip("/") + "/")):
                            coverage[root] = "failed" if base == root else "partial"
                    ino.wd_paths.pop(wd, None)
                    report(True)
                    continue
                if mask & IN_ISDIR:
                    if name in QUARANTINE_DIRNAMES or name in SKIP_DIRS or name.startswith("@") or not mask & (IN_MOVED_TO | IN_CREATE):
                        continue
                    # 新目录：补 watch（隔离区目录不补，防自激）
                    base = ino.wd_paths.get(wd)
                    if base and os.path.basename(base) not in QUARANTINE_DIRNAMES:
                        _, result = register(os.path.join(base, name))
                        if result != "registered":
                            for root in coverage:
                                if coverage[root] == "registered" and (root == base or base.startswith(root.rstrip("/") + "/")):
                                    coverage[root] = "partial"
                            report(True)
                    continue
                if not _interesting(name) or name.endswith(".runiu"):
                    continue
                base = ino.wd_paths.get(wd)
                if not base or os.path.basename(base) in QUARANTINE_DIRNAMES:
                    continue
                ev = "create" if mask & (IN_CREATE | IN_MOVED_TO) else "modify"
                watch_queue.append(queue_file, {"path": os.path.join(base, name), "event": ev, "ts": int(time.time())})
            if not got:
                # 父进程消失则退出（孤儿保护）
                if os.getppid() == 1:
                    exit_reason = "父进程（主服务）已退出，监控随之下线"
                    break
    except KeyboardInterrupt:
        exit_reason = "收到停止信号"
    except (OSError, ValueError) as e:
        exit_code = 5
        exit_reason = "监控读取或队列写入失败：%s" % e
        print("watcher: " + exit_reason, file=sys.stderr)
    finally:
        ino.close()
        if exit_reason:
            _write_exit(state_file, exit_reason, exit_code)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
