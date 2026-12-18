"""线程名同步到内核 comm。

Python 3.13 之前 Thread(name=...) 只存在 Python 层（threading.enumerate / 栈回溯可见），
/proc/<pid>/task/<tid>/comm 仍是 "python3"：真机排障时 ps / top -H / gdb / py-spy 看不出哪个线程卡住。
prctl(PR_SET_NAME) 作用于调用线程自身，不需要 pthread_t（pthread_setname_np 传 0 在子线程会 segfault，真机踩过）。
"""
import ctypes
import threading

_PR_SET_NAME = 15
try:
    _libc = ctypes.CDLL(None, use_errno=True)
except (OSError, ImportError):   # 非 Linux / 无 ctypes
    _libc = None


def set_thread_name(name):
    """把当前线程名写进内核 comm（最长 15 字节，超出截断）。失败静默：排障辅助，不能因为它影响业务。"""
    if _libc is None or not name:
        return False
    try:
        return _libc.prctl(_PR_SET_NAME, name.encode("utf-8", "replace")[:15], 0, 0, 0) == 0
    except (OSError, ValueError, AttributeError):
        return False


def current_comm():
    """/proc/thread-self/comm（Linux 3.17+）；读不到返回 None。给测试和探针用。"""
    try:
        with open("/proc/thread-self/comm", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return None


class NamedThread(threading.Thread):
    """与 threading.Thread 用法完全一致；run() 开头把 name 同步到内核。name 以 "Thread-" 开头（未命名）的不同步。"""

    def run(self):
        if self.name and not self.name.startswith("Thread-"):
            set_thread_name(self.name)
        super().run()
