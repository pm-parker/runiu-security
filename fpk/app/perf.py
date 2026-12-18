"""小工具：按「依赖指纹」缓存昂贵只读函数的结果。

为什么不用 TTL：病毒库版本 / 第三方库签名数这类值只在文件被替换时才变（freshclam 下载、用户勾选库），
用 TTL 要么过期太慢（更新后页面半天不刷新），要么白白重算。按指纹：依赖一变下一次调用立即重算，不变就零开销。

线程安全：多线程并发 miss 时可能重算多次，但结果幂等，无锁竞争代价（算比等便宜）。
"""
import functools
import os
import threading

_lock = threading.Lock()
_MISSING = object()


def dir_fingerprint(d):
    """目录下全部文件的 (name, mtime_ns, size)：目录里任何文件被替换/增删，指纹就变。"""
    try:
        out = []
        for n in sorted(os.listdir(d)):
            p = os.path.join(d, n)
            try:
                st = os.stat(p)
            except OSError:
                continue
            if os.path.isfile(p):
                out.append((n, st.st_mtime_ns, st.st_size))
        return tuple(out)
    except OSError:
        return ()


def mtime_cached(deps):
    """装饰只读函数。deps 是返回「依赖描述列表」的 callable，每一项可以是：
      - 文件路径 str：按 (mtime_ns, size) 指纹
      - callable：按其返回值指纹（可哈希/可比较即可，如 dir_fingerprint(dir) 或设置里的某个 key）
    所有项指纹都和上次一致 → 返回缓存；否则重算并缓存。函数抛异常不缓存。

    约束：返回值会被多个调用方共享，调用方不得原地修改（db_version 的返回值只被 .get() 读取）。
    装饰后的函数带 .cache_clear()。
    """
    cache = {"fp": _MISSING, "val": None}

    def _fp():
        out = []
        for d in deps():
            if callable(d):
                out.append(d())
            else:
                try:
                    st = os.stat(d)
                    out.append((st.st_mtime_ns, st.st_size))
                except OSError:
                    out.append(None)   # 不存在也是稳定状态，可缓存
        return tuple(out)

    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            fp = _fp()
            with _lock:
                if cache["fp"] == fp:
                    return cache["val"]
            val = fn(*a, **kw)
            with _lock:
                cache["fp"] = fp
                cache["val"] = val
            return val

        def cache_clear():
            with _lock:
                cache["fp"] = _MISSING
        wrapper.cache_clear = cache_clear
        return wrapper
    return deco
