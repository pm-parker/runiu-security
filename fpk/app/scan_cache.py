"""扫描结果持久缓存（version_key → 结论，跨扫描复用）+ clamd 保活。
见 docs/2026-12-19-scan-cache.md 设计说明。"""
import json
import os
import threading
import time

import clamd
import threadname

MAX_ENTRIES = 500_000
SAFETY_MS = 2000        # 语义见 engine.cache_skip_fresh_sec（B1-⑬）：fresh 文件不 record 由调用方实现；本模块键比较仍用精确 ns（ctime 防线）
KEY_FIELDS = ("dev", "ino", "size", "mtime_ns", "ctime_ns")

_NEG_CONCLUSIONS = ("clean", "no-sig", "no-enc")


def version_key(st):
    """与 engine.version_key 同语义的 pickle-free 版本（这里独立实现避免循环 import）。"""
    import stat as _stat
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


class ScanCache:
    """v1 结构 {v:1, db:{key:{c,s,t}}}：c=结论，s=大小，t=缓存时刻。
    命中校验：key 全字段相等 + size 相等 + 结论安全级（清洁类）+ 记录未过期。"""

    def __init__(self, path, ttl_days=180, max_entries=MAX_ENTRIES, loader=None):
        self.path = path
        self.ttl_days = ttl_days
        self.max_entries = max_entries
        self._settings = loader or (lambda: {})
        self._lock = threading.Lock()
        self._db = {}
        self._dirty = 0
        self._last_save = 0.0
        self._load()

    # ── 持久化 ──
    def _load(self):
        try:
            with open(self.path, "rb") as f:
                d = json.load(f)
            if d.get("v") == 1 and isinstance(d.get("db"), dict):
                self._db = {k: v for k, v in d["db"].items() if isinstance(v, dict) and v.get("c") in _NEG_CONCLUSIONS}
        except FileNotFoundError:
            pass
        except Exception:  # noqa: BLE001 - 损坏即重建，缓存语义允许丢
            self._db = {}

    def save(self):
        with self._lock:
            tmp = self.path + ".tmp"
            try:
                os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
                with open(tmp, "w") as f:
                    json.dump({"v": 1, "db": self._db}, f, ensure_ascii=False, separators=(",", ":"))
                os.replace(tmp, self.path)
            except OSError:
                return  # 缓存写失败不影响扫描
            self._dirty = 0
            self._last_save = time.monotonic()

    def maybe_save(self, interval=30.0):
        with self._lock:
            if not self._dirty:
                return
            due = (time.monotonic() - self._last_save) >= interval
        if due:
            self.save()

    def _evict_if_needed(self):
        if len(self._db) <= self.max_entries:
            return
        now = time.time()
        fresh = {k: v for k, v in self._db.items()
                 if now - v.get("t", 0) < self.ttl_days * 86400}
        if len(fresh) > self.max_entries:  # 还超：丢最旧的
            items = sorted(fresh.items(), key=lambda kv: kv[1].get("t", 0))
            fresh = dict(items[-self.max_entries:])
        self._db = fresh

    # ── 读写 ──
    def lookup(self, p, st):
        """返回 ('hit', conclusion) / ('miss', reason)。永不抛异常、永不为阳性结论背书。"""
        try:
            key = self._key(p, st)
        except OSError as e:
            return ("miss", "stat:%s" % e.errno)
        with self._lock:
            rec = self._db.get(key)
            if rec is None:
                return ("miss", "no-entry")
            if rec.get("s") != st.st_size:
                return ("miss", "size-drift")
            if rec.get("c") not in _NEG_CONCLUSIONS:
                self._db.pop(key, None)
                self._dirty += 1
                return ("miss", "unsafe-record")
            if time.time() - rec.get("t", 0) > self.ttl_days * 86400:
                self._db.pop(key, None)
                self._dirty += 1
                return ("miss", "expired")
        return ("hit", rec["c"])

    def record(self, p, st, conclusion):
        """仅接受清洁类结论；不安全结论拒绝入库（防「病毒库更新前 miss、更新后阳」的错误复用）。"""
        if conclusion not in _NEG_CONCLUSIONS:
            return False
        try:
            key = self._key(p, st)
        except OSError:
            return False
        now = time.time()
        with self._lock:
            self._db[key] = {"c": conclusion, "s": st.st_size, "t": now}
            self._dirty += 1
            self._evict_if_needed()
        return True

    def invalidate_engine(self, engine):
        """病毒库更新后调用：清全部 ClamAV 结论；YARA 规则更新同理。全清实现，原因见设计文档。"""
        with self._lock:
            self._db = {}
            self._dirty += 1
        self.save()

    def clear(self):
        with self._lock:
            self._db = {}
            self._dirty += 1
        try:
            os.remove(self.path)
        except OSError:
            pass

    def stats(self):
        with self._lock:
            return {"entries": len(self._db), "dirty": self._dirty}

    def _key(self, p, st):
        k = version_key(st) + (int(bool(st.st_mode & 0o111)),)
        return json.dumps(k, separators=(",", ":"))


class _Meta:
    """缓存失效指纹：病毒库（clamd daily.cvd）+ YARA 规则文件 + 检测能力开关位（B1）。
    任一变化 → 缓存全清：旧结论对新库/新开关组合不再成立。
    B1（对抗审查 ①）：PUA/第三方签名库/heuri 等开关改变检测能力但不改病毒库文件；
    不入指纹则「关 PUA 扫一遍入缓存 → 开 PUA 同文件被跳过」= 漏检。"""

    # 影响检测能力的设置键（真实键名对齐 server.py DEFAULTS）：任一值变化 = 检测能力变了 = 旧 clean 结论全部作废。
    # av_thirdparty（第三方签名选择列表）也在内：换选签名文件改变 clamd 装载的检测面，daily.cvd 序号不变。
    SETTING_KEYS = ("engine_av", "engine_yara", "engine_heuri", "av_pua", "av_thirdparty", "max_file_size", "quick_depth")

    def __init__(self, path, settings_loader=None):
        self.path = path
        self._lock = threading.Lock()
        self._settings_loader = settings_loader  # callable → dict；None = 不纳入设置位（测试兼容）

    def _settings_part(self):
        if self._settings_loader is None:
            return ""
        try:
            s = self._settings_loader() or {}
            tp = s.get("av_thirdparty")
            if isinstance(tp, (list, tuple)):
                s = dict(s)
                s["av_thirdparty"] = sorted(str(x) for x in tp)  # 列表归一化：顺序无关，集合等价则指纹等价
            return "|" + json.dumps({k: s.get(k) for k in self.SETTING_KEYS}, sort_keys=True, default=str)
        except Exception:  # noqa: BLE001
            return ""

    # 指纹中「不可信」的占位值：clamd 库目录未就绪 / YARA 规则未编译 / 设置回调未注入时出现。
    # 这些占位只在启动期（Engine.__init__ 早于 clamd 拉起、早于 server 注入 settings）短暂成立，
    # 不是真实的检测能力变化。
    _UNTRUSTED_MARKERS = ("clamav:unknown", "yara:missing")

    def fingerprint(self):
        """返回指纹字符串。可能是「不可信」形态（见 is_trusted）——调用方拿去比对前必须先判 trusted，
        否则启动期用不可信指纹比对，会把好端端的持久缓存全清（4.2.33–4.2.36 真机四轮 cache_hits 全 0 的根因）。"""
        parts = []
        try:
            # daily.cvd 序号（CVD 文件头解析，clamd.py 自带）：病毒库更新 → 序号变化 → 缓存全清
            v = clamd.db_version()
            parts.append("clamav:%s" % (v["daily"] if v else "unknown"))
        except Exception:  # noqa: BLE001
            parts.append("clamav:unknown")
        try:
            import engine_yara
            st = os.stat(engine_yara.rules_path())
            parts.append("yara:%d:%d" % (st.st_mtime_ns, st.st_size))
        except Exception:  # noqa: BLE001
            parts.append("yara:missing")
        parts.append(self._settings_part())
        return "\n".join(parts)

    @classmethod
    def is_trusted(cls, fp):
        """指纹是否完整可信：三段（库序号 / 规则文件 / 设置位）都真实取到。
        有任一占位 = 启动期降级形态，不能用来做「变了就清缓存」的判断。

        设置位判空必须看值不能只看形状：4.2.37 真机复现——server 在 Engine.__init__ 之后才注入 loader，
        但 _settings_part 在 loader 已注入、settings 尚未真正加载时返回 '|{"a": null, …}'，形状完整、全 null，
        is_trusted 放行 → 与好指纹比对判「变了」→ 照样清缓存。全 null 与缺失等价，都是「不知道」。"""
        if not fp:
            return False
        lines = fp.split("\n")
        if len(lines) < 3 or not lines[2].startswith("|"):
            return False   # 设置位缺失 = loader 未注入
        if any(m in lines[0] or m in lines[1] for m in cls._UNTRUSTED_MARKERS):
            return False
        return cls._settings_part_known(lines[2][1:])

    @classmethod
    def _settings_part_known(cls, raw):
        """设置段 JSON 里至少有一个真实值。全 null / 空对象 / 解析失败 → False。"""
        try:
            obj = json.loads(raw) if raw else None
        except Exception:  # noqa: BLE001
            return False
        if not isinstance(obj, dict) or not obj:
            return False
        return any(v is not None for v in obj.values())

    def changed(self, old, new):
        """两份指纹是否构成「检测能力真变了」。只有双方都可信才比对；
        任一方不可信 → 返回 False（不能证明变了就不清，宁可多扫一遍也不丢缓存）。"""
        if not (self.is_trusted(old) and self.is_trusted(new)):
            return False
        return old != new


class ClamdKeepalive:
    """「每文件 ping 一次」改为「后台 2s 心跳一次」：clamd 保活 + av_live 判定共享。
    可用性判定真值来源不变（ping），只是频率降低；clamd 退出后心跳失败 → 2s 内判定翻转。"""

    def __init__(self, interval=2.0):
        self.interval = interval
        self._lock = threading.Lock()
        self._live = False
        self._last_check = 0.0
        self._stop = threading.Event()
        self._thread = None

    def start(self):
        if self._thread is None:
            self._thread = threadname.NamedThread(target=self._loop, daemon=True, name="clamd-keepalive")
            self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            self._tick()
            self._stop.wait(self.interval)

    def _tick(self):
        live = clamd.available() and bool(clamd.ping())
        with self._lock:
            self._live = live
            self._last_check = time.monotonic()

    def is_live(self, max_age=3.0):
        """扫描线程调用：缓存 3s 内的判定，过期时同步补一次（保证首判定不依赖线程启动时序）。"""
        with self._lock:
            fresh = (time.monotonic() - self._last_check) <= max_age
            if fresh:
                return self._live
        self._tick()
        with self._lock:
            return self._live

    def refresh(self):
        """ensure_av 拿到 PONG 后立即强制心跳一次。否则缓存里可能还留着 clamd 启动前的旧 False
        （最长活 2s interval ~ 3s max_age），毫秒级首批文件会在引擎层 av_live 门口被误记 av_errors，
        根本到不了 scan_file 的重试层。CI E2E 连环踩的就是这个窗口。"""
        self._tick()
