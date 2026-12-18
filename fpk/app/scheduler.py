#!/usr/bin/env python3
"""Runiu Antivirus（儒牛安全） V3 · 本地定时调度（纯标准库，不依赖系统 cron）。

- 5 字段 cron（分 时 日 月 周），支持 `*/n`、列表、范围；不秒级
- 任务触发时只是「把扫描请求入队」，真正执行由 server 在工作线程里做
- 错峰：同一天多个任务按 (小时, 分钟) 排序依次执行，上一个没完则排队
- 持久化：$TRIM_PKGVAR/schedule.json
"""
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from threadname import NamedThread  # noqa: E402

FIELDS = ("minute", "hour", "dom", "month", "dow")
# dow 接受 0-7（cron 惯例 0 和 7 都是周日），在 _parse_field 里归一化到 0-6
RANGES = {"minute": (0, 59), "hour": (0, 23), "dom": (1, 31), "month": (1, 12), "dow": (0, 7)}


def _parse_field(expr, lo, hi):
    """返回该字段允许的值集合。非法表达式抛 ValueError。"""
    out = set()
    for part in expr.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"empty field in {expr!r}")
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            step = int(s)
            if step <= 0:
                raise ValueError(f"bad step in {expr!r}")
        if part == "*":
            a, b = lo, hi
        elif "-" in part:
            a, b = (int(x) for x in part.split("-", 1))
        else:
            a = b = int(part)
        if a < lo or b > hi or a > b:
            raise ValueError(f"range out of {lo}-{hi} in {expr!r}")
        out.update(range(a, b + 1, step))
    if hi == 7:  # dow：7 归一到 0（周日）
        out = {v % 7 for v in out}
    return out


def parse_cron(expr):
    """解析 5 字段 cron。返回 {field: set(int)}。"""
    parts = expr.split()
    if len(parts) != 5:
        raise ValueError("cron 需要 5 个字段：分 时 日 月 周")
    return {f: _parse_field(p, *RANGES[f]) for f, p in zip(FIELDS, parts)}


def matches(spec, t):
    """spec = parse_cron 结果；t = time.struct_time 或 epoch 秒。"""
    tm = time.localtime(t) if isinstance(t, (int, float)) else t
    if tm.tm_min not in spec["minute"] or tm.tm_hour not in spec["hour"]:
        return False
    if tm.tm_mon not in spec["month"]:
        return False
    dom_ok = tm.tm_mday in spec["dom"]
    # Python tm_wday: 0=周一…6=周日；cron dow: 0/7=周日、1=周一…6=周六。
    # 直接比较会让「周一」计划在周二触发（4.0.7 实际故障，周日计划则因 7 越界存不上）。
    dow_ok = ((tm.tm_wday + 1) % 7) in spec["dow"]
    # 标准 cron 语义：dom 与 dow 任一为 * 时取 OR，都指定时取 AND。简化为：两者都给则 AND，否则 OR
    dom_star = len(spec["dom"]) == 31
    dow_star = len(spec["dow"]) == 7
    if dom_star and dow_star:
        return True
    if dom_star:
        return dow_ok
    if dow_star:
        return dom_ok
    return dom_ok and dow_ok


PRESETS = {
    "daily_0300": "0 3 * * *",
    "daily_0400": "0 4 * * *",
    "weekly_sun_0300": "0 3 * * 0",
    "weekly_sat_0300": "0 3 * * 6",
    "every_6h": "0 */6 * * *",
}


class Scheduler:
    """管理一组定时任务并在后台线程触发回调。"""

    def __init__(self, data_dir, on_fire):
        self.path = os.path.join(data_dir, "schedule.json")
        self.on_fire = on_fire
        self.jobs = {}
        self.lock = threading.Lock()
        self.stop_ev = threading.Event()
        self.last_fired = {}  # job_id -> "YYYY-MM-DD HH:MM"
        self.load()

    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                self.jobs = {k: v for k, v in d.items() if isinstance(v, dict) and _valid_job(v)}
        except (OSError, ValueError):
            self.jobs = {}
        # next 是持久化的派生值：重新计算，让升级前用错误 weekday 语义算出的 next 自愈
        now = time.time()
        for j in self.jobs.values():
            try:
                j["next"] = next_run(parse_cron(j["cron"]), now)
            except (KeyError, ValueError):
                pass

    def save(self):
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.jobs, f, ensure_ascii=False, indent=1)
            os.replace(tmp, self.path)
        except OSError:
            return False
        return True

    def list(self):
        with self.lock:
            return [dict(v, id=k) for k, v in sorted(self.jobs.items())]

    def put(self, job):
        """新增或更新。job: {id?, cron, mode, roots?, max_read_bps?, enabled?, name?, timezone?}。返回 job dict 或抛 ValueError。"""
        spec = parse_cron(job["cron"])
        jid = str(job.get("id") or ("job_" + time.strftime("%Y%m%d%H%M%S")))
        rec = {
            "id": jid,
            "cron": job["cron"],
            "mode": job.get("mode", "quick"),
            "roots": list(job.get("roots") or []),
            "max_read_bps": int(job.get("max_read_bps") or 0),
            "enabled": bool(job.get("enabled", True)),
            "name": job.get("name") or None,
            "timezone": job.get("timezone") or None,
            "next": next_run(spec, time.time()),
        }
        with self.lock:
            self.jobs[jid] = rec
        self.save()
        return dict(rec)

    def delete(self, jid):
        with self.lock:
            removed = self.jobs.pop(str(jid), None) is not None
        self.save()
        return removed

    def start(self):
        NamedThread(target=self._loop, args=(), daemon=True, name="scheduler").start()

    def stop(self):
        self.stop_ev.set()

    def _loop(self):
        # 对齐到下一分钟边界
        now = time.time()
        time.sleep(60 - (now % 60) + 0.5)
        while not self.stop_ev.is_set():
            try:
                self.tick(time.time())
            except Exception:
                pass
            self.stop_ev.wait(60)

    def tick(self, now):
        tm = time.strftime("%Y-%m-%d %H:%M", time.localtime(now))
        with self.lock:
            jobs = [dict(j) for j in self.jobs.values() if j.get("enabled", True)]
        fired = []
        for j in jobs:
            try:
                spec = parse_cron(j["cron"])
            except ValueError:
                continue
            if matches(spec, now) and self.last_fired.get(j["id"]) != tm:
                self.last_fired[j["id"]] = tm
                fired.append(j)
        # 同一分钟多个任务：按 cron 字符串排序依次入队，避免同时开扫
        fired.sort(key=lambda j: j["cron"])
        for j in fired:
            try:
                self.on_fire(j)
            except Exception:
                pass
        return fired


def _valid_job(v):
    try:
        parse_cron(v["cron"])
        return True
    except (KeyError, ValueError, TypeError):
        return False


def next_run(spec, now):
    """从 now 起找下一次匹配（分钟精度，最多向前看 366 天）。返回 "YYYY-MM-DD HH:MM" 或 None。"""
    t = int(now)
    t -= t % 60
    t += 60
    for _ in range(60 * 24 * 366):
        if matches(spec, t):
            return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))
        t += 60
    return None
