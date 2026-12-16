"""U3：/overview 不重复读取整份历史日志。

_history(limit) 改为从文件尾部倒序分块读。本测试锁定：
① 语义与旧 readlines()[-limit:] 等价（顺序、条数、空行过滤、坏 JSON 容错）
② 大文件只读末尾（用读取字节数断言，不靠计时）
③ 文件不存在 / 空 / limit<=0 → []
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_CACHE = os.path.expanduser("~/.cache")
os.makedirs(_CACHE, exist_ok=True)
os.environ.setdefault("TRIM_APPDEST", tempfile.mkdtemp(prefix="u3-app-", dir=_CACHE))
os.environ.setdefault("TRIM_PKGVAR", tempfile.mkdtemp(prefix="u3-var-", dir=_CACHE))
os.environ.setdefault("DEFEND_SOCKET", os.path.join(os.environ["TRIM_PKGVAR"], "app.sock"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fpk" / "app"))

import server  # noqa: E402


def _legacy(path, limit):
    """旧实现，作为对照基准（注意：旧版坏 JSON 会让整批返回 []，这是缺陷，不是契约）"""
    try:
        with open(path, "r", encoding="utf-8") as f:
            lines = f.readlines()[-limit:]
        return [json.loads(x) for x in lines if x.strip()]
    except (OSError, ValueError):
        return []


def _reference(path, limit):
    """新语义的朴素参考实现：全读 + 过滤空行/坏行 + 取末尾 limit 条。倒序分块读必须与它等价。"""
    out = []
    try:
        with open(path, "rb") as f:
            for raw in f.read().split(b"\n"):
                if not raw.strip():
                    continue
                try:
                    out.append(json.loads(raw))
                except ValueError:
                    continue
    except OSError:
        return []
    return out[-limit:] if limit > 0 else []


class _BytesRead:
    """包一层 open，统计底层 read 的字节总量"""

    def __init__(self):
        self.total = 0
        self._open = open  # 先存原 open，否则 patch 后递归

    def wrap(self, path, *a, **kw):
        f = self._open(path, *a, **kw)
        if path != server.HISTORY_FILE:
            return f
        real = f.read
        t = self

        def read(*args):
            r = real(*args)
            t.total += len(r) if isinstance(r, (bytes, str)) else 0
            return r
        f.read = read
        return f


class HistoryTailTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="u3-hist-", dir=_CACHE))
        self.p = self.tmp / "history.jsonl"
        self.p_patch = patch.object(server, "HISTORY_FILE", str(self.p))
        self.p_patch.start()
        self.addCleanup(self.p_patch.stop)

    def _write(self, *lines):
        with open(self.p, "w", encoding="utf-8") as f:
            for ln in lines:
                f.write(ln + "\n")

    def test_equivalent_to_legacy_basic(self):
        # 纯合法行、无空行：必须与旧实现完全一致
        self._write(*[json.dumps({"i": i}) for i in range(50)])
        for limit in (1, 7, 50, 100):
            self.assertEqual(server._history(limit), _legacy(str(self.p), limit), limit)

    def test_equivalent_to_reference_with_blank_and_bad_lines(self):
        # 与新语义参考实现等价
        self._write(json.dumps({"i": 0}), "", "not json", json.dumps({"i": 2}), "   ", json.dumps({"i": 4}))
        for limit in (1, 2, 3, 10):
            self.assertEqual(server._history(limit), _reference(str(self.p), limit), limit)

    def test_bad_json_does_not_poison_whole_batch(self):
        # 旧版：limit=3 时尾 3 行含坏行 → json.loads 抛 → 整批 []。新版：跳过坏行，返回合法记录
        self._write(json.dumps({"i": 0}), "", "not json", json.dumps({"i": 2}), "   ", json.dumps({"i": 4}))
        self.assertEqual(_legacy(str(self.p), 4), [], "旧版尾 4 行含坏行 → json.loads 抛 → 整批 []（对照）")
        self.assertEqual([e["i"] for e in server._history(4)], [0, 2, 4])
        self.assertEqual([e["i"] for e in server._history(2)], [2, 4])
        self.assertEqual([e["i"] for e in server._history(1)], [4])

    def test_order_is_oldest_to_newest(self):
        self._write(*[json.dumps({"i": i}) for i in range(20)])
        self.assertEqual([e["i"] for e in server._history(5)], [15, 16, 17, 18, 19])

    def test_unicode_and_long_lines(self):
        long_path = "/vol1/1000/" + "很长的目录名" * 40
        self._write(*[json.dumps({"i": i, "p": long_path}) for i in range(100)])
        self.assertEqual(server._history(30), _reference(str(self.p), 30))

    def test_missing_or_empty(self):
        self.assertEqual(server._history(50), [])
        self.p.write_text("")
        self.assertEqual(server._history(50), [])
        self.p.write_text("\n\n")
        self.assertEqual(server._history(50), [])

    def test_negative_limit(self):
        self._write(json.dumps({"i": 1}))
        self.assertEqual(server._history(-5), [])

    def test_no_trailing_newline_keeps_last_record(self):
        # 正在写入的最后一行可能还没换行；旧实现 readlines 会把它当一行，新实现也要
        self.p.write_bytes(b'{"i":1}\n{"i":2}\n{"i":3}')
        self.assertEqual([e["i"] for e in server._history(10)], [1, 2, 3])

    def test_only_reads_tail_of_large_file(self):
        rows = [json.dumps({"i": i, "pad": "x" * 200}) for i in range(5000)]
        self._write(*rows)
        size = self.p.stat().st_size
        self.assertGreater(size, 1000 * 1024, "样本要足够大才能区分全读/尾读")
        counter = _BytesRead()
        with patch("builtins.open", side_effect=counter.wrap):
            got = server._history(200)
        self.assertEqual([e["i"] for e in got], list(range(4800, 5000)))
        # 尾读上限：limit 行 + 一个 64KB chunk 的余量；全读会是 ~size
        self.assertLess(counter.total, size // 4, f"读了 {counter.total} 字节 / 文件 {size} 字节，疑似全文读取")

    def test_chunk_boundary_splits_a_line(self):
        # 构造一行正好跨 64KB 边界：确保拼接后仍能正确 split
        pad = "y" * (70 * 1024)
        self._write(json.dumps({"i": 0, "pad": pad}), json.dumps({"i": 1}), json.dumps({"i": 2}))
        self.assertEqual([e["i"] for e in server._history(10)], [0, 1, 2])
        self.assertEqual(server._history(2)[0]["i"], 1)

    def test_many_calls_do_not_accumulate_state(self):
        self._write(*[json.dumps({"i": i}) for i in range(30)])
        a = server._history(10)
        b = server._history(10)
        self.assertEqual(a, b)
        self.assertIsNot(a, b)


if __name__ == "__main__":
    unittest.main()
