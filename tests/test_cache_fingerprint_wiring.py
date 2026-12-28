#!/usr/bin/env python3
"""缓存指纹设置段（B1）在真实启动路径下必须生效（4.2.34 实机验证失败后的回归锚）。

两个 bug 都是「新加的诊断/保障字段在真实启动路径里被丢掉」：
1. engine._cache_capability_settings 用 sys.modules.get("server") 取设置，但 cmd/main 是 `python3 server.py`
   起的 → 进程里是 __main__ 不是 server → 永远 {} → 指纹无设置段 → 关 PUA 扫出 clean 缓存后开 PUA
   重扫，同一文件仍按缓存 clean 跳过。B1 对抗审查项在生产从未生效。
2. api_v1.serialize_scan 的 engineStats 是白名单过滤，40c6d71 加了 av_error_kinds 到 Control.snapshot()
   但没进白名单 → API 永远不返回 → 实机两次扫描 kinds=None。

两处只测了组件没测通路，这里直接测通路。
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "fpk", "app")
sys.path.insert(0, APP)

import engine  # noqa: E402
import api_v1  # noqa: E402


class CapabilitySettingsViaLoader(unittest.TestCase):
    """指纹设置段只认注入的 loader，不认 sys.modules。"""

    def setUp(self):
        self._old = engine._capability_settings_loader
        self.addCleanup(setattr, engine, "_capability_settings_loader", self._old)
        self.eng = engine.Engine(tempfile.mkdtemp())

    def _fingerprint(self):
        return self.eng._cache_meta.fingerprint()

    def test_sys_modules_server_is_ignored(self):
        """真实启动路径：server 不在 sys.modules（它是 __main__）。不得因此去 import/猜。"""
        fake = mock.Mock(settings=mock.Mock(return_value={"av_pua": True}))
        with mock.patch.dict(sys.modules, {"server": fake}), \
             mock.patch.object(engine, "_capability_settings_loader", None):
            self.assertEqual(self.eng._cache_capability_settings(), {})

    def test_injected_loader_feeds_fingerprint(self):
        """设置段真的进指纹：PUA 开关变 → 指纹变。这是 B1 缓存失效保障的充要条件。"""
        engine._capability_settings_loader = lambda: {"av_pua": True, "engine_av": True}
        self.assertEqual(self.eng._cache_capability_settings().get("av_pua"), True)
        fp_on = self._fingerprint()
        self.assertIn('"av_pua": true', fp_on, "指纹必须含设置段")
        engine._capability_settings_loader = lambda: {"av_pua": False, "engine_av": True}
        fp_off = self._fingerprint()
        self.assertIn('"av_pua": false', fp_off)
        self.assertNotEqual(fp_on, fp_off, "PUA 开关变化必须改变指纹，否则缓存失效保障（B1）形同虚设")

    def test_no_loader_yields_all_null_section(self):
        """未注入时指纹是「有段但全 null」——与任何真实设置都不同，但所有真实设置之间不可区分。
        这正是生产 4.2.34 的状态（实机 scan-cache.meta 验证），也就是 B1 失效的根源。记下来防止再退回去。"""
        engine._capability_settings_loader = None
        fp = self._fingerprint()
        self.assertIn('"av_pua": null', fp)
        self.assertIn('"engine_av": null', fp)
        self.assertNotIn('"av_pua": true', fp)
        # 全 null 指纹对「开 PUA」和「关 PUA」两种设置完全一样 → 不能用来区分
        engine._capability_settings_loader = lambda: {"av_pua": True}
        self.assertNotEqual(fp, self._fingerprint(), "有 loader 后指纹必须与全 null 不同，否则 B1 仍失效")

    def test_loader_returning_none_is_safe(self):
        engine._capability_settings_loader = lambda: None
        self.assertEqual(self.eng._cache_capability_settings(), {})

    def test_loader_raising_is_safe(self):
        def boom():
            raise RuntimeError("settings not ready")
        engine._capability_settings_loader = boom
        self.assertEqual(self.eng._cache_capability_settings(), {})

    def test_set_capability_settings_loader_wires_global(self):
        fn = lambda: {"x": 1}  # noqa: E731
        engine.set_capability_settings_loader(fn)
        self.assertIs(engine._capability_settings_loader, fn)


class SerializeScanExposesKinds(unittest.TestCase):
    """serialize_scan 的 engineStats 白名单必须放行 av_error_kinds（真实通路，不是只测 Control.snapshot）。
    白名单现在只有一个来源（engine.STATS_KEYS），这里用真 server 模块当 srv，不用 Mock（Mock 的 srv.engine.STATS_KEYS 不是元组）。"""

    def _serialize(self, engine_stats, state="completed"):
        import server
        t = {"id": "s1", "state": state, "mode": "full", "created_ts": 0,
             "engine_stats": engine_stats, "snapshot": {}}
        with mock.patch.object(server, "scan_status", return_value=None), \
             mock.patch.object(server, "_tasks") as tasks_mod:
            tasks_mod.get.return_value = t
            return api_v1.serialize_scan(server, t)

    def test_kinds_in_terminal_task_pass_through(self):
        out = self._serialize({"av_errors": 3, "av_error_kinds": {"scan:INSTREAM size limit exceeded": 3},
                               "timings": {"total": 1.0}})
        self.assertEqual(out["engineStats"]["av_error_kinds"], {"scan:INSTREAM size limit exceeded": 3})

    def test_timings_still_pass(self):
        out = self._serialize({"timings": {"av": 1.0}})
        self.assertEqual(out["engineStats"]["timings"], {"av": 1.0})

    def test_unknown_keys_still_filtered(self):
        """白名单仍是白名单，不是全放。"""
        out = self._serialize({"_internal": 1, "files_list": [1, 2]})
        self.assertNotIn("_internal", out["engineStats"])
        self.assertNotIn("files_list", out["engineStats"])

    def test_live_snapshot_also_carries_kinds(self):
        """进行中任务：engineStats 来自 live snapshot；Control.snapshot() 里的 kinds 要能到 API。"""
        import server
        ctl = engine.Control([], {}, None, None)
        ctl.note_av_error("scan:stat 失败")
        ctl.note_av_error("unavailable")
        snap = ctl.snapshot()
        self.assertIn("av_error_kinds", snap)
        live = dict(snap)
        live["task_state"] = "running"
        t = {"id": "s2", "state": "running", "mode": "full", "created_ts": 0, "snapshot": {}}
        with mock.patch.object(server, "scan_status", return_value=live), \
             mock.patch.object(server, "_tasks") as tasks_mod:
            tasks_mod.get.return_value = t
            out = api_v1.serialize_scan(server, t)
        self.assertEqual(out["engineStats"]["av_error_kinds"], {"scan:stat 失败": 1, "unavailable": 1})

    def test_live_and_persisted_carry_same_keys(self):
        """回归锚（test_inspect_version.test_stats_round_trip 抓到的）：_on_progress 持久化用的白名单
        与 serialize_scan 用的曾经是两份手抄 → kinds 运行中能看、扫完消失。现在两边都从 engine.STATS_KEYS 取。"""
        import server
        with tempfile.TemporaryDirectory(dir=HERE) as d:
            store = server.tasks.ScanStore(d)
            tid = store.create("custom")["id"]
            ctl = engine.Control([], {}, None, None, scan_id=tid)
            with mock.patch.object(server, "_tasks", store), mock.patch.object(server, "_ctl", ctl), \
                 mock.patch.object(server, "_append_history"):
                ctl.note_av_error("scan:INSTREAM size limit exceeded")
                live = api_v1.serialize_scan(server, store.get(tid))["engineStats"]
                ctl.done = True
                server._on_progress(ctl.snapshot())
                saved = api_v1.serialize_scan(server, store.get(tid))["engineStats"]
        self.assertEqual(set(live), set(saved), "运行中与完成后 engineStats 键集必须一致")
        self.assertEqual(saved.get("av_error_kinds"), {"scan:INSTREAM size limit exceeded": 1})


class StartupDoesNotNukeCache(unittest.TestCase):
    """启动期不可信指纹不得清缓存也不得落盘（4.2.33–4.2.36 真机四轮 cache_hits 全 0 的根因）。

    真实时序：Engine.__init__ → _sync_cache_meta(force=True) 此时 ① clamd 未起、库目录可能还是空的 →
    db_version() 返 None → 'clamav:unknown'；② YARA 规则首次用才编译 → 'yara:missing'；③ settings
    loader 尚未由 server 注入 → 设置段为空。三段全降级 → 与 .meta 里的好指纹不等 → scan_cache.clear()
    + 把降级指纹写回 .meta。之后 _run 里可信比对：降级≠可信 → 再清一遍。缓存永远活不过一次进程。"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.eng = engine.Engine(self.dir)
        self.old_loader = engine._capability_settings_loader
        self.addCleanup(setattr, engine, "_capability_settings_loader", self.old_loader)

    # ---- 指纹可信度判定 ----
    def test_degraded_fingerprints_are_untrusted(self):
        for fp in ("clamav:unknown\nyara:missing\n",                         # 全降级
                   "clamav:28224\nyara:missing\n|{}",                  # YARA 未编译
                   "clamav:unknown\nyara:1:2\n|{}",                    # 库未就绪
                   "clamav:28224\nyara:1:2\n",                        # 设置段缺失（loader 未注入）
                   "clamav:28224\nyara:1:2\n|{}",                  # 设置段空对象
                   "clamav:28224\nyara:1:2\n|{\"a\": null, \"b\": null}",   # 4.2.37 真机：loader 已注入但 settings 未加载 → 形状完整全 null
                   "clamav:28224\nyara:1:2\n|not json",
                   "clamav:28224\nyara:1:2",                           # 只有两段
                   ""):
            self.assertFalse(engine.scan_cache._Meta.is_trusted(fp), fp)
        self.assertTrue(engine.scan_cache._Meta.is_trusted("clamav:28224\nyara:1:2\n|{\"a\": 1}"))
        self.assertTrue(engine.scan_cache._Meta.is_trusted("clamav:28224\nyara:1:2\n|{\"a\": null, \"b\": 0}"),
                        "有任一真实值即可信（0 是真实值，不是缺值）")

    def test_changed_is_false_when_either_side_untrusted(self):
        m = engine.scan_cache._Meta(os.path.join(self.dir, "m"))
        good = "clamav:28224\nyara:1:2\n|{\"engine_av\": true}"
        self.assertFalse(m.changed(good, "clamav:unknown\nyara:missing\n"))                        # 启动：好→降级
        self.assertFalse(m.changed("clamav:unknown\nyara:missing\n", good))                        # 升级后首次可信比对
        self.assertFalse(m.changed(good, "clamav:28224\nyara:1:2\n|{\"engine_av\": null}"))       # 好→全 null（4.2.37 真机形态）
        self.assertTrue(m.changed(good, "clamav:28225\nyara:1:2\n|{\"engine_av\": true}"))      # 真的库变了，才清
        self.assertTrue(m.changed(good, "clamav:28224\nyara:1:2\n|{\"engine_av\": false}"))      # 真的关了引擎，也清

    # ---- 真实时序复现 ----
    def _meta(self):
        with open(self.eng._cache_meta_path) as f:
            return f.read()

    def _seed_cache_and_meta(self):
        self.eng.scan_cache._db["[1,2,3]"] = {"c": "clean", "s": 1, "t": 9e12}
        good = "clamav:28224\nyara:7:8\n|{\"engine_av\": true}"
        with open(self.eng._cache_meta_path, "w") as f:
            f.write(good)
        return good

    def test_degraded_sync_neither_clears_nor_writes(self):
        good = self._seed_cache_and_meta()
        with mock.patch.object(engine.scan_cache._Meta, "fingerprint", return_value="clamav:unknown\nyara:missing\n"):
            self.eng._sync_cache_meta(force=True)
        self.assertEqual(len(self.eng.scan_cache._db), 1, "启动期不得清缓存")
        self.assertEqual(self._meta(), good, "启动期不得用降级指纹覆盖好指纹")

    def test_trusted_sync_after_startup_keeps_cache(self):
        """启动跳过后，_run 里可信同步（与 .meta 一致）→ 不清。"""
        self._seed_cache_and_meta()
        with mock.patch.object(engine.scan_cache._Meta, "fingerprint", return_value="clamav:unknown\nyara:missing\n"):
            self.eng._sync_cache_meta(force=True)                   # 启动期
        good = open(self.eng._cache_meta_path).read()
        with mock.patch.object(engine.scan_cache._Meta, "fingerprint", return_value=good):
            self.eng._sync_cache_meta()                              # _run 开扫前
        self.assertEqual(len(self.eng.scan_cache._db), 1)
        self.assertEqual(self._meta(), good)

    def test_real_startup_path_yields_untrusted_fingerprint(self):
        """不 mock 任何东西，走真实 Engine.__init__：此时 server 尚未注入 loader（server.py 在 Engine 之后才
        set_capability_settings_loader）→ _cache_capability_settings 返 {} → 但 _settings_part 仍输出
        '|{"engine_av": null, …}'（loader 是 bound method，非 None）→ 形状完整全 null。4.2.37 真机
        启动写进 .meta 的就是这份。必须判不可信。"""
        self.assertIsNone(engine._capability_settings_loader)   # 前置：未注入（每个用例独立 Engine，setUp 已清）
        fp = self.eng._cache_meta.fingerprint()
        self.assertTrue(fp.split("\n")[2].startswith("|{"), "设置段形状完整（不是缺失）")
        self.assertIn("null", fp.split("\n")[2])
        self.assertFalse(engine.scan_cache._Meta.is_trusted(fp), "全 null 设置段必须判不可信")

    def test_real_db_changed_still_clears(self):
        """降级保护不能把「真更新了病毒库」也吞掉：双方可信且不同 → 清。"""
        good = self._seed_cache_and_meta()
        new = good.replace("clamav:28224", "clamav:28225")
        with mock.patch.object(engine.scan_cache._Meta, "fingerprint", return_value=new):
            self.eng._sync_cache_meta()
        self.assertEqual(len(self.eng.scan_cache._db), 0)
        self.assertEqual(self._meta(), new)


if __name__ == "__main__":
    unittest.main()
