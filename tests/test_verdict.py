"""裁决模型单测：覆盖《多引擎整合方案》文末「典型冲突场景」全部条目 + 硬规则 1/2/3 + 四态。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fpk" / "app"))
import verdict as V  # noqa: E402

M, S, C, U, X = (V.VERDICT_MALICIOUS, V.VERDICT_SUSPICIOUS, V.VERDICT_CLEAN, V.VERDICT_UNKNOWN, V.VERDICT_CONFLICT)


class Scoring(unittest.TestCase):
    def test_no_evidence_is_unknown_not_clean(self):
        r = V.adjudicate([])
        self.assertEqual(r.verdict, U)
        self.assertEqual(r.score, 0)

    def test_hash_blocklist_alone_is_malicious(self):
        r = V.adjudicate([V.ev_hash_blocklist()])
        self.assertEqual((r.verdict, r.score), (M, 100))

    def test_heuristic_capped_at_30(self):
        r = V.adjudicate([V.ev_heuristic("r1"), V.ev_heuristic("r2"), V.ev_heuristic("r3"), V.ev_heuristic("r4")])
        self.assertEqual(r.score, V.HEURISTIC_CAP)
        self.assertEqual(r.verdict, S)
        self.assertTrue(any("封顶" in x for x in r.reasons))

    def test_single_heuristic_without_trust_is_unknown_not_suspicious(self):
        # 15 < 30，无信任证据 → 未知（方案：只有 ML 0.75 → 30 可疑；单启发式 15 不告警）
        r = V.adjudicate([V.ev_heuristic("r_double_ext")])
        self.assertEqual(r.verdict, U)

    def test_ml_075_alone_is_suspicious(self):
        r = V.adjudicate([V.ev_ml(0.75, "ember-pe")])
        self.assertEqual((r.verdict, r.score), (S, 30))

    def test_ml_085_plus_yara_is_malicious(self):
        # 方案：YARA 命中 + ML 0.85 + 无信任证据 → 40+34=74，恶意待确认
        r = V.adjudicate([V.ev_yara("Malware_X", "high"), V.ev_ml(0.85)])
        self.assertEqual((r.verdict, r.score), (M, 74))


class HardRules(unittest.TestCase):
    def test_rule1_official_hit_not_pressed_below_suspicious_by_trust(self):
        # 官方库报毒 + 非白名单信任证据（CIRCL/签名/用户）：90-30-20-100=-60 但硬规则① 保证最低可疑
        r = V.adjudicate([V.ev_kvrt(), V.ev_circl(90), V.ev_pe_signed("Microsoft"), V.ev_allow_user()])
        self.assertEqual(r.verdict, S)
        self.assertTrue(r.official_hit)
        self.assertTrue(any("硬规则①" in x for x in r.reasons))
        self.assertTrue(any("硬规则③" in x for x in r.reasons))   # 曾手动信任 + 官方报毒 → 提示

    def test_rule1_circl_and_signature_cannot_make_official_clean(self):
        r = V.adjudicate([V.ev_clamav("Eicar-Test-Signature"), V.ev_circl(95), V.ev_pe_signed("Microsoft")])
        self.assertEqual(r.verdict, S)   # 80-30-20=30 → 可疑（不是干净）
        self.assertTrue(r.official_hit)

    def test_rule2_trusted_allow_reported_malicious_is_conflict(self):
        # 方案典型场景：KVRT 报毒 + 白名单命中 → 冲突告警（fnOS 镜像 / fpk 签名包都算）
        r = V.adjudicate([V.ev_kvrt(), V.ev_allow_fpk("runiu-cleaner:1.1.3")])
        self.assertEqual(r.verdict, X)
        self.assertTrue(r.conflict)
        r2 = V.adjudicate([V.ev_kvrt(), V.ev_allow_fnos("/usr/bin/ls")])
        self.assertEqual(r2.verdict, X)
        self.assertTrue(any("硬规则②" in x for x in r2.reasons))

    def test_rule2_not_triggered_by_pua_only(self):
        # PUA（30 档）不算「报恶意」，不触发冲突告警
        r = V.adjudicate([V.ev_clamav("PUA.Win.Tool.Packer", pua=True), V.ev_allow_fpk("x:1")])
        self.assertEqual(r.verdict, S)
        self.assertFalse(r.conflict)

    def test_rule3_user_trust_only_suppresses_suspicious(self):
        # 启发式 + 用户信任 → 干净
        r = V.adjudicate([V.ev_heuristic("r_windows_binary"), V.ev_allow_user()])
        self.assertEqual(r.verdict, C)
        self.assertTrue(r.user_trusted)
        # 之后官方库报毒 → 可疑 + 提示曾手动信任
        r2 = V.adjudicate([V.ev_clamav("Win.Trojan.X"), V.ev_allow_user()])
        self.assertEqual(r2.verdict, S)
        self.assertTrue(any("硬规则③" in x for x in r2.reasons))


class TypicalScenarios(unittest.TestCase):
    def test_thirdparty_plus_circl90_plus_big_sig_is_clean(self):
        # ClamAV 第三方库报毒 + CIRCL trust 90 + 大厂签名 → 50-30-20=0，干净
        r = V.adjudicate([V.ev_clamav("Sanesecurity.Foxhole.X", thirdparty=True), V.ev_circl(90), V.ev_pe_signed("Microsoft")])
        self.assertEqual((r.verdict, r.score), (C, 0))
        self.assertFalse(r.official_hit)

    def test_cymru_malicious_wins_over_circl_known(self):
        # 云端冲突恶意优先：Cymru ≥30% (+70) vs CIRCL trust 90 (-30) → 40 可疑；加本地哈希黑名单 → 恶意
        cymru = V.Evidence("cymru_high", "malicious", "Team Cymru 检出率 79%", V.SCORES["cymru_high"], "cloud", "", official=False)
        r = V.adjudicate([cymru, V.ev_circl(90)])
        self.assertEqual(r.verdict, S)
        r2 = V.adjudicate([cymru, V.ev_circl(90), V.ev_hash_blocklist()])
        self.assertEqual(r2.verdict, M)

    def test_circl_high_trust_downgrades_heuristic_to_clean(self):
        r = V.adjudicate([V.ev_heuristic("r_script_downloader"), V.ev_heuristic("r_hidden_exe_in_share"), V.ev_circl(95)])
        self.assertEqual(r.verdict, C)
        self.assertTrue(any("CIRCL" in x for x in r.reasons))

    def test_tampered_system_path(self):
        r = V.adjudicate([V.ev_tampered("/usr/bin/ls")])
        self.assertEqual((r.verdict, r.score), (S, 40))

    def test_dpkg_consistent_plus_heuristic_is_clean(self):
        r = V.adjudicate([V.ev_heuristic("r_linux_persistence"), V.ev_allow_dpkg("cron")])
        self.assertEqual(r.verdict, C)

    def test_official_pua_is_suspicious_not_malicious(self):
        r = V.adjudicate([V.ev_clamav("PUA.Win.Packer.Themida", pua=True)])
        self.assertEqual(r.verdict, S)
        self.assertFalse(r.official_hit)

    def test_to_dict_shape(self):
        d = V.adjudicate([V.ev_clamav("X"), V.ev_allow_user()]).to_dict()
        self.assertEqual(set(d), {"verdict", "score", "evidences", "reasons", "official_hit", "conflict", "user_trusted"})
        self.assertEqual(d["evidences"][0]["engine"], "clamav")


if __name__ == "__main__":
    unittest.main()
