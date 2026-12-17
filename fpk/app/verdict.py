#!/usr/bin/env python3
"""Runiu Antivirus（儒牛安全） · 多引擎裁决模型（《多引擎整合方案》文末《裁决模型》）。

原则：
1. 不投票，按证据强度加权：KVRT 报毒和启发式命中不是一回事，三个弱信号不等于一个强信号，但可以叠加成可疑。
2. 证据不对称："报毒"是强证据；"没报毒"只是弱证据——引擎没查到不等于文件安全。
   干净结论只能来自信任证据（白名单/签名/已知文件库），不能来自"所有引擎都没报"。
3. 四态：恶意 / 可疑 / 干净 / 未知。无任何证据命中的新文件是"未知"，UI 不显示成绿色安全，只是不告警。
4. 硬规则优先于分数，分数只处理灰色地带。

本模块是纯函数（无 IO、无全局状态），engine.py 把各引擎产出转成 Evidence 喂进来。
"""
from dataclasses import dataclass, field
from typing import Iterable

VERDICT_MALICIOUS = "malicious"
VERDICT_SUSPICIOUS = "suspicious"
VERDICT_CLEAN = "clean"
VERDICT_UNKNOWN = "unknown"
VERDICT_CONFLICT = "conflict"  # 硬规则 2：官方白名单文件被报恶意 → 冲突告警，等人工确认

THRESHOLD_MALICIOUS = 70
THRESHOLD_SUSPICIOUS = 30

# 评分表（初始值，上线后按误报/漏报样本调；方案文档表格）
SCORES = {
    # 恶意证据（加分）
    "hash_blocklist": 100,
    "kvrt": 90,
    "clamav_official": 80,
    "cymru_high": 70,        # 检出率 ≥30%
    "clamav_thirdparty": 50,
    "yara_high": 40,
    "tampered_system": 40,   # 系统路径文件哈希不在白名单（疑似篡改）
    "ml": "prob*40",         # ML 概率 p → p×40
    "heuristic": 15,         # 每条 +15，上限 +30
    # 信任证据（减分）
    "allow_fnos": -60,
    "allow_fpk": -50,
    "allow_dpkg": -50,
    "cymru_circl_trust": "trust",  # trust ≥80 → -30；50–80 按比例
    "pe_signed": -20,
    "allow_user": -100,
}
HEURISTIC_CAP = 30


@dataclass
class Evidence:
    """一条证据。kind: malicious（加分）/ trust（减分）。"""
    source: str            # SCORES 的 key 或自定义（如 'yara:RuleName' 归一到 'yara_high'）
    kind: str              # 'malicious' | 'trust'
    label: str             # UI 展示文案（如 'ClamAV 官方库 · Eicar-Test-Signature'）
    score: int = 0
    engine: str = ""       # 来源引擎：clamav / yara / heuri / kvrt / ml / hash / allow ...
    detail: str = ""
    official: bool = False  # 硬规则 1：KVRT / ClamAV 官方库 → True，白名单不能压到可疑以下
    trusted_allow: bool = False  # 硬规则 2：fnOS 镜像 / fpk 签名包白名单 → True
    floor_suspicious: bool = False  # 最低可疑（PUA）：信任证据不能压到干净，但不算「报毒」


def _score_of(source, value=None):
    s = SCORES.get(source)
    if s is None:
        return 0
    if s == "prob*40":
        if value is None:
            return 0
        try:
            p = max(0.0, min(1.0, float(value)))
        except (TypeError, ValueError):
            return 0
        return int(round(p * 40))
    return int(s)


def trust_score(trust):
    """CIRCL hashlookup:trust（0–100，50=无意见）→ 减分。≥80 → -30；50–80 线性 -0~-30；<50 → 0。"""
    try:
        t = float(trust)
    except (TypeError, ValueError):
        return 0
    if t >= 80:
        return -30
    if t > 50:
        return -int(round((t - 50) / 30 * 30))
    return 0


@dataclass
class Verdict:
    verdict: str
    score: int
    evidences: list = field(default_factory=list)
    reasons: list = field(default_factory=list)   # 人话裁决理由：哪层压制/提升/硬规则触发
    official_hit: bool = False
    conflict: bool = False
    user_trusted: bool = False

    def to_dict(self):
        return {
            "verdict": self.verdict, "score": self.score,
            "evidences": [{"source": e.source, "kind": e.kind, "label": e.label, "score": e.score,
                           "engine": e.engine, "detail": e.detail, "official": e.official} for e in self.evidences],
            "reasons": self.reasons, "official_hit": self.official_hit, "conflict": self.conflict,
            "user_trusted": self.user_trusted,
        }


def adjudicate(evidences: Iterable[Evidence]) -> Verdict:
    """把一组证据裁决成四态 + 分数 + 理由。纯函数。"""
    evs = [e for e in evidences if e]
    if not evs:
        return Verdict(VERDICT_UNKNOWN, 0, reasons=["没有任何引擎命中，也不在信任库：未知（不等于安全）"])
    mal = [e for e in evs if e.kind == "malicious"]
    tru = [e for e in evs if e.kind == "trust"]
    official = [e for e in mal if e.official]
    trusted_allow = [e for e in tru if e.trusted_allow]
    user_trusted = any(e.source == "allow_user" for e in tru)

    score = 0
    reasons = []
    # 恶意证据累加；启发式封顶
    heur_sum = 0
    for e in mal:
        if e.source == "heuristic":
            heur_sum += abs(e.score)
        else:
            score += abs(e.score)
    if heur_sum:
        capped = min(heur_sum, HEURISTIC_CAP)
        score += capped
        reasons.append("启发式 %d 条 +%d（封顶 %d）" % (sum(1 for e in mal if e.source == "heuristic"), capped, HEURISTIC_CAP))
    for e in mal:
        if e.source != "heuristic":
            reasons.append("%s +%d" % (e.label, abs(e.score)))
    # 信任证据累加（减分）
    for e in tru:
        score += e.score if e.score < 0 else _score_of(e.source)
        reasons.append("%s %d" % (e.label, e.score if e.score < 0 else _score_of(e.source)))
    # 硬规则 2：官方白名单文件被任一引擎报恶意 → 冲突告警
    if trusted_allow and any(e.kind == "malicious" and abs(e.score) >= SCORES["clamav_thirdparty"] for e in mal):
        names = "、".join(sorted({e.label for e in trusted_allow}))
        hit = "、".join(sorted({e.label for e in mal if abs(e.score) >= 50}))
        reasons.insert(0, "硬规则②：信任库文件（%s）被报毒（%s）→ 冲突告警，疑似误报或供应链投毒，请人工确认，不自动隔离/放行" % (names, hit))
        return Verdict(VERDICT_CONFLICT, score, evs, reasons, official_hit=bool(official), conflict=True, user_trusted=user_trusted)
    # 阈值
    if score >= THRESHOLD_MALICIOUS:
        v = VERDICT_MALICIOUS
    elif score >= THRESHOLD_SUSPICIOUS:
        v = VERDICT_SUSPICIOUS
    elif tru:
        v = VERDICT_CLEAN
        reasons.append("有信任证据且分数 < %d → 干净" % THRESHOLD_SUSPICIOUS)
    else:
        v = VERDICT_UNKNOWN
        reasons.append("无信任证据 → 未知（不等于安全）")
    # 硬规则 1：KVRT / ClamAV 官方库报毒 → 最低可疑，白名单/CIRCL/签名只能从恶意降到可疑
    if official and v in (VERDICT_CLEAN, VERDICT_UNKNOWN):
        v = VERDICT_SUSPICIOUS
        reasons.insert(0, "硬规则①：官方库报毒（%s）不被信任证据压到可疑以下 → 可疑待确认" % "、".join(e.label for e in official))
    # PUA 等Floor 可疑证据：信任证据不能压到干净
    if v == VERDICT_CLEAN and any(e.floor_suspicious for e in mal):
        v = VERDICT_SUSPICIOUS
        reasons.append("PUA 命中不被信任证据压到干净 → 可疑待确认")
    # 硬规则 3：用户手动信任只压制可疑级；官方库报毒重新告警并提示曾手动信任
    if user_trusted and official and v == VERDICT_SUSPICIOUS:
        reasons.append("硬规则③：该文件曾被手动信任，但官方库报毒 → 重新告警")
    if v == VERDICT_CLEAN and not tru:
        v = VERDICT_UNKNOWN
    return Verdict(v, score, evs, reasons, official_hit=bool(official), conflict=False, user_trusted=user_trusted)


# ---- 证据构造辅助：各引擎在 engine.py 里调用 ----

def ev_hash_blocklist(label="", detail=""):
    return Evidence("hash_blocklist", "malicious", label or "本地哈希黑名单", SCORES["hash_blocklist"], "hash", detail, official=True)


def ev_kvrt(label="", detail=""):
    return Evidence("kvrt", "malicious", label or "KVRT 报毒", SCORES["kvrt"], "kvrt", detail, official=True)


def ev_clamav(signature, thirdparty=False, pua=False):
    """ClamAV 命中。PUA 命中记 suspicious 证据（分值取第三方档），第三方库命中取 50 档。"""
    if pua:
        # PUA 命中记 suspicious 证据：不受信任证据压到干净（floor_suspicious），但不触发冲突告警（official=False）
        return Evidence("clamav_thirdparty", "malicious", "ClamAV PUA · %s" % signature, 30, "clamav", signature, official=False, floor_suspicious=True)
    if thirdparty:
        return Evidence("clamav_thirdparty", "malicious", "ClamAV 第三方库 · %s" % signature, SCORES["clamav_thirdparty"], "clamav", signature, official=False)
    return Evidence("clamav_official", "malicious", "ClamAV 官方库 · %s" % signature, SCORES["clamav_official"], "clamav", signature, official=True)


def ev_yara(rule, sev="medium", desc=""):
    s = SCORES["yara_high"] if sev == "high" else (20 if sev == "medium" else 10)
    return Evidence("yara_high", "malicious", "YARA %s · %s" % (sev, rule), s, "yara", desc or rule)


def ev_heuristic(rule, desc=""):
    return Evidence("heuristic", "malicious", "启发式 · %s" % rule, SCORES["heuristic"], "heuri", desc)


def ev_ml(prob, model=""):
    return Evidence("ml", "malicious", "ML 模型 p=%.2f%s" % (prob, (" · " + model) if model else ""), _score_of("ml", prob), "ml", model)


def ev_tampered(path=""):
    return Evidence("tampered_system", "malicious", "系统路径文件不在白名单（疑似篡改）%s" % (path or ""), SCORES["tampered_system"], "allow", path)


def ev_allow_fnos(path=""):
    return Evidence("allow_fnos", "trust", "fnOS 官方镜像白名单", SCORES["allow_fnos"], "allow", path, trusted_allow=True)


def ev_allow_fpk(app=""):
    return Evidence("allow_fpk", "trust", "签名应用包文件 %s" % (app or ""), SCORES["allow_fpk"], "allow", app, trusted_allow=True)


def ev_allow_dpkg(pkg=""):
    return Evidence("allow_dpkg", "trust", "系统包校验一致 %s" % (pkg or ""), SCORES["allow_dpkg"], "allow", pkg)


def ev_circl(trust, label="CIRCL hashlookup"):
    s = trust_score(trust)
    return Evidence("cymru_circl_trust", "trust", "%s trust=%s" % (label, trust), s, "cloud", "")


def ev_pe_signed(publisher=""):
    return Evidence("pe_signed", "trust", "PE 签名有效 · %s" % (publisher or ""), SCORES["pe_signed"], "sig", publisher)


def ev_allow_user(note=""):
    return Evidence("allow_user", "trust", "用户手动信任", SCORES["allow_user"], "user", note)
