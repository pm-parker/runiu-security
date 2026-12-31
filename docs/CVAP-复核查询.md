# CVAP 复核查询（仅 SHA-256）

> Issue [#99](https://github.com/pm-parker/runiu-security/issues/99) · 模块 `fpk/app/cvap.py`

## 这是什么

本地引擎（ClamAV / KVRT / YARA）结论不一致、或你想给某个文件找**第二意见**时，用它的哈希去**国家计算机病毒协同分析平台（CVAP）**查**已经存在**的分析报告。

它**不是**云扫描：不上传文件、不触发平台分析，只查报告。

## 硬边界（请勿在后续迭代中放宽）

| 约束 | 实现 |
|---|---|
| 只传哈希 | 请求体固定 `{"hash": "..."}`，模块没有任何接收文件 / 文件名 / 路径的参数 |
| 固定官方 HTTPS | `BASE_URL = "https://virus.cverc.org.cn/api"`，常量 |
| 不重定向 | 自定义 `_NoRedirect` handler，任何 3xx 直接报错——防止密钥被带到第三方 |
| 密钥不持久化、不进日志 | 只在调用栈内存活；异常文本只含错误类型名，不含 `reason` 原文（可能回显请求） |
| 失败 / 空 / unknown **不作判定** | 一律 `conclusive: False`；异常也**不**等于「安全」 |
| 不接默认扫描 / 后台 / 处置 | `engine / scheduler / watcher / tasks / guard / api_v1 / server` 均不 import 本模块，有测试锁定 |

## 接口依据

官方文档：<https://virus.cverc.org.cn/#/api/info>（2026-12 抓取）

| 接口 | 方法 | 路径 | 请求体 | 响应 `data` |
|---|---|---|---|---|
| 文件信誉报告 | POST | `/v1/file/report` | `{"hash": "<md5\|sha1\|sha256>"}` | dict：`sha256 / md5 / sha1 / file_name / format / malware_name / size / tags / trust / upload_time / start_time / end_time / total_multiscan / positives_multiscan` |
| 文件多引擎检测报告 | POST | `/v1/file/multiscan/report` | 同上 | list：`[{"name": "ESET-NOD32", "malname": "Undetected", "trust": "unknown"}, ...]` |

- 认证：请求头 `X-API-Key: <apikey>`（官方 Python 示例同款）
- 响应包裹：`{"code": 0, "msg": "", "data": ...}`
- `trust`：`yes` 可信 / `no` 恶意 / `suspicious` 可疑 / `unknown` 未判定
- 平台 `code` 对照表已内置为 `cvap.CODE_TABLE`（0 成功、2 未检索到、3 任务进行中、4 等待扫描、5 超时无结果、-1 权限受限、-2 请求无效、-3 参数错误、-4 超限、-5 系统错误）

## 调用示例

### 命令行（自检 / 手动复核）

```bash
# API Key 走环境变量，不走命令行参数（避免进入 shell history / ps）
CVAP_API_KEY=你的key python3 fpk/app/cvap.py 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
```

输出 JSON + 一行人读摘要，例如：

```
平台信誉 trust=no，病毒名 EICAR-Test-File；多引擎 23/23 检出
```

### Python

```python
import cvap

# 1) 本地文件 → 哈希（流式，不整体读入）
h = cvap.sha256_file("/vol1/share/suspect.exe")

# 2) 一次拉两份报告；单条失败不拖垮另一条
res = cvap.lookup(api_key="你的key", hash_hex=h)
print(cvap.summarize(res))

# 3) 自己解读
rep, ms = res["reputation"], res["multiscan"]
if "error" in rep:
    print("信誉报告查询失败：", rep["error"]["message"])
elif rep["conclusive"]:
    print("平台结论 trust =", rep["trust"])
else:
    print("平台无结论：", rep["reason"], "—— 注意：无结论 ≠ 安全")

for e in ms.get("detected", []):
    print("  检出：%s → %s" % (e["name"], e["malname"]))

# 也可以分开调，失败抛 cvap.CvapError(kind=invalid|network|http|auth|protocol|api)
try:
    cvap.reputation(api_key, h)
except cvap.CvapError as e:
    print("失败：", e.kind, e)   # e 不含 key
```

## 结果语义

```python
# reputation() 返回
{"conclusive": True, "trust": "no", "malware_name": "...", "sha256": "...", ...}
{"conclusive": False, "reason": "trust=unknown"}   # 平台未收录 / 未判定
# multiscan() 返回
{"conclusive": True,  "positives": 23, "total": 23, "detected": [...], "undetected": [...]}
{"conclusive": False, "positives": 0,  "total": 23, "reason": "no_engine_verdict"}
# lookup() 中某条失败
{"reputation": {"error": {"kind": "api", "code": 2, "message": "CVAP: code=2 未检索到数据"}}}
```

**单引擎「检出」判定**（`_is_detected`）：`trust ∈ {no, suspicious}` **或** 给出了真实病毒名（排除 `Undetected / Clean / TimeOut` 等占位词）。官方示例里大量条目 `trust` 都是 `unknown`，病毒名比 `trust` 字段更可信。

## 接 UI 之前（Issue #99 明确留给后续）

- 用户同意：CVAP 是**第三方服务**，首次使用需明示「会把哈希发往 CVERC」并取得同意（参照 `engine_kvrt.set_consent_fn` 的单点闸模式）
- 配额：平台对 API Key 有调用限制，UI 需展示剩余配额 / 限流提示（HTTP 429 → `kind=http`）
- 密钥存储：当前**刻意不实现**持久化；接 UI 时若要「记住 Key」，需走飞牛的凭据存储而非明文配置，并在设置页提供一键清除

## 测试

```bash
python3 -m pytest tests/test_cvap.py -q          # 27 项，全程离线（socket.create_connection 被禁）
```

覆盖：请求体只含 hash、固定 HTTPS 域名、不跟随重定向、key 不进异常/结果、hash/key 格式校验不发网、平台 code 语义、非 JSON / 超大响应、unknown/empty 不判定、检出判定、lookup 容错、**扫描链不 import 本模块**、源码无 key 持久化痕迹。
