# 超时根因调查（4.2.48 生产机，2026-12-30 14:45–15:00）

## 5 个超时文件的真实身份（av_error_files 新字段，4.2.48 首次落盘）
- `/vol1/1000/临时文件/MAC备份文件/Drive-Syncthing/ 百家号工作/企业百家号/视频挂载表单资料.zip` 20.0MB — 11 条目 / 37MB 展开（pptx/docx）
- `/vol1/1000/临时文件/Downloads/clawdbot-2026.1.24.zip` 20.5MB — **4759 条目** / 36MB 展开，1 个嵌套 .jar
- 其余 3 个是 .apk（Android 包，本身是 zip）

## 决定性测量
- **clamd 单独 INSTREAM 扫 clawdbot zip：45.0s**（扫描并行时测，`/tmp/probe2.py`，正确协议 `zINSTREAM\0`）
- 我们的预算 `_stream_timeout(20.5MB)` = max(30, 20.5/2 × √12) = **34.6s** → 45 > 34.6 → 超时
- **根因**：预算按字节估（2MB/s），clamd 实际开销按**递归展开数**（MaxRecursion 14 对 pptx/docx/jar 再解一层）。两个变量不相关。

## 两次探针误报（已撤回，不要再犯）
1. `zINSTREAM\n` → `UNKNOWN COMMAND`。正确是 `zINSTREAM\0`（null 终止）。我据此说"clamd 主动断连"是假的。
2. `/tmp/instr.py` 用了 `/vol1/@appdata/.../cav/clamd.sock`，真实路径 `/vol1/@appdata/runiu-security/appdata/cav/run/clamd.sock`（有 `run/`）。

## skipped 路径安全（已查证 engine.py `_inspect_post:13-16`）
`skipped` 只 `av_skipped += 1`，不 add `_av_clean`，record 只在 `clean` 时触发 → 35GB .ova 超限不会进缓存。

## 两个真实的漏报/误报点（待修）
1. **MaxScanSize 400M 截断 → clamd 返回 `stream: OK`，无任何提示** → 我们当 clean 写进缓存 → zip 第 401MB 后的 payload 永久免检。需实测 clamd 截断时的真实响应文本。
2. **没有 `partial` 结论**：verdict ∈ {clean, infected, skipped, unavailable, error}，"扫了一部分"没位置 → 截断要么伪装 clean（漏报），要么伪装 error（假阳性 + 补查永远清不掉）。

## 用户 (m06385) 提的威胁模型
压缩包炸弹三路径：超大单层（MaxFileSize 挡）、嵌套爆炸（MaxRecursion 挡）、条目洪水（MaxFiles 10000 挡）。clamd 的闸门都在，问题是我们怎么解读闸门关上后的结论。

## 定案方向（未实现）
- 专业引擎的结论模型是二维：verdict + coverage ∈ {full, partial, none}
- 任何被 clamd 限制截断的文件**永不进缓存**
- 超时模型：接收阶段不设 per-file 超时，改全局无进展检测（600-900s 内 12 线程零完成）；超时文件标 partial 不标 error
- 需先实测：clamd MaxScanSize 截断时响应文本；MaxFiles 达到是否只在日志
