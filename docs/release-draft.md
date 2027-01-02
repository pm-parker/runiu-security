# 儒牛安全 · Runiu Antivirus 4.3.0 — 正式版 / Stable release

## 中文

- **全新晴蓝版界面。** 以 Emsisoft Emergency Kit 为蓝本重设计：顶栏分段式 wordmark、主导航实心蓝图标、扫描中心与威胁详情页重排，桌面与手机宽度统一视觉。
- **完整中英双语。** 应用界面、后端提示、安装向导与商店文案全部支持中英切换；新增[英文使用指南](https://github.com/pm-parker/runiu-security/blob/main/README.en.md)。产品名 Runiu Antivirus 在两种语言下保持一致。
- **可选 CVAP 哈希复核。** 在设置中配置个人 API Key 并管理同意状态后，可从威胁详情手动查询文件信誉与多引擎报告。默认关闭，不参与自动扫描或处置。
- **扫描性能与稳定性。** ClamAV 改为并发流水线（线程池喂多个 INSTREAM），大文件（≥10 MiB）限制并发避免拖累小文件；超时文件进入补查队列而非直接判错。修复了真机上 clamd 忙被误判为宕机导致的大量漏检。
- **Kaspersky 按目录分批。** 每批只初始化一次扫描上下文，大目录扫描从小时级降到分钟级。首页新增 KSN 云引擎连接状态。
- **扫描期间禁止安装更新**，避免病毒库/引擎替换与扫描竞争；扫描与更新互斥收口到单锁原子裁决。
- 应用图标回归蓝渐变圆角方 + 白色牛角 R；修复图标透明背景。

**联网与隐私：** ClamAV 和 YARA-X 在本机扫描，默认每日联网更新。Kaspersky 需另行下载并确认协议，KSN 会发送检测对象相关信息。CVAP 查询经同意后通过 HTTPS 发送 SHA-256 和认证密钥，不发送文件、文件名或路径；若服务端响应异常回显密钥，应用会丢弃该响应。本地 `settings.json` 明文保存密钥，历史记录包含查询哈希。撤回同意后如需删除密钥，请另行清除。

**使用前：** 目标平台为 fnOS 1.2.1202 及以上、x86_64，FygoOS 兼容性未验证。请先备份重要数据，核对目录授权并试扫小目录。监控在写入后触发，不阻止文件打开。请检查跳过项和加密压缩包，未检出不等于安全。

[中文指南](https://github.com/pm-parker/runiu-security/blob/main/README.md) · [更新记录](https://github.com/pm-parker/runiu-security/blob/main/CHANGELOG.md)

## English

- **New sky-blue interface.** Redesigned after Emsisoft Emergency Kit: split wordmark in the top bar, solid blue navigation icons, reworked scan center and detection details, consistent visuals across desktop and mobile widths.
- **Full Chinese/English bilingual UI.** The interface, backend messages, setup wizard and store listing all switch between Chinese and English; an [English guide](https://github.com/pm-parker/runiu-security/blob/main/README.en.md) is included. The product name Runiu Antivirus stays the same in both languages.
- **Optional CVAP hash lookups.** After configuring a personal API key and managing consent in settings, request file reputation and multi-engine reports manually from detection details. Off by default; does not drive automatic scanning or remediation.
- **Scan performance and stability.** ClamAV now runs as a concurrent pipeline (thread pool feeding multiple INSTREAM sessions); files ≥10 MiB are throttled so they don't stall small files; timed-out files go to a re-check queue instead of being flagged as errors. Fixed a false "clamd dead" verdict during busy periods that caused widespread missed detections on real devices.
- **Kaspersky batched by directory.** One scan-context initialization per batch; large-folder scans drop from hours to minutes. The home page now shows KSN cloud engine connection status.
- **Updates are blocked while a scan is running**, preventing signature/engine swaps mid-scan; scan/update mutual exclusion is now a single atomic lock decision.
- App icon returns to blue gradient squircle with white horned R; fixed icon transparency.

**Network and privacy:** ClamAV and YARA-X scan locally with daily online updates enabled by default. Kaspersky requires a separate download and acceptance of its terms. KSN shares information about scanned objects. With consent, CVAP requests send the SHA-256 and authentication key over HTTPS, not file contents, names or paths; if a response unexpectedly echoes the key back, the app discards it. The app saves the key in plaintext in `settings.json` and records the queried hash in local history. Clear the key separately to remove it after withdrawing consent.

**Before use:** Target platform: fnOS 1.2.1202 or later on x86_64. FygoOS compatibility is unverified. Back up important data, review folder grants and test a small folder first. Monitoring runs after writes and does not block access. Review skipped files and encrypted archives. No detections does not guarantee safety.

[English guide](https://github.com/pm-parker/runiu-security/blob/main/README.en.md) · [Changelog](https://github.com/pm-parker/runiu-security/blob/main/CHANGELOG.md)

[![Powered by Alma](https://alma.now/badge.svg)](https://alma.now)
