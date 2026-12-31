# 儒牛安全 · Runiu Antivirus 4.3.0-11 — 草稿 / Unreleased draft

## 中文

- 可在设置中配置 CVAP 个人 API Key 并管理同意状态，从威胁详情手动查询已有报告。此功能默认关闭，不参与自动扫描或处置。
- 修复图标透明背景。安装提示、应用描述、桌面及文件管理器入口采用中英并列文案，另提供英文使用指南。这不代表整个应用界面已英文化。

**联网与隐私：** ClamAV 和 YARA-X 在本机扫描，默认每日联网更新。Kaspersky 需另行下载并确认协议，KSN 会发送检测对象相关信息。CVAP 查询经同意后通过 HTTPS 发送 SHA-256 和认证密钥，不发送文件、文件名或路径。本地 `settings.json` 明文保存密钥，历史记录包含查询哈希。撤回同意后如需删除密钥，请另行清除。

**使用前：** 目标平台为 fnOS 1.2.1202 及以上、x86_64，FygoOS 兼容性未验证。请先备份重要数据，核对目录授权并试扫小目录。监控在写入后触发，不阻止文件打开。请检查跳过项和加密压缩包，未检出不等于安全。

[中文指南](https://github.com/pm-parker/runiu-security/blob/main/README.md)

## English

- Configure a personal CVAP API key and manage consent in settings. Request existing reports manually from detection details. This option is off by default and does not drive automatic scanning or remediation.
- Fix icon transparency. Installation tips, package descriptions, desktop and file manager entries use bilingual text. An English guide is included; this does not imply a fully translated application interface.

**Network and privacy:** ClamAV and YARA-X scan locally with daily online updates enabled by default. Kaspersky requires a separate download and acceptance of its terms. KSN shares information about scanned objects. With consent, CVAP requests send the SHA-256 and authentication key over HTTPS, not file contents, names or paths. The app saves the key in plaintext in `settings.json` and records the queried hash in local history. Clear the key separately to remove it after withdrawing consent.

**Before use:** Target platform: fnOS 1.2.1202 or later on x86_64. FygoOS compatibility is unverified. Back up important data, review folder grants and test a small folder first. Monitoring runs after writes and does not block access. Review skipped files and encrypted archives. No detections does not guarantee safety.

[English guide](https://github.com/pm-parker/runiu-security/blob/main/README.en.md)

[![Powered by Alma](https://alma.now/badge.svg)](https://alma.now)
