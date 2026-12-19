# Third-Party Notices
# 第三方组件许可声明
#
# Runiu Antivirus 源码采用 MIT License（见 LICENSE）。
# 以下第三方组件随包分发或在运行时下载，各自遵守其上游许可，
# MIT 许可不覆盖这些组件及其数据文件。

## 1. ClamAV（libclamav / freshclam / clamd）

- 上游：https://github.com/Cisco-Talos/clamav
- 许可：GPL-3.0（ClamAV 0.103 起从 GPLv2 迁移至 GPLv3）
- 随包形式：`fpk/app/cav/` 下的库文件与种子病毒库（main.cvd / daily.cvd）
- 病毒库版权归 Cisco Talos 及相应提交者所有；库内容随 daily 更新变化，
  正式再分发前应核对实际版本的版权声明。

## 2. YARA-X（yr）

- 上游：https://github.com/VirusTotal/yara-x
- 许可：BSD-3-Clause
- 随包形式：`fpk/app/yara/yr`（静态链接 CLI，约 31 MB）与种子规则集 `seed.yarc`

## 3. YARA-Forge 规则合集

- 上游：https://github.com/YARAHQ/yara-forge
- 许可：GPL-3.0
- 随包形式：种子规则集（约 1.1 万条）；运行时经「更新」从 GitHub Releases 拉取新版
- 注意：合集内每条规则可能另有各自声明，引擎许可不自动覆盖单条规则。

## 4. SaneSecurity 第三方签名库（可选开启）

- 上游：https://sanesecurity.com 及其镜像
- 许可：各库遵循其各自上游许可（参见 clamd.py THIRD_PARTY_CATALOG 所列库）
- 随包形式：不随包；用户开启「增强防护」后随更新拉取

## 5. Kaspersky KVRT（可选开启，不随包分发）

- 上游：https://www.kaspersky.com/downloads/free-virus-removal-tool
- 许可：Kaspersky Freeware License（许可条款以官方下载页为准）
- 分发方式：**不随本应用包分发**。用户在设置页开启引擎时，
  由应用从 Kaspersky 官方直链（devbuilds.s.kaspersky-labs.com）下载原始安装包；
  下载与扫描前用户必须明确同意 Kaspersky 的 End User License Agreement、
  Privacy Policy 与 Kaspersky Security Network Statement（应用内弹窗二次确认，
  不会静默代签；可随时撤回同意）。

## 6. 开发与构建期工具（不出现在发布物中）

- Vue / Vite / esbuild — MIT
- Playwright（测试截图）— Apache-2.0
- Python 标准库 — PSF License
