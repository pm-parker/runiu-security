<div align="center">

# 儒牛安全 · Runiu Antivirus

**简体中文 · [English](README.en.md)**

**面向飞牛 fnOS（国内版）与 FygoOS（海外版）的多引擎 NAS 文件安全防护软件**

[查看版本](https://github.com/pm-parker/runiu-security/releases) · [系统要求](#系统要求) · [快速安装](#快速安装) · [更新日志](https://github.com/pm-parker/runiu-security/releases)

<img src="docs/screenshots/runiu-fnos-fygoos.png" width="460" alt="儒牛安全：ClamAV、YARA-X 和可选的 Kaspersky 本地和云引擎">

</div>

儒牛安全在 NAS 上检查下载、共享和备份目录中的文件，帮助你发现病毒、木马和可疑脚本。一份受感染的安装包即使无法在 NAS 上运行，也可能被其他电脑从共享目录下载并打开。你可以监控新写入的文件，也可以定期检查已有资料。

**首次使用建议保留默认双引擎。** ClamAV 和 YARA-X 随安装包提供，可使用内置检测库离线扫描。需要补充检测时，可按需启用 **Kaspersky 本地和云引擎**。启用前请了解[联网与隐私](#联网与隐私)方面的差异。

## 系统要求

- **fnOS（国内版）**：1.2.1202 及以上，x86_64（64 位 Intel 或 AMD）。标准防护和增强防护使用同一安装包。
- **FygoOS（海外版）**：安装包兼容性和最低系统版本尚待验证，请勿直接套用 fnOS 的版本要求。

| 配置项 | 标准防护（默认） | 增强防护（按需开启） |
| --- | --- | --- |
| 检测组合 | ClamAV + YARA-X | 标准防护 + Kaspersky 本地和云引擎 |
| CPU（最低建议 / 推荐） | 2 核 / 4 核及以上 | 2 核 / 4 核及以上 |
| **整机内存（最低建议 / 推荐）** | **4 GB / 8 GB 及以上** | **8 GB / 16 GB 及以上** |
| 可用磁盘空间（最低建议 / 推荐） | 6 GB / 10 GB 及以上 | 8 GB / 15 GB 及以上 |
| 联网需求 | 更新病毒库及规则时联网 | 还需联网下载组件、使用云端查询 |
| 数据处理 | 文件在 NAS 本机检测 | 本地检测可结合云端信誉信息；会向第三方发送检测对象相关信息 |

> **以上是资源规划建议，尚未经过完整的整机最低配置测试。** 内存指 NAS 物理内存，不是应用常驻占用。磁盘空间不含用户数据和隔离文件。大型压缩包、病毒库重载和并发任务可能需要更多资源。

4 GB 设备建议从双引擎和小目录开始。8 GB 设备如果还在运行虚拟机、容器或视频转码，先观察扫描时的可用内存，再决定是否开启增强防护。首次全盘扫描建议避开备份高峰。

<details>
<summary>查看第三方组件的官方要求</summary>

- [ClamAV 官方建议](https://docs.clamav.net/Introduction.html)：Linux 环境至少 3 GiB 内存，另为应用预留 5 GiB 可用磁盘空间。
- Kaspersky 本地和云引擎（Linux 本地组件官方最低要求）：Intel Pentium 1 GHz 或更高、1 GB 内存、1 GB 可用磁盘空间及互联网连接。

单个组件的要求不能直接相加，也不代表整套软件在 fnOS 上的最低配置。第三方组件支持的操作系统以上游清单为准，项目适配不代表 fnOS 获得厂商认证。

</details>

## 快速安装

本文描述当前源码，具体功能以对应版本说明为准。

1. 在[版本列表](https://github.com/pm-parker/runiu-security/releases)确认有兼容的正式版后，从该版本的 **Assets** 下载 `.fpk`，在飞牛应用中心选择「手动安装」。
2. 打开儒牛安全，在「应用访问权限」中只勾选需要检查的目录，例如下载目录和公共共享目录。
3. 联网时先更新病毒库与规则。离线时可以使用安装包内置的初始库，恢复联网后请及时更新。
4. 扫描一个已授权的小目录，确认任务完成，并检查是否有跳过或无法读取的文件。
5. 为常用目录开启文件监控，另行安排已有资料的首次扫描和定期检查。

## 日常防护

| 场景 | 使用方式 |
| --- | --- |
| 下载或同步新文件 | 开启监控后，授权目录中的新增或变化文件在写入后进入扫描队列。 |
| 定期检查存量资料 | 指定扫描目录或创建计划任务。增量扫描可减少对未变化文件的重复检测。 |
| 发现可疑文件 | 查看路径、命中引擎和规则。需要暂时移出共享目录时可执行隔离；确认误报后可从隔离区恢复。 |
| 维护检测库 | 在更新页面核对病毒库和规则版本。应用版本与检测库版本分别管理。 |

## 检测技术

| 组件 | 检测方式 | 默认状态 |
| --- | --- | --- |
| ClamAV | 使用病毒特征库识别已知恶意文件 | 开启 |
| YARA-X | 使用 YARA-Forge 等规则匹配文件内容与结构特征 | 开启 |
| Kaspersky 本地和云引擎 | 在本机进行补充扫描，联网时可结合 Kaspersky Security Network（KSN）提供的信誉信息 | 关闭 |

内置启发式规则还会提示双扩展名伪装、可疑宏自启动等特征。可疑特征不等于确认感染，请结合文件来源和具体检测结果决定如何处理。

## 联网与隐私

- **CVAP 复核**：默认关闭，独立于扫描。明确同意并配置个人 API Key 后，手动复核通过 HTTPS 向 `virus.cverc.org.cn` 查询已有报告。请求体仅含文件 SHA-256，请求头携带密钥，不发送文件内容、文件名或路径。哈希可能识别已知文件。查不到报告不代表安全。
- **密钥存储**：应用将 CVAP 密钥明文保存在 `settings.json`，本地历史记录包含查询的哈希。请保护应用数据及备份。撤回同意不会删除密钥，需另行清除。详见 [CVAP 复核查询说明](docs/CVAP-复核查询.md)。
- **标准防护**：ClamAV 和 YARA-X 在 NAS 本机分析文件，无需上传原文件进行云端扫描。病毒库与规则默认每日自动联网更新，来源包括 ClamAV 和 GitHub。离线可扫描不等于应用不会联网。
- **增强防护**：Kaspersky 组件需要单独下载。启用前需确认许可协议、隐私政策和 KSN 声明。KSN 会向卡巴斯基发送检测对象相关信息，具体范围以启用时的声明为准。云端服务可达不代表每个文件都经过云端查询。若不允许向第三方发送这类信息，请保持该选项关闭。
- **文件权限**：应用以非 root 身份运行，检查范围受目录授权和文件权限限制。隔离会移动文件，恢复会写回文件，操作前请核对路径和权限。

## 防护范围与限制

**未检出威胁，不等于所有文件都已完整检查。** 加密压缩包、权限不足或扫描限制都可能影响检测范围。若任务中断或有文件被跳过，请核对原因后重新检查。

文件监控在写入后触发检测，不能保证其他设备打开文件前扫描已经完成，也不能阻止受感染的电脑通过共享目录加密文件。请同时保留终端防护、最小共享权限、快照和独立备份。

## 产品界面与支持

[查看产品截图与操作演示](https://github.com/pm-parker/runiu-security/tree/main/docs/screenshots) · [历史性能测试](https://github.com/pm-parker/runiu-security/blob/main/docs/2026-12-18-performance-inventory.md) · [技术文档](https://github.com/pm-parker/runiu-security/tree/main/docs)

- [版本更新记录](https://github.com/pm-parker/runiu-security/releases)：查看版本变化、兼容性和升级说明。存放重要数据的设备请优先使用正式版。
- [反馈使用问题](https://github.com/pm-parker/runiu-security/issues)：请提供应用版本、fnOS 版本、已启用的引擎和复现步骤。公开日志前请移除用户名、私人路径及敏感信息。
- [报告安全漏洞](https://github.com/pm-parker/runiu-security/security/policy)：请按安全政策提交，避免公开披露敏感细节。

## 开源许可

儒牛安全自身源码采用 [MIT 许可证](https://github.com/pm-parker/runiu-security/blob/main/LICENSE)。第三方组件及规则库遵循各自许可，详见[第三方声明](https://github.com/pm-parker/runiu-security/blob/main/THIRD-PARTY-NOTICES.md)。Kaspersky 组件不随安装包分发，不适用本项目的 MIT 许可证。

[![Powered by Alma](https://alma.now/badge.svg)](https://alma.now)
