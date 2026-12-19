<div align="center">

<img src="fpk/app/ui/runiu-desktop-orange.svg" alt="Runiu Antivirus" width="72" height="72">

# Runiu Antivirus（儒牛安全）

**NAS 上的杀毒软件，为飞牛 fnOS 而生**

给家庭和小团队的共享文件加一道专业防线：三引擎检测 · 文件落地即扫 · 隔离与恢复 · 不提权、不开端口、不碰系统

[![CI](https://github.com/pm-parker/runiu-security/actions/workflows/ci.yml/badge.svg)](https://github.com/pm-parker/runiu-security/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-4.2.17-blue)](fpk/manifest)
[![fnOS](https://img.shields.io/badge/fnOS-%E2%89%A5%201.2.1202-1f6feb)](fpk/manifest)
[![Tests](https://img.shields.io/badge/tests-506%20py%20%C2%B7%2084%20js-brightgreen)](tests/)

[安装](#安装) · [界面一览](#界面一览) · [安全模型](#安全模型) · [性能实测](#性能实测) · [参与开发](#参与开发)

</div>

---

## 它是什么

**Runiu Antivirus 是一款装在飞牛 fnOS 应用中心里的杀毒软件。**

它面向把 NAS 当作家庭数字资产中枢的人——照片、影片、账单、备份、工作文件都存在上面，通过共享目录在手机、电脑、电视之间流转。它做的事和 Windows 上的杀毒软件一样：看着这些文件进出，把恶意软件拦下来、隔离掉、让你能追溯和恢复。区别是它为 NAS 而设计：只读你的文件、不提权、不联网上传、资源占用低到可以 24 小时常驻。

> 一句话：**Windows 电脑有杀毒软件，飞牛 NAS 现在也有了。**

## 为什么 NAS 需要它

### 行业现状：NAS 的安全防护基本是空白

主流 NAS 方案（群晖、威联通、飞牛）都提供了快照、RAID、异地备份——这些都是**数据完整性**手段，防的是硬盘坏和误删除。但它们不识别恶意软件：勒索软件加密完文件，快照照常备份加密后的版本；木马进入共享目录，RAID 会忠实地镜像它到每一块盘。

专业防护在 NAS 上普遍是这几种做法，各有缺口：

| 做法 | 代表 | 缺口 |
|---|---|---|
| 系统自带文件服务器防毒 | 群晖 Antivirus Essential | 引擎老（ClamAV 单引擎）、只扫共享目录、无实时落地监控、UI 粗糙 |
| 开 Docker 自己跑 clamd | 技术玩家的做法 | 要会写 docker-compose；没有 UI、没有隔离区闭环、没有授权边界；容器逃逸风险 |
| SSH 进 NAS 手动扫 | 极少数人 | 不可持续，没有普通人会用 |
| 什么都不做 | **绝大多数用户** | 裸奔 |

### 飞牛用户的真实困境

飞牛 fnOS 近两年增长最快的正是家庭和小微团队用户，他们把 NAS 放在**最需要信任的位置**：全家的照片同步、Time Machine 备份、公司文档共享。但飞牛应用中心至今没有一个原生的安全应用——

- **文件从四面八方进来**：微信传的压缩包、网盘下载的安装程序、朋友拷贝的电影、爬虫抓的数据集，没有人知道里面混着什么
- **一台中毒，全家中招**：Windows 电脑中了勒索软件会全盘加密，而 NAS 共享目录往往是电脑的映射盘——勒索软件顺着 SMB 就把 NAS 上的备份一起加密了
- **事后没有任何线索**：真出了事，用户既说不清文件是什么时候进来的，也没有检出记录、没有隔离现场

### 所以做了 Runiu

把专业杀毒软件的完整闭环——**检测 → 告警 → 隔离 → 恢复 → 追溯 → 自动更新**——做成一个飞牛原生应用：

| | |
|---|---|
| **三引擎交叉检测** | ClamAV 病毒库 + YARA-X 行为规则 + Kaspersky Anti-Virus（可选，官方 KVRT），外加 8 条内置启发式规则 |
| **文件落地即扫** | 不是等周末全盘扫，而是文件进入授权目录的几秒内就送检；引擎短暂离线也不漏，自动补扫 |
| **威胁可追溯** | 每条检出记录引擎、规则、风险等级、SHA-256；隔离前校验完整性，恢复不覆盖同名文件 |
| **一个按钮更新** | 三家引擎的病毒库/规则一次检查、一次更新，整合成一条更新日志 |
| **零特权承诺** | 非 root、无网络端口、写路径仅限自己的数据目录、扫描只读用户文件——详见[安全模型](#安全模型) |

<div align="center">

<img src="docs/screenshots/overview.png" alt="Runiu Antivirus 总览：防护状态、上次扫描、待处置威胁" width="820">

<sub>总览：防护状态与待处置威胁一目了然</sub>

</div>

---

## 界面一览

| | |
|---|---|
| <img src="docs/screenshots/scan.png" alt="扫描中心" width="400"> | <img src="docs/screenshots/threats.png" alt="威胁记录" width="400"> |
| **扫描中心**：快速/全盘/指定目录/定时，真实进度与逐文件发现 | **威胁记录**：检出明细、风险分级、隔离/忽略/信任，翻页与批量操作明确作用范围 |
| <img src="docs/screenshots/update.png" alt="更新" width="400"> | <img src="docs/screenshots/plans.png" alt="定时计划" width="400"> |
| **更新**：引擎与病毒库版本状态，一个按钮全部检查更新 | **定时计划**：每日/每周自动扫描 |

九个页面：总览、扫描中心、定时计划、目录防护、威胁记录、隔离区、设置、更新、关于。响应式布局覆盖桌面到手机（5 档断点），嵌入飞牛桌面时自动切换原生直角风格。

---

## 功能细节

<details>
<summary><b>三引擎与启发式规则</b>（点击展开）</summary>

| 引擎 | 擅长 | 默认 | 资源 |
|---|---|---|---|
| **ClamAV** | 已知病毒、木马、蠕虫的签名库检测；可开启 SaneSecurity 第三方增强库与 PUA 检测 | 开 | 常驻进程，空闲 30 分钟自动回收 |
| **YARA-X** | 行为特征规则匹配（YARA-Forge 合集，1.1 万+ 规则），擅长新家族与变形样本 | 开 | 按需启动，批处理 2048 文件/次 |
| **Kaspersky Anti-Virus** | 卡巴斯基官方 KVRT 引擎；开启时从官方直链下载（约 165 MB） | 关 | 按需启动 |
| **启发式规则** | 双扩展名伪装、勒索信、autorun、隐藏可执行、下载器脚本、Office 宏自启、Linux 持久化、PE 文件提示 | 开 | 纯 Python，零依赖 |

Kaspersky 需要你同意其 End User License Agreement、Privacy Policy 与 KSN Statement 三份协议后才会实际扫描——KSN 会将检测到的对象信息发送给 Kaspersky，这一步必须由你明确确认，不会静默代签，可随时撤回。

</details>

<details>
<summary><b>落地实时监控的三层补扫</b>（点击展开）</summary>

- **inotify 溢出补扫** — 内核事件队列溢出时，按修改时间回溯 15 分钟增量补扫（上限 2 万文件）
- **引擎冷启动补扫** — ClamAV 拉起期间的落地文件进待补队列，引擎就绪后重扫
- **Kaspersky 异步补扫** — 主引擎未命中的文件攒批送 Kaspersky 复检，结果作为任务出现在扫描中心

只监控你在飞牛「应用访问权限」里授权的目录；未授权时首页横幅引导授权。

</details>

<details>
<summary><b>威胁记录与隔离区</b>（点击展开）</summary>

- **威胁记录**：检出含引擎、规则名、风险等级、路径与 SHA-256；按状态筛选；翻页 + 批量操作明确标注范围（本页/所选/全部筛选结果），确认框列出前 5 个文件名
- **隔离**：文件加 `.runiu` 后缀移入隔离区，移动后校验完整性，不一致自动回滚；隔离区被扫描器排除，不会重复检出
- **恢复 / 删除**：恢复不覆盖同名文件；彻底删除二次确认
- **信任**：按 SHA-256 白名单，只压制可疑级提示；官方库报毒仍会告警

</details>

<details>
<summary><b>统一更新</b>（点击展开）</summary>

「更新」页展示引擎版本（ClamAV / YARA-X / Kaspersky 各自是否最新）与病毒库版本（ClamAV daily/main、YARA-Forge 规则集、Kaspersky 数据库），一个「检查并更新」按钮完成全部；每次更新一条整合日志，逐引擎标注结果。默认每日 03:30 / 03:45 自动更新。

</details>

---

## 安全模型

Runiu 以**最小权限**为设计前提，而不是事后加固。

**运行身份**
- 以飞牛包用户运行，启动时校验 euid ≠ 0，root 直接拒启
- 唯一写路径是自己的数据目录（`/vol1/@appdata/runiu-security/`），不得落在 `/tmp`、`/home`、`/etc` 等系统目录
- 用户文件只在用户明确确认后由隔离模块移动，扫描过程只读

**网络**
- 不监听任何 TCP/UDP 端口；HTTP 服务只在 unix socket 上，权限 0660
- 出站仅限更新：`database.clamav.net`（病毒库）、`github.com`（YARA 规则）、`devbuilds.s.kaspersky-labs.com`（仅开启 Kaspersky 时）
- 不做云查询、不上传文件、不收集遥测——`cloud_intel` / `network_protection` 能力声明均为 `false`

**飞牛平台集成**
- 申请的 API 权限仅 `trim.file.userAccess / sharedAccess / userAcl / path`——只用来读授权目录
- 卸载应用即清空授权，不留残留访问权

---

## 性能实测

真机数据（fnos-testbox，2 核 3.9 GB；fnos-heiyu，16 核 94 GB），详见[性能盘点报告](docs/2026-12-18-performance-inventory.md)。

| 指标 | 实测 |
|---|---|
| 全盘 3035 文件 | 137 s，ClamAV / YARA / Kaspersky 全覆盖，0 错误 |
| YARA-X 批处理流水线 | 3000 文件 2.12 s → 0.58 s（−73%） |
| YARA-X 引擎本身 | 11,873 条规则扫 4634 文件（63 MB）≈ 0.8 s，内存约 50 MB |
| server.py 常驻内存 | 43–75 MB（2 核测试机） |
| 首页 overview 响应 | 30–40 ms（2 核测试机）；9–27 ms（16 核生产机） |
| watcher.py | 19 MB |

---

## 安装

### 系统要求

- 飞牛 fnOS **≥ 1.2.1202**（应用中心安装时硬校验）
- x86_64
- 无需 root，无需开启任何系统特权
- ClamAV / YARA-X 引擎与种子病毒库随包内置（安装包约 143 MB），安装后离线即可扫描；Kaspersky 开启时另下载约 165 MB

### 步骤

1. 从 [Releases](../../releases) 获取 `.fpk` 安装包，在飞牛应用中心「手动安装」
2. 打开应用，按首页横幅引导到「应用访问权限」，勾选要保护的目录
3. 建议先跑一次**快速扫描**；需要更强检测可在设置页开启 Kaspersky

---

## 架构

<details>
<summary><b>技术架构与开发</b>（点击展开）</summary>

```
fnOS 应用中心 ──安装──▶ runiu-security.fpk
                            │
              ┌─────────────┼─────────────┐
              ▼             ▼             ▼
         server.py     watcher.py     clamd（常驻）
        Python 单进程   inotify 子进程   ClamAV 守护
         unix socket   JSONL spool
              │
    ┌─────────┼──────────┬───────────┐
    ▼         ▼          ▼           ▼
  engine.py  engine_yara engine_kvrt  quarantine
  启发式+调度  yr CLI     KVRT for     隔离/恢复
  +哈希黑名单  (YARA-X)   Linux
```

- **后端**：纯 Python 3 标准库，无第三方 pip 依赖；单进程 + 1 个 watcher 子进程
- **前端**：Vue 3.5 + Vite 6，**零 UI 库**（组件与图标全部手写），构建产物不到 1 MB
- **数据**：全部 JSON / JSONL，无数据库服务；SQLite 仅用于可选的增量扫描索引
- **测试**：506 个 Python 用例 + 84 个 Node 用例，CI 四阶段（后端 / 隔离 e2e / 前端 / 打包）

```bash
git clone https://github.com/pm-parker/runiu-security.git
cd runiu-security

# 后端测试（含真实 ClamAV + YARA-X 沙箱）
python3 -m unittest discover -s tests -v

# 前端
cd ui-src && npm ci && npm run build
node --test tests/*.test.mjs

# 打包（需 fnpack 开发者证书）
scripts/deploy.sh --release
```

详见 [docs/](docs/)：性能盘点报告、扫描性能实验方案、架构决策记录。

</details>

---

## License

项目源码采用 [MIT](LICENSE)。随包第三方组件分别遵守其上游许可，详见 [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md)：

- [ClamAV](https://github.com/Cisco-Talos/clamav) — GPL-3.0
- [YARA-X](https://github.com/VirusTotal/yara-x) — BSD-3-Clause
- [YARA-Forge](https://github.com/YARAHQ/yara-forge) 规则合集 — GPL-3.0
- [Kaspersky KVRT](https://www.kaspersky.com/downloads/free-virus-removal-tool) — Kaspersky Freeware License，**不随包分发**，用户开启时从官方直链下载，须同意 EULA / Privacy Policy / KSN Statement

---

<div align="center">

**[Runiu Antivirus](https://github.com/pm-parker/runiu-security)** · Made for fnOS

</div>
