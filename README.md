<div align="center">

<img src="fpk/app/ui/runiu-desktop-orange.svg" alt="Runiu Antivirus" width="72" height="72">

# Runiu Antivirus（儒牛安全）

**为飞牛 fnOS 打造的本地文件安全中心**

三引擎恶意软件检测 · 落地实时监控 · 隔离与恢复 · 零特权运行

[![CI](https://github.com/pm-parker/runiu-security/actions/workflows/ci.yml/badge.svg)](https://github.com/pm-parker/runiu-security/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-4.2.17-blue)](fpk/manifest)
[![fnOS](https://img.shields.io/badge/fnOS-%E2%89%A5%201.2.1202-1f6feb)](fpk/manifest)
[![Tests](https://img.shields.io/badge/tests-506%20py%20%C2%B7%2084%20js-brightgreen)](tests/)

[下载安装包](#安装) · [功能总览](#功能总览) · [安全模型](#安全模型) · [性能实测](#性能实测) · [参与开发](#参与开发)

</div>

---

## 为什么是 Runiu

NAS 存着一家人的照片、备份和共享文件——也是勒索软件、挖矿木马和伪装成文档的可执行文件最喜欢落脚的地方。Runiu Antivirus 把一套完整的杀毒软件放进飞牛应用中心：**装上就能用，不开端口、不提权、不碰系统配置，只看你授权给它的目录。**

| | |
|---|---|
| **三引擎交叉检测** | ClamAV 病毒库 + YARA-X 规则引擎 + Kaspersky Anti-Virus，另有 8 条内置启发式规则覆盖勒索信、双扩展名伪装、下载器脚本等 |
| **文件落地即扫** | inotify 实时监控授权目录，文件写入/移动进来几秒内送检；引擎短暂离线也不漏——自动补扫 |
| **威胁可追溯** | 每条检出记录检测引擎、规则版本与文件指纹；隔离前校验完整性，恢复不覆盖同名文件 |
| **一个按钮更新** | ClamAV / YARA-X / Kaspersky 病毒库与引擎一次检查、一次更新，更新日志整合成一条 |
| **零特权** | 非 root 运行，只监听 unix socket，无网络端口，写路径仅限自己的数据目录 |

---

## 功能总览

### 三引擎检测，各司其职

| 引擎 | 擅长 | 默认 | 资源 |
|---|---|---|---|
| **ClamAV** | 已知病毒、木马、蠕虫的签名库检测；可开启 SaneSecurity 第三方增强库与 PUA 检测 | 开 | 常驻进程，空闲 30 分钟自动回收 |
| **YARA-X** | 基于行为特征的规则匹配（YARA-Forge 合集，1.1 万+ 规则），擅长新家族与变形样本 | 开 | 按需启动，批处理 2048 文件/次 |
| **Kaspersky Anti-Virus** | 卡巴斯基官方 KVRT 引擎，检测率最高的主引擎；开启时自动从官方直链下载（约 165 MB） | 关 | 按需启动 |
| **启发式规则** | 8 条内置规则：双扩展名伪装、勒索信、autorun、隐藏可执行、下载器脚本、Office 宏自启、Linux 持久化、PE 文件提示 | 开 | 纯 Python，零依赖 |

Kaspersky 需要你同意其 End User License Agreement、Privacy Policy 与 KSN Statement 三份协议后才会实际扫描——KSN 会将检测到的对象信息发送给 Kaspersky，这一步必须由你明确确认，不会静默代签。可随时在设置页撤回。

### 四种扫描方式

- **快速扫描** — 授权目录中的可执行类文件，深度 6 层，几分钟出结果
- **全盘扫描** — 遍历全部已授权数据卷
- **指定目录** — 任选授权范围内的目录
- **定时计划** — 每日 / 每周自动扫描，内置 cron 调度器不依赖系统 cron

扫描中心统一展示进行中的任务（真实进度、当前文件、实时发现，可暂停/继续/停止）和历史记录。Kaspersky 落地补扫也作为一个任务出现在这里，不占主扫描槽。

### 落地实时监控

文件写入、移动进授权目录的瞬间即被捕获送检。三层保障不漏检：

- **inotify 溢出补扫** — 内核事件队列溢出时，按修改时间回溯 15 分钟增量扫
- **引擎冷启动补扫** — ClamAV 正在拉起时落地的文件进待补队列，引擎就绪后重扫
- **Kaspersky 异步补扫** — 主引擎未命中的文件攒批送 Kaspersky 复检

只监控你在飞牛「应用访问权限」里授权的目录；未授权时首页横幅引导你去授权。

### 威胁记录与隔离区

- **威胁记录**：每条检出含引擎、规则名、风险等级、文件路径与 SHA-256；按状态筛选（待处理 / 已隔离 / 已恢复 / 已忽略 / 已信任）；翻页与批量操作明确标注作用范围——「本页」「所选」「全部筛选结果」，确认框列出前 5 个文件名
- **隔离**：文件加 `.runiu` 后缀移入隔离区，移动后校验完整性，不一致自动回滚；隔离区被扫描器排除，不会重复检出
- **恢复 / 删除**：恢复不覆盖同名文件；彻底删除必须二次确认
- **信任**：按 SHA-256 加入白名单，官方库报毒仍会告警

### 统一更新

「更新」页展示三类版本状态：

1. **引擎版本** — ClamAV / YARA-X / Kaspersky 各自当前版本，是否为最新
2. **病毒库版本** — ClamAV daily/main、YARA-Forge 规则集、Kaspersky 数据库
3. **更新日志** — 每次更新一条整合记录，逐引擎标注结果

一个「检查并更新」按钮完成全部；默认每日 03:30 / 03:45 自动更新。

---

## 界面

| 总览 | 扫描中心 |
|---|---|
| ![总览](docs/screenshots/overview.png) | ![扫描中心](docs/screenshots/scan.png) |

| 威胁记录 | 更新 |
|---|---|
| ![威胁记录](docs/screenshots/threats.png) | ![更新](docs/screenshots/update.png) |

九个页面：总览、扫描中心、定时计划、目录防护、威胁记录、隔离区、设置、更新、关于。响应式布局（1500 / 1000 / 760 / 580 / 365 px 断点），飞牛 OS 原生直角风格，手机端同样可用。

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

真机数据（fnos-testbox，2 核 3.9 GB；fnos-heiyu，16 核 94 GB），详见 [性能盘点报告](docs/2026-12-18-performance-inventory.md)。

| 指标 | 实测 |
|---|---|
| 全盘 3035 文件 | 137 s，ClamAV / YARA / Kaspersky 全覆盖，0 错误 |
| YARA-X 批处理流水线 | 3000 文件 2.12 s → 0.58 s（−73%） |
| YARA-X 引擎本身 | 11,873 条规则扫 4634 文件（63 MB）≈ 0.8 s，内存约 50 MB |
| server.py 常驻内存 | 43–75 MB（2 核测试机） |
| 首页 overview 响应 | 30–40 ms（2 核测试机）；9–27 ms（16 核生产机） |
| watcher.py | 19 MB |
| 100 条检出落盘 | 100 次 fsync → 1 次 |

---

## 安装

### 系统要求

- 飞牛 fnOS **≥ 1.2.1202**（应用中心安装时硬校验）
- x86_64
- 无需 root，无需开启任何系统特权
- ClamAV / YARA-X 引擎与种子病毒库随包内置（安装包约 143 MB），安装后离线即可扫描；Kaspersky 开启时另下载约 165 MB

### 步骤

1. 从[发布物](#发布物)获取 `.fpk` 安装包，在飞牛应用中心「手动安装」
2. 打开应用，按首页横幅引导到「应用访问权限」，勾选要保护的目录
3. 建议先跑一次**快速扫描**；需要更强检测可在设置页开启 Kaspersky

---

## 架构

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

---

## 发布物

- `.fpk` 安装包随版本发布（RSA-SHA256 签名），源码在此仓库
- 版本号唯一来源：`fpk/manifest` 的 `version`
- [版本里程碑](docs/2026-12-18-performance-inventory.md) 与 `fpk/manifest` 的 `changelog` 字段

---

## 参与开发

```bash
git clone https://github.com/pm-parker/runiu-security.git
cd runiu-security

# 后端测试（506 用例，含真实 ClamAV + YARA-X 沙箱）
python3 -m unittest discover -s tests -v

# 前端
cd ui-src && npm ci && npm run build
node --test tests/*.test.mjs

# 打包（需 fnpack 开发者证书）
scripts/deploy.sh --release
```

详见 [docs/](docs/)：性能盘点报告、扫描性能实验方案、架构决策记录。

---

## License

项目源码采用 MIT License。

随包第三方组件分别遵守其上游许可：
- [ClamAV](https://github.com/Cisco-Talos/clamav) — GPL-3.0（含 libclamav / freshclam）
- [YARA-X](https://github.com/VirusTotal/yara-x) — BSD-3-Clause
- [YARA-Forge](https://github.com/YARAHQ/yara-forge) 规则合集 — GPL-3.0
- [Kaspersky KVRT](https://www.kaspersky.com/downloads/free-virus-removal-tool) — Kaspersky Freeware License，**不随包分发**，用户开启时从官方直链下载，须同意 EULA / Privacy Policy / KSN Statement

病毒库、规则合集及其中每条规则的许可不自动随引擎许可，正式再分发前请核对实际版本的许可证与版权声明。

---

<div align="center">

**[Runiu Antivirus](https://github.com/pm-parker/runiu-security)** ·
 Made for fnOS

</div>
