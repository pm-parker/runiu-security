<div align="center">

<img src="fpk/app/ui/runiu-desktop-orange.svg" alt="Runiu Antivirus" width="72" height="72">

# Runiu Antivirus（儒牛安全）

**飞牛 NAS 上的杀毒软件 · 三引擎 · 免费**

ClamAV + YARA-X + 卡巴斯基，三个引擎交叉查同一个文件。<br>
文件一进 NAS 就扫，检出即隔离，不提权、不开端口、不上传。

[![Version](https://img.shields.io/badge/version-4.2.17-blue)](fpk/manifest)
[![fnOS](https://img.shields.io/badge/fnOS-%E2%89%A5%201.2.1202-1f6feb)](fpk/manifest)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/pm-parker/runiu-security/actions/workflows/ci.yml/badge.svg)](https://github.com/pm-parker/runiu-security/actions/workflows/ci.yml)

**[下载安装包](../../releases/latest)** · [为什么是三引擎](#为什么是三引擎) · [安全边界](#安全边界) · [截图](#截图) · [安装](#安装)

<img src="docs/screenshots/runiu-triple-engine.png" width="460" alt="儒牛安全三引擎包装：ClamAV、YARA-X 和按需开启的卡巴斯基 KVRT">

</div>

---

## 为什么是三引擎

没有任何一个引擎能抓住所有恶意软件。每个引擎都有自己擅长的样本，也有自己漏掉的——**漏掉的恰恰是交叉的地方**。

Runiu 把三家引擎叠在同一份文件上：

| 引擎 | 负责什么 |
|---|---|
| **ClamAV** | 已知病毒、木马、蠕虫——签名库最全的开源引擎 |
| **YARA-X** | 新家族和变形样本——1.1 万条行为规则，擅长还没进签名库的东西 |
| **卡巴斯基** | 商业引擎的检出率——KVRT 官方引擎，需要时开启 |

一个文件三个引擎都过，才算干净。**这是单引擎产品做不到的。**

再加上 8 条内置启发式规则抓伪装（双扩展名、勒索信、autorun、宏自启……），以及：

- **文件落地即扫** — 文件进入受保护目录的几秒内送检，不是等周末全盘扫
- **隔离可恢复** — 隔离前校验完整性，恢复不覆盖同名文件
- **一键更新** — 三家病毒库一个按钮全更新
- **零特权** — 非 root、不监听端口、不上传文件、不收集遥测

> Windows 电脑有杀毒软件，飞牛 NAS 现在也有了。

## 它解决什么问题

NAS 上的快照和 RAID 防的是硬盘坏和误删，**不识别恶意软件**。勒索软件加密完文件，快照会照常备份加密后的版本；Windows 中了毒，顺着 SMB 映射盘就把 NAS 备份一起加密了。

Runiu 做的就是补上这一环：**看着文件进出 NAS，把恶意软件拦下来、隔离掉，让你能追溯和恢复。**

## 安全边界

杀毒软件本身必须是可信的。Runiu 的承诺：

- **非 root 运行**，启动时校验，root 直接拒启
- **不监听任何网络端口**，Web 服务只在 unix socket 上
- **出站仅限病毒库更新**（ClamAV / YARA / 卡巴斯基官方源），不做云查询、不上传文件、不收集遥测
- **可选的 CVAP 复核查询**（Issue #99）是独立模块、默认不启用：只在你显式提供个人 API Key 时，把 **SHA-256 哈希**发往国家计算机病毒应急处理中心平台查询已有报告；永不发送文件、文件名或路径，密钥不落盘不进日志。详见 [docs/CVAP-复核查询.md](docs/CVAP-复核查询.md)
- **扫描只读**，唯一会动文件的操作是用户确认后的隔离
- **申请的飞牛权限只有「读取授权目录」**，卸载即清空

## 截图

<img src="docs/screenshots/overview.png" alt="总览" width="820">

| | |
|---|---|
| <img src="docs/screenshots/scan.png" alt="扫描中心" width="400"> | <img src="docs/screenshots/threats.png" alt="威胁记录" width="400"> |
| **扫描中心**：真实进度，逐文件发现 | **威胁记录**：引擎、规则、风险等级、SHA-256 |
| <img src="docs/screenshots/update.png" alt="更新" width="400"> | <img src="docs/screenshots/settings.png" alt="设置" width="400"> |
| **更新**：三家引擎一个按钮 | **设置**：引擎开关与计划任务 |

<sub>动图演示（扫描 / 隔离 / 更新）见 [docs/screenshots/](docs/screenshots/)</sub>

## 安装

1. **fnOS ≥ 1.2.1202**，x86_64，无需 root
2. 从 [Releases](../../releases/latest) 下载 `.fpk`，应用中心「手动安装」
3. 打开应用，按首页引导到「应用访问权限」勾选要保护的目录
4. 跑一次快速扫描。想要最强检出，在设置里开启卡巴斯基

安装包约 143 MB，ClamAV / YARA-X 引擎与种子病毒库随包内置，装完离线即可扫。

---

<details>
<summary><b>功能细节</b></summary>

**三引擎与启发式**

| 引擎 | 默认 | 资源 |
|---|---|---|
| ClamAV（可开 SaneSecurity 增强库与 PUA） | 开 | 常驻，空闲 30 分钟自动回收 |
| YARA-X（YARA-Forge 合集） | 开 | 按需启动，2048 文件/批 |
| 卡巴斯基 KVRT（开启时从官方下载约 165 MB） | 关 | 按需启动 |
| 启发式规则：双扩展名、勒索信、autorun、隐藏可执行、下载器脚本、Office 宏自启、Linux 持久化、PE 提示 | 开 | 纯 Python |

卡巴斯基开启前须同意其 EULA / Privacy Policy / KSN Statement；KSN 会向卡巴斯基发送检测对象信息，这一步必须由你明确确认，可随时撤回。

**落地实时监控的三层补扫**

- inotify 溢出 → 按修改时间回溯 15 分钟增量补扫（上限 2 万文件）
- ClamAV 冷启动期落地文件 → 待补队列，引擎就绪后重扫
- 主引擎未命中文件 → 攒批送卡巴斯基复检，结果作为任务出现在扫描中心

只监控你在飞牛「应用访问权限」里授权的目录。

**威胁记录与隔离区**

- 检出含引擎、规则名、风险等级、路径、SHA-256；按状态筛选；批量操作明确标注范围（本页 / 所选 / 全部筛选结果）
- 隔离：加 `.runiu` 后缀移入隔离区，移动后校验完整性，不一致自动回滚；隔离区被扫描器排除
- 恢复不覆盖同名文件；彻底删除二次确认
- 信任按 SHA-256 白名单，只压制可疑级提示，官方库报毒仍告警

**统一更新**

「更新」页展示三家引擎版本与病毒库版本，一个按钮全部检查并更新，每次更新一条整合日志。默认每日 03:30 / 03:45 自动更新。

</details>

<details>
<summary><b>性能实测</b></summary>

真机数据，详见[性能盘点报告](docs/2026-12-18-performance-inventory.md)。

| 指标 | 实测 |
|---|---|
| 全盘 3035 文件三引擎全覆盖 | 137 s，0 错误 |
| YARA-X 11,873 条规则扫 63 MB | ≈ 0.8 s，内存约 50 MB |
| server.py 常驻内存 | 43–75 MB |
| watcher.py | 19 MB |
| 首页响应 | 30–40 ms（2 核测试机）/ 9–27 ms（16 核生产机） |

</details>

<details>
<summary><b>技术架构与开发</b></summary>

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
- **前端**：Vue 3.5 + Vite 6，零 UI 库，构建产物不到 1 MB
- **数据**：全部 JSON / JSONL，无数据库服务；SQLite 仅用于可选的增量扫描索引
- **测试**：506 个 Python 用例 + 84 个 Node 用例，CI 四阶段

```bash
git clone https://github.com/pm-parker/runiu-security.git
cd runiu-security
python3 -m unittest discover -s tests -v      # 后端（含真实 ClamAV + YARA-X 沙箱）
cd ui-src && npm ci && npm run build           # 前端
node --test tests/*.test.mjs                   # 前端测试
scripts/deploy.sh --release                    # 打包（需 fnpack 开发者证书）
```
详见 [docs/](docs/)。

</details>

---

## License

源码 [MIT](LICENSE)。随包第三方组件分别遵守其上游许可，详见 [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md)：

- [ClamAV](https://github.com/Cisco-Talos/clamav) — GPL-3.0
- [YARA-X](https://github.com/VirusTotal/yara-x) — BSD-3-Clause
- [YARA-Forge](https://github.com/YARAHQ/yara-forge) 规则合集 — GPL-3.0
- [Kaspersky KVRT](https://www.kaspersky.com/downloads/free-virus-removal-tool) — Kaspersky Freeware License，不随包分发，开启时从官方直链下载

</div>

[![Powered by Alma](https://alma.now/badge.svg)](https://alma.now)
