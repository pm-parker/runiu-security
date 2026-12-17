# Runiu Antivirus（儒牛安全 · runiu-security）

面向飞牛 NAS（fnOS）的原生 `.fpk` 本地文件安全软件，儒牛（runiu）产品线成员。**双引擎**（ClamAV 病毒库 + YARA-X 行为规则）、**隔离区处置闭环**、**非 root 运行**、不开放网络端口、不修改系统配置。

> 项目演进：V1 基于 Elastic Defend 全栈（1.x，已废弃）→ V2 可牛式 UI 设计（demo）→ **V3 轻量化重构（当前，3.x）**。
> 演进动因见 [docs/V3-轻量化改造方案.md](docs/V3-轻量化改造方案.md)：1.x 的 ES+Kibana+Fleet 栈在 NAS 上产生 9GB+ 数据、曾占满系统盘并引发网络异常，V3 起彻底移除。

## 功能（v3.7.2）

- **四种扫描**：快速 / 指定目录（飞牛应用授权目录树）/ 全盘（= 全部授权条目）/ 定时（多任务，每天/每周 + 时间点）
- **双引擎独立开关**：ClamAV（病毒特征码）与 YARA-X（行为规则）可在防护设置中单独启停；统一「检查更新」按钮，更新后提示更新了什么
- **隔离区**：威胁可隔离（`11.exe` → `11.exe.runiu` 移入授权目录下的隔离文件夹）、可恢复原位、可彻底删除（二次确认）；完整操作日志
- **落地监控**：inotify 监控授权目录，新落地文件实时扫描；守护自愈（崩溃 2s 拉起、指数退避、熔断）
- **病毒库在线更新**：freshclam（ClamAV 官方源）+ yara-forge 规则集，瞬态 TLS 失败自动重试；支持定时自动更新
- **日志与威胁记录**：扫描历史、威胁明细、更新记录全量可查

## 安全模型（零特权承诺）

| 项 | 承诺 |
|---|---|
| 进程身份 | 非 root（飞牛 `privilege run-as=package` 包用户），启动期自检，检测到 root 直接拒绝启动 |
| 网络 | 仅监听 unix socket（飞牛网关代为连入）；引擎更新是唯一的出站 HTTP；不碰防火墙 |
| 文件系统 | 数据只写 `/vol1/@appdata/runiu-security/`；写路径白名单校验，`/tmp`、`/etc`、`/opt` 等一律拒绝 |
| 特权操作 | 无：不 Docker Socket、不 systemctl、不改系统配置 |

## 架构

```
fpk/
├── manifest              # fpk 包描述（version/desc/changelog）
├── cmd/                  # 飞牛应用生命周期钩子（main 启动 server，全部 exit 0 空壳或最小逻辑）
└── app/
    ├── server.py         # HTTP over unix socket：API + UI 静态服务 + watcher/scheduler 守护
    ├── engine.py         # 扫描流水线：枚举→ClamAV→YARA→哈希黑名单→启发式；取消/进度/两阶段计数
    ├── engine_yara.py    # YARA-X (yr CLI) 封装：--scan-list 批量、规则集更新、yr compile 原子替换
    ├── clamd.py          # clamd 守护管理：空闲自动回收（省内存）、扫描时拉起、EICAR 自检
    ├── quarantine.py     # 隔离区：move 进授权目录隔离文件夹、恢复、彻底删除、日志
    ├── watcher.py        # inotify 落地监控
    ├── scheduler.py      # 定时扫描/定时更新
    ├── fnos_api.py       # 飞牛开放 API：授权目录、convertPath、网关 RPC
    └── guard.py          # 零特权启动期校验（非 root / 数据目录 / 无遗留路径）
ui-src/                   # Vue 3 + Element Plus 前端源码（构建产物输出到 fpk/app/ui/）
scripts/                  # deploy.sh（打包+应用中心升级链路）、pack-fpk.py、uishot*.py（playwright 冒烟）
tests/                    # UI 组件测试
docs/                     # PRD、设计系统、轻量化方案
```

引擎二进制（clamd/yr，约 70MB）与病毒库种子（main/daily.cvd + 预编译 yarc，约 130MB）**不进 git**（GitHub 单文件 100MB 硬限），由 `scripts/deploy.sh` 打包时从本地 `fpk/app/cav/`、`fpk/app/yara/` 组装进 fpk，或首次启动在线拉取。

## 开发

```bash
# 前端（Vue 3 + Element Plus + vite）
cd ui-src && npm install && npm run build   # 产物落到 fpk/app/ui/

# 打包 fpk（含签名，需 fnpack 开发者证书）
scripts/deploy.sh --release                 # 产出 dist/runiu-security-<ver>.fpk

# 部署到 NAS（走飞牛应用中心升级链路，ssh 经 ~/.ssh/config 的 ProxyJump）
scripts/deploy.sh                           # FNOS_TARGET=fnos-testbox 可切目标机

# UI 截图冒烟（playwright，走真实 unix socket API）
python3 scripts/uishot_v5.py /path/to/app.sock /tmp/shots
python3 scripts/shot_dark.py /path/to/app.sock /tmp/shots
```

沙箱本地跑 server（无 /usr/trim 环境才允许）：

```bash
DEFEND_DEV=1 DEFEND_DEV_ROOTS=/tmp/scan-roots TRIM_PKGVAR=/tmp/pkgvar \
DEFEND_SOCKET=/tmp/app.sock python3 fpk/app/server.py
```

## 系统要求

- **飞牛 fnOS ≥ 1.2.1202**（`fpk/manifest` 的 `os_min_version`，飞牛应用中心在安装/升级时硬校验，低于则报「system version too low」拒装）
- x86_64；非 root 运行（飞牛包用户），不需要开启任何系统特权
- 引擎二进制（ClamAV / YARA-X）随包内置，无需联网安装；仅病毒库/规则更新需要出网

## 发布物

- fpk 安装包随版本放在懒猫网盘（不在 git 里）；git 只托管源码、脚本、文档
- 版本号唯一来源：`fpk/manifest` 的 `version`，构建时写入 `fpk/app/VERSION`，server API 与 UI 都从这里读
- `scripts/check_package_ui.py` 在打包阶段校验 `os_min_version` 存在且 ≥ 产品承诺下限（目前 1.2.1200，实际包填 1.2.1202）

## 版本里程碑

| 版本 | 内容 |
|---|---|
| 1.0–1.1 | Elastic Defend 全栈整合包（已废弃：体积/资源/网络问题） |
| 3.0 | 轻量化重构：纯 Python 单进程，非 root，unix socket，本地扫描 |
| 3.1–3.2 | ClamAV + YARA-X 双引擎，独立开关，统一更新 |
| 3.5–3.6 | Vue 3 + Element Plus 专业 UI，隔离区闭环，落地监控自愈 |
| 3.7 | 独立扫描页（真实进度+动效）、设置即改即生效、UI 缓存策略修复 |

## License

项目源码标注为 MIT。随包第三方组件分别遵守其上游许可：[ClamAV](https://github.com/Cisco-Talos/clamav/blob/main/COPYING.txt) 为 GPLv2，[YARA-X](https://github.com/VirusTotal/yara-x/blob/main/LICENSE) 为 BSD-3-Clause。引擎许可不自动覆盖病毒库、YARA 规则合集或其中每条规则；正式分发前应核对实际版本的许可证、版权声明及规则/特征来源。
