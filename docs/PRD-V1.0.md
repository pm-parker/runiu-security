# 飞牛安全中心（Elastic Defend for fnOS）— PRD V1.0

> 面向飞牛 NAS（fnOS）用户的原生 FPK 安全软件。底层为 Elastic Defend（Elastic Agent + Endpoint Security 集成），上层为飞牛原生可视化控制台。
> 设计参照：火绒（极简、大盾牌、一键扫描、零学习成本）× 卡巴斯基（专业、可信、处置闭环）。

## 1. 产品定位

| 维度 | 说明 |
|---|---|
| 一句话 | 装完就能用的飞牛 NAS 安全中心：一块盾牌看清全部防护状态，一个按钮完成全盘扫描 |
| 目标用户 | 中国桌面端用户 / 飞牛 NAS 用户，安全小白为主，不要求理解 Elastic 概念 |
| 底层依赖 | Elastic Agent（endpoint_security 集成）+ Elasticsearch/Kibana（自建或官方云） |
| 交付形态 | 原生 `.fpk`，应用中心一键安装，飞牛网关 iframe 承载，零外部运行时依赖（Python 3.11 stdlib） |
| 与 elastic-ui 的关系 | elastic-ui 是 Windows Wails 客户端（领域模型/交互蓝本）；本项目把同一套能力重铸为 FPK，去掉托盘/自启/更新器等 Windows 专属件 |

## 2. 核心设计原则

1. **一个主视觉**：首页 = 大盾牌 + 总体安全状态（安全/警告/危险三态），火绒式"一眼看懂"。
2. **模块状态卡片化**：恶意软件防护、勒索防护、行为防护、内存防护、设备控制、防篡改、策略应用 —— 每项一张卡，绿=开、黄=部分、红=关/异常。
3. **一键扫描优先**：首页大按钮「全盘扫描」，扫描进度与结果内嵌展示，不跳页。
4. **处置闭环**：威胁列表 → 隔离区 → 找回/加白，全部在本机界面完成，不强迫用户去 Kibana。
5. **零配置体验**：未配置 Elasticsearch 时进入 **演示模式**（模拟数据），配置向导三步完成真实接入。
6. **中文优先**：全部界面中文，术语附带解释（如"隔离区＝被安全关押的可疑文件"）。

## 3. 功能结构（V1.0）

```
飞牛安全中心
├── 防护总览（首页）
│   ├── 大盾牌状态环：安全 / 需注意 / 危险
│   ├── 防护模块状态卡 ×7（恶意软件/勒索/行为/内存/设备控制/防篡改/策略）
│   ├── Agent 状态：在线/离线、版本、最近心跳
│   └── 一键扫描按钮 + 扫描进度 + 结果摘要
├── 威胁与处置
│   ├── 威胁列表（时间、严重度、文件路径、处置结果）
│   ├── 隔离区：按隔离路径合并，文件存在状态
│   └── 操作：找回（ZIP 保存）/ 加白（信任规则）/ 批量
├── 扫描记录
│   └── 历史扫描、关联威胁文件
└── 设置
    ├── 连接向导：Elasticsearch 地址 + 用户名密码/API Key → 测试连接 → 自动匹配本机 Agent
    ├── 演示模式开关
    └── 诊断导出 / 本地缓存清理
```

## 4. 技术架构

```
┌────────────────────────── fnOS ──────────────────────────┐
│  飞牛应用中心(网关)                                        │
│   └─ iframe /app/elastic-defend/ ──► app.sock             │
│        ┌────────────────────────────┐                     │
│        │ server.py (stdlib, root)    │                     │
│        │  · /api/status  防护状态聚合 │                     │
│        │  · /api/threats 威胁/隔离区  │──HTTP──► Elasticsearch│
│        │  · /api/scan    扫描调度     │──HTTP──► Kibana API │
│        │  · /api/setup   连接配置      │           ▲         │
│        │  · demo 模式(无配置时模拟数据) │     Elastic Agent  │
│        └────────────────────────────┘   (endpoint_security) │
└───────────────────────────────────────────────────────────┘
```

- **FPK 规范**：对齐 fnos-cleaner —— `manifest` + `config/privilege`(run-as root) + `config/resource` + `cmd/`(main/生命周期) + `app/`(server.py + ui/)。
- **后端**：Python 3.11 纯标准库，Unix Domain Socket（`app.sock`），无 TCP 端口。
- **前端**：单页静态 HTML（无构建依赖），深浅双主题，火绒式布局。
- **数据源**：Elasticsearch `_search`/`_msearch`（alerts、events、scan 结果）；Agent 状态走 `elastic-agent status` CLI 或 Fleet API。
- **演示模式**：`/api/demo=1` 或连接失败时，用内置模拟数据集渲染全部页面，保证"装完即可体验"。

## 5. API 设计（server.py）

| 路由 | 方法 | 说明 |
|---|---|---|
| `/api/health` | GET | 健康检查（网关探测用） |
| `/api/status` | GET | 聚合：agent 状态 + 7 模块防护状态 + 总体评级 |
| `/api/threats?limit=&severity=` | GET | 威胁/告警列表（ES event.action 关联） |
| `/api/quarantine` | GET | 隔离区列表（按隔离路径合并） |
| `/api/quarantine/restore` | POST | 找回隔离文件（get-file 响应动作，ZIP 保存） |
| `/api/quarantine/trust` | POST | 加白（按 SHA256 建信任规则） |
| `/api/scan/start` | POST | 发起扫描（quick/full/path） |
| `/api/scan/status` | GET | 扫描进度与结果 |
| `/api/setup/test` | POST | 测试 ES 连接（地址+凭据/API Key） |
| `/api/setup/save` | POST | 保存连接配置（root 权限写 pkgvar） |
| `/api/demo` | GET/POST | 演示模式开关与模拟数据 |

## 6. 视觉规范（火绒 × 卡巴斯基）

- **主色**：安全绿 `#00b056`（盾牌/正常态）、警示橙 `#f59e0b`、危险红 `#ef4444`。
- **品牌蓝**：`#2563eb`（按钮/链接，卡巴式专业感）。
- **布局**：首页中央大盾牌（SVG，带呼吸光晕动画）+ 环形状态；下方模块卡片网格；底部一键扫描胶囊按钮。
- **主题**：默认浅色（火绒感），一键切换深色（卡巴感），跟随系统 `prefers-color-scheme`。
- **文案**：口语化中文，状态用「已保护 / 部分保护 / 未保护 / 检查中」。

## 7. 打包与发布

```bash
cd fpk && fnpack build --nosign --directory .   # 产出 dist/elastic-defend.fpk
sudo appcenter-cli install-fpk elastic-defend.fpk -v 1
```

- `platform = all`（纯 Python stdlib，x86/ARM 通吃）
- `run-as: root`（扫描全盘/隔离区读取需要 root）
- `desktop_uidir = ui`，`desktop_applaunchname = elastic-defend.main`，`allUsers: false`（仅管理员可见）

## 8. V1.0 范围外（后续版本）

- 自定义扫描计划/定时扫描（V1.1）
- Kibana 深度联动页（进程图、事件浏览器）→ 外链跳转（V1.2）
- 飞牛通知中心推送（新威胁实时提醒）（V1.3）
- ARM 专项验证与多机 Fleet 管理（V2.0）