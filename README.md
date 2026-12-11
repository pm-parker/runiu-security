# 飞牛安全中心（Elastic Defend for fnOS）

面向飞牛 NAS（fnOS）用户的原生 `.fpk` 安全软件。底层为 **Elastic Defend**（Elastic Agent + endpoint_security 集成），上层为飞牛原生可视化控制台——火绒式极简体验，卡巴斯基式处置闭环，全中文界面。

## 核心特性（V1.0.0）

- **一块盾牌看清全局**：首页大盾牌 + 呼吸光晕动画，三态评级（安全/需注意/危险），防护模块状态卡片化（恶意软件/勒索/行为/内存/设备控制/防篡改/策略 ×7）。
- **一键扫描优先**：首页胶囊大按钮发起扫描，实时进度条 + 已扫描文件计数，完成即出结果摘要。
- **处置闭环不出门**：威胁列表（严重度/规则/路径/处置结果）+ 隔离区（按路径合并、SHA256、文件存在状态），一键找回 / 加白。
- **零配置可体验**：未配置 Elasticsearch 时自动进入**演示模式**（模拟数据渲染全部页面）；设置页三步连接向导（地址+凭据/API Key → 测试 → 保存）。
- **深浅双主题**：默认浅色（火绒感），一键切换深色（卡巴感）。
- **零外部依赖**：Python 3.11 纯标准库，Unix Socket（`app.sock`）走飞牛原生网关，`platform = all` 通吃 x86/ARM。

## 目录结构

```text
elastic-defend/
├── docs/PRD-V1.0.md            # 产品方案（定位/原则/功能/API/视觉规范）
├── fpk/                          # 原生 FPK 打包源码
│   ├── manifest                    # appname/版本/入口声明
│   ├── ICON.PNG / ICON_256.PNG     # 盾牌图标（生成脚本见下）
│   ├── config/privilege            # run-as: root
│   ├── config/resource
│   ├── cmd/                         # main + 生命周期钩子（fnpack 规范）
│   └── app/
│       ├── server.py               # 零依赖后端（状态聚合/威胁/扫描/隔离/设置/演示模式）
│       └── ui/
│           ├── config               # 飞牛网关入口配置
│           ├── index.html            # 单页前端（无构建依赖）
│           └── images/               # 入口图标 64/256
└── dist/elastic-defend.fpk       # 打包产物
```

## 构建与安装

```bash
# 本地调试打包（免签名）
fnpack build --nosign --directory fpk
mv elastic-defend.fpk dist/

# 飞牛 NAS 安装
sudo appcenter-cli install-fpk elastic-defend.fpk -v 1
sudo appcenter-cli start elastic-defend
```

## API 一览（server.py）

| 路由 | 说明 |
|---|---|
| `GET /api/health` | 健康检查 |
| `GET /api/status` | 防护状态聚合（7 模块 + Agent + 总体评级） |
| `GET /api/threats` | 威胁列表（ES alerts 关联） |
| `GET /api/quarantine` | 隔离区列表 |
| `POST /api/quarantine/restore` | 找回隔离文件 |
| `POST /api/quarantine/trust` | 加白（信任规则） |
| `POST /api/scan/start` / `GET /api/scan/status` | 扫描调度与进度 |
| `POST /api/setup/test` / `POST /api/setup/save` | ES 连接测试与保存 |
| `POST /api/demo/toggle` | 演示模式开关 |

## 与 elastic-ui 的关系

参考 [Starfallen9008/elastic-ui](https://github.com/Starfallen9008/elastic-ui)（Windows Wails 客户端）：同一套 Elastic Defend 领域模型（agentstatus / threats / quarantine / trust / scan / independent policy），重铸为飞牛原生 FPK，去掉托盘/自启/更新器等 Windows 专属件，界面改为火绒式中文单页。

## 后续版本

- V1.1 定时扫描计划
- V1.2 Kibana 深度联动（进程图、事件浏览器外链）
- V1.3 飞牛通知中心推送（新威胁实时提醒）
- V2.0 ARM 专项验证 + 多机 Fleet 管理