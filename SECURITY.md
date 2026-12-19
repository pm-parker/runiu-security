# 安全政策 / Security Policy

## 受支持版本

| 版本 | 支持状态 |
|---|---|
| 4.2.x | ✅ 接收安全修复 |
| < 4.2 | ❌ 请先升级 |

## 报告漏洞

如果你发现安全问题（包括：提权、隔离区逃逸、扫描绕过、文件误删、未授权访问、隐私泄露），请**不要**在公开 Issue 中披露。

1. 发邮件至仓库维护者，或使用 GitHub 的 [Private vulnerability reporting](https://github.com/pm-parker/runiu-security/security/advisories/new)
2. 包含：影响版本、复现步骤、影响评估、可能的修复建议
3. 72 小时内确认，修复前保持保密，修复后公开披露并致谢

## 安全设计基线

本项目按以下基线设计（变更任何一条都需要安全评审）：

- 非 root 运行（euid ≠ 0 硬校验）；写路径仅限自身数据目录
- 无网络监听端口，仅 unix socket（0660）
- 出站网络仅限病毒库/规则更新源
- 用户文件只在用户确认后移动，扫描过程只读
- Kaspersky 引擎的 EULA / Privacy Policy / KSN 三协议必须用户明确同意，不静默代签
