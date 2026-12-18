# 扫描性能与覆盖统计｜评审入口

本分支基于 [4.2.15 / 0cf6829](https://github.com/pm-parker/runiu-security/tree/0cf6829ed495a32dbd06e248cf4c558c0dabd047)。两份代码已经应用到分支，**不需要下载或重复应用补丁**。先对照同一组文件的送检范围，再比较首项延迟、整轮时间和内存。

| 从这里开始 | 可以核对什么 |
|---|---|
| [开发 Agent 执行单](AGENT.md) | 从仓库根复跑测试、设置开关、验收与回退 |
| [设计与取舍](PLAN.md) | 先优化现有链路，再判断是否需要 Rust 和跨任务索引 |
| [本地测试记录](RESULTS.md) · [逐轮数据](bench/local-4001.json) | 4001 个无害小文件、模拟 clamd，不是 NAS 实测 |
| [对照工具](bench/compare.py) · [fnOS 记录表](bench/fnos-template.csv) | 复跑四组开关，记录真实设备上的结果与覆盖差异 |
| [影子索引实验](shadow/README.md) · [Rust 常驻进程实验](rust-worker/README.md) | 两项独立实验，均未接入产品运行路径 |

## 建议按提交评审

1. [61ea4bf：消除重复探活、按需流式枚举](https://github.com/pm-parker/runiu-security/commit/61ea4bfe54a41eaeaf90c1397e50a5e98315271c)。`RUNIU_SINGLE_PING` 和 `RUNIU_STREAM_SCAN` 默认关闭；启用 KVRT 的任务仍生成完整清单。
2. [be5902d：KVRT 目录去重与覆盖统计](https://github.com/pm-parker/runiu-security/commit/be5902d8499d2695197d84f7a9244e3d317f9a46)。`RUNIU_KVRT_DIR_PLAN` 默认关闭；**统计、命中归属与错误提示修正不受该开关控制**。目录启动成功不等于每个候选文件都已查过。缺逐文件证明的部分显示未知。

这不是新版本发布。请先在隔离测试卷对照原版和本分支，尤其核对授权范围、超时、取消、命中归属、监控中断和规则升级。现有小文件实验显示首项更早、Python 峰值分配下降，不能据此承诺全盘提速倍数。
