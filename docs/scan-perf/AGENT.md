# 扫描性能优化：给开发 Agent 的执行单

阅读 [方案](PLAN.md) 与 [实测记录](RESULTS.md)。当前 Git 分支已经包含两组实现、配套测试及示例，不要再应用外部补丁。请先把基线 `0cf6829ed495a32dbd06e248cf4c558c0dabd047` 与评审提交放在两个干净工作树中。若上游已更新，先核对同类改动，不用旧文件覆盖新版。不要修改用户已有工作、直接推送主分支或部署生产设备。

## 1. 在本分支仓库根复验

在无生产数据和真实环境配置的独立开发机上执行。Python 用项目 CI 的 3.11，Node 用 22。测试使用模拟接口和无害夹具；若无法安装依赖，记录缺项，不把它计为通过。

```sh
set -eu
mkdir -p tmp
sandbox=$(mktemp -d "$PWD/tmp/perf.XXXXXXXX")
(
  unset TRIM_APPDEST TRIM_PKGVAR DEFEND_SOCKET RUNIU_SINGLE_PING RUNIU_STREAM_SCAN RUNIU_KVRT_DIR_PLAN
  export HOME="$sandbox" TMPDIR="$sandbox" DEFEND_DATA_DIR="$sandbox"
  PYTHONPATH=tests python3 -B -m unittest -v \
    test_perf_probe test_perf_streaming test_perf_receipt test_perf_kvrt \
    test_kvrt_rescan_task test_kvrt_watch test_scans_engine_stats test_auth_banner \
    test_yara_pipeline.PipelineOrder test_quarantine_skip.EnumerateSkipsQuarantine
  python3 -I -B docs/scan-perf/bench/compare.py --files 4001 --repeats 5
)
(cd ui-src && npm ci --ignore-scripts --no-fund --no-audit)
node --test tests/*.test.mjs
(cd ui-src && npm run build -- --outDir ../tmp/perf-vite)
```

仅在测试副本运行 Vite：项目配置会清理它自己生成的 UI 资源。上面的 `sandbox` 为本次测试专用；检查完后只清理本次产生的临时文件。不要用这些测试替代现有 CI、真实引擎沙箱及 fnOS 签名包验收。

## 2. 评审已有代码和边界

- [引擎主流程](../../fpk/app/engine.py) 与 [ClamAV](../../fpk/app/clamd.py)：同一文件在外层已探活时不再重复 PING。独立 `scan_file` 仍自行探活。失败、超时、被替换、超限必须有独立结果，不能记成无命中。
- 流式路径保留原文件过滤、硬链接去重和 YARA 尾批。枚举未结束时进度分母未知；检查首个有效结果、取消和终态。单一巨大目录和去重集合仍可能占内存。
- [KVRT 规划](../../fpk/app/engine_kvrt.py)、[任务持久化](../../fpk/app/server.py)、[API](../../fpk/app/api_v1.py) 和 [界面](../../ui-src/src/scanOutcome.js)：同一父目录跨批只提交一次，不合并到更高层目录。逐文件核实与进程退出是两件事。当前报告只提取命中，缺乏证明的未命中文件仍属未知。特别审查目录内非候选文件、子目录访问范围、截断或空报告、异常退出与取消后的有效命中。

## 3. A/B 与回退

开关只有值为 `1` 才启用。由受控测试服务在启动时设置，不能假定终端环境会影响已经运行的 NAS 应用。保持引擎、有效规则代、卷、文件集合、授权和负载一致。依次测全部关闭、仅 `RUNIU_SINGLE_PING`、仅 `RUNIU_STREAM_SCAN`、两者同时启用。KVRT 另做两轮（`RUNIU_KVRT_DIR_PLAN=0/1`），不要为测速度改变引擎开关或放宽权限。

先核对送检集合、回执、实际读取字节数与错误，再按[真机表格](bench/fnos-template.csv)记录冷扫、原样复扫、千分之一变化、规则升级、监控中断和撤权。给出中位数和波动范围；不以首项时间代替整轮时间。出现新增漏项、错误归属、越权或把未知计为成功，立即停止评审上线，保留待补查和审计记录。关开关只恢复原性能路径；要撤回统计和提示变化，需要回退 KVRT 对应提交。

## 4. 两个独立实验

```sh
(cd docs/scan-perf/shadow && python3 -B -m unittest -v test_shadow_index && python3 -B shadow_index.py synthetic)
(cd docs/scan-perf/rust-worker && python3 -B -m unittest -v test_demo && cargo test --locked && cargo build --locked && python3 -B demo.py)
```

- 影子实验不跳过任何真实检查。故意注入的一次不同结果须被识别，不得把候选当安全结论。
- Rust/Cargo 1.95+，首次构建需要已缓存或获准下载的依赖。固定无害规则和 64 KiB 演示协议仅作验证；不是生产大小限制，不替代现有 `yr`。未完成真实规则一致性、权限、崩溃及内存评审前，不接入服务。

请在评审中回报：基线/分支 SHA、fnOS 与机器配置、签名测试包及规则版本、每组读盘/内存/时延/覆盖结果和回退结论。没有设备的项目标记为待测，不提交真实路径、私有规则、摘要或用户数据。
