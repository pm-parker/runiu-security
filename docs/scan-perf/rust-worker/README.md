# 儒牛安全开发 Agent 手册：常驻 YARA-X worker PoC

独立实验，未接入基线 `affea6fa`、现行 yr、NAS 或生产服务。只用自带的无害 ASCII 字串 `RUNIU_DEMO_MARKER`。命中不代表病毒，未命中不代表安全。不上传数据、不监听网络、不接收路径、外部规则或序列化规则，不执行处置。只在可信工作目录中运行自己的构建产物。

## 本地验证

在本目录执行。Python 3.8+ 纯标准库，第一条只模拟子进程，不需要 Rust：

```sh
python3 -B -m unittest -v test_demo
```

使用 Rust/Cargo 1.95+。附带 Cargo.lock，首次解析依赖可能联网；离线时需预置完整依赖并使用 `--offline`。在本目录下构建：

```sh
cargo test --locked
cargo build --locked
python3 -B demo.py
```

驱动默认启动本目录 `target/debug/runiu-demo-worker`，如设了 `CARGO_TARGET_DIR` 则跟随该可信构建目录。不搜索 PATH、不用 shell。每个案例一个子进程，批量写入后关闭 stdin 并逐字节比对全部响应和退出码。本次在 macOS arm64 上以临时构建目录实跑通过，输出为：

```text
reuse: hit, no_match, no_match, hit
limit: no_match
oversize: unknown
short header: unknown
short body: hit, unknown
```

前三种正常输入（含空串）及重复命中在同一进程完成；超限头后紧跟合法空帧编码，若多回任何一行则测试失败。最后一例先成功再截断，不撤销之前已完成的响应。错误案例预期 worker 退出 1；所有案例符合预期驱动才退出 0。Rust 单测还覆盖扫描异常注入、最大 u32 长度和恰好上限。

## 协议与生命周期

- `include_str!` 构建时嵌入 demo.yar 源文本。启动时 `Compiler::add_source`、`build` 一次，再创建一个 `Scanner` 串行复用；无热加载、无并行请求 ID。没有启动欢迎行。
- stdin 每帧 `u32` 大端字节数 + 完整原始 bytes，允许 0..65536。固定 64 KiB 缓冲，先验长度再读全，绝不扫描前缀。协议只知道声明长度，不能识别发送方谎报短长度；仅适用于受控父进程。帧边界 EOF 正常退出 0。
- stdout 每帧一行 ASCII，立即 flush：`hit\n`、`no_match\n` 或 `unknown\n`。只有完整扫描成功且零命中才返回 `no_match`。头/体截断、超限、读错误或扫描错误均尝试回复一次 `unknown` 后非零退出，绝不跳过残余重新同步。诊断走 stderr。初始化失败、写失败或崩溃可能无完整响应；父进程须将未完成请求、异常退出、缺失/额外/非法响应视作 unknown，丢弃连接。
- 扫描软超时 2 秒，可能超时后才停止；不涵盖启动和阻塞管道。驱动对每批 `subprocess.run` 设 15 秒超时，超时杀掉并回收子进程，报 unknown；并非逐帧硬截止时间。常驻接入前需父进程监管总期限、限流和资源上限；取消时终止并回收实例，未完成请求全部 unknown，重启后再接新任务。

## 不可直接上线的原因

1. 本地管道不是授权机制。未来需最小权限隔离、校验调用者与租户授权；由可信父进程打开授权根下的普通文件，防符号链接和路径替换，绑定文件句柄、设备/inode、大小、版本或快照，检查读取前后一致性与完整性。变化、超限、无法确认身份均 unknown，不能用分块未命中推断整文件安全。
2. 规则切换需要审核签名和版本、重建二进制、新实例预热自检后切流、旧实例排空并保留回滚。结果与缓存需绑定内容身份、规则摘要、引擎及配置版本。没有加载外部编译产物的信任边界。
3. 仅固定直接依赖 `yara-x = "=1.25.0"`，使用默认 features。不是现行 yr 的等价实现，也无性能结论。需在目标架构锁定并审计完整依赖，验证实际规则语义、模块/import、include、外部变量、编译警告和错误、平台运行时与打包依赖、许可证、资源占用及差异回归。此例不验证真实规则库。

官方版本文档：[编译与复用示例](https://docs.rs/yara-x/1.25.0/yara_x/) · [Scanner::scan 与 set_timeout 限制](https://docs.rs/yara-x/1.25.0/yara_x/struct.Scanner.html#method.set_timeout)。
