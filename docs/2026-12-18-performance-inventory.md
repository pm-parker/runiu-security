# 儒牛安全中心 · 资源占用 / 调用性能 / 健壮性 盘点

- 日期：2026-12-18
- 版本基线：4.2.6
- 证据来源：生产机 fnos-heiyu（16 核 94GB）+ 测试机 fnos-testbox（2 核 3.9GB）真机探针；3 份代码审计（server.py / 扫描流水线 / 前端），全部带 file:line。

## 一、总览

| 维度 | 生产机 | 测试机（2 核） | 判断 |
|---|---|---|---|
| server.py RSS | 195MB（升级后 5 分钟） | 60MB | 偏高，但 Python 自身堆约 50MB，其余是模块导入 + 检出库驻留；真正大头是 clamd 子进程（默认永不自动停，见 P6） |
| watcher.py RSS | 19MB | — | 正常 |
| GET /overview | 17–27ms | **51–164ms** | 测试机慢 4–8 倍，根因是每次 overview 打 6 次飞牛 RPC（P3），与数据量无关 |
| 请求数 | — | — | 前端每轮 tick 打 2–3 个请求，有活动任务时 2s 一轮；后端 HTTP/1.0 每请求新建连接 + 新线程 |
| 真机异常 | — | **2 个 server.py 同时 LISTEN app.sock**（issue #47） | 可靠性最高优先级，比性能更严重 |

## 二、S 级：影响正确性（先修）

### S1 升级后旧 server 不死，两个 server 同时 LISTEN app.sock（#47）

- 真机证据：测试机 pid 335087（跑了 7 小时，ppid=1，带 5 个 defunct 子进程）与 pid 386095 共存；`/proc/net/unix` 显示 app.sock 路径有两个 LISTEN inode（2726400 / 3036213）；`defend.pid` 只记了新 pid。
- 根因链：
  1. `fpk/cmd/main:stop_app` 只对 `defend.pid` 里的 pid 发 SIGTERM，等 10s 后 `kill -9`。
  2. `server.py:1818-1825` 的 SIGTERM handler 把退出交给 `srv.shutdown()` 线程；若此刻 `serve_forever` 或某个 handler 卡在阻塞调用上（飞牛 RPC 最坏 8s/次，一次 overview 串行 6 次 = 48s），10s 内退不干净。
  3. 新进程 `server.py:1796-1798` `os.unlink(SOCKET_PATH)` 后 bind 到**新 inode**，旧进程仍握着旧 inode 的 listener → 两个活 listener 并存，内核按 connect 顺序随机分发。
- 影响：客户端**随机命中 7 小时前的旧代码**——表现为「设置改了不生效」「修了 bug 但 UI 还在」「随机空响应」。也会让 clamd 产生两套（旧进程的 clamd 变 defunct）。
- 修复建议：
  1. `stop_app` 不再依赖 pid 文件，改为按「包用户 + `$TRIM_APPDEST/server.py` 路径」`pgrep -u $(id -u) -f` 清理（ clamd 已有同款兜底，server 没有）。
  2. `server.py main()` 启动时若 `app.sock` 已存在且能 connect（旧进程活着），先 SIGTERM 旧进程并等其退出，再 bind；或直接用 `SO_REUSEPORT` 之外的「先 unlink 再 bind + 旧进程自检 `getppid()==1` 退出」（watcher 已有此自检，server 没有）。
  3. 给 `Handler` 加超时、给飞牛 RPC 加 TTL 缓存（P3），从根上减少「退不干净」。

### S2 实时监控路径从不 `touch_av()`，clamd 被空闲策略误停

- `server.py:1223-1227` 空闲停止看 `_av_last_used`；`touch_av()` 只在 `start_scan`、`_ensure_av_async` 成功、API 手动启停三处调用。
- `_scan_watch_batch → _inspect → clamd.scan_file` 这条实时防护路径**从不 touch**。
- 影响：实时防护正活跃使用 clamd 时，30 分钟（`av_idle_stop_min=30`，`server.py:117`）后仍被 housekeeping `clamd.stop()`，之后每个落地文件都撞 180s 冷启动窗口。
- 修复：`_scan_watch_batch` 入口调 `touch_av()`；`clamd.scan_file` 成功路径也 touch。

### S3 clamd 冷启动窗口内的落地文件永久漏 AV 检测

- `server.py:854-863` 冷启动时 `_ensure_av_async()` 后台拉 clamd，**本批照常走完**；`server.py:895-899` 只写一条 `av_incomplete`/`av_unavailable` history，该文件**不会被自动补扫**。
- 与 S2 叠加：S2 让冷启动反复发生，S3 让每次冷启动都漏检。
- 修复：冷启动窗口内的路径入 `av_retry` 队列，clamd 就绪后补扫一次。

### S4 YARA 批处理 all-or-nothing，一个坏文件废掉整批 512 个

- `engine_yara.py:216-217`：stderr 有任意字节（yr 对不可读文件的 warning）→ 整批 512 文件判失败。
- `engine_yara.py:152-160`：任一 match 的 `fp not in allowed` → `raise ValueError` → 整批丢弃。
- 影响：实时监控漏检的主要来源之一；也是「YARA 报错但看不出为什么」的根因。
- 修复：只在 stderr 含致命错误标志时判失败，warning 记日志继续；坏 match 逐条丢弃保留其余。

### S5 inotify 队列溢出不补扫、目录移动后监控永久丢失

- `watcher.py:33` mask 含 `IN_MODIFY`：大文件拷贝中每次 write() 都产生事件，队列被写爆。
- `watch_queue.py:71,73`：**每条事件 2 次 fsync**（queue 文件 + 目录），HDD 上直接放大 overflow 概率。
- `watcher.py:236-243`：`IN_Q_OVERFLOW` 只把 coverage 改成 `partial`，不补 watch、不触发重扫、永不恢复。
- `watcher.py:245-252`：`IN_IGNORED | IN_MOVE_SELF` 只 pop wd，不重新 add_watch，目录移动/删除后子树永久失去监控。
- 修复：去掉 `IN_MODIFY`（`IN_CLOSE_WRITE` 已覆盖）；事件批量聚合后一次写 + 一次 fsync；overflow 时记下受影响 roots 触发定向重扫并恢复 coverage；`IN_MOVE_SELF` 后重新递归补 watch。

### S6 `av_update` 线程无顶层 try/except，一次异常让更新永久 409

- `server.py:1177-1193` `_run` 内无 try/except；`clamd.update()` 若抛非 OSError 异常，`_av_update_state["running"]` 永远 True → 之后所有更新请求被 409 拒绝，只能重启。
- 修复：`_run` 包 try/finally，`finally` 里 `_upd_set(running=False)`。

## 三、P 级：性能（按 2 核 NAS 实际影响排序）

### P1 `_enumerate` 全量文件列表常驻内存，无上限

- `engine.py:470-523`：所有 (path, stat) 收进 `out` 列表，`ctl.files_total = len(files)`，扫描期间常驻直到结束，`_scan_kvrt` 还复用一次。
- 影响：百万文件 = 数百 MB，2 核机换页；枚举阶段完全不扫，监控延迟 = 枚举耗时。
- 修复：改生成器流式喂 `_inspect`；加每目录/总量软上限；目录做 `(st_dev, st_ino)` 环检测（`follow_symlinks=True` 时 `os.walk` 不防目录软链环）。

### P2 哈希黑名单对全部 EXE/DOC/ARCHIVE/SCRIPT 文件做无缓存全量 SHA-256

- `engine.py:678-679`：只要 `self.rules.hashes` 非空且扩展名命中，**每个**此类文件都全量 SHA-256，无 size 上限、无缓存。
- `engine.py:369-377`：`verified_digest` 全代码无任何 digest 缓存；`engine.py:629/644/749` 命中路径重复哈希（感染文件双倍全量 SHA-256）。
- `engine.py:358-359`：`version_key` 含 `st_ctime_ns`，任何 chmod/chown/备份软件 touch 都让「同一文件」判为新版本，触发重扫。
- 影响：一旦导入任何哈希清单，全盘扫描 IO 直接翻倍——**最大的单项耗时放大**。
- 修复：加 size 阈值 + 以 `version_key(st)` 为键的 LRU digest 缓存；命中路径复用已算 digest；`version_key` 去掉 `ctime_ns`。

### P3 `/overview` 每 2s 打 6 次飞牛 RPC + 15 次小文件读 + 4000 次 realpath

- `fnos_api.call`（`fnos_api.py:28-67`）每次新建 unix socket、`Connection: close`、`timeout=8.0`，无缓存。
- `authorized_roots`（`server.py:267-282`）一次 = `user_folders` + `shared_folders` 两次 RPC；`/overview` 里 `status()` 内 1 次 + `api_v1.py:301` 1 次 + `quarantine.list_items(_quarantine_roots())` 1 次 = **6 次 RPC/请求**。
- `_watch_loop` 每 10s 还要 4 次 RPC（`_watch_roots` + `sync_watcher` 各 2 次）。
- `settings()`（`server.py:152`）无缓存，一次 `/overview` 被 `status()`/`watcher_status()`/`_watch_roots()`/`watches()` 调 ≥4 次；`_load_json` 每个 `/overview` ≥12 次。
- `path_allowed_for._vis`（`server.py:341-355`）对全部 2000 条检出各调 2 次 `os.path.realpath` = 4000 次 syscall/请求。
- `db_version()`（`clamd.py:111-127`）在 `status()` 里被调 2 次，`thirdparty_status` 对 7 个库全文 `sum(1 for ln in f)`。
- RPC 不可达时每个最坏阻塞 8s，一次 overview 串行 6 次 = **48s 占住一个请求线程**；`_watch_loop` 一轮最坏 32s 期间 drain 停摆。
- 这是测试机 overview 51–164ms 的直接根因。
- 修复（分三小步）：
  1. `authorized_roots(uid)` 加 30s TTL 缓存（复用现成 `api_v1._dir_cache` 模式）——立竿见影。
  2. `settings()` 加 mtime 校验的内存缓存；`db_version()` 结果缓存。
  3. `visible()` 用 `realpath` 结果 dict 缓存，或检出落库时预存 realpath。

### P4 `detections.json` 每条检出全量重写 2.5MB + fsync，在扫描线程同步执行

- `detections.py:102-114`：每次 `record/set_status/set_quarantine` 全量 dump + fsync。
- `server.py:401-409`：`_on_finding` 在扫描线程里同步做。
- 影响：100 条命中 = 250MB 写盘 + 100 次 fsync，拖慢扫描并磨盘。
- 修复：节流写（每 N 条或 1s 合并一次），或改 jsonl 追加 + 定期 compact。

### P5 每文件 2 次 clamd PING + 每文件新建 socket 连接 + 7 次 stat

- `engine.py:610` + `clamd.py:649`：`_inspect` 里 ping 一次，`scan_file` 内部又 ping 一次。
- `clamd.py:659-661`：每文件新建 unix socket（INSTREAM 本身是对的）。
- `engine.py:625/630/654/674/712/734`：干净文件走完流水线 `same_version` 6 次（每次 1 个 lstat）+ `clamd.py:652` 的 `getsize` = **≥7 次 stat/文件**。
- `clamd.py:398-406`：`ping(timeout=1.0)`，2 核高负载时 1s 内可能不响应 → `av_errors += 1`，该文件**静默跳过 ClamAV** 且无补扫。
- 影响：百万文件全盘扫描时数百万次 socket 往返 + stat。
- 修复：批次级 ping 一次传 `alive=True`；`(dev,ino,size,mtime)` 身份存进 `ctl` 复用，只在落盘前后各校验一次；ping 超时提到 3–5s。

### P6 KVRT 无解包缓存，每 2000 文件重跑一次 ~15s 自解包

- `engine_kvrt.py:412-441`：每批 `mkdtemp` → 跑 `kvrt.run` makeself 自解包（~263MB，10–15s）→ rmdir。
- `engine_kvrt.py:202-231`：`probe_version` 也触发一次完整解包。
- `engine_kvrt.py:446-458`：按父目录让 KVRT 扫**整个目录**，跨批目录重叠重复扫。
- `engine_kvrt.py:506-537`：报告 XML `f.read(16MB)` 全量读入，超 16MB 静默截断 → 尾部事件漏检。
- `engine.py:927-931`：取消路径只 `terminate()` 单进程不 killpg，makeself 子进程可能成孤儿。
- 修复：`kvrt.run --target` 预解包到固定目录，后续批直接调解包后二进制；版本字符串按 (mtime,size) 缓存；报告用 `iterparse` 流式解析；取消复用 `_kill_tree`。

### P7 HTTP/1.0 无 keep-alive + 每请求一线程 + backlog 5 + 无超时

- `server.py:1274-1275`：`Handler` 未覆盖 `protocol_version`，默认 HTTP/1.0。
- `server.py:1785-1787`：`ThreadingMixIn + daemon_threads`，`request_queue_size` 默认 5，`Handler.timeout` 未设。
- 影响：2s 轮询每次新建连接 + 新线程；慢 handler 永远占线程；重启时 backlog 里的连接被丢弃。
- 修复：`protocol_version="HTTP/1.1"`、`request_queue_size=32`、`Handler.timeout=30`。

### P8 history.jsonl 无轮转，越久越慢

- `server.py:190-197`：追加无上限；`_history()`（`:200-234`）倒读 64KB 块直到够 limit 行，每行 json.loads。
- `/overview → definitions → _history(200)`、`/schedules → _history(500)`、`/api/findings → _history(500)`。
- 测试机 history.jsonl 3604 行 2.1MB，`_history(500)` 要倒读多个块。
- 修复：按大小轮转（保留 N MB）；`definitions` 改用 `_defs_last_check` 替代读 history。

### P9 前端

| # | 问题 | 位置 | 影响 | 修复 |
|---|---|---|---|---|
| 1 | fetch 无 timeout + `pollInFlight` 全局锁 | `api.js:28` + `core.js:125` | 后端重启一次 → 一个 fetch 挂几十秒 → 期间所有 tick 被跳过，轮询实质停摆 | `req()` 加 `AbortSignal.timeout(8000)` |
| 2 | Threats 页每 10s 无条件替换 `items` 引用 | `Threats.vue:44` | 200 行 × 7 列每 10s 全量 diff，含 200 次 `detectionLabel()` + `fmt()` 重算 | 加 `sameItems` 守卫；预计算 `methodLine`/`fmt` 进 items |
| 3 | Settings 卡巴斯基部署轮询 + Updates 安装轮询无 `document.hidden` 守卫 | `Settings.vue:77`, `Updates.vue:83` | 后台 tab 每 1.5–2s 继续打后端，部署 10–15 分钟期间持续 | 加 `if (document.hidden) return` |
| 4 | 9 页全部同步 import | `App.vue:10-18,30` | 首屏解析 115KB 业务 JS（含 8 个用不到的页面） | `PAGES` 改 `defineAsyncComponent(() => import())` |
| 5 | 首页 707KB PNG | `Home.vue:80` + `fpk/app/ui/fnos-monitor.png` | 首屏解码 1024×708 PNG | 转 WebP（预计 <100KB） |
| 6 | index.html 无 JS 失败兜底 | `ui-src/index.html` | JS 加载失败 → 纯白屏 | `#app` 内放静态占位 + `window.onerror` |
| 7 | 扫描页有活动任务时每 2s 打 3 个请求 | `Scan.vue:63` | `history.load()` 在扫描中没必要 2s 一次 | 扫描中降低 history 频率 |

## 四、其他健壮性问题

| 位置 | 问题 | 修复 |
|---|---|---|
| `server.py:130,402,888` | `_findings` 无上限，实时监控 O(n) 头插，两次手动扫描之间无限增长 | `collections.deque(maxlen=500)` |
| `tasks.py:203` | `_trim()` 从未被调用，MAX_TASKS=200 上限形同虚设 | `create()` 里调 `_trim()` |
| `scheduler.py:168-169` | `_loop` `except Exception: pass`，tick 抛错每分钟静默一次，计划永不触发且无迹可查 | 记 history/log |
| `scheduler.py:190-191` | `on_fire` 吞掉 `ENGINE_START_FAILED`，不写 `schedule_skipped` | 捕获后写 history |
| `server.py:196` | `_append_history` `except OSError: pass`，history 写失败静默 | 至少 print_exc |
| `engine.py:464,550,602,774,838` | `on_progress/on_finding except Exception: pass`，检出落库失败完全无痕 | 记录到 `ctl.errors` |
| `clamd.py:459-463` | clamd 启动用 `preexec_fn`（多线程进程里不安全，3.12+ 弃用） | 改子进程内自行 nice/ionice |
| `clamd.py:720-735` | freshclam 超时 `p.kill()` 后不 `wait()`，留僵尸 | kill + wait |
| `engine_yara.py:208-212` | 超时后 `p.kill()` 再 `communicate()` 无 timeout，孙进程持管道可永久阻塞 | 第二次 communicate 加 `timeout=10` + killpg |
| `api_v1.py:1064` | `_install_jobs` 永不清理 | 加上限 |
| `allowlist.py:136-157` | `build_fpk_index` 首次命中时在扫描线程里同步遍历 @appcenter 哈希全部 app | 后台预建 |
| `engine.py:488` | 目录过滤无 /proc /sys /dev /run 显式跳过 | 加系统伪目录黑名单 + 跨设备剪枝 |
| `clamd.py:676-693` | INSTREAM 失败 fallback 走 `zSCAN <path>`，语义不一致 | 去掉 fallback，报 unavailable 入重试队列 |

## 五、建议落地顺序

每个修复单独小 PR，注明条目、测法、结果。

**第一批（可靠性）— ✅ 已完成，4.2.7 发版（PR #50–#54），4.2.8 补版本号（#55）**

| PR | 条目 | 要点 | 真机验收 |
|---|---|---|---|
| #50 | S1 | 启动 `_retire_stale_server`（/proc 找同 sock 旧 server，SIGTERM→0.3s→SIGKILL，跳过他人 uid）+ cmd/main stop 兜底 pgrep + LISTEN 前 SO_REUSEPORT 检测 | ✅ 测试机孤儿 335087 被自动清掉，日志 `stale server pid=335087 uid=992: terminated` |
| #51 | S6 | `av_update`/`update_all` try/finally | — |
| #52 | P3-1 | `authorized_roots` 30s TTL，RPC 失败不入缓存，`sync_watcher(force)` 清 | ✅ overview 51–164ms → 40ms |
| #53 | S3-僵尸/日志 | `_stop_watcher` SIGKILL 后真 wait；`_send`/`handle` catch 断连 | ✅ 无 defunct，新日志无 BrokenPipe 栈 |
| #55 | — | Server 头/启动日志用真实版本 | ✅ `Server: fnos-sec/4.2.8` |

S2（`touch_av`）做了 bench 否定：clamd 空闲 30 分钟才会被 `SelfChecker` 停，2s drain 不会触发，不改。

**第二批（性能）— ✅ 已完成，PR #57–#64**

| PR | 条目 | 要点 | 基准 |
|---|---|---|---|
| #57 | P4 | detections 落盘节流 1s（`_last_save=None` 表示首写立即落盘，不能假定 monotonic()>interval） | 100 条检出 100 次 fsync → 1 次 |
| #58 | P2 | `verified_digest` 按 `version_key(st)` 缓存到 `Control._digests`；黑名单哈希加 `HASH_MAX_SIZE=64MB` 上限 | 双引擎命中文件哈希 4 次 → 1 次 |
| #59 | P3-2 | `_load_json_cached`（ino+mtime_ns+size 指纹，`_save_json` 主动失效）+ `perf.mtime_cached`（clamd.db_version / engine_yara.db_version 按依赖文件指纹） | 首页 10s 轮询不再读盘 |
| #60 | P3-1 | `threadname.NamedThread` + `prctl(PR_SET_NAME)`；`Server.process_request_thread` 命名 `http-req`；源码级约束禁止裸 `threading.Thread(` | `/proc/<pid>/task/*/comm` 可见每个线程名 |
| #62 | P5 | YARA BATCH 512→2048 + `launch_batch`/`collect_batch` 单 worker 流水线（`collect_batch` 不能用 `communicate()`，stdin 已关） | 3000 文件 yr 阶段 2.12s → 0.58s（-73%） |
| #63 | P6 | freshclam 改 reader 线程 + `p.wait(timeout)`，对「不输出」也生效 | 网络挂起不再卡 40 分钟 |
| #64 | P7 | inotify `IN_Q_OVERFLOW` 写队列事件 → `_overflow_rescan` 近 15 分钟 mtime 增量补扫（上限 2 万，防自激跳隔离区/@目录） | 丢的事件可找回 |

**#46 真机验收暴露的 3 个落地监控 bug（PR #61）**：`.txt` 被 `_interesting` 当噪声排除（EICAR/勒索信都是 .txt，漏报）；clamd 冷启动窗口期落地文件只留「请补查」永不重扫（现进 `av_pending`，AV 就绪后 `_av_rescan_drain`）；force 拉起成功后 `faulted` 未清。dotfile `.bashrc` 之前 `rfind('.')==0` 被当扩展名跳过，一并修。

**卡巴斯基落地监控（PR #65）**：`_kvrt_watch_enqueue` 按父目录分组，`kvrt-watch` 线程异步补扫（每次启动 ~15s 固定开销，不能同步跑）。同时修了 4.2.0~4.2.4 全盘扫描多目录时 `-custom` 分号拼接导致 KVRT 静默 `ProcessedObjects=0`。

以上全部进 **4.2.9**。

**4.2.9 真机验收（fnos-testbox，12-18）**：server comm=`fnos-sec`，5 线程全部命名（`watch-drain`/`kvrt-watch`/`av-housekeeping`/`scheduler`），RSS 75MB；单 LISTEN、无 defunct；overview 30-40ms（修前 51-164ms）；全盘 3035 文件 137s，av 3035 / yara 3035 / kvrt 3029，0 错误。

**未做（按需）**：S3 clamd 冷启动 `av_retry`（已被 #61 的 av_pending 覆盖）、S5 inotify `IN_MOVE_SELF` 补 watch、P1 枚举生成器化、P6 KVRT 解包缓存、P7 HTTP/1.1 keep-alive、P9 前端 timeout/sameItems。

**S4 YARA 容错 — ✅ 已完成（cab3185，12-22）**：yr 1.25 实测单个不可读/不存在文件时 rc=0、JSON 完整，只 stderr 多一行 `error: scanning "<p>": can not open ...`。旧 `collect_batch` 见 stderr 非空就整批记失败 → 2048 个批量漏检。现 `_split_stderr_errors` 只把路径在送检集合内的行识别为单文件失败，`collect_batch` 返回 `(hits, err, failed_paths)`，`_yara_settle` 只对 failed 记失败；规则/IO/panic 类 stderr 仍整批失败。回归：`tests/test_yara_batch_tolerance.py`（真 yr + seed.yarc，非 root）。

**后续 UI/更新链路（4.2.10–4.2.13，PR #67–#76）**

| PR | 要点 | 真机验收 |
|---|---|---|
| #67 | 全盘/落地/补扫排除隔离区（`_SKIP_DIRNAMES` 含旧名「飞牛安全中心-隔离区」+ `.runiu` 文件级过滤计 skipped） | ✅ 两轮 custom 扫含隔离区的目录：第二轮 0 新检出 |
| #68 | fpk 签名静默缺失修复：`fnpack build` 不带 `--key/--cert` 会出无签名包；deploy.sh 默认显式签名 + 产物三件套自检 | ✅ 4.2.10 起 RSA-SHA256 全绿 |
| #69/#76 | 列表页固定头 + 内滚。#69 用 `:has()` 推导高度链，飞牛 WebView 不支持（真机复现列表只剥 2 行）→ #76 改显式 `.wb-page.is-fixscroll` 链 + selbar 空态收起 | ✅ 1446px 窗口列表 ≥10 行内滚，页头/筛选/翻页/表头全固定 |
| #70 | trimacl 坑：飞牛重授权会清隔离区根属主位（`d------r-x`）→ 隔离静默失败；`_selfheal_dir` chmod u+rwx 自愈 | ✅ 真机 mode 005 → 隔离成功 → 705 |
| #71/#73 | 更新页重构：单按钮「检查并更新」，引擎（ClamAV/YARA/**Kaspersky Anti-Virus**）与病毒库两块，日志只留最新 2 条；Kaspersky 更新并入统一入口（未开启标 disabled 不打上游） | ✅ 三库一次更新成功 |
| #72 | 威胁记录翻页（页大小 50）+ 跳页 + 翻页器固定在 panel-head | ✅ 57 条=2 页、500 条=10 页 |
| #75 | Kaspersky 英文文案补齐（更新日志/历史表/隔离原因） | ✅ 产物 grep「卡巴斯基」=0（docstring/注释除外） |

**运维事实**：飞牛「卸载重装」每次都会回收 trimacl 目录授权（`TRIM_DATA_ACCESSIBLE_PATHS` 清空），需管理员 Web 重授权——4.2.11/4.2.12/4.2.13 连续三次。后续升级改用停止→覆盖→启动，避免清授权。

## 六、真机验收发现（需用户动作）

- **落地监控自 Dec 15 起实际已停**（`watcher-state.json`：`consecutive_fails=5`，退出原因「授权目录没有可监控的子目录」）。根因是飞牛 trimacl：`/vol1/1000` 为 `d---r-xr-x`，uid 992 不可进；`watch-roots.json` 里的 3 个目录在升级后授权被回收。**需管理员在飞牛 Web 重新授权本应用访问 `/vol1/1000/safe-test`、`/vol1/1000/正式安装包`**，然后 UI 点「立即启动」。这是 #46 真机验收的前置条件。
- `watcher.py:214` 的退出原因把「没权限」和「目录不存在」混为一谈（`ino.add` 遇 OSError 一律 `return 0`），进第二批 S5 一起改。
- 测试机上有一个 **socat 进程（pid 215059，用户 h523034+）在 TCP 18666 转发到 app.sock**，已跑 30+ 小时，ppid=1。不是本应用拉起的，应是调试隧道，用完请清掉。
- 测试机 server RSS 43MB（4.2.6 时 60MB）；`pgrep -f` 还匹配到 3 个 3–5MB 的进程是 shell 自身，不是泄露。
