#!/bin/bash
# shellcheck shell=bash
# 飞牛安全中心 — 开箱即用 bootstrap（一次性初始化，幂等）
#
# 体检 → 解压预置包 → 生成凭据/配置 → 起 ES → 起 Kibana
#  → 建 Fleet 策略 + Defend 集成 → elastic-agent install（Fleet Server + Defend 同体） → 健康检查
#
# 幂等：每步完成写 state/done_<step>，重跑自动跳过。失败写 phase=failed + fail_reason。
set -u
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

fail() {
  log "[bootstrap] FAILED step=${STEP:-?}: $1"
  phase failed
  echo "$1" > "$ED_STATE/fail_reason"
  exit 1
}
step_done() { [ -f "$ED_STATE/done_$1" ]; }
mark_done() { touch "$ED_STATE/done_$1"; }
begin() { STEP="$1"; phase "$1"; log "[$1] >>> start"; }

mkdir -p "$ED_ROOT" "$ED_LOG" "$ED_RUN" "$ED_STACK" "$ED_STATE" || { echo "cannot mkdir $ED_ROOT" >&2; exit 1; }
chmod 700 "$ED_ROOT"

# ---- 残留检测（卸载后重装 / 卸载被中断 后必须能全新初始化）----
# 场景（12-13 实机）：卸载时外层超时，飞牛删了应用目录但 /var/lib 与完成标记还在。
# 若直接走幂等逻辑，会跳过初始化、去连一个 unit 已不存在的 ES → 永远失败。
# 只在「肯定坏了」时才清：有完成标记，但 unit 文件不存在，或 ES 端口不通且 unit 非 active。
if step_done extract; then
  STALE=0
  for u in "$ES_UNIT" "$KB_UNIT"; do
    [ -f "/etc/systemd/system/$u.service" ] || STALE=1
  done
  if [ "$STALE" = 0 ] && [ "$(http_code "$ES_URL/")" != "200" ] \
     && [ "$(systemctl is-active "$ES_UNIT" 2>/dev/null)" != "activating" ]; then
    STALE=1
  fi
  if [ "$STALE" = 1 ]; then
    log "[bootstrap] 检测到上次卸载残留（有完成标记但服务不在）→ 清理环境后全新初始化"
    timeout -k 5 30 systemctl stop "$KB_UNIT" "$ES_UNIT" >/dev/null 2>&1
    # 注意：不清 es-data（历史拦截记录）。只清标记/凭据/keystore；
    # 凭据必须清：新初始化会生成新密码，旧 keystore/旧 es_auth 会与新密码不一致。
    rm -f "$ED_STATE"/done_* "$ED_STATE"/lowspec "$ED_STATE"/lowspec_ack "$ED_STATE"/fail_reason "$ED_STATE"/phase \
          "$ED_STATE"/es_auth "$ED_STATE"/fleet_* "$ED_STATE"/agent_* 2>/dev/null
    rm -f "$ED_STACK/elasticsearch-$STACK_VERSION/config/elasticsearch.keystore" \
          "$ED_STACK/kibana/config/kibana.keystore" 2>/dev/null
    touch "$ED_STATE/reused_es_data"   # ES 步骤据此在首次启动后强制重置 elastic 密码
    # 为什么必须重置：bootstrap 密码只对全新集群生效；已有 security 索引里存的是旧密码哈希，
    # 新 keystore 里的新密码对它是无效的 → 所有 API 调用 401。
  fi
fi

# 专用运行账户（ES/Kibana 拒绝 root 运行；Agent 用 root）
# 卸载后重装：userdel 过的账户 UID 变悬空 → 每次都校正顶层目录归属。
# 只 chown 顶层（非递归）：ED_ROOT 下有 1.6GB 解压组件 + ES 数据，递归要 1–2 分钟，
# 会拖慢每次重跑；子目录归属在各自使用处校正。
if ! id "$SVC_USER" &>/dev/null; then
  useradd -r -s /usr/sbin/nologin -d "$ED_ROOT" "$SVC_USER" 2>>"$ED_LOG/bootstrap.log" || true
fi
chown "$SVC_USER:$SVC_USER" "$ED_ROOT" "$ED_LOG" "$ED_STACK" "$ED_STATE" "$ED_RUN" 2>/dev/null
# 版本标记：用于确认实际运行的是哪一版脚本（升级竞态排查）
log "[bootstrap] script rev=r4 (stale-detect + bounded uninstall)"

# ======================= 1. 体检 =======================
if ! step_done checkup; then
  begin checkup; phase_detail "正在检测硬件配置"
  MEM_KB="$(awk '/MemTotal/ {print $2}' /proc/meminfo)"
  CPU_N="$(nproc)"
  AVAIL_KB="$(awk '/MemAvailable/ {print $2}' /proc/meminfo)"
  MEM_GB=$(( MEM_KB / 1048576 )); AVAIL_GB=$(( AVAIL_KB / 1048576 ))
  DISK_GB=$(( $(df -Pk "$ED_ROOT" | awk 'NR==2 {print $4}') / 1048576 ))
  # 评级看「当前可用内存」而非总量——NAS 上常驻服务多，可用量才是真实余量
  if   [ "$AVAIL_GB" -ge 8 ]  && [ "$CPU_N" -ge 4 ]; then GRADE=recommended
  elif [ "$AVAIL_GB" -ge 4 ]  && [ "$CPU_N" -ge 2 ]; then GRADE=capable
  else GRADE=lowspec; fi
  {
    echo "mem_gb=$MEM_GB"; echo "avail_gb=$AVAIL_GB"; echo "cpu=$CPU_N"; echo "disk_gb=$DISK_GB"
    echo "arch=$(uname -m)"; echo "grade=$GRADE"; echo "at=$(date -u +%FT%TZ)"
  } > "$ED_STATE/checkup"
  [ "$GRADE" = lowspec ] && touch "$ED_STATE/lowspec"
  log "[checkup] mem=${MEM_GB}G avail=${AVAIL_GB}G cpu=$CPU_N disk=${DISK_GB}G grade=$GRADE"
  mark_done checkup
fi

# ======================= 2. 低配默认不启动 =======================
if is_lowspec; then
  phase lowspec
  phase_detail "硬件配置偏低，防护默认未开启。请在面板中查看体检结果并确认是否开启。"
  log "[bootstrap] lowspec — waiting for user acknowledgement"
  exit 0
fi

# ======================= 3. 解压 =======================
if ! step_done extract; then
  begin extract; phase_detail "正在释放内置组件"
  SUF="$(arch_suffix)"; ASUF="$(agent_arch_suffix)"
  [ -n "$SUF" ] && [ -n "$ASUF" ] || fail "不支持的 CPU 架构: $(uname -m)"
  # 应用中心解包（1.5GB）与 install_init 并发：预置包可能还没落盘，且各包是并行写入的
  # （实测 kibana 比 elasticsearch 晚 7 秒）。串行逐个等会误判，必须全部同时稳定后再解压。
  # 判定用 gzip -t 完整性校验（比“大小不变”可靠），上限 20 分钟。
  PKGS=()
  for item in "elasticsearch:$SUF" "kibana:$SUF" "elastic-agent:$ASUF"; do
    name="${item%%:*}"; s="${item##*:}"
    PKGS+=("$name-$STACK_VERSION-linux-$s.tar.gz")
  done
  waited=0; ready=0
  while [ "$waited" -lt 1200 ] && [ "$ready" -lt "${#PKGS[@]}" ]; do
    ready=0
    for pkg in "${PKGS[@]}"; do
      [ -f "$ED_PREBUILT/$pkg" ] && gzip -t "$ED_PREBUILT/$pkg" 2>/dev/null && ready=$((ready + 1))
    done
    [ "$ready" -ge "${#PKGS[@]}" ] && break
    sleep 5; waited=$((waited + 5))
  done
  [ "$ready" -ge "${#PKGS[@]}" ] || fail "预置包缺失或未写完（已就绪 $ready/${#PKGS[@]}，等待 ${waited}s）"
  log "[extract] all ${#PKGS[@]} prebuilt packages ready (waited ${waited}s)"
  # 运行中 ED_ROOT 可能被升级/卸载流程删除，解压前重建（否则 tar 报 No such file or directory）
  mkdir -p "$ED_STACK" "$ED_LOG" "$ED_STATE" || fail "无法创建目录: $ED_STACK"
  for pkg in "${PKGS[@]}"; do
    tar -xzf "$ED_PREBUILT/$pkg" -C "$ED_STACK" 2>>"$ED_LOG/bootstrap.log" || fail "解压失败: $pkg"
    log "[extract] $pkg ok"
  done
  ln -sfn "$ED_STACK/elasticsearch-$STACK_VERSION" "$ED_STACK/elasticsearch"
  ln -sfn "$ED_STACK/kibana-$STACK_VERSION" "$ED_STACK/kibana"
  ln -sfn "$ED_STACK/elastic-agent-$STACK_VERSION-linux-$ASUF" "$ED_STACK/elastic-agent"
  [ -x "$ED_STACK/elasticsearch/bin/elasticsearch" ] || fail "Elasticsearch 二进制缺失"
  [ -x "$ED_STACK/kibana/bin/kibana" ] || fail "Kibana 二进制缺失"
  [ -x "$ED_STACK/elastic-agent/elastic-agent" ] || fail "Agent 二进制缺失"
  mark_done extract
fi

# ======================= 4. 凭据与配置 =======================
if ! step_done config; then
  begin configuring; phase_detail "正在生成安全配置"
  ES_PASS="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-24)"
  [ "${#ES_PASS}" -ge 20 ] || fail "生成密码失败"
  umask 077; printf 'elastic:%s' "$ES_PASS" > "$ED_STATE/es_auth"; umask 022

  MEM_GB="$(awk '/MemTotal/ {print $2}' /proc/meminfo)"; MEM_GB=$(( MEM_GB / 1048576 ))
  ES_HEAP=$(( MEM_GB / 4 )); [ "$ES_HEAP" -lt 1 ] && ES_HEAP=1; [ "$ES_HEAP" -gt 4 ] && ES_HEAP=4
  KB_HEAP=768; [ "$ES_HEAP" -le 1 ] && KB_HEAP=512

  echo "$KB_HEAP" > "$ED_STATE/kb_heap"
  mark_done config
fi
# 配置文件与 systemd 单元：每次重跑都重写（修正旧版错误配置，如已废弃的 telemetry.sendUsageFrom）
if true; then
  mkdir -p "$ED_ROOT/es-data" "$ED_LOG/es" "$ED_ROOT/kibana-data"
  [ -s "$ED_STATE/es_auth" ] || fail "缺少 ES 凭据文件，请卸载后重装"
  # Kibana 加密密钥：持久化、只生成一次（重新生成会导致已保存对象无法解密）
  if [ ! -s "$ED_STATE/kb_keys" ]; then
    umask 077
    { for i in 1 2 3; do printf 'E_KEY%s=%s\n' "$i" "$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"; done; } > "$ED_STATE/kb_keys"
    umask 022
  fi
  # shellcheck disable=SC1091
  . "$ED_STATE/kb_keys"
  if [ -s "$ED_STATE/kb_heap" ]; then KB_HEAP="$(cat "$ED_STATE/kb_heap")"; else KB_HEAP=768; fi
  ES_PASS="$(cut -d: -f2 "$ED_STATE/es_auth")"
  MEM_GB="$(awk '/MemTotal/ {print $2}' /proc/meminfo)"; MEM_GB=$(( MEM_GB / 1048576 ))
  ES_HEAP=$(( MEM_GB / 4 )); [ "$ES_HEAP" -lt 1 ] && ES_HEAP=1; [ "$ES_HEAP" -gt 4 ] && ES_HEAP=4
  # --- Elasticsearch ---
  cat > "$ED_STACK/elasticsearch/config/elasticsearch.yml" <<YML
cluster.name: fnos-security
node.name: fnos-security-es
path.data: $ED_ROOT/es-data
path.logs: $ED_LOG/es
network.host: 127.0.0.1
http.port: $ES_PORT
transport.port: $ES_TRANSPORT_PORT
discovery.type: single-node
xpack.security.enabled: true
xpack.security.enrollment.enabled: false
xpack.security.http.ssl.enabled: false
xpack.security.authc.api_key.enabled: true
xpack.ml.enabled: false
YML
  # keystore 必须以服务账户身份写：重跑时文件已归服务账户，root 改写会被拒（exit 78 will not overwrite keystore）
  chown -R "$SVC_USER:$SVC_USER" "$ED_STACK/elasticsearch-$STACK_VERSION"
  KSTORE="$ED_STACK/elasticsearch/bin/elasticsearch-keystore"
  ks() { runuser -u "$SVC_USER" -- env ES_PATH_CONF="$ED_STACK/elasticsearch/config" "$KSTORE" "$@"; }
  [ -f "$ED_STACK/elasticsearch/config/elasticsearch.keystore" ] || ks create >/dev/null 2>&1
  printf '%s' "$ES_PASS" | ks add -x -f "bootstrap.$PWK" >>"$ED_LOG/bootstrap.log" 2>&1 \
    || fail "写入 ES keystore 失败"
  mkdir -p "$ED_STACK/elasticsearch/config/jvm.options.d"
  printf -- '-Xms%sg\n-Xmx%sg\n' "$ES_HEAP" "$ES_HEAP" > "$ED_STACK/elasticsearch/config/jvm.options.d/heap.options"
  # ES 启动时必须能读配置、写 data/log
  chown -R "$SVC_USER:$SVC_USER" "$ED_STACK/elasticsearch-$STACK_VERSION" "$ED_ROOT/es-data" "$ED_LOG"

  # --- Kibana ---
  # 死端口不能靠假设：被占了就失去「立即拒绝」的效果，安装时实测确认，占用则递增到空闲为止
  REGISTRY_DEAD_PORT="$(_pick_dead_port "$REGISTRY_DEAD_PORT")"
  log "[kibana] registry dead port = $REGISTRY_DEAD_PORT"
  cat > "$ED_STACK/kibana/config/kibana.yml" <<YML
server.name: fnos-security-kb
server.host: 127.0.0.1
server.port: $KB_PORT
elasticsearch.hosts: ["$ES_URL"]
elasticsearch.username: kibana_system
elasticsearch.requestTimeout: 60000
xpack.encryptedSavedObjects.encryptionKey: $E_KEY1
xpack.reporting.encryptionKey: $E_KEY2
xpack.security.encryptionKey: $E_KEY3
xpack.fleet.agentIdVerificationEnabled: false
# 纯离线：国内访问 epr.elastic.co 不通；透明代理下 DNS 解析到 fake-ip，TCP 连上后永不返回，
# 导致请求挂死 2 分钟以上（实测：修改防护策略的 PUT 会卡 60s+ 超时）。
# isAirGapped 只跳过「安装包」请求，Fleet 每次改策略仍会去 registry 查最新版本。
# 解法：把 registryUrl 指向本机一个无人监听的端口 —— ECONNREFUSED 是系统错误，
# Fleet 立即失败并回退到自带的 bundled_packages（实测 PUT 从 60s 超时降到 15s 内成功）。
# 注意：8.19 的 getResponse() 根本不检查 isAirGapped，所以必须配合 registryUrl 一起用。
xpack.fleet.isAirGapped: true
xpack.fleet.registryUrl: http://127.0.0.1:$REGISTRY_DEAD_PORT
xpack.fleet.outputs: [{id: fnos-default, name: default, type: elasticsearch, is_default: true, hosts: ["$ES_URL"], config: {protocol: http}}]
telemetry.optIn: false
i18n.locale: "zh-CN"
YML
  printf -- '--max-old-space-size=%s\n' "$KB_HEAP" > "$ED_STACK/kibana/config/node.options"
  chown -R "$SVC_USER:$SVC_USER" "$ED_STACK/kibana-$STACK_VERSION" "$ED_ROOT/kibana-data"

  # --- systemd 单元 ---
  cat > "/etc/systemd/system/$ES_UNIT" <<UNIT
[Unit]
Description=飞牛安全中心 - Elasticsearch
After=network.target
[Service]
Type=simple
User=$SVC_USER
Environment=ES_PATH_CONF=$ED_STACK/elasticsearch/config
WorkingDirectory=$ED_STACK/elasticsearch
ExecStart=$ED_STACK/elasticsearch/bin/elasticsearch -p $ED_RUN/es.pid -q
StandardOutput=append:$ED_LOG/es-stdout.log
StandardError=append:$ED_LOG/es-stdout.log
Restart=on-failure
RestartSec=10
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
UNIT
  cat > "/etc/systemd/system/$KB_UNIT" <<UNIT
[Unit]
Description=飞牛安全中心 - Kibana
After=$ES_UNIT
[Service]
Type=simple
User=$SVC_USER
Environment=NODE_OPTIONS=--max-old-space-size=$KB_HEAP
Environment=KBN_PATH_CONF=$ED_STACK/kibana/config
WorkingDirectory=$ED_STACK/kibana
ExecStart=$ED_STACK/kibana/bin/kibana
StandardOutput=append:$ED_LOG/kibana-stdout.log
StandardError=append:$ED_LOG/kibana-stdout.log
Restart=on-failure
RestartSec=10
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
fi

# ======================= 5. 起 ES =======================
begin starting_es
# 升级/重启后的重跑：ES 本来就在健康运行 → 跳过重启（避免无谓的 1–3 分钟不可用与 pid 竞态）
if es_ready; then
  phase_detail "搜索引擎已在运行"
  log "[es] already up, skip restart"
else
  phase_detail "正在启动搜索引擎"
  # run 目录由 root 创建，ES 以 SVC_USER 运行需可写 pid 文件；残留 pid 也要清（否则 AccessDenied）
  chown "$SVC_USER:$SVC_USER" "$ED_RUN" 2>/dev/null
  rm -f "$ED_RUN/es.pid" "$ED_RUN/kb.pid" 2>/dev/null
  # 重试时目录可能由 root 重建（如升级清理），统一校正归属，否则 ES 写 data/log 报 AccessDenied
  chown -R "$SVC_USER:$SVC_USER" "$ED_ROOT/es-data" "$ED_LOG" 2>/dev/null
  systemctl enable "$ES_UNIT" >/dev/null 2>&1 || true
  # 若上一次 stop 还在进行（deactivating），restart 会一直卡在停止阶段；先等它停透（systemd 90s 后会 SIGKILL）
  for _ in $(seq 1 60); do
    case "$(systemctl show "$ES_UNIT" -p ActiveState --value 2>/dev/null)" in deactivating|activating) sleep 3 ;; *) break ;; esac
  done
  systemctl start "$ES_UNIT"
  # 复用旧数据时，keystore 里的新密码对已有 security 索引无效（旧哈希才是真的），es_ready 会永远 401；
  # 所以此时只用「无认证 health 有 HTTP 响应」判进程就绪，起来后马上重置密码。
  REUSE=0; [ -f "$ED_STATE/reused_es_data" ] && REUSE=1
  for _ in $(seq 1 90); do
    if [ "$REUSE" = 1 ]; then
      case "$(http_code "$ES_URL/_cluster/health")" in 200|401) break ;; esac
    else
      es_ready && break
    fi
    sleep 2
  done
  if [ "$REUSE" = 1 ]; then
    # 已有集群里存的是旧密码哈希，bootstrap 密码不生效 → 用官方工具把 elastic 密码重置成新生成的那个
    printf '%s' "$ES_PASS" | timeout 120 runuser -u "$SVC_USER" -- env ES_PATH_CONF="$ED_STACK/elasticsearch/config" \
      "$ED_STACK/elasticsearch/bin/elasticsearch-reset-password" -u elastic -i -b >>"$ED_LOG/bootstrap.log" 2>&1 \
      || fail "重置 ES 密码失败（复用旧数据）"
    rm -f "$ED_STATE/reused_es_data"
    log "[es] 复用旧数据，elastic 密码已重置"
  fi
  if ! es_ready && [ "$REUSE" = 1 ]; then
    # 重置密码后仍不就绪 = 旧数据与当前版本不兼容（ES 拒绝启动）→ 只能丢弃，全新来
    log "[es] 旧数据无法被当前版本打开，丢弃后重建"
    systemctl stop "$ES_UNIT" >/dev/null 2>&1
    rm -rf "$ED_ROOT/es-data"; mkdir -p "$ED_ROOT/es-data"
    chown -R "$SVC_USER:$SVC_USER" "$ED_ROOT/es-data"
    systemctl start "$ES_UNIT"
    for _ in $(seq 1 90); do es_ready && break; sleep 2; done
  fi
  if ! es_ready; then
    # 把真实原因写进初始化日志（UI 可见；日志文件只有 root 能读）
    log "[es] health=$(api GET "$ES_URL/_cluster/health" | jget - "d.get('status','')") http_code=$(http_code "$ES_URL/") unit=$(systemctl is-active "$ES_UNIT" 2>&1)"
    systemctl status "$ES_UNIT" --no-pager -l 2>&1 | tail -8 | while IFS= read -r l; do log "[es-unit] $l"; done
    tail -n 25 "$ED_LOG/es-stdout.log" 2>/dev/null | cut -c1-300 | while IFS= read -r l; do log "[es-out] $l"; done
    for f in "$ED_LOG"/es/*.log; do
      [ -f "$f" ] || continue
      grep -E 'ERROR|FATAL|Exception|bootstrap check' "$f" 2>/dev/null | tail -n 10 | cut -c1-300 | while IFS= read -r l; do log "[es-log] $l"; done
    done
    fail "Elasticsearch 未就绪（原因见初始化日志 [es-*] 行）"
  fi
  log "[es] up"
fi

# kibana_system / kibana 等内置账号密码对齐（首次会 401，用 bootstrap 密码兜底）
# 只在本次真的启动了 Kibana 时才轮换：运行中的 Kibana 用的是 keystore 里的旧密码，
# 若只改 ES 侧而不重启 Kibana，后续请求会 401。
rotate_kibana_system_pw() {
KB_SYS_PASS="$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-24)"
r="$(api POST "$ES_URL/_security/user/kibana_system/_password" "{\"$PWK\":\"$KB_SYS_PASS\"}")"
if echo "$r" | grep -q '"error"'; then
  log "[es] set kibana_system password failed: $r"
fi
KSTORE_K="$ED_STACK/kibana/bin/kibana-keystore"
[ -f "$ED_STACK/kibana/config/kibana.keystore" ] || "$KSTORE_K" create >/dev/null 2>&1
printf '%s' "$KB_SYS_PASS" | "$KSTORE_K" add elasticsearch.$PWK --stdin --force >/dev/null 2>&1
chown "$SVC_USER:$SVC_USER" "$ED_STACK/kibana/config/kibana.keystore"
}

# ======================= 6. 起 Kibana =======================
begin starting_kibana; phase_detail "正在启动管理面板内核（约 1 分钟）"
systemctl enable "$KB_UNIT" >/dev/null 2>&1 || true
kb_level() { curl -s --max-time 5 "$KB_URL/api/status" | jget - "(d.get('status',{}).get('overall',{}) or {}).get('level') or d.get('status',{}).get('overall',{}).get('state','')"; }
# 升级/重启后的重跑：Kibana 已就绪 → 不重启（否则每次升级都要重新等 15–60s）
if [ "$(kb_level)" = "available" ] || [ "$(kb_level)" = "green" ]; then
  log "[kibana] already up, skip restart"
else
rotate_kibana_system_pw   # 必须在 restart 之前：Kibana 启动时读 keystore 里的新密码
systemctl restart "$KB_UNIT"
s=""
for _ in $(seq 1 150); do
  # Kibana 8.x 用 overall.level=available；旧版为 overall.state=green
  s="$(kb_level)"
  case "$s" in available|green) break ;; esac
  sleep 2
done
case "$s" in available|green) : ;; *) false ;; esac || fail "Kibana 未就绪（status=$s，见 $ED_LOG/kibana-stdout.log）"
log "[kibana] up"
fi

# ======================= 7. Fleet：策略 + Defend =======================
if ! step_done fleet_setup; then
begin fleet_setup; phase_detail "正在配置防护策略"
# fleet_call NAME METHOD URL BODY — 调用并校验：2xx 或「已存在」(409) 算成功，其他记录并失败
fleet_call() {
  local name="$1" m="$2" u="$3" d="${4:-}" out code
  out="$(mktemp)"
  if [ -n "$d" ]; then
    code="$(curl -s -o "$out" -w '%{http_code}' --max-time 120 -u "$(es_auth)" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' -X "$m" "$u" -d "$d")"
  else
    code="$(curl -s -o "$out" -w '%{http_code}' --max-time 120 -u "$(es_auth)" -H 'kbn-xsrf: true' -X "$m" "$u")"
  fi
  case "$code" in
    2*) log "[fleet] $name ok ($code)" ;;
    409) log "[fleet] $name already exists" ;;
    000)
      # 超时不等于失败：Kibana 首次建 Agent 策略会同步做预置初始化，可能超过 2 分钟。
      # 额外等最多 6 分钟，用 GET 确认目标资源是否已出现（幂等）。
      rm -f "$out"
      log "[fleet] $name 无响应（Kibana 首次初始化较慢），改为等待并确认…"
      local i ok=0
      for i in $(seq 1 72); do
        sleep 5
        case "$u" in
          */agent_policies)        api GET "$KB_URL/api/fleet/agent_policies/$POLICY_ID" | grep -q '"id":"'$POLICY_ID'"' && ok=1 ;;
          *)                       api GET "$u" | grep -q '"success":true' && ok=1 ;;
        esac
        [ "$ok" = 1 ] && break
      done
      if [ "$ok" = 1 ]; then log "[fleet] $name ok（${i}×5s 后确认已创建）"; return 0; fi
      log "[fleet] $name FAILED http=000: 无响应且资源未出现"
      fail "配置防护策略失败（$name）：Kibana 无响应" ;;
    *) log "[fleet] $name FAILED http=$code: $(head -c 400 "$out")"; rm -f "$out"; fail "配置防护策略失败（$name）" ;;
  esac
  rm -f "$out"
}
# 7.0 Fleet 初始化（创建内置索引模板/服务账号等）
fleet_call setup POST "$KB_URL/api/fleet/setup" '{}'
# 7.1 安装集成包：用 Kibana 自带的 bundled_packages（离线可用、受信安装路径）。
#     不能用上传接口：上传会拒绝 endpoint 包里访问系统索引的 transform / index_template。
#     版本号从 Kibana 的 bundled_packages 目录读取，保证与内置包一致。
BUNDLED="$ED_STACK/kibana/node_modules/@kbn/fleet-plugin/target/bundled_packages"
pkg_ver() { find "$BUNDLED" -maxdepth 1 -name "$1-*.zip" -printf '%f\n' 2>/dev/null | sed "s/^$1-//;s/\.zip$//" | sort -V | tail -1; }
EP_VER="$(pkg_ver endpoint)"; FS_VER="$(pkg_ver fleet_server)"
[ -n "$EP_VER" ] && [ -n "$FS_VER" ] || fail "未找到内置集成包（endpoint=$EP_VER fleet_server=$FS_VER）"
log "[fleet] bundled packages: endpoint=$EP_VER fleet_server=$FS_VER"
fleet_call pkg_fleet_server POST "$KB_URL/api/fleet/epm/packages/fleet_server/$FS_VER" '{"force":true}'
fleet_call pkg_endpoint POST "$KB_URL/api/fleet/epm/packages/endpoint/$EP_VER" '{"force":true}'
# 7a. Fleet Server 地址（Agent 通过它注册）
fleet_call fleet_server_host POST "$KB_URL/api/fleet/fleet_server_hosts" "{\"id\":\"fnos-local\",\"name\":\"fnos-local\",\"host_urls\":[\"$FLEET_URL\"],\"is_default\":true}"
# 7b. Agent 策略：一个 Agent 同时承担 Fleet Server 与 Defend
fleet_call agent_policy POST "$KB_URL/api/fleet/agent_policies" "{\"id\":\"$POLICY_ID\",\"name\":\"飞牛安全中心\",\"description\":\"本机防护\",\"namespace\":\"default\",\"monitoring_enabled\":[],\"inactivity_timeout\":1209600,\"has_fleet_server\":true}"
# 7c. Fleet Server 集成（用最简参数，由 Fleet 补默认值，避免不同版本输入结构差异）
fleet_call fleet_server_policy POST "$KB_URL/api/fleet/package_policies" "{\"id\":\"fnos-fleet-server\",\"name\":\"fleet-server\",\"policy_ids\":[\"$POLICY_ID\"],\"namespace\":\"default\",\"package\":{\"name\":\"fleet_server\",\"version\":\"$FS_VER\"},\"inputs\":{\"fleet_server-fleet-server\":{\"enabled\":true}}}"
# 7d. Elastic Defend 集成：按 Kibana 界面同款方式用预设创建，由 Defend 插件生成完整默认策略。
#     预设用 NGAV（下一代杀毒，免费能力集：签名拦截+遥测），不用 EDRComplete——
#     EDR 高级能力（勒索/行为/内存）依赖付费授权，产品决策：本产品全免费能力栈，不展示不可用的付费项。
#     输入类型必须是 endpoint。
fleet_call defend_policy POST "$KB_URL/api/fleet/package_policies" "{\"id\":\"fnos-defend\",\"name\":\"elastic-defend\",\"policy_id\":\"$POLICY_ID\",\"namespace\":\"default\",\"enabled\":true,\"package\":{\"name\":\"endpoint\",\"version\":\"$EP_VER\"},\"inputs\":[{\"type\":\"endpoint\",\"enabled\":true,\"streams\":[],\"config\":{\"_config\":{\"value\":{\"type\":\"endpoint\",\"endpointConfig\":{\"preset\":\"NGAV\"}}}}}]}"
# 校验：策略已生成，且 Linux 恶意软件防护为 prevent（server.py 读写口径 inputs[0].config.policy.value）
MW="$(api GET "$KB_URL/api/fleet/package_policies/fnos-defend" | jget - "((((d.get('item') or {}).get('inputs') or [{}])[0].get('config') or {}).get('policy') or {}).get('value',{}).get('linux',{}).get('malware',{}).get('mode','')")"
# 7e. 加固策略（幂等，每次重跑都应用）：
#     ① 恶意软件防护设为 prevent（预设在 Basic 授权下生成 off）
#     ② 排除网络盘/可移动盘挂载：FUSE/CIFS 挂载在守护进程无响应时 stat() 会在内核态无限等待，
#        实测导致 endpoint uninstall 卡死（只能重启）——NAS 上网盘挂载绝不能扫
#     ③ 关闭写时扫描：NAS 写入频繁，写时扫描拖慢文件服务
#     NGAV 预设本身无付费项，malware prevent 由下方加固强制写入
api GET "$KB_URL/api/fleet/package_policies/fnos-defend" > "$ED_STATE/defend_policy.json"
# 排除列表 = 固定系统目录 + 安装时动态枚举的本机网络/FUSE 挂载点。
# 不写死路径：别的 NAS 网盘挂载点各不相同（如 /vol02/1000-xxx）。带 Endpoint 的 agent
# 遍历 fuse.rclone/cifs 挂载会卡死（实测卸载卡 11 分钟），所以必须排除。
EXCL_FILE="$ED_STATE/defend_exclusions.txt"
{ for d in /proc /sys /dev /run /var/lib/elastic-defend /@appcenter /@docker; do printf '%s/**\n' "$d"; done
  findmnt -rno TARGET -t fuse.sshfs,fuse.rclone,fuse.gvfsd-fuse,fuse,fuse.glusterfs,cifs,nfs,nfs4,smb3,9p,ceph,glusterfs 2>/dev/null | while IFS= read -r m; do printf '%s/**\n' "$m"; done
  # 挂载点本身往往在某个目录下（/vol02/1000-0-xxx），把上级也排掉避免遍历
  findmnt -rno TARGET -t fuse.rclone,cifs,nfs,nfs4 2>/dev/null | sed -E 's#(/[^/]+)/[^/]+.*#\1#' | sort -u \
    | grep -vE '^/(proc|sys|dev|run|tmp|var|etc|usr|bin|sbin|lib|boot|root|home|opt)$' | while IFS= read -r p; do printf '%s/**\n' "$p"; done
} | awk '!seen[$0]++' > "$EXCL_FILE"
python3 - "$ED_STATE/defend_policy.json" "$EXCL_FILE" > "$ED_STATE/defend_policy_put.json" <<'PY'
import json, sys
item = json.load(open(sys.argv[1]))["item"]
pol = item["inputs"][0]["config"]["policy"]["value"]
excl = [l.strip() for l in open(sys.argv[2]) if l.strip()]
for osn in ("linux", "windows", "mac"):
    seg = pol.get(osn) or {}
    if not isinstance(seg, dict):
        continue
    mal = seg.get("malware")
    if isinstance(mal, dict):
        mal["mode"] = "prevent"
        if osn == "linux":
            mal["on_write_scan"] = False   # NAS 写入频繁，写时扫描拖慢文件服务
            # 字段结构已在实机验证：list[{value: glob}]，服务端原样保留
            seen = {x.get("value") for x in mal.get("exclusions") or [] if isinstance(x, dict)}
            mal["exclusions"] = [{"value": v} for v in excl if v not in seen] + (mal.get("exclusions") or [])
body = {k: item[k] for k in ("name", "description", "namespace", "policy_id", "enabled", "inputs") if k in item}
body["package"] = {k: v for k, v in item["package"].items() if k in ("name", "version", "title")}
for inp in body["inputs"]:
    inp.pop("compiled_input", None)
    for st in inp.get("streams") or []:
        st.pop("compiled_stream", None)
print(json.dumps(body))
PY
fleet_call defend_policy_hardening PUT "$KB_URL/api/fleet/package_policies/fnos-defend" "$(cat "$ED_STATE/defend_policy_put.json")"
rm -f "$ED_STATE/defend_policy.json" "$ED_STATE/defend_policy_put.json"
log "[policy] 排除 $(wc -l < "$EXCL_FILE") 项: $(tr '\n' ' ' < "$EXCL_FILE" | cut -c1-400)"
rm -f "$EXCL_FILE"
MW="$(api GET "$KB_URL/api/fleet/package_policies/fnos-defend" | jget - "((((d.get('item') or {}).get('inputs') or [{}])[0].get('config') or {}).get('policy') or {}).get('value',{}).get('linux',{}).get('malware',{}).get('mode','')")"
log "[fleet] defend linux malware mode=$MW"
[ "$MW" = "prevent" ] || fail "防护策略未生效（malware.mode=$MW）" "防护策略未生效（malware mode=$MW）"
mark_done fleet_setup
fi

# ======================= 8. 安装 Agent =======================
if ! step_done agent; then
  begin agent_install; phase_detail "正在安装防护引擎"
  # 接管旧版（≤1.0.x）standalone agent：它只有 metricbeat/filebeat，无防护能力，且占着 Defend
  # 必需的 /opt/Elastic/Agent。只处理「非 Fleet 托管」的（无 data/fleet.yml），不误伤 Fleet 托管的 Agent。
  if [ -x "$AGENT_HOME/elastic-agent" ] && [ ! -f "$AGENT_HOME/data/fleet.yml" ]; then
    systemctl disable --now elastic-defend-agent.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/elastic-defend-agent.service; systemctl daemon-reload || true
    log "[agent_install] taking over legacy standalone agent at $AGENT_HOME"
    timeout -k 10 120 "$AGENT_HOME/elastic-agent" uninstall --force >>"$ED_LOG/agent-install.log" 2>&1 \
      || log "[agent_install] 旧 agent uninstall 超时/失败，转强制清理"
    pkill -9 -f '[/]opt/Elastic/' 2>/dev/null; sleep 2
    rm -rf /opt/Elastic/Agent /opt/Elastic/Endpoint; rmdir /opt/Elastic 2>/dev/null
  fi
  # Fleet Server 引导需要 ES 服务账号令牌 elastic/fleet-server（不是注册令牌）
  api DELETE "$ES_URL/_security/service/elastic/fleet-server/credential/token/fnos-local" >/dev/null
  SVC_TOKEN="$(api POST "$ES_URL/_security/service/elastic/fleet-server/credential/token/fnos-local" | jget - "d.get('token',{}).get('value','')")"
  [ -n "$SVC_TOKEN" ] || fail "创建 Fleet Server 服务令牌失败"
  # 先确认集成包与策略已被 Fleet 接受（否则 Agent 注册后拿不到 Defend 配置，health 永远不过）
  N_POL="$(api GET "$KB_URL/api/fleet/package_policies?perPage=50" | jget - "len([x for x in d.get('items',[]) if (x.get('package') or {}).get('name') in ('endpoint','fleet_server')])")"
  [ "$N_POL" = "2" ] || log "[agent_install] WARN: expected 2 integration policies, got $N_POL"
  # 引导模式：同一个 Agent 内跑 Fleet Server，并自动注册到 POLICY_ID（含 Defend）
  # 必须用 install 装到默认路径 /opt/Elastic/Agent——Defend 的 install.in_default 硬性要求
  "$ED_STACK/elastic-agent/elastic-agent" install \
    --fleet-server-es="$ES_URL" \
    --fleet-server-service-token="$SVC_TOKEN" \
    --fleet-server-policy="$POLICY_ID" \
    --fleet-server-host=127.0.0.1 \
    --fleet-server-port="$FLEET_PORT" \
    --fleet-server-insecure-http \
    --url="$FLEET_URL" --insecure \
    --force --non-interactive \
    >>"$ED_LOG/agent-install.log" 2>&1 || { tail -n 30 "$ED_LOG/agent-install.log" >>"$ED_LOG/bootstrap.log"; fail "Agent 安装失败（见 $ED_LOG/agent-install.log）"; }
  mark_done agent
fi

# ======================= 9. 健康检查 =======================
begin health; phase_detail "正在验证防护是否生效"
ST=""
SEEN=""
# Endpoint 首次启动需从 Fleet 拉取模型/规则制品，给足 10 分钟。
#
# 关键事实（实机踩坑）：Kibana 的 Fleet API 在 ES 不可用时会「优雅降级」——返回 HTTP 200 + {"items":[]}，
# 与「还没有 agent」长得一模一样，jget 得到空串。若把它当「不健康」会误判失败；必须先用 es_ready 把
# 「后端没好」和「agent 没好」分开，日志才能指向真正的原因。
N_ES_DOWN=0; N_NO_AGENT=0; FLEET_NOTE=""
for _ in $(seq 1 200); do
  if ! es_ready; then
    N_ES_DOWN=$((N_ES_DOWN + 1))
    [ $((N_ES_DOWN % 20)) -eq 1 ] && log "[health] ES 未就绪（第 $N_ES_DOWN 次），等待后端"
    sleep 3; continue
  fi
  # 每行一个 type:status 的纯文本（用 c.get()：Fleet 会报出无 type 字段的组件条目）。
  # 健康判定只看 endpoint 组件 HEALTHY，不看 agent 的 status。
  # 实机结论（12-13，ES 数据证实）：本产品是单机自包含——Agent 与 Fleet Server 在同一进程里，
  # agent 自托管 checkin 不经过 Fleet Server 的 HTTP API，所以 Fleet 的 last_checkin 不刷新、
  # status 常期为 offline，但 metadata 每分钟在写、EICAR 事件正常入 ES、策略正常应用。
  # 因此 status=offline 是此架构下的常态而非故障；曾把它当硬条件导致 health 永远失败 + 无限重启健康 agent。
  ST="$(api GET "$KB_URL/api/fleet/agents?perPage=5" | jget - "'\n'.join([x for a in (d.get('items') or []) for x in ['agent:'+str(a.get('status'))]+[(c.get('type') or '?')+':'+str(c.get('status')) for c in (a.get('components') or [])]])")"
  if [ -z "$ST" ]; then
    N_NO_AGENT=$((N_NO_AGENT + 1))
    [ $((N_NO_AGENT % 20)) -eq 1 ] && log "[health] ES 就绪但 Fleet 尚无 agent 记录（第 $N_NO_AGENT 次，http=$(api_code "$KB_URL/api/fleet/agents")），等待注册"
    sleep 3; continue
  fi
  SEEN="$ST"
  case "$ST" in JGET_ERROR:*) log "[health] $ST"; fail "健康检查表达式出错（见上一行）" ;; esac
  # 首次拿到 agent 记录时把 Fleet 眼里的状态记一行（信息用，不参与判定）
  if [ -z "$FLEET_NOTE" ]; then
    FLEET_NOTE=1
    log "[health] Fleet 记录: $(tr '\n' ' ' <<<"$ST")"
  fi
  grep -qx 'endpoint:HEALTHY' <<<"$ST" && break
  sleep 3
done
ST="$SEEN"
if ! grep -qx 'endpoint:HEALTHY' <<<"$ST"; then
  # 把真实原因写进初始化日志（UI 可见）：组件/unit 消息 + Endpoint 自身日志错误行
  api GET "$KB_URL/api/fleet/agents" | jget - "'\n'.join('%s %s | %s' % (c.get('type'), c.get('status'), (c.get('message') or '')[:200]) + ''.join('\n    unit %s %s | %s' % (u.get('id','')[-40:], u.get('status'), (u.get('message') or '')[:300]) for u in c.get('units') or []) for a in d.get('items',[]) for c in a.get('components',[]))" \
    | while IFS= read -r l; do log "[health-comp] $l"; done
  for f in $(ls -t /opt/Elastic/Endpoint/state/log/endpoint-*.log 2>/dev/null | head -1); do
    grep -E '"log.level":"(error|critical)"|\b(ERROR|CRITICAL)\b' "$f" | tail -n 12 | cut -c1-400 | while IFS= read -r l; do log "[endpoint-log] $l"; done
  done
  log "[health] es_ready=$(es_ready && echo yes || echo no) es_down_attempts=$N_ES_DOWN no_agent_attempts=$N_NO_AGENT"
  log "[health] agent components: $(tr '\n' ' ' <<<"$ST")"
  fail "防护引擎未进入健康状态（原因见初始化日志 [health-comp]/[endpoint-log] 行）"
fi
# pgrep -f 会匹配到自身命令行（模式串就在 argv 里）→ 用 [e] 技巧避免自匹配
pgrep -f '[e]lastic-endpoint|[e]ndpoint-security' >/dev/null || fail "endpoint-security 进程未运行"
mark_done health
phase done; phase_detail "防护已就绪"
log "[bootstrap] ALL DONE"
exit 0
