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

# 专用运行账户（ES/Kibana 拒绝 root 运行；Agent 用 root）
if ! id "$SVC_USER" &>/dev/null; then
  useradd -r -s /usr/sbin/nologin -d "$ED_ROOT" "$SVC_USER" 2>>"$ED_LOG/bootstrap.log" || true
fi
chown "$SVC_USER:$SVC_USER" "$ED_ROOT"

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
  # 应用中心解包（1.5GB）与 install_init 并发：预置包可能还没落盘。等它写完（大小 6 秒内不变）
  # 再解压，否则会误报「预置包缺失」。上限 20 分钟，超时才算真失败。
  for item in "elasticsearch:$SUF" "kibana:$SUF" "elastic-agent:$ASUF"; do
    name="${item%%:*}"; s="${item##*:}"
    pkg="$name-$STACK_VERSION-linux-$s.tar.gz"
    src="$ED_PREBUILT/$pkg"
    waited=0; last=-1; stable=0
    while [ "$waited" -lt 1200 ]; do
      if [ -f "$src" ]; then
        size="$(stat -c %s "$src" 2>/dev/null || echo -1)"
        if [ "$size" = "$last" ] && [ "$size" -gt 0 ]; then
          stable=$((stable + 1)); [ "$stable" -ge 2 ] && break
        else stable=0; fi
        last="$size"
      fi
      sleep 3; waited=$((waited + 3))
    done
    [ "$stable" -ge 2 ] || fail "预置包缺失或未写完: $pkg（等待 ${waited}s）"
    log "[extract] $pkg ready (waited ${waited}s)"
  done
  for item in "elasticsearch:$SUF" "kibana:$SUF" "elastic-agent:$ASUF"; do
    name="${item%%:*}"; s="${item##*:}"
    pkg="$name-$STACK_VERSION-linux-$s.tar.gz"
    src="$ED_PREBUILT/$pkg"
    tar -xzf "$src" -C "$ED_STACK" 2>>"$ED_LOG/bootstrap.log" || fail "解压失败: $pkg"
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

  mkdir -p "$ED_ROOT/es-data" "$ED_LOG/es" "$ED_ROOT/kibana-data"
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
  KSTORE="$ED_STACK/elasticsearch/bin/elasticsearch-keystore"
  [ -f "$ED_STACK/elasticsearch/config/elasticsearch.keystore" ] || "$KSTORE" create -f >/dev/null 2>&1
  printf '%s' "$ES_PASS" | "$KSTORE" add -x -f "bootstrap.$PWK" >>"$ED_LOG/bootstrap.log" 2>&1 \
    || fail "写入 ES keystore 失败"
  mkdir -p "$ED_STACK/elasticsearch/config/jvm.options.d"
  printf -- '-Xms%sg\n-Xmx%sg\n' "$ES_HEAP" "$ES_HEAP" > "$ED_STACK/elasticsearch/config/jvm.options.d/heap.options"
  # ES 启动时必须能读配置、写 data/log
  chown -R "$SVC_USER:$SVC_USER" "$ED_STACK/elasticsearch-$STACK_VERSION" "$ED_ROOT/es-data" "$ED_LOG"

  # --- Kibana ---
  E_KEY1="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
  E_KEY2="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
  E_KEY3="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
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
xpack.fleet.outputs: [{id: fnos-default, name: default, type: elasticsearch, is_default: true, hosts: ["$ES_URL"], config: {protocol: http}}]
telemetry.optIn: false
telemetry.sendUsageFrom: false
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
  mark_done config
fi

# ======================= 5. 起 ES =======================
begin starting_es; phase_detail "正在启动搜索引擎"
systemctl enable "$ES_UNIT" >/dev/null 2>&1 || true
systemctl restart "$ES_UNIT"
for _ in $(seq 1 90); do
  [ "$(http_code "$ES_URL/")" = "200" ] && break
  sleep 2
done
[ "$(http_code "$ES_URL/")" = "200" ] || fail "Elasticsearch 未就绪（见 $ED_LOG/es-stdout.log）"
log "[es] up"

# kibana_system / kibana 等内置账号密码对齐（首次会 401，用 bootstrap 密码兜底）
KB_SYS_PASS="$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | cut -c1-24)"
r="$(api POST "$ES_URL/_security/user/kibana_system/_password" "{\"$PWK\":\"$KB_SYS_PASS\"}")"
if echo "$r" | grep -q '"error"'; then
  log "[es] set kibana_system password failed: $r"
fi
KSTORE_K="$ED_STACK/kibana/bin/kibana-keystore"
[ -f "$ED_STACK/kibana/config/kibana.keystore" ] || "$KSTORE_K" create >/dev/null 2>&1
printf '%s' "$KB_SYS_PASS" | "$KSTORE_K" add elasticsearch.$PWK --stdin --force >/dev/null 2>&1
chown "$SVC_USER:$SVC_USER" "$ED_STACK/kibana/config/kibana.keystore"

# ======================= 6. 起 Kibana =======================
begin starting_kibana; phase_detail "正在启动管理面板内核（约 1 分钟）"
systemctl enable "$KB_UNIT" >/dev/null 2>&1 || true
systemctl restart "$KB_UNIT"
s=""
for _ in $(seq 1 150); do
  s="$(curl -s --max-time 5 "$KB_URL/api/status" | jget - "d.get('status',{}).get('overall',{}).get('state','')")"
  [ "$s" = "green" ] && break
  sleep 2
done
[ "$s" = "green" ] || fail "Kibana 未就绪（status=$s，见 $ED_LOG/kibana-stdout.log）"
log "[kibana] up"

# ======================= 7. Fleet：策略 + Defend =======================
begin fleet_setup; phase_detail "正在配置防护策略"
# 7a. Fleet Server 地址（Agent 通过它注册）
api POST "$KB_URL/api/fleet/fleet_server_hosts" "{\"name\":\"fnos-local\",\"host_urls\":[\"$FLEET_URL\"],\"is_default\":true}" >/dev/null
# 7b. Agent 策略：一个 Agent 同时承担 Fleet Server 与 Defend
api POST "$KB_URL/api/fleet/agent_policies" "{\"id\":\"$POLICY_ID\",\"name\":\"飞牛安全中心\",\"description\":\"本机防护\",\"namespace\":\"default\",\"monitoring_enabled\":[\"logs\",\"metrics\"],\"inactivity_timeout\":1209600,\"is_default\":true}" >/dev/null
# 7c. Fleet Server 集成
api POST "$KB_URL/api/fleet/package_policies" "{\"name\":\"fleet-server\",\"policy_id\":\"$POLICY_ID\",\"namespace\":\"default\",\"enabled\":true,\"package\":{\"name\":\"fleet_server\"},\"inputs\":[{\"type\":\"fleet-server\",\"enabled\":true,\"streams\":[],\"vars\":{\"host\":{\"value\":\"127.0.0.1\"},\"port\":{\"value\":$FLEET_PORT}}}]}" >/dev/null
# 7d. Elastic Defend 集成（Linux 恶意软件防护=prevent；其余为付费项，Basic 下不可用）
DEFEND_POLICY='{"windows":{"malware":{"mode":"prevent"}},"mac":{"malware":{"mode":"prevent"}},"linux":{"malware":{"mode":"prevent","on_write_scan":true,"blocklist":true},"behavior_protection":{"mode":"off"},"memory_protection":{"mode":"off"}}}'
api POST "$KB_URL/api/fleet/package_policies" "{\"name\":\"elastic-defend\",\"policy_id\":\"$POLICY_ID\",\"namespace\":\"default\",\"enabled\":true,\"package\":{\"name\":\"endpoint\"},\"inputs\":[{\"type\":\"endpoint\",\"enabled\":true,\"streams\":[],\"config\":{\"policy\":{\"value\":$DEFEND_POLICY}}}]}" >/dev/null
mark_done fleet_setup

# ======================= 8. 安装 Agent =======================
if ! step_done agent; then
  begin agent_install; phase_detail "正在安装防护引擎"
  # 接管旧版（≤1.0.x）standalone agent：它只有 metricbeat/filebeat，无防护能力，且占着 Defend
  # 必需的 /opt/Elastic/Agent。只处理「非 Fleet 托管」的（无 data/fleet.yml），不误伤 Fleet 托管的 Agent。
  if [ -x "$AGENT_HOME/elastic-agent" ] && [ ! -f "$AGENT_HOME/data/fleet.yml" ]; then
    systemctl disable --now elastic-defend-agent.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/elastic-defend-agent.service; systemctl daemon-reload || true
    log "[agent_install] taking over legacy standalone agent at $AGENT_HOME"
    "$AGENT_HOME/elastic-agent" uninstall --force >>"$ED_LOG/agent-install.log" 2>&1 || true
  fi
  # Fleet Server 引导需要 ES 服务账号令牌 elastic/fleet-server（不是注册令牌）
  api DELETE "$ES_URL/_security/service/elastic/fleet-server/credential/token/fnos-local" >/dev/null
  SVC_TOKEN="$(api POST "$ES_URL/_security/service/elastic/fleet-server/credential/token/fnos-local" | jget - "d.get('token',{}).get('value','')")"
  [ -n "$SVC_TOKEN" ] || fail "创建 Fleet Server 服务令牌失败"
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
for _ in $(seq 1 60); do
  ST="$(api GET "$KB_URL/api/fleet/agents" | jget - "[ (a['status'],[c['type']+':'+c['status'] for c in a.get('components',[])]) for a in d.get('items',[]) if a.get('status')!='offline' ]")"
  echo "$ST" | grep -q "'endpoint:HEALTHY'" && break
  sleep 3
done
echo "$ST" | grep -q "'endpoint:HEALTHY'" || { log "[health] agent components: $ST"; fail "防护引擎未进入健康状态（见 $ED_LOG/agent-install.log 与 journalctl -u elastic-agent）"; }
pgrep -f '/opt/Elastic/Endpoint/elastic-endpoint|endpoint-security' >/dev/null || fail "endpoint-security 进程未运行"
mark_done health
phase done; phase_detail "防护已就绪"
log "[bootstrap] ALL DONE"
exit 0
