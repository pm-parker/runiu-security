#!/bin/bash
# 飞牛安全中心 — Elastic Defend 底层一键安装器
# 按架构下载 elastic-agent，生成 standalone 配置（endpoint_security 集成），
# 注册 systemd 服务 elastic-defend-agent。幂等：重复执行只升级不重装。
set -u

ED_DIR=/var/lib/elastic-defend
LOG="$ED_DIR/install.log"
AGENT_VERSION="${DEFEND_AGENT_VERSION:-8.15.3}"
ES_URL="${DEFEND_ES_URL:-http://127.0.0.1:9200}"
ES_USER="${DEFEND_ES_USER:-elastic}"
ES_PASS="${DEFEND_ES_PASS:-}"
ENROLL_TOKEN="${DEFEND_ENROLL_TOKEN:-}"

mkdir -p "$ED_DIR" 2>/dev/null
echo "[install] start $(date -u +%FT%TZ) arch=$(uname -m) ver=$AGENT_VERSION" >> "$LOG"

ARCH=$(uname -m)
case "$ARCH" in
  x86_64)        EARCH=x86_64 ;;
  aarch64|arm64) EARCH=arm64 ;;
  armv7l)       EARCH=arm ;;
  *) echo "[install] unsupported arch: $ARCH" >> "$LOG"; exit 2 ;;
esac

TAGDIR="$ED_DIR/elastic-agent-$EARCH"
STAMP="$ED_DIR/.installed-version"

need_install=1
if [ -x "$TAGDIR/elastic-agent" ] && [ -f "$STAMP" ]; then
  cur="$(cat "$STAMP" 2>/dev/null)"
  [ "$cur" = "$AGENT_VERSION" ] && need_install=0
fi

if [ "$need_install" = "1" ]; then
  URL="https://artifacts.elastic.co/downloads/elastic-agent/elastic-agent-$AGENT_VERSION-linux-$EARCH.tar.gz"
  echo "[install] downloading $URL" >> "$LOG"
  if ! curl -sfL "$URL" -o "$ED_DIR/agent.tar.gz" >> "$LOG" 2>&1; then
    echo "[install] download failed" >> "$LOG"; exit 3
  fi
  rm -rf "$TAGDIR"
  tar -xzf "$ED_DIR/agent.tar.gz" -C "$ED_DIR" >> "$LOG" 2>&1 || { echo "[install] extract failed" >> "$LOG"; exit 4; }
  # tarball 解出 elastic-agent-<ver>-linux-<arch>/ 目录，归一化为 elastic-agent-<arch>/
  INNER="$ED_DIR/elastic-agent-$AGENT_VERSION-linux-$EARCH"
  if [ -d "$INNER" ]; then
    rm -rf "$TAGDIR"
    mv "$INNER" "$TAGDIR"
  fi
  [ -x "$TAGDIR/elastic-agent" ] || { echo "[install] binary missing after extract" >> "$LOG"; exit 5; }
  echo "$AGENT_VERSION" > "$STAMP"
  echo "[install] installed $AGENT_VERSION ($EARCH)" >> "$LOG"
fi

# standalone 配置：输出到用户 ES，inputs 含 endpoint_security（Elastic Defend 核心）
cat > "$ED_DIR/elastic-agent.yml" <<EOF
# managed by 飞牛安全中心 (elastic-defend fpk) — do not edit by hand
inputs:
  - name: endpoint_security
    type: endpoint
  - name: system
    type: system
outputs:
  default:
    type: elasticsearch
    hosts: ["$ES_URL"]
    username: "$ES_USER"
    password: "$ES_PASS"
    preset: balanced
EOF

# systemd 服务
cat > /etc/systemd/system/elastic-defend-agent.service <<EOF
[Unit]
Description=Elastic Defend Agent (飞牛安全中心底层)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$TAGDIR/elastic-agent run --config $ED_DIR/elastic-agent.yml
Restart=on-failure
RestartSec=5
User=root
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload >> "$LOG" 2>&1
systemctl enable elastic-defend-agent.service >> "$LOG" 2>&1
systemctl restart elastic-defend-agent.service >> "$LOG" 2>&1
RC=$?
echo "[install] done rc=$RC $(date -u +%FT%TZ)" >> "$LOG"
exit $RC