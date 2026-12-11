#!/bin/bash
# 飞牛安全中心 — Elastic Defend 底层安装器 v3（整合包版）
# 改进: ① 优先使用包内预置二进制离线安装（开箱即用免联网） ② 预置缺失时才联网多源下载兜底
#       ③ 阶段上报(phase 文件) ④ 启动后健康检查
set -u

ED_DIR="${DEFEND_ED_DIR:-/var/lib/elastic-defend}"
LOG="$ED_DIR/install.log"
PHASE_FILE="$ED_DIR/phase"
AGENT_VERSION="${DEFEND_AGENT_VERSION:-8.15.3}"
ES_URL="${DEFEND_ES_URL:-http://127.0.0.1:9200}"
ES_USER="${DEFEND_ES_USER:-elastic}"
ES_PASS="${DEFEND_ES_PASS:-}"
ENROLL_TOKEN="${DEFEND_ENROLL_TOKEN:-}"
# 预置二进制目录：随 fpk 打包，位于应用目录下 elastic/prebuilt/
PREBUILT_DIR="$(cd "$(dirname "$0")" && pwd)/prebuilt"

mkdir -p "$ED_DIR" 2>/dev/null

# ---- 阶段上报 ----
phase() { echo "$1" > "$PHASE_FILE" 2>/dev/null; }

phase extracting
echo "[install] start $(date -u +%FT%TZ) arch=$(uname -m) ver=$AGENT_VERSION" >> "$LOG"

phase downloading
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)        EARCH=x86_64 ;;
  aarch64|arm64) EARCH=arm64 ;;
  armv7l)       EARCH=arm64 ;;  # 官方无 32 位 arm 包，回退 arm64（需 64 位内核）
  *) echo "[install] unsupported arch: $ARCH" >> "$LOG"; phase failed; exit 2 ;;
esac

TAGDIR="$ED_DIR/elastic-agent-$EARCH"
STAMP="$ED_DIR/.installed-version"

need_install=1
if [ -x "$TAGDIR/elastic-agent" ] && [ -f "$STAMP" ]; then
  cur="$(cat "$STAMP" 2>/dev/null)"
  [ "$cur" = "$AGENT_VERSION" ] && need_install=0
fi

if [ "$need_install" = "1" ]; then
  # ---- 路径1: 包内预置二进制（离线，开箱即用）----
  PREBUILT="$PREBUILT_DIR/elastic-agent-$AGENT_VERSION-linux-$EARCH.tar.gz"
  if [ -f "$PREBUILT" ] && gzip -t "$PREBUILT" 2>/dev/null; then
    echo "[install] using prebuilt $PREBUILT (offline)" >> "$LOG"
    cp "$PREBUILT" "$ED_DIR/agent.tar.gz"
    gzip -t "$ED_DIR/agent.tar.gz" 2>/dev/null || { echo "[install] prebuilt copy corrupt" >> "$LOG"; phase failed; exit 4; }
    DL_ARCH="$EARCH"
    echo "[install] prebuilt ok, size=$(stat -c %s "$ED_DIR/agent.tar.gz" 2>/dev/null)" >> "$LOG"
  else
    # ---- 路径2: 联网多源下载兜底 ----
    BASE="https://artifacts.elastic.co/downloads/beats/elastic-agent"
    URLS="$BASE/elastic-agent-$AGENT_VERSION-linux-$EARCH.tar.gz"
    ALT_URLS="https://mirrors.huaweicloud.com/elastic-agent/elastic-agent-$AGENT_VERSION-linux-$EARCH.tar.gz $URLS $URLS"
    DL_ARCH="$EARCH"
    downloaded=0
    for u in $ALT_URLS; do
      echo "[install] trying $u" >> "$LOG"
      if curl -fL --connect-timeout 10 --max-time 900 -o "$ED_DIR/agent.tar.gz.part" "$u" >>"$LOG" 2>&1 && \
         gzip -t "$ED_DIR/agent.tar.gz.part" 2>/dev/null; then
        mv "$ED_DIR/agent.tar.gz.part" "$ED_DIR/agent.tar.gz"
        downloaded=1
        echo "[install] downloaded valid gzip from $u" >> "$LOG"
        break
      else
        echo "[install] $u failed or not a valid gzip, try next" >> "$LOG"
        rm -f "$ED_DIR/agent.tar.gz.part"
      fi
    done
    if [ "$downloaded" = "0" ]; then
      echo "[install] all sources failed" >> "$LOG"; phase failed; exit 3
    fi
  fi
  phase extracting
  rm -rf "$TAGDIR"
  tar -xzf "$ED_DIR/agent.tar.gz" -C "$ED_DIR" >> "$LOG" 2>&1 || { echo "[install] extract failed" >> "$LOG"; phase failed; exit 4; }
  # tarball 解出 elastic-agent-<ver>-linux-<arch>/ 目录，归一化为 elastic-agent-<arch>/
  INNER="$ED_DIR/elastic-agent-$AGENT_VERSION-linux-$DL_ARCH"
  if [ -d "$INNER" ]; then
    rm -rf "$TAGDIR"
    mv "$INNER" "$TAGDIR"
  fi
  [ -x "$TAGDIR/elastic-agent" ] || { echo "[install] binary missing after extract" >> "$LOG"; phase failed; exit 5; }
  echo "$AGENT_VERSION" > "$STAMP"
  echo "[install] installed $AGENT_VERSION ($EARCH)" >> "$LOG"
fi

phase configuring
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

phase starting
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
systemctl restart elastic-defend-agent.service >> "$LOG" 2>&1 || echo "[install] systemctl restart rc=$?" >> "$LOG"

phase healthcheck
# ---- 健康检查: 轮询服务状态直到 active (最多 30 秒) ----
hc=0
st=""
while [ $hc -lt 30 ]; do
  st="$(systemctl is-active elastic-defend-agent.service 2>/dev/null)"
  [ "$st" = "active" ] && break
  # failed 是终态（Restart=on-failure 会反复重启拉低为 activating），提前失败
  [ "$st" = "failed" ] && break
  sleep 1
  hc=$((hc + 1))
done

if [ "$st" = "active" ]; then
  phase done
  echo "[install] done, service active $(date -u +%FT%TZ)" >> "$LOG"
  exit 0
else
  # 失败时把服务日志尾巴写进 install.log，UI 错误面板可直接展示
  echo "[install] FAIL service state=$st; last journal:" >> "$LOG"
  journalctl -u elastic-defend-agent.service -n 15 --no-pager >> "$LOG" 2>&1
  phase failed
  exit 6
fi