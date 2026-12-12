#!/bin/bash
# shellcheck shell=bash
# 飞牛安全中心 — 生命周期入口（cmd/* 与 server.py 调用）
#   ctl.sh bootstrap   后台初始化（幂等；低配停在 lowspec，等用户确认）
#   ctl.sh enable      用户在面板确认开启保护（低配确认）→ 记 ack 后继续 bootstrap
#   ctl.sh start       应用启动：拉起 ES + Kibana（Agent 有自己的 systemd 单元）
#   ctl.sh stop        应用停止：停 Kibana + ES（防护引擎继续运行）
#   ctl.sh restart | status
#   ctl.sh uninstall   彻底卸载：Agent + systemd 单元 + 运行账户 + 数据
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/lib.sh"

run_bootstrap() {
  mkdir -p "$ED_LOG" "$ED_STATE"
  # 避免并发：flock 保证同时只有一个 bootstrap
  nohup flock -n "$ED_STATE/bootstrap.lock" bash "$HERE/bootstrap.sh" >/dev/null 2>&1 &
  log "[ctl] bootstrap launched pid=$!"
}

start_stack() {
  [ -f "$ED_STATE/done_config" ] || return 0      # 尚未初始化
  is_lowspec && return 0                          # 低配未确认：不拉起
  systemctl start "$ES_UNIT" "$KB_UNIT" 2>>"$ED_LOG/bootstrap.log"
}
stop_stack() { systemctl stop "$KB_UNIT" "$ES_UNIT" 2>>"$ED_LOG/bootstrap.log"; }

remove_agent() {
  if [ -x "$AGENT_HOME/elastic-agent" ]; then
    # 带 Endpoint 时 uninstall 可能无限等待（实测卡 10+ 分钟），必须限时
    timeout 180 "$AGENT_HOME/elastic-agent" uninstall --force >>"$ED_LOG/bootstrap.log" 2>&1
  fi
  # 兜底：超时或失败后强制清理（服务、进程、安装目录）
  if [ -d /opt/Elastic/Endpoint ] && [ -x /opt/Elastic/Endpoint/elastic-endpoint ]; then
    timeout 120 /opt/Elastic/Endpoint/elastic-endpoint uninstall >>"$ED_LOG/bootstrap.log" 2>&1
  fi
  systemctl disable --now elastic-agent ElasticEndpoint >/dev/null 2>&1
  pkill -9 -f '[/]opt/Elastic/' >/dev/null 2>&1
  rm -f /etc/systemd/system/elastic-agent.service /etc/systemd/system/ElasticEndpoint.service
  rm -rf /opt/Elastic/Agent /opt/Elastic/Endpoint /usr/bin/elastic-agent
  rmdir /opt/Elastic 2>/dev/null
  systemctl daemon-reload
}

case "${1:-status}" in
  bootstrap) run_bootstrap ;;
  enable)
    touch "$ED_STATE/lowspec_ack"
    log "[ctl] user acknowledged lowspec, enabling protection"
    run_bootstrap ;;
  start)   start_stack ;;
  stop)    stop_stack ;;
  restart) stop_stack; sleep 2; start_stack ;;
  status)
    printf 'es=%s kibana=%s agent=%s phase=%s\n' \
      "$(systemctl is-active "$ES_UNIT" 2>/dev/null)" \
      "$(systemctl is-active "$KB_UNIT" 2>/dev/null)" \
      "$(systemctl is-active elastic-agent 2>/dev/null)" \
      "$(cat "$ED_STATE/phase" 2>/dev/null || echo none)" ;;
  uninstall)
    log "[ctl] uninstall"
    remove_agent
    systemctl disable --now "$KB_UNIT" "$ES_UNIT" >/dev/null 2>&1
    rm -f "/etc/systemd/system/$ES_UNIT" "/etc/systemd/system/$KB_UNIT"
    systemctl daemon-reload
    userdel "$SVC_USER" >/dev/null 2>&1
    rm -rf "$ED_ROOT" ;;
  *) echo "usage: $0 {bootstrap|enable|start|stop|restart|status|uninstall}" >&2; exit 2 ;;
esac
exit 0
