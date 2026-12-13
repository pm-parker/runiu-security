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
  # stderr 不能丢：jget/python 的报错走 stderr，丢了就永远只能看到「空结果」（实机踩过 6 分钟空转）
  nohup flock -n "$ED_STATE/bootstrap.lock" bash "$HERE/bootstrap.sh" >>"$ED_LOG/bootstrap-stderr.log" 2>&1 &
  log "[ctl] bootstrap launched pid=$!"
}

start_stack() {
  [ -f "$ED_STATE/done_config" ] || return 0      # 尚未初始化
  is_lowspec && return 0                          # 低配未确认：不拉起
  systemctl start "$ES_UNIT" "$KB_UNIT" 2>>"$ED_LOG/bootstrap.log"
}
stop_stack() { systemctl stop "$KB_UNIT" "$ES_UNIT" 2>>"$ED_LOG/bootstrap.log"; }

remove_agent() {
  # 每一步都限时：带 Endpoint 的 uninstall 会对 FUSE 网盘挂载做 stat()，
  # 若网盘守护进程不响应会无限卡在内核态（D 状态，kill -9 无效，只能重启）。
  if [ -x "$AGENT_HOME/elastic-agent" ]; then
    timeout -k 10 120 "$AGENT_HOME/elastic-agent" uninstall --force >>"$ED_LOG/bootstrap.log" 2>&1 \
      || log "[ctl] agent uninstall 超时/失败(rc=$?)，转强制清理"
  fi
  # systemctl stop 对处于 deactivating 的单元会等到 TimeoutStopSec（默认 90s）× N 个单元，
  # 实测正好耗尽外层 timeout 300 → 后面 rm -rf 永远执行不到（12-13 实机卸载残留 /opt/Elastic）。
  # 所以 stop 也必须限时，且强制清理不依赖它成功。
  timeout -k 5 40 systemctl stop elastic-agent ElasticEndpoint elastic-defend-agent >/dev/null 2>&1 \
    || log "[ctl] systemctl stop 超时（有进程卡在网盘 I/O），继续强制清理"
  timeout 10 systemctl kill --signal=KILL elastic-agent ElasticEndpoint elastic-defend-agent >/dev/null 2>&1
  pkill -9 -f '[/]opt/Elastic/' >/dev/null 2>&1
  sleep 2
  rm -f /etc/systemd/system/elastic-agent.service /etc/systemd/system/ElasticEndpoint.service \
        /etc/systemd/system/elastic-defend-agent.service /usr/bin/elastic-agent
  # 残留进程若处于 D 状态（等网盘响应），目录删不掉是预期内的：记录但不卡死卸载流程
  if ! timeout -k 5 30 rm -rf /opt/Elastic/Agent /opt/Elastic/Endpoint 2>/dev/null; then
    log "[ctl] 警告：引擎目录未能清除（有进程卡在网盘 I/O），重启 NAS 后自动释放；不影响卸载"
  fi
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
