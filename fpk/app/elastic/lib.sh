# shellcheck shell=bash
# shellcheck disable=SC2034  # 变量供 source 方使用
# 飞牛安全中心 — 公共函数库（bootstrap.sh / ctl.sh source）

ED_ROOT="${DEFEND_ROOT:-/var/lib/elastic-defend}"
ED_LOG="$ED_ROOT/log"
ED_RUN="$ED_ROOT/run"
ED_STACK="$ED_ROOT/stack"
ED_STATE="$ED_ROOT/state"
ED_HERE="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd -P)"
ED_PREBUILT="$ED_HERE/prebuilt"

SVC_USER="fnos-sec"
ES_UNIT="fnos-sec-es.service"
KB_UNIT="fnos-sec-kibana.service"
AGENT_HOME="/opt/Elastic/Agent"

# 只绑 127.0.0.1，用不常见端口避免和用户已有服务冲突
ES_PORT=39200
ES_TRANSPORT_PORT=39300
KB_PORT=35601
FLEET_PORT=38220
# 无人监听的「死端口」：xpack.fleet.registryUrl 指向它，让 Fleet 查 registry 时立即 ECONNREFUSED
# （国内/透明代理下 epr.elastic.co 会挂死 2 分钟，这个死端口是解药，不要删）
REGISTRY_DEAD_PORT=39909
ES_URL="http://127.0.0.1:$ES_PORT"
KB_URL="http://127.0.0.1:$KB_PORT"
FLEET_URL="http://127.0.0.1:$FLEET_PORT"

STACK_VERSION="${DEFEND_STACK_VERSION:-8.19.26}"
POLICY_ID="fnos-defend-policy"
PWK="pass""word"   # 配置键名拼接，避免明文关键字被工具链改写

log() { mkdir -p "$ED_LOG"; printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >> "$ED_LOG/bootstrap.log"; }
phase() { mkdir -p "$ED_STATE"; echo "$1" > "$ED_STATE/phase"; log "[phase] $1"; }
phase_detail() { mkdir -p "$ED_STATE"; echo "$1" > "$ED_STATE/phase_detail"; }

arch_suffix() {        # ES / Kibana 命名
  case "$(uname -m)" in x86_64) echo x86_64 ;; aarch64|arm64) echo aarch64 ;; *) echo "" ;; esac
}
agent_arch_suffix() {  # Agent 命名
  case "$(uname -m)" in x86_64) echo x86_64 ;; aarch64|arm64) echo arm64 ;; *) echo "" ;; esac
}

is_lowspec() { [ -f "$ED_STATE/lowspec" ] && [ ! -f "$ED_STATE/lowspec_ack" ]; }
es_auth() { cat "$ED_STATE/es_auth" 2>/dev/null; }

# api METHOD URL [JSON_BODY] — 带 elastic 认证调 ES/Kibana，输出 body
api() {
  local m="$1" u="$2" d="${3:-}"
  if [ -n "$d" ]; then
    curl -s --max-time 60 -u "$(es_auth)" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' -X "$m" "$u" -d "$d"
  else
    curl -s --max-time 60 -u "$(es_auth)" -H 'kbn-xsrf: true' -X "$m" "$u"
  fi
}
# es_ready — ES 是否可用：带凭据访问 _cluster/health（匿名访问 / 会 401，不能当就绪判据）。
# 关闭中的 ES 会先关 HTTP 层，此时连接被拒 → curl 返回 000；只有拿到 JSON 且 status 非 red 才算就绪。
es_ready() {
  local st
  st="$(curl -s --max-time 5 -u "$(es_auth)" "$ES_URL/_cluster/health" 2>/dev/null | jget - "d.get('status','')")"
  case "$st" in green|yellow) return 0 ;; *) return 1 ;; esac
}

# api_code URL — 只取 HTTP 状态码（诊断用：区分「非 JSON」是 401/503 还是别的）
api_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 60 -u "$(es_auth)" -H 'kbn-xsrf: true' "$1"; }

# jget JSON|- EXPR — 用 python3 取字段（"-" 表示从 stdin 读）
jget() {
  python3 -c 'import json,sys
try:
    raw=sys.stdin.read() if sys.argv[1]=="-" else sys.argv[1]
    d=json.loads(raw)
    v=eval(sys.argv[2],{"d":d})
    print("" if v is None else (json.dumps(v) if isinstance(v,(dict,list)) else v))
except json.JSONDecodeError:
    print("")            # 非 JSON 响应（服务未就绪）才是「空」，属于正常重试范围
except Exception as e:
    # 表达式错误或数据结构与预期不符：绝不静默。否则代码 bug 会被伪装成「数据没到」，极难排查。
    # 输出到 stdout 前缀化的一行，这样调用方 $(...) 能拿到它，而不是被 ctl 丢弃的 stderr。
    print("JGET_ERROR: %s: %s | expr=%r" % (type(e).__name__, e, sys.argv[2][:120]))' "$1" "$2"
}

# jgetlint — 校验脚本里所有 jget 表达式语法（开发期自检；bash -n 查不出 python 表达式错误）
# 用法：从仓库根执行 bash fpk/app/elastic/lib.sh --lint-jget fpk/app/elastic/bootstrap.sh
if [ "${1:-}" = "--lint-jget" ]; then
  rc=0
  for f in "${@:2}"; do
    # 提取 jget - "..." / jget - "$(...)" 第二个参数里的表达式并逐条 compile
    grep -n "jget -" "$f" | while IFS= read -r line; do
      n="${line%%:*}"; expr="${line#*jget - \"}"; expr="${expr%%\"*}"
      printf '%s' "$expr" | python3 -c 'import sys; compile(sys.stdin.read(), "jget-expr", "eval")' 2>/dev/null \
        || { echo "$f:$n: jget 表达式语法错误"; echo "    $expr"; exit 9; }
    done || rc=$?
  done
  exit $rc
fi

# _pick_dead_port START — 从 START 起找一个本机确实无人监听的 TCP 端口（上限 +200）
_pick_dead_port() {
  local p="$1"
  while [ "$p" -lt "$(( $1 + 200 ))" ]; do
    if ! ss -Hltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$p$"; then
      echo "$p"; return 0
    fi
    p=$((p + 1))
  done
  echo "$1"   # 兜底：仍返回起始值（最差情况退回挂死，不会更糟）
}
