#!/usr/bin/env bash
# 儒牛安全中心：打包 → 传到 NAS → 走应用中心 update 链路升级 → 轮询到升级结束。
# 用法：scripts/deploy.sh            # 全流程
#       scripts/deploy.sh --build    # 只打包
#       scripts/deploy.sh --watch    # 只看初始化日志（不升级）
# 前提：本机能 `ssh <目标别名>` 到 NAS（ProxyJump 等在 ~/.ssh/config 里配置）；NAS 上已装过 runiu-security（首次安装走应用中心手动装 fpk）。
#   目标别名默认 fnos-heiyu（生产机）；FNOS_TARGET=fnos-testbox 切测试机。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FPK="$ROOT/fpk"
NAME=runiu-security
# 版本号：manifest 自 4.1.10 起值带双引号（"4.1.14"），旧写法 '=\K[0-9.]+' 匹配不到 → VER 为空
# → set -e 静默退出，签名包从 4.1.9 之后再没构建成功过（4.1.10~4.1.13 发的都是无签名调试包）。
# 飞牛版本格式 x.y.z[-r]（fnpack 实测：-beta.1 被拒，只接受整数修订号 -r）；字符类须含 '-' 否则 4.3.0-1 会被截成 4.3.0，产物名与 manifest 不一致
VER="$(grep -oP '^version\s*=\s*"?\K[0-9]+(?:\.[0-9]+){2}(?:-\d+)?' "$FPK/manifest" || true)"
[ -n "$VER" ] || { echo "无法从 fpk/manifest 解析版本号" >&2; exit 1; }
OUT="$FPK/$NAME-$VER.fpk"
# 开发者证书（fnpack build 不带 --key/--cert 时会静默出无签名包："Defaults to the imported certificate" 实际不生效）
# 4.1.10~4.1.13、4.2.6~4.2.9 两次复发都是这个原因，这里显式传路径 + 打包后机器自检 META-INF
CERT_DIR="${FNPACK_CERT_DIR:-$HOME/.config/fnpack/certificates}"
CERT_KEY="$CERT_DIR/developer.key"
CERT_CRT="$CERT_DIR/developer.crt"

require_cert() {
  [ -r "$CERT_KEY" ] && [ -r "$CERT_CRT" ] || {
    echo "开发者证书缺失：$CERT_KEY / $CERT_CRT（fnpack cert status 查看；上架级包必须签名）" >&2
    echo "调试可用：scripts/deploy.sh --nosign" >&2; exit 1; }
}

# 打包后自检（--release 与 --build 共用）：结构完整 + 签名 META-INF + app.tgz sha256 与 checksums 一致 + 无运行态垃圾
verify_signature() {
  python3 - "$1" <<'PY'
import hashlib, io, json, sys, tarfile
p = sys.argv[1]
ok = True
with tarfile.open(p) as t:
    names = {m.name for m in t.getmembers()}
    for need in ("manifest", "config/privilege", "config/resource", "ICON.PNG", "ICON_256.PNG",
                 "app.tgz", "cmd/main", "wizard", "META-INF/signature.json",
                 "META-INF/checksums.json", "META-INF/developer.crt"):
        if need not in names:
            print("缺文件:", need); ok = False
    if not ok:
        print("RELEASE PACKAGE: FAIL"); sys.exit(1)
    sig = json.loads(t.extractfile("META-INF/signature.json").read())
    sums = json.loads(t.extractfile("META-INF/checksums.json").read())
    app = t.extractfile("app.tgz").read()
    want = next(f["sha256"] for f in sums["files"] if f["path"] == "app.tgz")
    got = hashlib.sha256(app).hexdigest()
    print("签名算法:", sig["algorithm"], "证书指纹:", sig["certificate_sha256"][:16], "…")
    print("app.tgz sha256 校验:", "OK" if got == want else "MISMATCH")
    ok = ok and got == want
    inner = tarfile.open(fileobj=io.BytesIO(app))
    inames = [m.name for m in inner.getmembers()]
    junk = [x for x in inames if x.startswith(("app/", "var/", "appdata/")) or "__pycache__" in x or x.endswith((".sock", ".pid", ".pyc"))]
    print("app.tgz 条目:", len(inames), "运行态垃圾:", junk[:5] or "无")
    ok = ok and not junk
    for need in ("server.py", "ui/index.html", "cav/clamd", "yara/yr"):
        if need not in inames:
            print("app.tgz 缺:", need); ok = False
print("RELEASE PACKAGE:", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
PY
}

build() {
  cd "$FPK"
  bash -n cmd/main cmd/*_init cmd/*_callback
  python3 -m py_compile app/server.py app/engine.py app/engine_yara.py app/clamd.py app/watcher.py app/scheduler.py app/fnos_api.py app/guard.py
  # UI 是 Vue 构建产物：源码在 ui-src/，先构建再检查产物存在
  if [ -d "$ROOT/ui-src/src" ]; then
    (cd "$ROOT/ui-src" && npm run build >/dev/null 2>&1) || { echo "ui-src build FAILED" >&2; exit 1; }
  fi
  [ -f app/ui/index.html ] && [ -d app/ui/assets ] || { echo "app/ui 缺 Vue 构建产物（先 cd ui-src && npm run build）" >&2; exit 1; }
  # 版本号随包：server /api/health 读 app/VERSION（飞牛不把 manifest 装进应用目录）。无尾换行是包约定
  printf '%s' "$VER" > app/VERSION
  # 飞牛应用中心把 manifest 字段存进 varchar 列，changelog 上限 500 **字节**（不是字符：4.2.25 实测 443 字符/1122 字节在
  # install 46% 处报 "value too long for type character varying(500)"，包都传完了才挂）。本地提前拦。
  python3 - "$FPK/manifest" <<'PY'
import re, sys
man = open(sys.argv[1], encoding="utf-8").read()
bad = []
for k in ("changelog", "desc", "display_name"):
    m = re.search(rf"^{k}\s*=\s*(.+)$", man, re.M)
    if not m:
        continue
    n = len(m.group(1).strip().strip('"').encode("utf-8"))
    if n > 500:
        bad.append(f"{k}={n}B")
if bad:
    sys.exit("manifest 字段超飞牛 500 字节上限 → 安装会失败：" + " ".join(bad))
PY
  # 构建时间随包：关于页「构建于」读 app/BUILD_TIME。fnpack build 原样打 app/ 目录，不会像 pack-fpk.py 那样注入，
  # 必须在这里写当前时间，否则 .gitignore 了但残留的旧文件会被带进包（4.2.25 实测带到 12-17 的旧值）
  date -u +%Y-%m-%dT%H:%M:%SZ > app/BUILD_TIME
  # 运行态垃圾绝不能进包：本地沙箱跑出来的库副本/历史/日志/缓存会让包体积翻倍且泄状态
  # app.sock：本地沙箱留下的 unix socket，fnpack 复制目录时 open 报 "no such device or address" 直接打包失败（4.2.22 踩）
  # 清理前先扫一遍并打出来：知道是什么脏了，而不是默默 rm 掉（用户 m03335：上架版混入了测试机的扫描/检出记录）
  echo "--- 打包前 fpk/app 脏文件扫描 ---"
  find app -xdev \( -path 'app/var' -o -path 'app/appdata' -o -path 'app/__pycache__' -o -path 'app/cav/db' \
      -o -path 'app/cav/run' -o -path 'app/cav/tmp' -o -path 'app/cav/log' \) -prune -print 2>/dev/null \
    | while read -r d; do echo "  rm -rf: $d ($(find "$d" -type f 2>/dev/null | wc -l) files)"; done
  find app -xdev \( -name '*.sock' -o -name '*.pid' -o -name '*.log' -o -name '*.pyc' -o -name '*.tmp' \) \
      -not -path 'app/cav/db/*' -not -path 'app/var/*' -not -path 'app/appdata/*' -print 2>/dev/null | sed 's/^/  stray: /'
  rm -rf app/var app/appdata app/__pycache__ app/cav/db app/cav/run app/cav/tmp app/cav/log "$FPK"/*.fpk
  find app -xdev \( -name '*.sock' -o -name '*.pid' -o -name '*.log' -o -name '*.pyc' -o -name '*.tmp' \) -delete
  mkdir -p wizard
  [ -f wizard/README ] || printf '# 本应用无安装向导（无需用户填写端口/路径）\n# fnpack 打包检查要求 wizard/ 目录存在，保留本文件占位。\n' > wizard/README
  chmod +x cmd/*
  # 默认签名（4.2.6~4.2.9 因走 pack-fpk.py 无签名路径部署为 unsigned，用户 m07804 ② 要求修）；
  # --nosign 只给本地调试。fnpack 不传 --key/--cert 会静默跳过签名，必须显式传。
  if [ "${NOSIGN:-0}" = 1 ]; then
    fnpack build --nosign
  else
    require_cert
    fnpack build --key "$CERT_KEY" --cert "$CERT_CRT"
  fi
  mkdir -p "$ROOT/dist"
  python3 "$ROOT/scripts/check_package_ui.py" --mode "${RELEASE:-smoke}" runiu-security.fpk
  if [ "${NOSIGN:-0}" != 1 ]; then
    verify_signature runiu-security.fpk
  fi
  rm -f "$OUT"; mv -f runiu-security.fpk "$OUT"
  cp -f "$OUT" "$ROOT/dist/$NAME-$VER.fpk"
  ls -la "$OUT"
}

case "${1:-}" in
  --release)
    # 上架级打包 = build（默认已签名）+ release 级 UI 门禁。保留此入口兼容既有调用
    RELEASE=release build; exit 0 ;;
  --build) build; exit 0 ;;
  --nosign) NOSIGN=1 build; exit 0 ;;
  --mime)
    # 实机静态资源 MIME 自检：CSS/JS 回 octet-stream 浏览器会丢弃（3.5.1 页面错乱根因）
    css="$(fnos-ssh "curl -s --noproxy '*' --unix-socket /vol1/@appcenter/$NAME/app.sock http://x/app/$NAME/" | grep -o 'assets/[^"]*\.css' | head -1)"
    fnos-ssh "curl -s --noproxy '*' -o /dev/null -w '%{http_code} %{content_type} $css\\n' --unix-socket /vol1/@appcenter/$NAME/app.sock http://x/app/$NAME/$css"
    fnos-ssh "curl -s --noproxy '*' --unix-socket /vol1/@appcenter/$NAME/app.sock http://x/api/health"
    exit 0 ;;
  --watch)
    fnos-ssh "curl -s --unix-socket /vol1/@appcenter/$NAME/app.sock 'http://localhost/api/bootstrap/log?name=bootstrap.log&lines=400'" \
      | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("error","")); [print(l[:260]) for l in (d.get("lines") or [])]' \
      | tail -n "${2:-40}"
    exit 0 ;;
  --status)
    fnos-ssh "curl -s --unix-socket /vol1/@appcenter/$NAME/app.sock http://localhost/api/status" \
      | python3 -c 'import json,sys; d=json.load(sys.stdin); b=d.get("bootstrap",{}); print("phase=",b.get("phase"),"ready=",b.get("ready"),"low_spec=",b.get("low_spec"),"fail=",b.get("fail_reason")); print("detail=",b.get("detail")); print("agent=",d.get("agent")); print("protection_on=",d.get("protection_on"))'
    exit 0 ;;
esac

build
TGT="${FNOS_TARGET:-fnos-heiyu}"
# 飞牛登录凭据：优先环境变量 FNOS_PASSWORD/FNOS_USER，否则按目标机用本地 600 权限凭据文件
#   目标别名 → 同名 .passwd/.user 文件（fnos-testbox → testbox.passwd）
#   （教训：errno 131072 = E_USER_PASSWD_ERROR，两台机器凭据不同，混用必挂）
FNOS_PW_FILE="$HOME/.config/fnos/admin.passwd"
FNOS_USER_DEFAULT="admin"
if [ -s "$HOME/.config/fnos/admin.user" ]; then
  FNOS_USER_DEFAULT="$(tr -d '\r\n' < "$HOME/.config/fnos/admin.user")"
fi
if [ "$TGT" = "fnos-testbox" ]; then
  FNOS_PW_FILE="$HOME/.config/fnos/testbox.passwd"
  FNOS_USER_DEFAULT="$(id -un)"
fi
if [ -z "${FNOS_PASSWORD:-}" ] && [ -s "$FNOS_PW_FILE" ]; then
  FNOS_PASSWORD="$(tr -d '\r\n' < "$FNOS_PW_FILE")"
fi
export FNOS_USER="${FNOS_USER:-$FNOS_USER_DEFAULT}"
: "${FNOS_PASSWORD:?需要环境变量 FNOS_PASSWORD（飞牛登录密码），或提供 $FNOS_PW_FILE}"
PC="ssh -o ConnectTimeout=8 -o BatchMode=yes $(awk -v h="$TGT" '$1=="Host"{c=($2==h)} c&&$1=="ProxyJump"{print $2; exit}' ~/.ssh/config) -W $(awk -v h="$TGT" '$1=="Host"{c=($2==h)} c&&$1=="HostName"{print $2; exit}' ~/.ssh/config):22"
scp -o BatchMode=yes -o ProxyCommand="$PC" "$OUT" "$TGT:/tmp/$NAME-$VER.fpk"
scp -o BatchMode=yes -o ProxyCommand="$PC" "$ROOT/scripts/upgrade-fpk.py" "$ROOT/scripts/fnos_rpc.py" "$TGT:~/rpc111/"
# 走 ssh config 直连（fnos-ssh 对生产机已失效）；密码经 stdin 传入，不进命令行
ssh -o BatchMode=yes "$TGT" "cd ~/rpc111 && PYTHONPATH=~/.nasdeps FNOS_HOST=127.0.0.1 FNOS_USER=$FNOS_USER FNOS_PASSWORD=\$(cat) python3 upgrade-fpk.py /tmp/$NAME-$VER.fpk 2>&1 | tail -25" <<< "$FNOS_PASSWORD"
