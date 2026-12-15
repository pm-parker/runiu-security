#!/usr/bin/env bash
# 飞牛安全中心：打包 → 传到 NAS → 走应用中心 update 链路升级 → 轮询到升级结束。
# 用法：scripts/deploy.sh            # 全流程
#       scripts/deploy.sh --build    # 只打包
#       scripts/deploy.sh --watch    # 只看初始化日志（不升级）
# 前提：本机能 `ssh <目标别名>` 到 NAS（ProxyJump 等在 ~/.ssh/config 里配置）；NAS 上已装过 elastic-defend（首次安装走应用中心手动装 fpk）。
#   目标别名默认 fnos-heiyu（生产机）；FNOS_TARGET=fnos-testbox 切测试机。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FPK="$ROOT/fpk"
NAME=elastic-defend
VER="$(grep -oP '^version\s*=\s*\K[0-9.]+' "$FPK/manifest")"
OUT="$FPK/$NAME-$VER.fpk"

build() {
  cd "$FPK"
  bash -n cmd/main cmd/*_init cmd/*_callback
  python3 -m py_compile app/server.py app/engine.py app/engine_yara.py app/clamd.py app/watcher.py app/scheduler.py app/fnos_api.py app/guard.py
  # UI 是 Vue 构建产物：源码在 ui-src/，先构建再检查产物存在
  if [ -d "$ROOT/ui-src/src" ]; then
    (cd "$ROOT/ui-src" && npm run build >/dev/null 2>&1) || { echo "ui-src build FAILED" >&2; exit 1; }
  fi
  [ -f app/ui/index.html ] && [ -d app/ui/assets ] || { echo "app/ui 缺 Vue 构建产物（先 cd ui-src && npm run build）" >&2; exit 1; }
  # 版本号随包：server /api/health 读 app/VERSION（飞牛不把 manifest 装进应用目录）
  printf '%s\n' "$VER" > app/VERSION
  # 清理多次构建残留的旧 hash 产物，只保留 index.html 实际引用的
  (cd app/ui && for f in assets/*; do grep -q "$(basename "$f")" index.html || rm -f "$f"; done)
  # 用 scripts/pack-fpk.py：fnpack build --directory . 不写 checksum；pack-fpk.py 按验证过的
  # 结构（app.tgz + manifest + cmd/config + ICON，checksum=app.tgz md5）打包到 dist/
  python3 "$ROOT/scripts/pack-fpk.py" "$VER"
  local built
  built="$ROOT/dist/$NAME-$VER.fpk"
  [ -f "$built" ] || { echo "pack-fpk 没有产出 $built" >&2; exit 1; }
  rm -f "$OUT"; cp -f "$built" "$OUT"
  ls -la "$OUT"
}

case "${1:-}" in
  --release)
    # 上架级打包：清理运行态垃圾 → fnpack build（开发者证书签名）→ 结构与签名自检
    # 与 --build 的区别：--build 走 pack-fpk.py 出无签名调试包；上架必须用 fnpack 签名包
    # （开发者中心不接受 --nosign 包，缺少 META-INF/signature.json 直接解析失败）。
    cd "$FPK"
    bash -n cmd/main cmd/*_init cmd/*_callback
    python3 -m py_compile app/server.py app/engine.py app/engine_yara.py app/clamd.py app/watcher.py app/scheduler.py app/fnos_api.py app/guard.py
    if [ -d "$ROOT/ui-src/src" ]; then
      (cd "$ROOT/ui-src" && npm run build >/dev/null 2>&1) || { echo "ui-src build FAILED" >&2; exit 1; }
    fi
    printf '%s\n' "$VER" > app/VERSION
    (cd app/ui && for f in assets/*; do grep -q "$(basename "$f")" index.html || rm -f "$f"; done)
    # 运行态垃圾绝不能进包：本地沙箱跑出来的库副本/历史/日志/缓存会让包体积翻倍且泄状态
    rm -rf app/var app/appdata app/__pycache__ "$FPK"/*.fpk
    mkdir -p wizard
    [ -f wizard/README ] || printf '# 本应用无安装向导（无需用户填写端口/路径）\n# fnpack 打包检查要求 wizard/ 目录存在，保留本文件占位。\n' > wizard/README
    chmod +x cmd/*
    fnpack cert status | head -3
    fnpack build
    mkdir -p "$ROOT/dist"
    mv -f elastic-defend.fpk "$ROOT/dist/$NAME-$VER.fpk"
    python3 - "$ROOT/dist/$NAME-$VER.fpk" <<'PY'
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
    ls -la "$ROOT/dist/$NAME-$VER.fpk"
    exit 0 ;;
  --build) build; exit 0 ;;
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
#   fnos-testbox（测试机）→ testbox.passwd，用户名 $USER（与 ssh 账号同）；其他 → admin.passwd + admin.user（生产机管理员实为 admin，不是 admin）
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
