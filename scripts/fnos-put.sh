#!/usr/bin/env bash
# 经 pod-left 跳板把文件传到 NAS：直接复用 fnos-ssh 作为传输通道，rsync 断点续传。
# 用法：scripts/fnos-put.sh <本地文件> [NAS目标路径]
set -uo pipefail
SRC="${1:?本地文件}"; DST="${2:-/tmp/$(basename "$SRC")}"
WHICH="$(command -v fnos-ssh)"
# rsync 的远程 shell：把 "host cmd" 交给 fnos-ssh，host 参数被它忽略自身配置覆盖也无妨
cat >/tmp/fnos-rsync-rsh.sh <<EOF
#!/usr/bin/env bash
# rsync 调用形式: <rsh> <host> <remote-cmd>
exec "$WHICH" "\${@:2}"
EOF
chmod +x /tmp/fnos-rsync-rsh.sh
for try in 1 2 3 4 5; do
  if rsync -a --partial --inplace -e /tmp/fnos-rsync-rsh.sh "$SRC" "nas:$DST"; then
    echo "OK $SRC -> $DST"; exit 0
  fi
  echo "rsync 第 $try 次中断，5 秒后续传…"; sleep 5
done
echo "传输失败"; exit 1
