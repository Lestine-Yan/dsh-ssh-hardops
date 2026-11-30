#!/usr/bin/env bash
# add-project-key.sh —— 给某个项目追加一条受限 authorized_keys 记录。
# 用法：sudo bash add-project-key.sh <project> <pubkey-file> [user]
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "用法：add-project-key.sh <project> <pubkey-file> [user]" >&2
  exit 1
fi

PROJ="$1"
PUB="$2"
AGENT_USER=""
if [ $# -ge 3 ]; then AGENT_USER="$3"; fi
[ -n "$AGENT_USER" ] || AGENT_USER=dshagent

[ -n "$PROJ" ] && [ -n "$PUB" ] || { echo "参数不能为空" >&2; exit 1; }
case "$PROJ" in
  *[!a-z0-9_.-]*) echo "项目 id 只允许小写字母/数字/下划线/点/短横" >&2; exit 1 ;;
esac
LEN=$(printf %s "$PROJ" | wc -c)
[ "$LEN" -le 32 ] || { echo "项目 id 太长" >&2; exit 1; }
[ -f "$PUB" ] || { echo "找不到公钥文件：$PUB" >&2; exit 1; }

KEY=$(tr -d '\r\n' < "$PUB")
case "$KEY" in
  ssh-*|ecdsa-*|sk-*) ;;
  *) echo "这不像公钥（应以 ssh- / ecdsa- / sk- 开头）：$PUB" >&2; exit 1 ;;
esac

HOME_DIR=$(getent passwd "$AGENT_USER" | cut -d: -f6)
[ -n "$HOME_DIR" ] || { echo "用户不存在：$AGENT_USER" >&2; exit 1; }
AK="$HOME_DIR/.ssh/authorized_keys"

install -d -m 0700 -o "$AGENT_USER" -g "$AGENT_USER" "$HOME_DIR/.ssh"
touch "$AK"

if grep -qF "$KEY" "$AK"; then
  echo "该公钥已存在，跳过"
  exit 0
fi

printf 'command="/opt/dsh/bin/dsh-enter %s",restrict,no-pty,no-agent-forwarding,no-port-forwarding,no-user-rc %s\n' "$PROJ" "$KEY" >> "$AK"
chown "$AGENT_USER:$AGENT_USER" "$AK"
chmod 0600 "$AK"
echo "已为项目 $PROJ 追加密钥（用户 $AGENT_USER）"
echo "私钥请留在客户端，不要上传。"
