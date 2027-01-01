#!/usr/bin/env bash
# add-key.sh —— 登记主机级 SSH 公钥（只进入 dsh-gateway，不绑定项目）。
# 用法：sudo bash add-key.sh <pubkey-file> [user]
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "用法：add-key.sh <pubkey-file> [user]" >&2
  exit 1
fi
PUB="$1"
AGENT_USER="${2:-dshagent}"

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

printf 'command="/opt/dsh/bin/dsh-gateway",restrict,no-pty,no-agent-forwarding,no-port-forwarding,no-user-rc %s\n' "$KEY" >> "$AK"
chown "$AGENT_USER:$AGENT_USER" "$AK"
chmod 0600 "$AK"
echo "已追加主机密钥（用户 $AGENT_USER，固定入口 dsh-gateway）"
echo "私钥请留在客户端，不要上传。"
