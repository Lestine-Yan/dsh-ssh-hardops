#!/usr/bin/env bash
# add-guard-key.sh —— 为某个项目追加 guard 密钥（走 dsh-gateway 到 dsh-run）。
# 用法：sudo bash add-guard-key.sh <project> <pubkey-file> [user]
set -euo pipefail

if [ $# -lt 2 ]; then echo "用法：add-guard-key.sh <project> <pubkey-file> [user]" >&2; exit 1; fi
PROJ="$1"; PUB="$2"; AGENT_USER=""
if [ $# -ge 3 ]; then AGENT_USER="$3"; fi
[ -n "$AGENT_USER" ] || AGENT_USER=dshagent

case "$PROJ" in *[!a-z0-9_.-]*) echo "非法项目 id" >&2; exit 1 ;; esac
[ -f "$PUB" ] || { echo "找不到公钥：$PUB" >&2; exit 1; }
KEY=$(tr -d '\r\n' < "$PUB")
case "$KEY" in ssh-*|ecdsa-*|sk-*) ;; *) echo "这不像公钥" >&2; exit 1 ;; esac

HOME_DIR=$(getent passwd "$AGENT_USER" | cut -d: -f6)
AK="$HOME_DIR/.ssh/authorized_keys"
install -d -m 0700 -o "$AGENT_USER" -g "$AGENT_USER" "$HOME_DIR/.ssh"
touch "$AK"

if grep -qF "$KEY" "$AK"; then echo "该公钥已存在，跳过"; exit 0; fi
printf 'command="/opt/dsh/bin/dsh-gateway %s",restrict,no-pty,no-agent-forwarding,no-port-forwarding,no-user-rc %s\n' "$PROJ" "$KEY" >> "$AK"
chown "$AGENT_USER:$AGENT_USER" "$AK"
chmod 0600 "$AK"
echo "已为项目 $PROJ 追加 guard 密钥"
