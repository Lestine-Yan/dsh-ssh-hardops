#!/usr/bin/env bash
# remove-approval-key.sh —— 移除一把受信审批签名公钥。
# 用法：sudo bash remove-approval-key.sh <key-id>
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "用法：remove-approval-key.sh <key-id>" >&2
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "必须以 root 运行" >&2
  exit 1
fi
KEY_ID="$1"
case "$KEY_ID" in
  *[!a-f0-9]*) echo "非法 key id" >&2; exit 1 ;;
esac
[ "${#KEY_ID}" -eq 64 ] || { echo "非法 key id 长度" >&2; exit 1; }
TARGET="/opt/dsh/config/approval-keys/$KEY_ID.pem"
if [ ! -f "$TARGET" ]; then
  echo "找不到审批公钥：$KEY_ID" >&2
  exit 1
fi
rm -f -- "$TARGET"
echo "已移除审批公钥：$KEY_ID"
