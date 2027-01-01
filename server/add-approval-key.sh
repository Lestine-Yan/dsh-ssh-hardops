#!/usr/bin/env bash
# add-approval-key.sh —— 安装一把受信审批签名公钥（PEM）。
# 用法：sudo bash add-approval-key.sh <public-key.pem>
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "用法：add-approval-key.sh <public-key.pem>" >&2
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "必须以 root 运行" >&2
  exit 1
fi
command -v openssl >/dev/null 2>&1 || { echo "缺少 openssl" >&2; exit 1; }

PUB="$1"
[ -f "$PUB" ] || { echo "找不到公钥文件：$PUB" >&2; exit 1; }
DIR=/opt/dsh/config/approval-keys
install -d -m 0755 -o root -g root "$DIR"
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
openssl rsa -pubin -in "$PUB" -pubout -out "$TMP" >/dev/null 2>&1 || {
  echo "不是有效的 RSA PEM 公钥（需要 PUBLIC KEY PEM）：$PUB" >&2
  exit 1
}
KEY_ID=$(openssl pkey -pubin -in "$TMP" -outform DER | sha256sum | awk '{print $1}')
[ -n "$KEY_ID" ] || { echo "无法计算公钥指纹" >&2; exit 1; }
TARGET="$DIR/$KEY_ID.pem"
if [ -f "$TARGET" ]; then
  echo "该审批公钥已安装：$KEY_ID"
  exit 0
fi
install -m 0644 -o root -g root "$TMP" "$TARGET"
echo "已安装审批公钥：$KEY_ID"
echo "本地 profile 请将 approvalKeyPath 指向对应私钥；服务端不会收到私钥。"
