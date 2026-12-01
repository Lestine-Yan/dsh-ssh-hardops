#!/usr/bin/env bash
# add-capability.sh —— 兼容别名：动作与能力已统一登记，这里转调 add-action.sh。
# 用法：sudo bash add-capability.sh <project> <name> <script-file> <allowed,comma> [timeout_sec] [run_as]
set -euo pipefail
if [ $# -lt 4 ]; then
  echo "用法：add-capability.sh <project> <name> <script-file> <allowed,comma> [timeout_sec] [root|service_user]" >&2
  exit 1
fi
PROJ="$1"; NAME="$2"; SRC="$3"; ALLOWED="$4"; TIMEOUT="${5:-120}"; RUN_AS="${6:-service_user}"
HERE="$(cd "$(dirname "$0")" && pwd)"
exec bash "$HERE/add-action.sh" "$PROJ" "$NAME" "$SRC" "$TIMEOUT" --allowed "$ALLOWED" --run-as "$RUN_AS"
