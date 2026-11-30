#!/usr/bin/env bash
# add-action.sh —— 安装脚本并登记为项目的 action（自动算 sha256）。
# 用法：sudo bash add-action.sh <project> <action> <script-file> [timeout_sec]
set -euo pipefail

if [ $# -lt 3 ]; then echo "用法：add-action.sh <project> <action> <script-file> [timeout_sec]" >&2; exit 1; fi
PROJ="$1"; ACTION="$2"; SRC="$3"; TIMEOUT="$4"
[ -n "$TIMEOUT" ] || TIMEOUT=120

case "$PROJ" in *[!a-z0-9_.-]*) echo "非法项目 id" >&2; exit 1 ;; esac
case "$ACTION" in *[!a-z0-9_-]*) echo "非法 action 名" >&2; exit 1 ;; esac
[ -f "$SRC" ] || { echo "找不到脚本：$SRC" >&2; exit 1; }
[ -d "/opt/dsh/projects/$PROJ" ] || { echo "项目不存在：/opt/dsh/projects/$PROJ" >&2; exit 1; }

DEST="/opt/dsh/projects/$PROJ/$(basename "$SRC")"
install -m 0755 -o root -g root "$SRC" "$DEST"

python3 - "$PROJ" "$ACTION" "$DEST" "$TIMEOUT" <<'PY'
import hashlib, json, sys
proj, action, path, timeout = sys.argv[1:5]
mpath = "/opt/dsh/projects/" + proj + "/manifest.json"
m = json.load(open(mpath))
sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
m.setdefault("actions", {})[action] = {
    "script": path.split("/")[-1],
    "sha256": sha,
    "timeout_sec": int(timeout),
    "confirm": action in ("deploy", "rollback"),
}
json.dump(m, open(mpath, "w"), ensure_ascii=False, indent=2)
print("登记完成：" + action + " -> " + path)
print("sha256=" + sha)
PY
