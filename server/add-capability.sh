#!/usr/bin/env bash
# add-capability.sh —— 登记一个越界能力：安装脚本 + 允许的参数白名单 + 哈希。
# 用法：sudo bash add-capability.sh <project> <capability> <script-file> <allowed,comma> [timeout_sec] [run_as]
#   run_as: root | service_user（默认 service_user）
set -euo pipefail

if [ $# -lt 4 ]; then
  echo "用法：add-capability.sh <project> <capability> <script-file> <allowed,comma> [timeout_sec] [root|service_user]" >&2
  exit 1
fi
PROJ="$1"; CAP="$2"; SRC="$3"; ALLOWED="$4"; TIMEOUT="$5"; RUN_AS="$6"
[ -n "$TIMEOUT" ] || TIMEOUT=120
[ -n "$RUN_AS" ] || RUN_AS=service_user
case "$RUN_AS" in root|service_user) ;; *) echo "run_as 只能是 root 或 service_user" >&2; exit 1 ;; esac

case "$PROJ" in *[!a-z0-9_.-]*) echo "非法项目 id" >&2; exit 1 ;; esac
case "$CAP" in *[!a-z0-9_]*) echo "非法 capability 名（只允许小写与下划线）" >&2; exit 1 ;; esac
[ -f "$SRC" ] || { echo "找不到脚本：$SRC" >&2; exit 1; }
[ -d "/opt/dsh/projects/$PROJ" ] || { echo "项目不存在" >&2; exit 1; }

DEST="/opt/dsh/projects/$PROJ/$(basename "$SRC")"
install -m 0755 -o root -g root "$SRC" "$DEST"

python3 - "$PROJ" "$CAP" "$DEST" "$ALLOWED" "$TIMEOUT" "$RUN_AS" <<'PY'
import hashlib, json, sys
proj, cap, path, allowed, timeout, run_as = sys.argv[1:7]
mpath = "/opt/dsh/projects/" + proj + "/manifest.json"
m = json.load(open(mpath))
sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
m.setdefault("capabilities", {})[cap] = {
    "script": path.split("/")[-1],
    "sha256": sha,
    "allowed": [x for x in allowed.split(",") if x],
    "timeout_sec": int(timeout),
    "run_as": run_as,
}
json.dump(m, open(mpath, "w"), ensure_ascii=False, indent=2)
print("登记完成：" + cap + " -> " + path + " (run_as=" + run_as + ")")
print("allowed=" + allowed)
PY
