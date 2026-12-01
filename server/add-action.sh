#!/usr/bin/env bash
# add-action.sh —— 安装脚本并登记为项目的动作（自动算 sha256）。
# 用法：sudo bash add-action.sh <project> <action> <script-file> [timeout_sec]
#        [--allowed a,b] [--run-as root|service_user] [--confirm]
#   默认不要求审批：登记即授权。--confirm 让该动作每次执行前仍询问。
set -euo pipefail

if [ $# -lt 3 ]; then
  echo "用法：add-action.sh <project> <action> <script-file> [timeout_sec] [--allowed a,b] [--run-as root|service_user] [--confirm]" >&2
  exit 1
fi
PROJ="$1"; ACTION="$2"; SRC="$3"; shift 3
TIMEOUT="${1:-120}"
if [ $# -gt 0 ]; then shift; fi
ALLOWED=""
RUN_AS="service_user"
CONFIRM=0
while [ $# -gt 0 ]; do
  case "$1" in
    --allowed) ALLOWED="${2:-}"; shift 2 ;;
    --run-as) RUN_AS="${2:-}"; shift 2 ;;
    --confirm) CONFIRM=1; shift ;;
    *) echo "未知参数：$1" >&2; exit 1 ;;
  esac
done

case "$PROJ" in *[!a-z0-9_.-]*) echo "非法项目 id" >&2; exit 1 ;; esac
case "$ACTION" in *[!a-z0-9_-]*) echo "非法 action 名" >&2; exit 1 ;; esac
case "$RUN_AS" in root|service_user) ;; *) echo "run_as 只能是 root 或 service_user" >&2; exit 1 ;; esac
[ -f "$SRC" ] || { echo "找不到脚本：$SRC" >&2; exit 1; }
[ -d "/opt/dsh/projects/$PROJ" ] || { echo "项目不存在：/opt/dsh/projects/$PROJ" >&2; exit 1; }

DEST="/opt/dsh/projects/$PROJ/$(basename "$SRC")"
install -m 0755 -o root -g root "$SRC" "$DEST"

python3 - "$PROJ" "$ACTION" "$DEST" "$TIMEOUT" "$ALLOWED" "$RUN_AS" "$CONFIRM" <<'PY'
import hashlib, json, sys
proj, action, path, timeout, allowed, run_as, confirm = sys.argv[1:8]
mpath = "/opt/dsh/projects/" + proj + "/manifest.json"
m = json.load(open(mpath))
sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
entry = {
    "script": path.split("/")[-1],
    "sha256": sha,
    "timeout_sec": int(timeout),
    "run_as": run_as,
    "confirm": confirm == "1",
}
items = [x for x in allowed.split(",") if x]
if items:
    entry["allowed"] = items
m.setdefault("actions", {})[action] = entry
caps = m.get("capabilities")
if isinstance(caps, dict):
    caps.pop(action, None)
json.dump(m, open(mpath, "w"), ensure_ascii=False, indent=2)
print("登记完成：" + action + " -> " + path)
print("run_as=" + run_as + " confirm=" + str(confirm == "1") + (" allowed=" + allowed if items else ""))
print("sha256=" + sha)
PY
