#!/usr/bin/env bash
# new-project.sh —— 一键生成项目目录：manifest + status.sh（哈希自动算好）。
# 用法：sudo bash new-project.sh <proj> <root> <service_user> [port] [health_path]
set -euo pipefail

if [ $# -lt 3 ]; then
  echo "用法：new-project.sh <proj> <root> <service_user> [port] [health_path]" >&2
  exit 1
fi
PROJ="$1"; ROOT_DIR="$2"; SVC="$3"
PORT="$4"; [ -n "$PORT" ] || PORT=8080
HEALTH="$5"; [ -n "$HEALTH" ] || HEALTH=/

case "$PROJ" in
  *[!a-z0-9_.-]*) echo "项目 id 只允许小写字母/数字/下划线/点/短横" >&2; exit 1 ;;
esac
getent passwd "$SVC" >/dev/null 2>&1 || { echo "用户不存在：$SVC" >&2; exit 1; }
[ -d "$ROOT_DIR" ] || { echo "项目目录不存在：$ROOT_DIR（先 mkdir -p）" >&2; exit 1; }

TARGET=/opt/dsh/projects/$PROJ
SRC_TEMPLATE=$(cd "$(dirname "$0")/.." && pwd)/templates/binary/status.sh
[ -f "$SRC_TEMPLATE" ] || { echo "缺少模板：$SRC_TEMPLATE" >&2; exit 1; }

install -d -m 0755 -o root -g root "$TARGET"
install -m 0755 -o root -g root "$SRC_TEMPLATE" "$TARGET/status.sh"

python3 - "$PROJ" "$ROOT_DIR" "$SVC" "$PORT" "$HEALTH" > "$TARGET/manifest.json" <<'PY'
import hashlib, json, os, sys
proj, root, svc, port, health = sys.argv[1:6]
base = "/opt/dsh/projects/" + proj
sha = hashlib.sha256(open(os.path.join(base, "status.sh"), "rb").read()).hexdigest()
m = {
    "id": proj,
    "kind": "static",
    "service_user": svc,
    "paths": {"root": root, "protect": ["config", "data"], "extra_rw": []},
    "sandbox": {
        "mask": ["/www/server/panel", "/root", "/home"],
        "mask_siblings": True,
        "network": True,
        "limits": {"nproc": 256, "nofile": 1024, "fsize_kb": 2097152, "cpu_sec": 600},
    },
    "service": {"port": int(port), "health_path": health},
    "actions": {
        "status": {"script": "status.sh", "sha256": sha, "timeout_sec": 30, "confirm": False},
    },
    "observability": {"sample_sec": 30, "metrics": ["alive", "rss_kb", "cpu_pct", "disk_used_pct"]},
}
print(json.dumps(m, ensure_ascii=False, indent=2))
PY

chown root:root "$TARGET/manifest.json"
chmod 0644 "$TARGET/manifest.json"

echo "已创建 $TARGET"
echo "  manifest.json  (1 个 action: status)"
echo "  status.sh       (sha256 已写入 manifest)"
echo
echo "下一步："
echo "  sudo /opt/dsh/bin/dsh-run $PROJ status"
echo "  setfacl -R -m u:dshagent:rwx $ROOT_DIR    # 若目录不是 dshagent 所有"