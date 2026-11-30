#!/usr/bin/env bash
# status.sh —— 输出单个项目的运行状态（JSON）。以 service_user 执行，cwd=项目根。
set -euo pipefail

ROOT="${DSH_PROJECT_ROOT:-.}"
PIDFILE="${ROOT}/data/irisImg.pid"
PORT="${DSH_PORT:-8080}"
pid=""
alive=false

if [ -f "$PIDFILE" ]; then
  pid="$(cat "$PIDFILE" 2>/dev/null || true)"
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then alive=true; fi
fi

rss=0; cpu=0; uptime=0
if [ "$alive" = true ] && [ -r "/proc/$pid/stat" ]; then
  read -r _ _ _ _ _ _ _ _ _ _ _ _ _ utime stime _ _ _ _ _ starttime _ < "/proc/$pid/stat" || true
  page_size="$(getconf PAGESIZE 2>/dev/null || echo 4096)"
  rss_pages="$(awk '{print $24}' "/proc/$pid/stat" 2>/dev/null || echo 0)"
  rss=$(( rss_pages * page_size / 1024 ))
  hz="$(getconf CLK_TCK 2>/dev/null || echo 100)"
  ticks=$(( utime + stime ))
  cpu=$(( ticks * 100 / hz ))
fi

listen=false
if command -v ss >/dev/null 2>&1; then
  ss -ltn 2>/dev/null | grep -q ":$PORT " && listen=true
fi

health=false
if command -v curl >/dev/null 2>&1; then
  curl -fsS -m 2 "http://127.0.0.1:$PORT${DSH_HEALTH:-/}" >/dev/null 2>&1 && health=true
fi

disk="$(df -P "$ROOT" 2>/dev/null | awk 'NR==2 {print $5}' | tr -d '%' || echo 0)"

printf '{"project":"%s","pid":%s,"alive":%s,"listen":%s,"health":%s,"rss_kb":%s,"cpu_pct":%s,"disk_used_pct":%s}\n' \
  "${DSH_PROJECT:-unknown}" "${pid:-0}" "$alive" "$listen" "$health" "$rss" "$cpu" "${disk:-0}"
