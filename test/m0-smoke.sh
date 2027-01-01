#!/usr/bin/env bash
# m0-smoke.sh —— 主机级只读沙箱与签名写守卫冒烟，root 执行。
# 用法：sudo bash test/m0-smoke.sh
set -uo pipefail
PASS=0; FAIL=0
ok() { echo "PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL  $1  -> $2"; FAIL=$((FAIL+1)); }

[ "$(id -u)" -eq 0 ] || { echo "需要 root" >&2; exit 1; }
CFG=/opt/dsh/config/global.json

run_sandbox() {
  local encoded
  encoded=$(printf '%s' "$1" | base64 -w0)
  sudo -u dshreader /opt/dsh/bin/dsh-enter --command-b64 "$encoded" 2>&1
}
run_sandbox_q() {
  local encoded
  encoded=$(printf '%s' "$1" | base64 -w0)
  sudo -u dshreader /opt/dsh/bin/dsh-enter --command-b64 "$encoded" 2>/dev/null
}

echo "== T1 静态与配置 =="
for f in dsh-enter dsh-run dsh-sftp dsh_sandbox.py; do
  python3 -c "compile(open('/opt/dsh/bin/$f', encoding='utf-8').read(), '$f', 'exec')" 2>/dev/null && ok "$f 语法" || bad "$f 语法" py
done
[ -d /usr/local/lib/dsh/emptydir ] && ok "遮蔽空目录" || bad "遮蔽空目录" missing
[ -f /usr/local/lib/dsh/empty ] && [ ! -s /usr/local/lib/dsh/empty ] && ok "遮蔽空文件" || bad "遮蔽空文件" missing
python3 - "$CFG" <<'PY' && ok "全局配置" || bad "全局配置" json
import json, os, sys
p = sys.argv[1]
st = os.stat(p)
assert st.st_uid == 0 and not (st.st_mode & 0o022)
c = json.load(open(p, encoding="utf-8"))
assert c.get("version") == 1 and isinstance(c.get("host_id"), str)
assert isinstance(c.get("mask"), list) and isinstance(c.get("write_users"), list)
PY
[ "$(stat -c %U /opt/dsh/bin/dsh-run)" = root ] && ok "dsh-run 属主" || bad "dsh-run 属主" notroot
[ -d /opt/dsh/config/approval-keys ] && ok "审批公钥目录" || bad "审批公钥目录" missing

echo "== T2 只读沙箱 =="
SHOW=$(run_sandbox 'id -un; echo ---; pwd; echo ---; echo x > /etc/.dsh_smoke_probe; echo ---; touch /opt/dsh/.dsh_smoke_probe; echo ---; ls /opt/dsh/bin 2>/dev/null | wc -l; echo ---; ls /opt/dsh/config 2>/dev/null | wc -l')
echo "  [dsh-enter 原始输出]"
echo "$SHOW" | sed 's/^/    /'

case "$SHOW" in
  dshreader*) ok "身份是 dshreader" ;;
  *) bad "身份是 dshreader" "$SHOW" ;;
esac
case "$SHOW" in
  *$'\n---\n/opt/dsh\n---\n'*) ok "默认入口 /opt/dsh" ;;
  *) bad "默认入口 /opt/dsh" "$SHOW" ;;
esac
case "$SHOW" in
  *"Read-only file system"*|*"Permission denied"*) ok "主机写被拒" ;;
  *) bad "主机写被拒" "$SHOW" ;;
esac
case "$SHOW" in
  *$'\n---\n0\n---\n0'*) ok "内置路径遮蔽" ;;
  *) bad "内置路径遮蔽" "$SHOW" ;;
esac

PANEL=$(run_sandbox_q 'ls /www/server/panel 2>/dev/null')
[ -z "$PANEL" ] && ok "面板遮蔽" || bad "面板遮蔽" "$PANEL"
SHADOW=$(run_sandbox_q 'stat -c %s /etc/shadow 2>/dev/null')
[ "$SHADOW" = 0 ] && ok "文件遮蔽 /etc/shadow" || bad "文件遮蔽 /etc/shadow" "${SHADOW:-missing}"

run_sandbox 'touch /tmp/.dsh_smoke_probe' >/dev/null 2>&1
[ -e /tmp/.dsh_smoke_probe ] && bad "/tmp 私有" host-visible || ok "/tmp 私有"

echo "== T3 写通道 =="
CH=$(sudo /opt/dsh/bin/dsh-run --challenge 2>/dev/null)
python3 - "$CH" <<'PY' && ok "challenge 可用" || bad "challenge 可用" json
import json, sys
d = json.loads(sys.argv[1])
assert d.get("ok") is True and isinstance(d.get("nonce"), str) and len(d["nonce"]) == 64
PY
NONCE=$(printf '%s' "$CH" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("nonce",""))')
PAYLOAD=$(python3 - "$NONCE" <<'PY'
import json, sys
print(json.dumps({
    "command": "id",
    "as": "root",
    "timeout_sec": 30,
    "justification": "m0 unsigned probe",
    "nonce": sys.argv[1],
    "key_id": "a" * 64,
    "signature": "",
}))
PY
)
OUT=$(printf '%s' "$PAYLOAD" | sudo /opt/dsh/bin/dsh-run --write 2>&1)
CODE=$?
[ "$CODE" -ne 0 ] && echo "$OUT" | grep -Eq 'signature|approval key|nonce' && ok "未签名写被拒" || bad "未签名写被拒" "exit=$CODE $OUT"
[ -f /var/log/dsh/audit.jsonl ] && ok "审计文件" || bad "审计文件" missing

echo
echo "结果：PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
