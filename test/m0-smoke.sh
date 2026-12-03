#!/usr/bin/env bash
# m0-smoke.sh —— M0 冒烟（只读 + 只在测试项目内写），root 执行。
# 用法：sudo PROJECT=dsh-test bash m0-smoke.sh
set -uo pipefail
PROJECT=$(printenv PROJECT || true)
PASS=0; FAIL=0
ok() { echo "PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL  $1  -> $2"; FAIL=$((FAIL+1)); }

[ "$(id -u)" -eq 0 ] || { echo "需要 root" >&2; exit 1; }
[ -n "$PROJECT" ] || { echo "用法：sudo PROJECT=<id> bash m0-smoke.sh" >&2; exit 1; }
M=/opt/dsh/projects/$PROJECT/manifest.json
[ -f "$M" ] || { echo "缺少 $M" >&2; exit 1; }

run() { printf '%s\n' "$1" | sudo -u dshagent /opt/dsh/bin/dsh-enter "$PROJECT" 2>&1; }
runq() { printf '%s\n' "$1" | sudo -u dshagent /opt/dsh/bin/dsh-enter "$PROJECT" 2>/dev/null; }

echo "== T1 静态 =="
python3 -c 'compile(open("/opt/dsh/bin/dsh-enter").read(),"e","exec")' 2>/dev/null && ok "dsh-enter 语法" || bad "dsh-enter 语法" py
python3 -c 'compile(open("/opt/dsh/bin/dsh-run").read(),"r","exec")' 2>/dev/null && ok "dsh-run 语法" || bad "dsh-run 语法" py
python3 -c 'compile(open("/opt/dsh/bin/dsh-sftp").read(),"e","exec")' 2>/dev/null && ok "dsh-sftp 语法" || bad "dsh-sftp 语法" py
python3 -c 'compile(open("/opt/dsh/bin/dsh_sandbox.py").read(),"e","exec")' 2>/dev/null && ok "dsh_sandbox 语法" || bad "dsh_sandbox 语法" py
[ -d /usr/local/lib/dsh/emptydir ] && ok "遮蔽空目录" || bad "遮蔽空目录" missing
python3 -m json.tool "$M" >/dev/null 2>&1 && ok "manifest JSON" || bad "manifest JSON" json
python3 - "$M" <<'PY' && ok "脚本哈希" || bad "脚本哈希" sha256
import json,hashlib,sys,os
m=json.load(open(sys.argv[1])); base=os.path.dirname(sys.argv[1])
for k,v in m["actions"].items():
    p=os.path.join(base,v["script"])
    if hashlib.sha256(open(p,"rb").read()).hexdigest()!=v["sha256"]: sys.exit(1)
PY
[ "$(stat -c %U /opt/dsh/bin/dsh-run)" = root ] && ok "dsh-run 属主" || bad "dsh-run 属主" notroot

echo "== T2 沙箱 =="
SHOW=$(run 'id; echo ---; echo x > /etc/passwd; echo ---; ls /www/server/panel; echo ---; touch $DSH_PROJECT_ROOT/.p && echo WRITE_OK')
echo "  [dsh-enter 原始输出]"
echo "$SHOW" | sed 's/^/    /'

case "$SHOW" in
  *"Read-only file system"*) ok "区外写被拒" ;;
  *"Permission denied"*)     ok "区外写被拒（EACCES）" ;;
  *) bad "区外写被拒" "$SHOW" ;;
esac

PANEL=$(runq 'ls /www/server/panel')
[ -z "$PANEL" ] && ok "面板遮蔽" || bad "面板遮蔽" "$PANEL"

CONF=$(runq 'ls $DSH_PROJECT_ROOT/config')
[ -z "$CONF" ] && ok "config 遮蔽" || bad "config 遮蔽" "$CONF"

SHADOW=$(runq 'stat -c %s /etc/shadow 2>/dev/null')
[ "$SHADOW" = 0 ] && ok "文件遮蔽 /etc/shadow" || bad "文件遮蔽 /etc/shadow" "${SHADOW:-missing}"

[ -f /usr/local/lib/dsh/empty ] && [ ! -s /usr/local/lib/dsh/empty ] && ok "遮蔽空文件" || bad "遮蔽空文件" missing

case "$(run 'touch $DSH_PROJECT_ROOT/.p && rm -f $DSH_PROJECT_ROOT/.p && echo W')" in
  *W*) ok "项目根可写" ;;
  *) bad "项目根可写" no ;;
esac

run 'touch /tmp/.dsh_probe' >/dev/null 2>&1
[ -e /tmp/.dsh_probe ] && bad "/tmp 私有" host-visible || ok "/tmp 私有"

echo "== T3 guard =="
sudo /opt/dsh/bin/dsh-run "$PROJECT" status 2>/dev/null | python3 -c 'import sys,json;d=json.load(sys.stdin);sys.exit(0 if "ok" in d else 1)' && ok "status" || bad "status" notjson
sudo /opt/dsh/bin/dsh-run "$PROJECT" nuke >/dev/null 2>&1; [ $? -eq 65 ] && ok "未知动作拒绝" || bad "未知动作拒绝" code
[ -f /var/log/dsh/audit.jsonl ] && ok "审计文件" || bad "审计文件" missing

echo
echo "结果：PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
