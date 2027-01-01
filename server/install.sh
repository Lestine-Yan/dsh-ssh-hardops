#!/usr/bin/env bash
# install.sh —— 安装服务器侧组件（root 执行）。
# 幂等：已存在的用户/目录会保留；不会改 sshd、不会装 bwrap、不会动面板。
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
PREFIX=/opt/dsh
LOG_DIR=/var/log/dsh
CONFIG_DIR="$PREFIX/config"
CONFIG_FILE="$CONFIG_DIR/global.json"
APPROVAL_DIR="$CONFIG_DIR/approval-keys"
INCOMING="$PREFIX/.incoming"
AGENT_USER=dshagent
READ_USER=dshreader
STAGE_GROUP=dshstage

[ "$(id -u)" -eq 0 ] || { echo "必须以 root 运行" >&2; exit 1; }
command -v bwrap >/dev/null 2>&1 || { echo "缺少 bwrap：dnf install -y bubblewrap" >&2; exit 1; }
command -v openssl >/dev/null 2>&1 || { echo "缺少 openssl：审批签名验签需要 openssl" >&2; exit 1; }
python3 -c 'import sys; assert sys.version_info >= (3,6)' || { echo "需要 python3 >= 3.6" >&2; exit 1; }

ensure_user() {
  local name="$1"
  if ! id "$name" >/dev/null 2>&1; then
    useradd -m -s /bin/bash "$name"
    passwd -l "$name" >/dev/null 2>&1 || true
    echo "  已创建 $name（密码已锁定）"
  else
    local shell
    shell=$(getent passwd "$name" | cut -d: -f7)
    case "$shell" in
      */nologin|*/false)
        usermod -s /bin/bash "$name"
        echo "  已存在 $name，shell 从 $shell 改为 /bin/bash"
        ;;
      *) echo "  已存在 $name，shell=$shell，跳过" ;;
    esac
  fi
}

echo "==> 1/7 用户与组"
ensure_user "$AGENT_USER"
ensure_user "$READ_USER"
getent group "$STAGE_GROUP" >/dev/null 2>&1 || groupadd "$STAGE_GROUP"
usermod -aG "$STAGE_GROUP" "$AGENT_USER"
usermod -aG "$STAGE_GROUP" "$READ_USER"

echo "==> 2/7 目录与程序"
install -d -m 0755 -o root -g root "$PREFIX" "$PREFIX/bin"
install -d -m 0755 -o root -g root "$CONFIG_DIR" "$APPROVAL_DIR"
install -d -m 0700 -o root -g root "$LOG_DIR"
if [ -L "$INCOMING" ]; then
  echo "$INCOMING 不能是符号链接" >&2
  exit 78
fi
if [ ! -d "$INCOMING" ]; then
  install -d -m 2750 -o "$READ_USER" -g "$STAGE_GROUP" "$INCOMING"
else
  chown "$READ_USER:$STAGE_GROUP" "$INCOMING"
  chmod 2750 "$INCOMING"
fi
install -m 0755 -o root -g root "$SRC/bin/dsh-enter" "$PREFIX/bin/dsh-enter"
install -m 0755 -o root -g root "$SRC/bin/dsh-run"   "$PREFIX/bin/dsh-run"
install -m 0755 -o root -g root "$SRC/bin/dsh-gateway" "$PREFIX/bin/dsh-gateway"
install -m 0755 -o root -g root "$SRC/bin/dsh-sftp" "$PREFIX/bin/dsh-sftp"
install -m 0644 -o root -g root "$SRC/bin/dsh_sandbox.py" "$PREFIX/bin/dsh_sandbox.py"
install -d -m 0755 -o root -g root /usr/local/lib/dsh
install -m 0444 -o root -g root /dev/null /usr/local/lib/dsh/empty
install -d -m 0755 -o root -g root /usr/local/lib/dsh/emptydir
# 旧的公开软链接会绕过“只走 /opt/dsh/bin”的固定入口，升级时移除。
rm -f /usr/local/bin/dsh-gateway /usr/local/bin/dsh-enter /usr/local/bin/dsh-run

if [ ! -f "$CONFIG_FILE" ]; then
  HOST_ID=$(python3 -c 'import uuid; print(uuid.uuid4().hex)')
  python3 - "$HOST_ID" > "$CONFIG_FILE" <<'PY'
import json, sys
host_id = sys.argv[1]
config = {
    "version": 1,
    "host_id": host_id,
    "mask": ["/www/server/panel", "/root", "/etc/shadow", "/var/lib/mysql"],
    "network": False,
    "limits": {"nproc": 256, "nofile": 1024, "fsize_kb": 2097152, "cpu_sec": 600},
    "write_users": ["root"],
    "write_timeout_sec": 600,
}
print(json.dumps(config, ensure_ascii=False, indent=2))
PY
  chown root:root "$CONFIG_FILE"
  chmod 0644 "$CONFIG_FILE"
  echo "  已创建 $CONFIG_FILE（默认 write_users 仅 root，按需添加服务账号）"
else
  echo "  保留已有 $CONFIG_FILE"
fi
chown root:root "$CONFIG_FILE"
chmod 0644 "$CONFIG_FILE"
chown root:root "$APPROVAL_DIR"
chmod 0755 "$APPROVAL_DIR"
if ! python3 - "$PREFIX/bin" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from dsh_sandbox import load_global_config
load_global_config()
PY
then
  echo "全局配置校验失败：$CONFIG_FILE" >&2
  exit 1
fi

echo "==> 3/7 sudoers"
install -m 0440 -o root -g root "$SRC/sudoers.d/dsh-run" /etc/sudoers.d/dsh-run
visudo -cf /etc/sudoers.d/dsh-run >/dev/null || { echo "sudoers 校验失败" >&2; exit 1; }

echo "==> 4/7 SSH 目录"
install -d -m 0700 -o "$AGENT_USER" -g "$AGENT_USER" "/home/$AGENT_USER/.ssh"
touch "/home/$AGENT_USER/.ssh/authorized_keys"
chown "$AGENT_USER:$AGENT_USER" "/home/$AGENT_USER/.ssh/authorized_keys"
chmod 0600 "/home/$AGENT_USER/.ssh/authorized_keys"

echo "==> 5/7 暂存组成员"
while IFS= read -r user; do
  [ "$user" = "root" ] && continue
  if id "$user" >/dev/null 2>&1; then
    usermod -aG "$STAGE_GROUP" "$user"
  else
    echo "  警告：write_users 中的用户不存在：$user" >&2
  fi
done < <(python3 -c 'import json,sys; data=json.load(open(sys.argv[1], encoding="utf-8")); print("\n".join(data.get("write_users") or []))' "$CONFIG_FILE" 2>/dev/null || true)

echo "==> 6/7 文件通道自检"
SFTP_BIN=""
for p in /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server /usr/lib/ssh/sftp-server /usr/local/libexec/sftp-server /usr/local/libexec/openssh/sftp-server; do
  if [ -x "$p" ]; then SFTP_BIN="$p"; break; fi
done
if [ -n "$SFTP_BIN" ]; then
  echo "  sftp-server: $SFTP_BIN"
else
  echo "  警告：未找到 sftp-server，ssh_upload 不可用" >&2
  echo "        Debian/Ubuntu: apt-get install -y openssh-sftp-server" >&2
  echo "        RHEL/CentOS/Alma: dnf install -y openssh-server" >&2
fi
SUBSYS=""
if command -v sshd >/dev/null 2>&1; then
  SUBSYS=$(sshd -T 2>/dev/null | awk '$1 == "subsystem" && $2 == "sftp" { print; exit }' || true)
fi
if [ -n "$SUBSYS" ]; then
  echo "  sshd 子系统: $SUBSYS"
elif grep -Eqi '^[[:space:]]*Subsystem[[:space:]]+sftp' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null; then
  echo "  sshd 子系统: 已在配置文件中声明"
else
  echo "  警告：sshd 未配置 Subsystem sftp，sftp 请求会被 sshd 拒绝" >&2
  echo "        需要在 sshd_config 加一行：Subsystem sftp /usr/libexec/openssh/sftp-server" >&2
fi

echo "==> 7/7 完成"
if [ -d "$PREFIX/projects" ]; then
  echo "注意：发现旧的 $PREFIX/projects；新版本不读取它，请先备份再按迁移文档处理。" >&2
fi
cat <<EOF

接下来需要做两件事：

1) 在本地生成一把主机 SSH 密钥，只把公钥传到服务器：
     ssh-keygen -t ed25519 -f ~/.ssh/dsh-<host> -N '' -C dsh-<host>
     bash server/add-key.sh /path/to/dsh-<host>.pub

2) 生成本地审批签名密钥对，把公钥安装到服务器（私钥留在本地）：
     node scripts/gen-approval-key.mjs ~/.dsh/dsh-ssh/approval-key.pem
     bash server/add-approval-key.sh /path/to/approval-key.pem.pub

默认入口：$PREFIX
暂存目录：$INCOMING
全局配置：$CONFIG_FILE
审批公钥：$APPROVAL_DIR

安全说明：写通道默认只接受通过审批签名验证的请求；SSH 密钥本身不能直接提权。
只读通道使用 dshreader（无 sudo），写守卫以 root 运行后切换到全局配置中的 as 身份。
EOF
