#!/usr/bin/env bash
# install.sh —— 安装服务器侧组件（root 执行）。
# 幂等：已存在的用户/目录会跳过；不会改 sshd、不会装 bwrap、不会动宝塔。
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
PREFIX=/opt/dsh
AGENT_USER=dshagent
LOG_DIR=/var/log/dsh

[ "$(id -u)" -eq 0 ] || { echo "必须以 root 运行" >&2; exit 1; }
command -v bwrap >/dev/null 2>&1 || { echo "缺少 bwrap：dnf install -y bubblewrap" >&2; exit 1; }
python3 -c 'import sys; assert sys.version_info >= (3,6)' || { echo "需要 python3 >= 3.6" >&2; exit 1; }

echo "==> 1/6 用户"
if ! id "$AGENT_USER" >/dev/null 2>&1; then
  useradd -m -s /bin/bash "$AGENT_USER"
  passwd -l "$AGENT_USER" >/dev/null 2>&1 || true
  echo "  已创建 $AGENT_USER（密码已锁定，仅密钥登录）"
else
  CUR_SHELL=$(getent passwd "$AGENT_USER" | cut -d: -f7)
  case "$CUR_SHELL" in
    */nologin|*/false)
      usermod -s /bin/bash "$AGENT_USER"
      echo "  已存在，但 shell 是 $CUR_SHELL —— 已改为 /bin/bash"
      echo "  （forced command 由用户 shell 执行，nologin 会导致 'This account is currently not available.'）"
      ;;
    *)
      echo "  已存在，shell=$CUR_SHELL，跳过"
      ;;
  esac
fi

echo "==> 2/6 目录与程序"
install -d -m 0755 -o root -g root "$PREFIX" "$PREFIX/bin" "$PREFIX/projects"
install -d -m 0700 -o root -g root "$LOG_DIR"
install -m 0755 -o root -g root "$SRC/bin/dsh-enter" "$PREFIX/bin/dsh-enter"
install -m 0755 -o root -g root "$SRC/bin/dsh-run"   "$PREFIX/bin/dsh-run"
install -m 0755 -o root -g root "$SRC/bin/dsh-gateway" "$PREFIX/bin/dsh-gateway"
install -m 0755 -o root -g root "$SRC/bin/dsh-sftp" "$PREFIX/bin/dsh-sftp"
install -m 0644 -o root -g root "$SRC/bin/dsh_sandbox.py" "$PREFIX/bin/dsh_sandbox.py"
# 文件遮蔽用的空文件与空目录：只读文件通道用空目录遮蔽目录，避免造出可写区。
# 放在 /opt/dsh 之外，否则会被自身的遮蔽规则盖住。
install -d -m 0755 -o root -g root /usr/local/lib/dsh
install -m 0444 -o root -g root /dev/null /usr/local/lib/dsh/empty
install -d -m 0755 -o root -g root /usr/local/lib/dsh/emptydir
ln -sf "$PREFIX/bin/dsh-gateway" /usr/local/bin/dsh-gateway
ln -sf "$PREFIX/bin/dsh-enter" /usr/local/bin/dsh-enter
ln -sf "$PREFIX/bin/dsh-run"   /usr/local/bin/dsh-run

echo "==> 3/6 sudoers"
install -m 0440 -o root -g root "$SRC/sudoers.d/dsh-run" /etc/sudoers.d/dsh-run
visudo -cf /etc/sudoers.d/dsh-run >/dev/null || { echo "sudoers 校验失败" >&2; exit 1; }

echo "==> 4/6 SSH 目录"
install -d -m 0700 -o "$AGENT_USER" -g "$AGENT_USER" "/home/$AGENT_USER/.ssh"
touch "/home/$AGENT_USER/.ssh/authorized_keys"
chown "$AGENT_USER:$AGENT_USER" "/home/$AGENT_USER/.ssh/authorized_keys"
chmod 0600 "/home/$AGENT_USER/.ssh/authorized_keys"

echo "==> 5/6 文件通道自检"
# 逐个探测：ls 传多个路径时只要有一个不存在就返回非 0，不能用它判断。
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
  echo "        自定义编译的 sshd：把 sftp-server 放到 /usr/local/libexec/sftp-server" >&2
fi

# sshd 必须声明 Subsystem sftp，否则子系统请求在到达 forced command 之前就被拒绝。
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

echo "==> 6/6 完成"
echo
echo "接下来手工做三件事："
echo
echo "1) 准备密钥（在客户端生成，只把 .pub 传到服务器）："
echo "     ssh-keygen -t ed25519 -f ~/.ssh/dsh-<proj> -N '' -C dsh-<proj>"
echo
echo "2) 写入 authorized_keys（把 <proj> 换成项目 id）："
echo "     bash server/add-project-key.sh <proj> /path/to/key.pub"
echo
echo "3) 给项目目录加 ACL、安装 manifest 与脚本："
echo "     setfacl -R -m u:$AGENT_USER:rwx /www/wwwroot/<proj>"
echo "     setfacl -R -d -m u:$AGENT_USER:rwx /www/wwwroot/<proj>"
echo "     install -d -m 0755 -o root -g root $PREFIX/projects/<proj>   # dshagent 需要能读到 manifest"
echo "     install -m 0600 -o root -g root manifest.json $PREFIX/projects/<proj>/"
echo "     install -m 0700 -o root -g root deploy.sh status.sh logs.sh $PREFIX/projects/<proj>/"
echo
echo "验证："
echo "     sudo /opt/dsh/bin/dsh-run <proj> status"
echo
echo "注意：每个项目一条密钥，command= 里写死项目 id；不要复用同一条密钥访问多个项目。"
echo
echo "安全：/etc/shadow 等敏感文件现在会被遮蔽为 0 字节；项目内的 config/ 等敏感目录"
echo "      请写入 manifest 的 paths.protect，项目外的写入 sandbox.mask。"