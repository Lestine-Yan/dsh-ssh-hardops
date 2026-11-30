#!/usr/bin/env bash
# dsh-probe.sh —— 只读探针：在目标服务器上跑一遍，把结果贴回来。
# 不做任何修改，不需要 root（部分项会跳过）。
set -u
say() { printf '\n===== %s =====\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }

say "system"
uname -a
[ -r /etc/os-release ] && . /etc/os-release && echo "$PRETTY_NAME ($ID $VERSION_ID)"

say "kernel config: landlock / userns / security"
CFG=""
if [ -r "/boot/config-$(uname -r)" ]; then CFG="/boot/config-$(uname -r)"
elif [ -r /proc/config.gz ]; then CFG="/proc/config.gz"; fi
if [ -n "$CFG" ]; then
  case "$CFG" in
    *.gz) zgrep -Ei 'LANDLOCK|USER_NS|SECURITY_(YAMA|SELINUX|APPARMOR)|CGROUP_' "$CFG" ;;
    *) grep -Ei 'LANDLOCK|USER_NS|SECURITY_(YAMA|SELINUX|APPARMOR)|CGROUP_' "$CFG" ;;
  esac
else
  echo "no kernel config file (/boot/config-* or /proc/config.gz)"
fi

say "landlock runtime"
[ -r /sys/kernel/security/lsm ] && echo "lsm: $(cat /sys/kernel/security/lsm)"
ls -l /sys/kernel/security/ 2>/dev/null | head -20
if [ -r /proc/kallsyms ]; then
  echo "kallsyms landlock symbols: $(grep -ci landlock /proc/kallsyms 2>/dev/null || echo 0)"
fi
if have dmesg; then dmesg 2>/dev/null | grep -i landlock | head -5 || true; fi

say "unprivileged userns"
have unshare || echo "no unshare"
[ -x "$(command -v unshare)" ] && { unshare -Ur true 2>&1 && echo "unshare -Ur: OK" || echo "unshare -Ur: FAIL"; }
[ -x "$(command -v unshare)" ] && { unshare -Urm true 2>&1 && echo "unshare -Urm: OK" || echo "unshare -Urm: FAIL"; }
sysctl kernel.unprivileged_userns_clone 2>/dev/null || echo "(no sysctl unprivileged_userns_clone)"
sysctl user.max_user_namespaces 2>/dev/null || true

say "bubblewrap / docker / podman"
for b in bwrap docker podman systemd-run; do
  if have "$b"; then echo "$b: $(command -v "$b")"; else echo "$b: absent"; fi
done
have bwrap && { bwrap --version; bwrap --ro-bind / / --dev /dev true && echo "bwrap sandbox: OK" || echo "bwrap sandbox: FAIL"; }
have docker && { docker info --format '{{.ServerVersion}}' 2>&1 | head -2; }

say "cgroup"
stat -fc %T /sys/fs/cgroup 2>/dev/null || true
[ -f /sys/fs/cgroup/cgroup.controllers ] && cat /sys/fs/cgroup/cgroup.controllers

say "sshd"
(sshd -V 2>&1 || true) | head -2
grep -nE '^[[:space:]]*(Include|Match|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|AllowUsers|MaxSessions)' /etc/ssh/sshd_config 2>/dev/null || echo "cannot read sshd_config"
ls -ld /etc/ssh/sshd_config.d 2>/dev/null || echo "no sshd_config.d"
ls -ld /root/.ssh /home/*/.ssh 2>/dev/null || true

say "bt panel"
ls -ld /www /www/server /www/server/panel /www/wwwroot /www/server/nginx 2>/dev/null || true
[ -r /www/server/panel/data/port.pl ] && echo "panel port: $(cat /www/server/panel/data/port.pl)" || true
cat /www/server/panel/config/version.pl 2>/dev/null || true
ls -ld /www/wwwroot/* 2>/dev/null | head -20

say "users and groups"
id www 2>/dev/null || echo "no www user"
id bt 2>/dev/null || echo "no bt user"
getent passwd | awk -F: '$3>=1000 && $3<65534 {print $1, $3, $6, $7}' | head -20

say "services (nginx/php/mysql/bt)"
systemctl list-units --type=service --no-legend --no-pager 2>/dev/null | grep -Ei 'nginx|php|mysql|mariadb|redis|bt|docker' | head -20 || echo "systemctl list-units failed"
systemctl is-system-running 2>&1 || true
ls -l /etc/init.d/ 2>/dev/null | head -20

say "filesystems and mount"
df -hT / /www 2>/dev/null || true
mount | grep -E ' / | /www ' || true

say "sudo rights of current user"
id -un
sudo -n -l 2>&1 | head -20 || true

say "done"
