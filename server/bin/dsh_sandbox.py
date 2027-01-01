#!/usr/bin/env python3
# dsh_sandbox.py —— 主机级沙箱的全局配置、遮蔽与审批公钥辅助。
# 安装位置：/opt/dsh/bin/dsh_sandbox.py (root:root 0644)
import json
import os
import re

CONFIG_PATH = "/opt/dsh/config/global.json"
APPROVAL_KEYS_DIR = "/opt/dsh/config/approval-keys"
APPROVAL_RUNTIME_DIR = "/run/dsh/approvals"
DEFAULT_CWD = "/opt/dsh"
INCOMING_DIR = "/opt/dsh/.incoming"
EMPTY_FILE = "/usr/local/lib/dsh/empty"
EMPTY_DIR = "/usr/local/lib/dsh/emptydir"
BUILTIN_MASKS = (
    "/opt/dsh/bin",
    "/opt/dsh/config",
    "/var/log/dsh",
)
CRITICAL_MASKS = {
    "/", "/usr", "/bin", "/sbin", "/lib", "/lib64",
    "/proc", "/dev", "/sys", "/etc",
}
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
HOST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
KEY_ID_RE = re.compile(r"^[a-f0-9]{64}$")
RESERVED_WRITE_USERS = ("dshagent", "dshreader")
MAX_MASKS = 1024


class SandboxError(Exception):
    """带退出码的配置或边界错误。"""

    def __init__(self, message, code=78):
        Exception.__init__(self, message)
        self.code = code


def warn_enabled():
    return bool(os.environ.get("DSH_DEBUG"))


def validate_global_config(config):
    if not isinstance(config, dict):
        raise SandboxError("global config must be an object")
    if config.get("version") != 1:
        raise SandboxError("unsupported global config version")
    host_id = config.get("host_id")
    if not isinstance(host_id, str) or not HOST_ID_RE.match(host_id):
        raise SandboxError("invalid host_id")
    masks = config.get("mask")
    if not isinstance(masks, list) or len(masks) > MAX_MASKS:
        raise SandboxError("mask must be a bounded list")
    for entry in masks:
        if not isinstance(entry, str) or not entry.startswith("/"):
            raise SandboxError("mask entries must be absolute paths")
        if "\0" in entry or ".." in entry.split("/"):
            raise SandboxError("invalid mask path: " + repr(entry))
    if not isinstance(config.get("network"), bool):
        raise SandboxError("network must be a boolean")
    limits = config.get("limits")
    if not isinstance(limits, dict):
        raise SandboxError("limits must be an object")
    for key, value in limits.items():
        if key not in ("nproc", "nofile", "fsize_kb", "cpu_sec"):
            raise SandboxError("unsupported limit: " + str(key))
        if not isinstance(value, int) or value <= 0:
            raise SandboxError("invalid limit: " + str(key))
    users = config.get("write_users")
    if not isinstance(users, list):
        raise SandboxError("write_users must be a list")
    seen = set()
    for user in users:
        if not isinstance(user, str) or not USER_RE.match(user):
            raise SandboxError("invalid write user: " + repr(user))
        if user in RESERVED_WRITE_USERS:
            raise SandboxError("write_users must not include " + user)
        if user not in seen:
            seen.add(user)
    timeout = config.get("write_timeout_sec")
    if not isinstance(timeout, int) or timeout < 1 or timeout > 3600:
        raise SandboxError("write_timeout_sec must be an integer in [1,3600]")
    return config


def load_global_config():
    try:
        st = os.lstat(CONFIG_PATH)
    except OSError as exc:
        raise SandboxError("global config not found: " + str(exc), 66)
    if os.path.islink(CONFIG_PATH):
        raise SandboxError("global config must not be a symlink", 78)
    if not os.path.isfile(CONFIG_PATH):
        raise SandboxError("global config must be a regular file", 78)
    if st.st_uid != 0:
        raise SandboxError("global config must be owned by root", 78)
    if st.st_mode & 0o022:
        raise SandboxError("global config must not be writable by group/other", 78)
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            config = json.load(f)
    except (OSError, ValueError) as exc:
        raise SandboxError("invalid global config: " + str(exc), 66)
    return validate_global_config(config)


def _hides_protected(real):
    # 默认入口本身或它的祖先不能被遮蔽；暂存区和其内部不能被遮蔽。
    if real == DEFAULT_CWD or DEFAULT_CWD.startswith(real.rstrip("/") + "/"):
        return True
    if real == INCOMING_DIR or INCOMING_DIR.startswith(real.rstrip("/") + "/"):
        return True
    if real.startswith(INCOMING_DIR + "/"):
        return True
    return False


def resolve_mask(path):
    """解析一条遮蔽配置，返回 (kind, realpath)；不存在时返回 None。"""
    if not isinstance(path, str) or not path.startswith("/"):
        raise SandboxError("mask path must be absolute: " + repr(path))
    if "\0" in path or ".." in path.split("/"):
        raise SandboxError("invalid mask path: " + repr(path))
    if not os.path.lexists(path):
        return None
    real = os.path.realpath(path)
    if not os.path.exists(real):
        return None
    if real in CRITICAL_MASKS:
        raise SandboxError("refusing to mask critical path: " + real)
    if real in ("/tmp", "/var/tmp", "/dev/shm"):
        raise SandboxError("scratch directories are fixed tmpfs and cannot be masked")
    if _hides_protected(real):
        raise SandboxError("mask would hide the default entry or incoming directory: " + real)
    return ("dir" if os.path.isdir(real) else "file", real)


def mask_flags(entries, dir_mode="ro-empty", warn=None):
    """把遮蔽项编译成 bwrap 参数；只读沙箱和暂存通道都使用只读空目录。"""
    if dir_mode != "ro-empty":
        raise SandboxError("only read-only masking is supported")
    flags, dirs, files, seen = [], [], [], set()
    for path in entries:
        try:
            resolved = resolve_mask(path)
        except SandboxError:
            raise
        if resolved is None:
            if warn is not None and warn_enabled():
                warn("skip missing mask: " + str(path))
            continue
        kind, real = resolved
        if real in seen:
            continue
        seen.add(real)
        (dirs if kind == "dir" else files).append(real)
    if not dirs and not files:
        return flags
    if dirs and not os.path.isdir(EMPTY_DIR):
        raise SandboxError("mask helper missing: " + EMPTY_DIR)
    if files and not os.path.isfile(EMPTY_FILE):
        raise SandboxError("mask helper missing: " + EMPTY_FILE)
    for directory in dirs:
        flags += ["--ro-bind", EMPTY_DIR, directory]
    for file_path in files:
        if any(file_path == directory or file_path.startswith(directory + "/") for directory in dirs):
            continue
        flags += ["--ro-bind", EMPTY_FILE, file_path]
    return flags


def effective_masks(config):
    entries = list(BUILTIN_MASKS)
    for entry in config.get("mask") or []:
        if entry not in entries:
            entries.append(entry)
    return entries


def approval_key_ids():
    if not os.path.isdir(APPROVAL_KEYS_DIR):
        return []
    try:
        dir_st = os.stat(APPROVAL_KEYS_DIR)
    except OSError:
        return []
    if dir_st.st_uid != 0 or (dir_st.st_mode & 0o022):
        return []
    ids = []
    try:
        names = os.listdir(APPROVAL_KEYS_DIR)
    except OSError:
        return []
    for name in sorted(names):
        if not name.endswith(".pem"):
            continue
        key_id = name[:-4]
        if not KEY_ID_RE.match(key_id):
            continue
        path = os.path.join(APPROVAL_KEYS_DIR, name)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if os.path.islink(path) or not os.path.isfile(path) or st.st_uid != 0 or (st.st_mode & 0o022):
            continue
        ids.append(key_id)
    return ids


def approval_key_path(key_id):
    if not isinstance(key_id, str) or not KEY_ID_RE.match(key_id):
        raise SandboxError("invalid approval key id")
    if not os.path.isdir(APPROVAL_KEYS_DIR):
        raise SandboxError("approval key directory missing")
    try:
        dir_st = os.stat(APPROVAL_KEYS_DIR)
    except OSError:
        raise SandboxError("approval key directory unavailable")
    if dir_st.st_uid != 0 or (dir_st.st_mode & 0o022):
        raise SandboxError("approval key directory must be root-owned and not group/other writable")
    path = os.path.join(APPROVAL_KEYS_DIR, key_id + ".pem")
    try:
        st = os.lstat(path)
    except OSError:
        raise SandboxError("unknown approval key: " + key_id)
    if os.path.islink(path) or not os.path.isfile(path) or st.st_uid != 0 or (st.st_mode & 0o022):
        raise SandboxError("approval key is not a trusted root-owned regular file")
    return path
