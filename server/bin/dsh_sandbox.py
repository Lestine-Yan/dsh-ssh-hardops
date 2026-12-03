#!/usr/bin/env python3
# dsh_sandbox.py —— dsh-enter 与 dsh-sftp 共用的 manifest 校验与 bwrap 遮蔽组装。
# 安装位置：/opt/dsh/bin/dsh_sandbox.py (root:root 0644)
# 两个入口必须共用这里的实现：各写一份遮蔽逻辑迟早漂移，而漂移就是安全漏洞。
import json
import os
import re

MANIFEST_DIR = "/opt/dsh/projects"
PROJ_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,31}$")
DEFAULT_MASK = [
    "/www/server/panel",   # 宝塔面板：含 MySQL root 密码 / API key
    "/root",
    "/home",
    "/etc/shadow",
    "/var/lib/mysql",
    "/opt/dsh",       # 脚本与 manifest：Agent 不可读
]
# 遮蔽用的空文件与空目录：只读通道里目录也必须遮蔽成只读，否则会造出可写区。
# 放在 /opt/dsh 之外，否则会被自己的遮蔽规则盖住。
EMPTY_FILE = "/usr/local/lib/dsh/empty"
EMPTY_DIR = "/usr/local/lib/dsh/emptydir"
# 一旦遮蔽这些路径，会话本身就跑不起来，直接拒绝。
CRITICAL_MASKS = {"/", "/usr", "/bin", "/sbin", "/lib", "/lib64",
                  "/proc", "/dev", "/sys", "/etc"}
HOME = "/home/dshagent"


class SandboxError(Exception):
    """带退出码的配置错误；调用方按自己的前缀打印。"""

    def __init__(self, message, code=64):
        Exception.__init__(self, message)
        self.code = code


def load_project(project):
    if not PROJ_RE.match(project or ""):
        raise SandboxError("invalid project id", 64)
    path = os.path.join(MANIFEST_DIR, project, "manifest.json")
    if not os.path.isfile(path):
        raise SandboxError("manifest not found: " + path, 66)
    st = os.stat(path)
    if st.st_uid != 0:
        raise SandboxError("manifest must be owned by root", 78)
    if st.st_mode & 0o022:
        raise SandboxError("manifest must not be writable by group/other", 78)
    try:
        with open(path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except (OSError, ValueError) as exc:
        raise SandboxError("invalid manifest: " + str(exc), 66)
    if not isinstance(manifest, dict):
        raise SandboxError("invalid manifest", 66)
    return manifest


def project_root(manifest):
    root = (manifest.get("paths") or {}).get("root") or ""
    if not root.startswith("/") or ".." in root.split("/") or not os.path.isdir(root):
        raise SandboxError("invalid paths.root in manifest", 78)
    return os.path.realpath(root)


def protect_path(rel, root):
    if not isinstance(rel, str) or not rel or rel.startswith("/") or ".." in rel.split("/"):
        raise SandboxError("invalid paths.protect entry: " + repr(rel), 78)
    resolved = os.path.realpath(os.path.join(root, rel))
    if not resolved.startswith(root + os.sep):
        raise SandboxError("paths.protect escapes project root: " + resolved, 78)
    return os.path.join(root, rel)


def resolve_mask(path, root):
    """解析一条遮蔽配置，返回 (kind, realpath)；不存在时返回 None。"""
    if not isinstance(path, str) or not path.startswith("/"):
        raise SandboxError("mask path must be absolute: " + repr(path), 78)
    if "\0" in path or ".." in path.split("/"):
        raise SandboxError("invalid mask path: " + path, 78)
    if not os.path.lexists(path):
        return None
    p = os.path.realpath(path)
    if not os.path.exists(p):
        return None
    if p in CRITICAL_MASKS:
        raise SandboxError("refusing to mask critical path: " + p, 78)
    if p == root or root.startswith(p.rstrip("/") + "/"):
        raise SandboxError("mask would hide the project root: " + p, 78)
    return ("dir" if os.path.isdir(p) else "file", p)


def mask_flags(entries, root, dir_mode, warn):
    """把遮蔽项编译成 bwrap 参数，返回 (flags, masked_dirs)。

    dir_mode='tmpfs'：目录用可写 tmpfs，保持普通会话的临时目录语义。
    dir_mode='ro-empty'：目录绑到空目录，保持只读，杜绝项目根之外出现可写区。
    """
    flags, dirs, files, seen = [], [], [], set()
    for path in entries:
        r = resolve_mask(path, root)
        if r is None:
            warn("skip missing mask: " + str(path))
            continue
        if r[1] in seen:
            continue
        seen.add(r[1])
        (dirs if r[0] == "dir" else files).append(r[1])
    for d in dirs:
        if dir_mode == "tmpfs":
            flags += ["--tmpfs", d]
        else:
            if not os.path.isdir(EMPTY_DIR):
                raise SandboxError("mask helper missing: " + EMPTY_DIR, 78)
            flags += ["--ro-bind", EMPTY_DIR, d]
    for f in files:
        if any(f == d or f.startswith(d + "/") for d in dirs):
            continue
        if not os.path.isfile(EMPTY_FILE):
            raise SandboxError("mask helper missing: " + EMPTY_FILE, 78)
        flags += ["--ro-bind", EMPTY_FILE, f]
    return flags, set(dirs)


def sibling_flags(parent, root, masked, dir_mode, warn):
    """同级站点遮蔽（跨项目读 = 看不见）。"""
    flags = []
    try:
        for name in os.listdir(parent):
            sib = os.path.join(parent, name)
            if sib == root:
                continue
            if os.path.islink(sib):
                warn("skip sibling symlink: " + sib)
                continue
            real = os.path.realpath(sib)
            if real in CRITICAL_MASKS:
                warn("skip critical sibling: " + real)
                continue
            r = resolve_mask(sib, root)
            if r is None:
                warn("skip missing mask: " + sib)
                continue
            if r[0] != "dir" or r[1] in masked:
                continue
            if dir_mode == "tmpfs":
                flags += ["--tmpfs", r[1]]
            else:
                if not os.path.isdir(EMPTY_DIR):
                    raise SandboxError("mask helper missing: " + EMPTY_DIR, 78)
                flags += ["--ro-bind", EMPTY_DIR, r[1]]
            masked.add(r[1])
    except OSError:
        pass
    return flags
