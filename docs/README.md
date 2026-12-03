# dsh-ssh-hardops 文档

dsh-ssh-hardops 是 DeepSeek Harness 的 SSH 运维插件。本插件把远程命令限制在项目根目录内的 bwrap 沙箱中执行，把登记在 manifest 里的动作交给 root 拥有的 guard 直接执行，把 manifest 变更与 root 提权交给 Harness 的用户审批。

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [工具设计.md](工具设计.md) | 九个工具的输入、输出与授权模型 |
| [远程沙箱设计.md](远程沙箱设计.md) | SSH 强制入口、bwrap 组成、路径遮蔽与资源限制 |
| [沙箱读取边界与遮蔽.md](沙箱读取边界与遮蔽.md) | 写白名单与读黑名单的差异、遮蔽配置与失败语义 |
| [安全模型与审批.md](安全模型与审批.md) | 信任边界、登记即授权、审批与失败关闭、审计与脱敏 |
| [服务端组件与部署契约.md](服务端组件与部署契约.md) | 服务端组件、manifest 登记表、guard 执行 / 提权 / 变更契约 |
| [配置与使用.md](配置与使用.md) | profiles、插件参数、安装、调用与审批 |

## 仓库结构

```text
src/index.js      apply()：向 Harness 注册九个工具，审批经 ctx.approval
src/lib/          传输、profiles、approval 接入、manifest 缓存与查询、登记 payload、提权参数、输出脱敏
scripts/          security-check.mjs 边界回归、dsh-probe.sh 只读环境探针
test/             离线单测与服务端冒烟脚本
server/           dsh-enter、dsh-sftp、dsh-run、dsh-gateway、共享沙箱模块、sudoers、安装与登记脚本
templates/        项目 manifest 与 status.sh 模板
docs/             本目录，插件行为与设计说明
cordis.patch.yml  DSH 插件注册补丁
```

## 组件关系

```text
Harness tool
  → ctx.approval（仅登记/移除、root 提权、confirm 条目先取 allowed-once）
  → src/lib/ssh.js Pool.exec（manifest 变更与提权时 payload 走 stdin）
  → 系统 ssh 客户端
  → 目标主机 authorized_keys 的 forced command
      → dsh-enter <project>   （普通项目命令，进入 bwrap）
      → dsh-gateway <project> （run / describe / exec-root / admin）
      │   → sudo -n dsh-run <project|--sub 命令>
      └─ sftp 子系统请求 → dsh-sftp <project> → bwrap + sftp-server，只写 .incoming
```

登记在 manifest 中的条目直接执行，不需要审批；登记/移除、root 提权与 `confirm` 条目在工具体内请求 Harness 的 `ctx.approval`。插件不落盘任何审批状态，只有 `allowed-once` 才进入对应阶段。

## 版本

当前发布版本为 `0.3.2-beta.1`。
