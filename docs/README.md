# dsh-ssh-hardops 文档

dsh-ssh-hardops 是 DeepSeek Harness 的 SSH 运维插件。本插件用一把主机级 SSH 密钥提供默认只读调查沙箱，用本地审批签名密钥对每次写入做授权，把文件暂存限制在 `/opt/dsh/.incoming`，并通过 root 拥有的全局配置管理遮蔽和写身份。

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [工具设计.md](工具设计.md) | 六个工具的输入、输出、默认入口与授权模型 |
| [远程沙箱设计.md](远程沙箱设计.md) | 单入口、只读 bwrap、全局遮蔽、暂存通道与资源限制 |
| [沙箱读取边界与遮蔽.md](沙箱读取边界与遮蔽.md) | 只读提取、全局遮蔽配置、粒度与失败语义 |
| [安全模型与审批.md](安全模型与审批.md) | 只读/暂存/签名写通道、审批密钥、单 SSH 密钥边界、审计与脱敏 |
| [服务端组件与部署契约.md](服务端组件与部署契约.md) | 服务端组件、全局配置、守卫协议、签名验证与安装契约 |
| [配置与使用.md](配置与使用.md) | 主机 profiles、审批密钥生成、全局配置、插件参数、调用与迁移 |

## 仓库结构

```text
src/index.js      apply()：注册六个工具，写工具经 ctx.approval
src/lib/          传输、profiles、approval 接入、写参数校验、审批签名、暂存上传、输出脱敏
scripts/          security-check.mjs 边界回归、gen-approval-key.mjs 审批密钥生成、dsh-probe.sh 只读探针
test/             离线单测与服务端冒烟脚本
server/           dsh-gateway、dsh-enter、dsh-run、dsh-sftp、共享沙箱模块、sudoers、安装与密钥脚本
templates/        本地部署记忆模板
docs/             本目录，插件行为与说明
cordis.patch.yml  DSH 插件注册补丁
```

## 组件关系

```text
Harness tool
  → 只读工具：Pool.exec → 系统 ssh → authorized_keys forced command dsh-gateway
      → sudo -u dshreader dsh-enter → bwrap 只读沙箱
  → ssh_exec_write：ctx.approval(allowed-once)
      → 本地审批私钥签名 + 一次性 nonce
      → dsh:write → sudo dsh-run --write 验签 → 以 as 身份执行
  → ssh_upload：SFTP → dsh-sftp → bwrap 只写 /opt/dsh/.incoming
```

每次调用建立独立 SSH 连接；插件不维护远端常驻 Agent、连接或审批缓存。只有 `ssh_exec_write` 需要审批，并且只有 `allowed-once` 才继续签名。

## 版本

当前发布版本为 `0.3.3-beta.1`。
