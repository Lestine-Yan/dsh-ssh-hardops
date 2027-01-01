# dsh-ssh-hardops

> **开发状态：beta 开发中。** 本插件仍在持续开发，功能与接口可能调整，暂不建议使用。

本插件为 DeepSeek Harness 提供主机级 SSH 运维能力。远程命令默认进入只读 bwrap 沙箱，从 `/opt/dsh` 开始执行，用于 Agent 自主调查；所有持久化修改经过逐次用户审批，并用本地审批签名密钥向远端证明授权。文件上传只能进入 `/opt/dsh/.incoming` 暂存区，目标写入另走审批通道。

## 组成

- **单 SSH 密钥与主机入口**：每台主机一把 SSH 密钥，`authorized_keys` 的 forced command 固定到 `dsh-gateway`；普通命令进入只读沙箱，写请求走签名协议。
- **只读沙箱**：以无 sudo 的 `dshreader` 进入 bwrap，整机只读，只有私有临时目录可写；默认无网络，全局遮蔽配置决定读边界。
- **签名写通道**：`ssh_exec_write` 每次经 Harness approval，审批后用本地 RSA 私钥签名一次性 nonce 请求；远端 `dsh-run --write` 验签后以显式 `as` 身份执行并审计。
- **暂存上传**：`ssh_upload` 走同一 SSH 密钥的 SFTP 通道，只能写 `/opt/dsh/.incoming/` 并做 sha256 校验；上传不代表目标写入。
- **六个工具**：`ssh_status`、`ssh_exec`、`ssh_exec_write`、`ssh_read`、`ssh_doctor`、`ssh_upload`。

## 安装

```sh
npm test
npm pack
dsh plugin add ./dsh-ssh-hardops-0.3.2-beta.2.tgz
```

插件通过 `cordis.patch.yml` 注册到 DSH。服务端组件位于 `server/`，安装入口为 `server/install.sh`；主机 SSH 密钥用 `server/add-key.sh` 登记，审批公钥用 `server/add-approval-key.sh` 安装。详细步骤见 [配置与使用](docs/配置与使用.md)。

## 配置

主机 profiles 保存在 `$DSH_HOME/dsh-ssh/profiles.json`（`DSH_HOME` 默认为 `~/.dsh`），每台主机一项，包含地址、账号、单把 SSH 私钥路径和可选本地部署记忆路径。遮蔽、写身份和审批公钥保存在目标主机的 `/opt/dsh/config/`，由 root 管理；本地部署记忆只记录项目路径和服务属主等上下文。

## 文档

插件行为说明位于 [docs/](docs/README.md)：

- [工具设计](docs/工具设计.md)
- [远程沙箱设计](docs/远程沙箱设计.md)
- [沙箱读取边界与遮蔽](docs/沙箱读取边界与遮蔽.md)
- [安全模型与审批](docs/安全模型与审批.md)
- [服务端组件与部署契约](docs/服务端组件与部署契约.md)
- [配置与使用](docs/配置与使用.md)

## 许可

[MIT](LICENSE)
