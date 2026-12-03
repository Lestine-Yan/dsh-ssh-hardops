# dsh-ssh-hardops

> **开发状态：beta 开发中。** 本插件仍在持续开发，功能与接口可能调整，暂不建议使用。

本插件为 DeepSeek Harness 提供受沙箱约束的 SSH 运维能力。远程命令默认在目标主机的 bwrap 沙箱内以 workspace-write 语义执行；部署、启停等高频动作登记在项目 manifest 中，由 root 拥有的 guard 直接执行而不打断人——**登记即授权**。只有登记 manifest、以 root 提权执行、以及显式标记 `confirm` 的动作才经 Harness 的用户审批。

## 组成

- **沙箱通道**：每个项目一条独立密钥，`authorized_keys` 中通过 forced command 固定项目 id，登录后直接进入 bwrap。
- **guard 通道**：另一条密钥进入 `dsh-gateway`，只接受 manifest 中登记的 action，校验脚本属主与 sha256 后以服务用户执行；同一密钥的 sftp 会话被限制为只能写项目根的 `.incoming/`。
- **授权通道**：manifest 变更（`ssh_action_register` / `ssh_action_remove`）与 `ssh_exec` 的 root 提权通过 Harness 的 approval 通道授权，用户在 DSH 界面里对当前工具调用直接批准或拒绝；只有 `allowed-once` 才执行，会话禁用审批时一律拒绝。
- **九个工具**：`ssh_status`、`ssh_exec`（含 root 提权）、`ssh_read`、`ssh_doctor`、`ssh_manifest`、`ssh_project_run`、`ssh_action_register`、`ssh_action_remove`、`ssh_upload`。

## 安装

```sh
npm test
npm pack
dsh plugin add ./dsh-ssh-hardops-0.3.2-beta.1.tgz
```

插件通过 `cordis.patch.yml` 注册到 DSH。服务端组件位于 `server/`，安装入口为 `server/install.sh`；项目密钥、guard 密钥、action 与 capability 分别由对应的 `server/add-*.sh` 脚本登记。

## 配置

项目配置保存在 `$DSH_HOME/dsh-ssh/profiles.json`（`DSH_HOME` 默认为 `~/.dsh`），每个项目包含主机、端口、服务用户、项目根目录、保护目录以及两条本地私钥路径。私钥不进入工具输出，也不发送给模型。

## 文档

插件行为与设计说明位于 [docs/](docs/README.md)：

- [工具设计](docs/工具设计.md)
- [远程沙箱设计](docs/远程沙箱设计.md)
- [沙箱读取边界与遮蔽](docs/沙箱读取边界与遮蔽.md)
- [安全模型与审批](docs/安全模型与审批.md)
- [服务端组件与部署契约](docs/服务端组件与部署契约.md)
- [配置与使用](docs/配置与使用.md)

## 许可

[MIT](LICENSE)
