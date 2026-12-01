# dsh-ssh-hardops 文档

dsh-ssh-hardops 是 DeepSeek Harness 的 SSH 运维插件。本插件把远程命令限制在项目根目录内的 bwrap 沙箱中执行，把部署动作交给 root 拥有的 guard 按 manifest 放行，把越界能力交给人工审批。

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [工具设计.md](工具设计.md) | 七个工具的输入、输出与边界行为 |
| [远程沙箱设计.md](远程沙箱设计.md) | SSH 强制入口、bwrap 组成、路径遮蔽与资源限制 |
| [安全模型与审批.md](安全模型与审批.md) | 信任边界、密钥隔离、审批生命周期、审计与脱敏 |
| [服务端组件与部署契约.md](服务端组件与部署契约.md) | 服务端组件、manifest、guard action 与 capability |
| [配置与使用.md](配置与使用.md) | profiles、插件参数、安装、调用与 CLI |

## 仓库结构

```text
src/index.js      apply()：向 Harness 注册七个工具
src/lib/          传输、profiles、审批记录、输出脱敏
src/cli/          dsh-ssh-approve：人工审批 CLI
scripts/          security-check.mjs 边界回归、dsh-probe.sh 只读环境探针
test/             离线单测与服务端冒烟脚本
server/           dsh-enter、dsh-run、dsh-gateway、sudoers、安装与登记脚本
templates/        项目 manifest 与 status.sh 模板
docs/             本目录，插件行为与设计说明
cordis.patch.yml  DSH 插件注册补丁
```

## 组件关系

```text
Harness tool
  → src/lib/ssh.js Pool.exec
  → 系统 ssh 客户端
  → 目标主机 authorized_keys 的 forced command
      → dsh-enter <project>   （普通项目命令，进入 bwrap）
      → dsh-gateway <project> （guard action / capability）
          → sudo -n dsh-run <project> <action>
```

审批侧由 `dsh-ssh-approve` 读写 `$DSH_HOME/dsh-ssh/approvals` 下的请求文件，解析结果再进入执行阶段。

## 版本

当前发布版本为 `0.1.0-beta.2`。
