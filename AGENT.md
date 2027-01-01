# Repository Guidelines

本仓库是 DeepSeek Harness 的主机级 SSH 运维插件 `dsh-ssh-hardops`，当前处于 beta 开发阶段。
使用中文交流。所有源码、文档、配置和终端输出统一使用 UTF-8，避免中文乱码。
运行时零 npm 依赖，仅使用 Node.js 内置模块与系统 `ssh`/`sftp` 客户端；要求 Node.js >= 22。

## Project Structure & Module Organization

- `src/index.js`：插件入口，`apply()` 注册六个工具，`Config` 定义插件参数。
- `src/lib/`：共享逻辑。`ssh.js` 负责 profiles 加载、ssh/sftp 参数拼装与输出脱敏；`upload.js` 负责暂存路径、上传批处理、暂存删除命令、摘要与校验；`approval.js` 负责 DSH approval 请求、封闭 outcome 映射与写审批文案；`write.js` 校验写命令/身份/理由/超时；`approval-sign.js` 生成审批固定格式、RSA 签名与验签。
- `scripts/`：`security-check.mjs` 是实时边界回归，`gen-approval-key.mjs` 生成本地审批密钥，`dsh-probe.sh` 是目标主机只读环境探针。
- `test/`：离线单元测试与服务端冒烟脚本。
- `server/`：服务端组件。`bin/dsh-gateway` 是单 SSH 入口，`bin/dsh-enter` 进入只读 bwrap，`bin/dsh-sftp` 提供只写 `/opt/dsh/.incoming` 的文件通道，`bin/dsh_sandbox.py` 是全局配置、遮蔽和审批公钥辅助，`bin/dsh-run` 是 root 拥有的 challenge/write 守卫；`install.sh` 安装主机组件，`add-key.sh` 登记主机 SSH 公钥，`add-approval-key.sh`/`remove-approval-key.sh` 管理审批公钥，`sudoers.d/dsh-run` 是 sudo 放行规则。
- `templates/`：本地部署记忆模板 `memory.md`。
- `docs/`：插件行为与设计说明，只放描述性文档。
- `cordis.patch.yml`：DSH 插件注册补丁。

## Build, Test, and Development Commands

```sh
npm test                                      # node --test，离线单测
node scripts/security-check.mjs <host>        # 实时边界回归，需要 profiles 与目标主机
npm run pack:check                            # npm pack --dry-run，检查 files 白名单
node test/approval-sign.test.js               # 受限沙箱中逐文件直接跑单测
node --check src/index.js                     # 单文件语法检查
```

修改工具、参数、配置或服务端契约后，至少运行离线单测与 `node --check`。涉及远端行为的改动需要在测试主机上运行 `security-check` 与 `test/m0-smoke.sh`。

## Architecture & Data Flow

```text
src/index.js tool
  → src/lib/ssh.js Pool.exec
  → 系统 ssh 客户端
  → 目标主机 authorized_keys forced command dsh-gateway
      → 普通命令：sudo -u dshreader dsh-enter --command-b64 → 只读 bwrap
      → describe：主机元数据
      → dsh:challenge：sudo dsh-run --challenge → 一次性 nonce
      → dsh:write：sudo dsh-run --write → 验签 → 以显式 as 身份执行
      └─ SFTP 子系统：sudo -u dshreader dsh-sftp → 只写 /opt/dsh/.incoming
```

- 每台主机一把 SSH 密钥；本地用独立的审批签名私钥（RSA-3072）在 `ctx.approval` 返回 `allowed-once` 后签名。
- 写通道是签名验证的保留协议 `dsh:write`；普通命令永远进入只读沙箱，不能通过命令自行切换到写模式。
- 遮蔽、写身份、网络开关和审批公钥都是目标主机上 root 拥有的全局配置，不再使用项目 manifest 或按项目密钥。
- 默认入口固定 `/opt/dsh`；上传暂存固定 `/opt/dsh/.incoming`；本地部署记忆只是上下文，不是权限边界。
- 工具返回值统一为 JSON 字符串，失败也返回 JSON，不向 Harness 抛异常。

## Coding Style & Naming Conventions

- 使用 ESM（`import` / `export`），2 空格缩进，单引号，不写行尾分号；注意以正则字面量开头的续行不要紧跟无分号的上一行（会被解析成除法），必要时先赋值给变量。
- 工具名为 snake_case 且以 `ssh_` 前缀开头；文件名为小写，多个单词用短横或直接拼接；函数与变量用 camelCase。
- 命令与文件路径在文案中使用反引号包裹；文档中的命令块标注语言。
- 注释可以使用中文，但只解释不直观的边界条件与安全原因。
- 不新增运行时依赖。确需新增时先确认能否用 Node 内置模块或系统命令替代。

## Documentation Sync

- `docs/` 只描述本插件当前真实行为与设计，不写计划、未实现内容、路线图、个人需求或目标主机环境信息。
- 文档使用陈述式、第三人称“本插件”，不使用“你/您”“我们”，不使用 `01-xx` 这类报告式编号；文件名平铺且描述主题。
- 修改工具参数、返回值、配置项、全局配置字段、安全边界或审批流程时，同步修改 `docs/` 下对应文件。
- 新增工具或服务端组件时，同时更新 `docs/工具设计.md` 或 `docs/服务端组件与部署契约.md`，并刷新 `docs/README.md` 的索引。
- 根 `README.md` 只做概览与入口；细节写入 `docs/`，不要重复大段说明。
- 文档中不出现真实主机名、域名、密钥路径、项目名或账号信息，示例使用通用占位符。

## 版本号

- 版本号写在 `package.json` 的 `version`，形如 `0.3.2-beta.2`；同时同步 `package-lock.json`、`README.md` 和 `docs/README.md` 的安装示例与当前版本。
- 没有明确要求版本号时，只递增最后一段：`0.3.2-beta.1` → `0.3.2-beta.2`。
- 只有用户明确指定时，才改动主版本、次版本、修订号或预发布段。

## Testing Guidelines

- 单元测试使用 Node.js 内置 `node:test` 与 `node:assert/strict`，放在 `test/`，文件名形如 `*.test.js`。
- 测试必须离线、确定，不访问真实网络、不依赖真实主机或本地密钥。
- 当前测试覆盖 ssh/sftp 参数拼装、输出脱敏、profiles 结构/旧结构迁移错误、approval outcome 映射、写审批文案、写参数校验、审批固定格式与 RSA 签名、暂存上传路径与校验。
- 受限沙箱中 `node --test` 可能因子进程隔离报 `spawn EPERM`，此时直接执行测试文件。
- `scripts/security-check.mjs` 需要 profiles 与可达的目标主机，不能在无网络环境运行；提交前不要把它作为唯一验证手段。

## Commit & Pull Request Guidelines

- 使用 Conventional Commits：`type(scope): summary`，例如 `feat(tools): add ssh_status`、`fix(guard): reject unsigned write`、`docs: update global config`。
- 常用 type：`feat`、`fix`、`refactor`、`docs`、`chore`、`test`。scope 可取 `tools`、`guard`、`sandbox`、`approval`、`docs`。
- 每个提交只做一件事。PR 描述需要包含改动目的、验证命令与结果；涉及远端行为时说明测试主机与边界断言。

## Security & Configuration Tips

- 不提交私钥、`profiles.json`、审批记录、`*.tgz`、`node_modules/` 或 `.dsh/temp/` 下的临时产物。
- 不放宽 sudoers：只允许 `dsh-run --challenge/--write` 以及以 `dshreader` 运行 `dsh-enter`/`dsh-sftp`，不写通配。
- 不绕过守卫校验：验签、nonce 一次性、`as` 白名单、命令/理由/超时校验、`dshreader` 无 sudo 都是硬约束。
- 不引入无沙箱回退：bwrap 缺失、全局配置非法或遮蔽辅助缺失时必须失败关闭。
- 审批只走 Harness 的 approval 通道（`ctx.approval`）：插件不得自行批准、缓存批准结果或提供跳过审批的参数；审批服务缺失、调用没有 agent、outcome 不是 `allowed-once` 时必须拒绝执行。
- 审批签名私钥只由审批代码读取，不进入工具参数、输出、日志、仓库或工作区；本地 Agent 可任意读取它时，签名方案失效。
- 写守卫不能因持有 SSH 密钥而放行请求；服务端必须验证签名和一次性 nonce。
- 工具输出必须脱敏；新增输出字段时确认不会泄露私钥、token 或密码。
- 真实配置保存在 `$DSH_HOME/dsh-ssh/` 下，不进入仓库。

## Beta Status

本插件仍处于 beta 开发阶段，功能与接口可能调整，暂不建议使用。README 与发布说明应保留这一状态提示，不要宣称稳定或可用于生产。
