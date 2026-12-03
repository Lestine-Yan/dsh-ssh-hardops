# Repository Guidelines

本仓库是 DeepSeek Harness 的 SSH 运维插件 `dsh-ssh-hardops`，当前处于 beta 开发阶段。
使用中文交流。所有源码、文档、配置和终端输出统一使用 UTF-8，避免中文乱码。
运行时零 npm 依赖，仅使用 Node.js 内置模块与系统 `ssh` 客户端；要求 Node.js >= 22。

## Project Structure & Module Organization

- `src/index.js`：插件入口，`apply()` 注册九个工具，`Config` 定义插件参数。
- `src/lib/`：共享逻辑。`ssh.js` 负责 profiles 加载、ssh/sftp 参数拼装、进程池（含 stdin payload 与 sftp 会话）与输出脱敏；`upload.js` 负责上传批处理、暂存名、摘要与校验命令；`approval.js` 负责 DSH approval 请求、封闭 outcome 映射与提示文案；`describe.js` 缓存 manifest 登记表；`gate.js` 查询登记表与参数白名单；`guard-commands.js` 拼装 guard 命令；`manifest-ops.js` 构造登记/移除 payload；`escalation.js` 校验提权参数；`names.js` 存放登记名与参数的词法约束。
- `scripts/`：`security-check.mjs` 是实时边界回归，`dsh-probe.sh` 是目标主机只读环境探针。
- `test/`：离线单元测试与服务端冒烟脚本。
- `server/`：服务端组件。`bin/dsh-enter` 进入 bwrap，`bin/dsh-sftp` 提供只写 `.incoming` 的文件通道，`bin/dsh_sandbox.py` 是两者共用的 manifest 校验与遮蔽组装，`bin/dsh-gateway` 解析 guard 命令，`bin/dsh-run` 是 root 守卫；其余为安装与登记脚本，`sudoers.d/dsh-run` 是唯一 sudo 放行规则。
- `templates/`：项目 manifest 与 `status.sh` 模板。
- `docs/`：插件行为与设计说明，只放描述性文档。
- `cordis.patch.yml`：DSH 插件注册补丁。

## Build, Test, and Development Commands

```sh
npm test                                      # node --test，离线单测
npm run check:security -- <project>           # 实时边界回归，需要 profiles 与目标主机
npm run pack:check                            # npm pack --dry-run，检查 files 白名单
node test/fake-sshd.test.js                   # 受限沙箱下绕过子进程隔离，直接跑单测
node --check src/index.js                     # 单文件语法检查
```

修改工具、参数或 manifest 字段后，至少运行 `npm test` 与 `node --check`。涉及远端行为的改动需要在测试项目上运行 `security-check`。

## Architecture & Data Flow

工具调用链：

```text
src/index.js tool
  → src/lib/ssh.js Pool.exec
  → 系统 ssh 客户端
  → 目标主机 authorized_keys forced command
      → dsh-enter <project>   普通命令，进入 bwrap
      → dsh-gateway <project> action / capability，转 sudo dsh-run
          → sftp 子系统请求时 exec dsh-sftp，只写项目根的 .incoming/
```

- 普通命令只能在项目根内写入；读取不受项目根限制，敏感文件靠 manifest 的遮蔽配置防护。路径遮蔽、同级目录遮蔽、`paths.protect` 与 `sandbox.mask` 由 `dsh-enter` 组装 bwrap 时完成。
- 执行与登记：manifest 是唯一信任根。`actions`（旧 `capabilities` 归一化合并）中的登记项由 `dsh-run` 校验脚本属主、权限、sha256、参数白名单后直接执行，不询问用户。
- 只有三类操作经 Harness 的 `ctx.approval` 批准，且只有 `allowed-once` 才继续：登记/移除 manifest 条目、`ssh_exec` 的 root 提权、以及登记项显式声明的 `confirm: true`。
- 工具返回值统一为 JSON 字符串，失败也返回 JSON，不向 Harness 抛异常。

## Coding Style & Naming Conventions

- 使用 ESM（`import` / `export`），2 空格缩进，单引号，不写行尾分号，与现有 `src/index.js`、`src/lib/` 保持一致。
- 工具名为 snake_case 且以 `ssh_` 前缀开头；文件名为小写，多个单词用短横或直接拼接；函数与变量用 camelCase。
- 命令与文件路径在文案中使用反引号包裹；文档中的命令块标注语言。
- 注释可以使用中文，但只解释不直观的边界条件与安全原因。
- 不新增运行时依赖。确需新增时先确认能否用 Node 内置模块或系统命令替代。

## Documentation Sync

- `docs/` 只描述本插件当前真实行为与设计，不写计划、未实现内容、路线图、个人需求或目标主机环境信息。
- 文档使用陈述式、第三人称“本插件”，不使用“你/您”“我们”，不使用 `01-xx` 这类报告式编号；文件名平铺且描述主题。
- 修改工具参数、返回值、配置项、manifest 字段、安全边界或审批流程时，同步修改 `docs/` 下对应文件。
- 新增工具或新增服务端组件时，同时更新 `docs/工具设计.md` 或 `docs/服务端组件与部署契约.md`，并刷新 `docs/README.md` 的索引。
- 根 `README.md` 只做概览与入口；细节写入 `docs/`，不要重复大段说明。
- 文档中不出现真实主机名、域名、密钥路径、项目名或账号信息，示例使用通用占位符。

## 版本号

- 版本号写在 `package.json` 的 `version`，形如 `0.3.2-beta.1`；同时同步 `README.md` 的安装示例与 `docs/README.md` 的「当前发布版本」。
- 没有明确要求版本号时，只递增最后一段：`0.3.2-beta.1` → `0.3.2-beta.2`。
- 只有用户明确指定时，才改动主版本、次版本、修订号或预发布段。

## Testing Guidelines

- 单元测试使用 Node.js 内置 `node:test` 与 `node:assert/strict`，放在 `test/`，文件名形如 `*.test.js`。
- 测试必须离线、确定，不访问真实网络、不依赖真实主机或本地密钥。
- 当前测试覆盖 ssh/sftp 参数拼装、输出脱敏、approval outcome 映射、登记表查询与参数白名单、manifest 缓存、登记 payload 与提权参数校验、上传批处理与摘要校验；新增工具或解析逻辑时补充对应测试。
- 受限沙箱中 `node --test` 可能因子进程隔离报 `spawn EPERM`，此时直接执行测试文件。
- `scripts/security-check.mjs` 需要 profiles 与可达的目标主机，不能在无网络环境运行；提交前不要把它作为唯一验证手段。

## Commit & Pull Request Guidelines

- 使用 Conventional Commits：`type(scope): summary`，例如 `feat(tools): add ssh_status`、`fix(guard): reject non-root manifest`、`docs: update tool parameters`。
- 常用 type：`feat`、`fix`、`refactor`、`docs`、`chore`、`test`；scope 可取 `tools`、`guard`、`sandbox`、`approval`、`docs`。
- 每个提交只做一件事。PR 描述需要包含改动目的、验证命令与结果；涉及远端行为时说明测试项目与边界断言。

## Security & Configuration Tips

- 不提交私钥、`profiles.json`、审批记录、`*.tgz`、`node_modules/` 或 `.dsh/temp/` 下的临时产物。
- 不放宽 sudoers：只允许 `/opt/dsh/bin/dsh-run` 一个入口，不写通配。
- 不绕过守卫校验：脚本属主、组/其他用户不可写、sha256、参数白名单、服务用户非 root 都是硬约束。
- 不引入无沙箱回退：bwrap 缺失或 manifest 非法时必须失败关闭。
- 审批只走 Harness 的 approval 通道（`ctx.approval`）：插件不得自行批准、缓存批准结果或提供跳过审批的参数；approval 服务缺失、调用没有 agent、outcome 不是 `allowed-once` 时必须拒绝执行。
- 不得让"执行已登记项"重新变成审批点，也不得让"登记 manifest"绕过审批：前者是信任根，后者是信任事件。守卫侧不做审批判断，因此 guard 密钥的保管等级等同目标机 root。
- 工具输出必须脱敏；新增输出字段时确认不会泄露私钥、token 或密码。
- 真实配置保存在 `$DSH_HOME/dsh-ssh/` 下，不进入仓库。

## 版本号约定

- 发布版本写在 `package.json`，同步 `package-lock.json` 与文档中的安装示例。
- 没有特别说明时，只递增最后一段数字（patch），例如 `0.3.0-beta.1` → `0.3.1-beta.1`。
- beta 阶段保留 `-beta.N` 后缀；跨 patch 时 N 重置为 1，同一 patch 内递增。

## Beta Status

本插件仍处于 beta 开发阶段，功能与接口可能调整，暂不建议使用。README 与发布说明应保留这一状态提示，不要宣称稳定或可用于生产。
