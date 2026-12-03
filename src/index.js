import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import Schema from '@deepseek-ai/schemastery'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { Pool, getProject, profilesPath, redact } from './lib/ssh.js'
import { ACTION_RE, ARG_RE } from './lib/names.js'
import { askApproval, denialResult, actionApprovalText, registerApprovalText, removeApprovalText, execApprovalText } from './lib/approval.js'
import { runCommand, adminCommand, execRootCommand, DESCRIBE_COMMAND } from './lib/guard-commands.js'
import { execRootPayload, validateEscalationArgs } from './lib/escalation.js'
import { MAX_SOURCE_BYTES, parseAllowed, registerPayload, removePayload } from './lib/manifest-ops.js'
import { createManifestReader } from './lib/describe.js'
import { lookup, checkArgument, needsConfirm } from './lib/gate.js'
import { REMOTE_NAME_RE, batchFor, planSource, localDigest, parseVerify, verifyCommand, cleanupCommand } from './lib/upload.js'

export const name = 'dsh-ssh-hardops'
export const inject = ['tools']

export const Config = Schema.object({
  profilesPath: Schema.string().default(''),
  requireStrongSandbox: Schema.boolean().default(true),
  outputMaxBytes: Schema.number().default(32768),
  describeTtlSec: Schema.number().default(60),
  rootExec: Schema.string().default('approve'),
  rootExecMaxTimeoutSec: Schema.number().default(600),
  uploadRoots: Schema.array(Schema.string()).default([]),
  uploadMaxBytes: Schema.number().default(268435456),
  uploadTimeoutMs: Schema.number().default(600000),
  auditRetentionDays: Schema.number().default(30),
})

const enc = (v) => JSON.stringify(v, null, 2)
const textOut = (schema = { type: 'string' }) => ({ schema, render: (_a, v) => [{ type: 'text', text: String(v) }] })

function safePath(root, rel) {
  if (typeof rel !== 'string' || rel.includes('\0')) throw new Error('invalid path')
  const full = rel.startsWith('/') ? rel : root + '/' + rel
  const norm = full.replace(/\/+/g, '/')
  if (norm.split('/').includes('..')) throw new Error('path traversal rejected')
  if (!norm.startsWith(root + '/') && norm !== root) throw new Error('outside project root')
  return norm
}

export function apply(ctx, config) {
  const pool = new Pool()
  const pPath = profilesPath(config.profilesPath)
  const maxBytes = config.outputMaxBytes || 32768

  const exec = async (project, command, timeoutMs) => {
    const profile = getProject(config.profilesPath, project)
    return await pool.exec(project, profile, command, { timeoutMs, maxBytes })
  }

  // guard 通道：项目密钥进不了 dsh-gateway，只有 guard 密钥能触发动作与 manifest 变更。
  const guardExec = async (project, command, timeoutMs, stdin) => {
    const profile = getProject(config.profilesPath, project)
    if (!profile.guardKeyPath) throw new Error('profile has no guardKeyPath')
    const guardProfile = { ...profile, keyPath: profile.guardKeyPath }
    const timeout = timeoutMs === undefined ? (profile.guardTimeoutMs || 300000) : timeoutMs
    return await pool.exec(project + ':guard', guardProfile, command, { timeoutMs: timeout, maxBytes, stdin })
  }

  const readManifest = async (project) => {
    const r = await guardExec(project, DESCRIBE_COMMAND, 20000)
    let parsed = null
    try { parsed = JSON.parse(r.stdout) } catch { parsed = null }
    if (!parsed || parsed.ok !== true) {
      const detail = parsed && parsed.error ? String(parsed.error) : ('exit ' + r.exitCode + ' ' + String(redact(r.stderr)).trim())
      throw new Error('manifest describe failed: ' + detail.slice(0, 200))
    }
    return parsed
  }
  const manifests = createManifestReader({ readManifest, ttlSec: config.describeTtlSec })
  // 配置为 disabled 时不声明提权参数：与 DSH「组合不提供该能力就不给字段」一致。
  const rootExecEnabled = String(config.rootExec || 'approve') !== 'disabled'

  // 元数据不可得时返回 null：执行路径会跳过本地校验，改由守卫按 manifest 判定。
  const manifestOf = async (project) => {
    try { return await manifests.get(project) } catch { return null }
  }

  // manifest 变更统一入口：payload 走 stdin，守卫侧再校验一次哈希与属主。
  const adminApply = async (project, verb, payload) => {
    const r = await guardExec(project, adminCommand(verb), 60000, JSON.stringify(payload))
    let parsed = null
    try { parsed = JSON.parse(r.stdout) } catch { parsed = null }
    if (parsed === null) {
      throw new Error('guard admin ' + verb + ' failed: exit ' + r.exitCode + ' ' + String(redact(r.stderr)).trim().slice(0, 200))
    }
    return { exitCode: r.exitCode, result: parsed, stderr: redact(r.stderr).trim().slice(0, 2000) }
  }

  // 读取项目根内的一个文件（用于登记前算哈希与取预览）。
  const readProjectFile = async (project, rel, limit) => {
    const profile = getProject(config.profilesPath, project)
    const root = profile.root || ''
    if (!root.startsWith('/')) throw new Error('profile.root missing')
    const full = safePath(root, rel)
    for (const p of profile.protect || []) {
      const guarded = safePath(root, p)
      if (full === guarded || full.startsWith(guarded + '/')) throw new Error('path is protected: ' + p)
    }
    const cap = Math.min(limit || maxBytes, 256 * 1024)
    const b64p = Buffer.from(full, 'utf8').toString('base64')
    const cmd = "p=$(printf %s '" + b64p + "' | base64 -d); stat -Lc %s -- \"$p\"; head -c " + cap + " -- \"$p\" | base64 -w0"
    const r = await exec(project, cmd, 20000)
    if (r.exitCode !== 0) throw new Error('read failed: ' + String(redact(r.stderr)).trim().slice(0, 200))
    const nl = r.stdout.indexOf('\n')
    const size = parseInt(r.stdout.slice(0, nl), 10)
    const buf = Buffer.from(r.stdout.slice(nl + 1).trim(), 'base64')
    return { path: full, size, data: buf, truncated: Number.isFinite(size) && size > buf.length }
  }

  ctx.tools.register(defineTool({
    name: 'ssh_status',
    description: 'Check SSH project connection and sandbox identity. Read-only.',
    parameters: { project: { type: 'string', required: true, description: 'Project id from profiles.json' } },
    output: textOut(),
    async execute(args) {
      try {
        const r = await exec(args.project, 'id; echo ---; echo $DSH_PROJECT_ROOT', 15000)
        return enc({ ok: !r.timedOut && r.exitCode === 0, project: args.project, exitCode: r.exitCode, timedOut: r.timedOut, output: redact(r.stdout).trim(), stderr: redact(r.stderr).trim() })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'ssh_exec',
    description: 'Run a command on the project host. By default it runs inside the bwrap sandbox (workspace-write). Requesting sandbox_permissions "root" runs it as root outside the sandbox and asks the DSH user for approval on every call.',
    parameters: {
      project: { type: 'string', required: true, description: 'Project id' },
      command: { type: 'string', required: true, description: 'Shell command, executed as bash -c' },
      timeoutMs: { type: 'number', description: 'Timeout in ms (default 60000)' },
      ...rootExecEnabled ? {
        sandbox_permissions: { type: 'string', description: 'Omit or "sandbox" for the project sandbox; "root" runs as root outside the sandbox and requires approval every time.' },
        justification: { type: 'string', description: 'Required with sandbox_permissions "root": one sentence for the user explaining why this command needs root.' },
      } : {},
    },
    output: textOut(),
    async execute(args, call) {
      try {
        if (!rootExecEnabled && (args.sandbox_permissions !== undefined || args.justification !== undefined)) {
          throw new Error('sandbox_permissions and justification are not available in this composition (root exec is disabled)')
        }
        const escalation = validateEscalationArgs(args.sandbox_permissions, args.justification)
        if (!escalation.escalate) {
          const r = await exec(args.project, args.command, args.timeoutMs)
          return enc({ ok: !r.timedOut && r.exitCode === 0, elevated: false, exitCode: r.exitCode, timedOut: r.timedOut, truncated: r.truncated, durationMs: r.durationMs, stdout: redact(r.stdout), stderr: redact(r.stderr) })
        }
        if (!getProject(config.profilesPath, args.project).guardKeyPath) throw new Error('profile has no guardKeyPath')
        const payload = execRootPayload({ command: args.command, timeoutMs: args.timeoutMs, justification: escalation.justification, maxSec: config.rootExecMaxTimeoutSec })
        const decision = await askApproval(ctx.get('approval'), {
          agent: call.agent,
          callId: call.callId,
          signal: call.signal,
          toolName: 'ssh_exec',
          ...execApprovalText({ project: args.project, command: args.command, justification: escalation.justification }),
        })
        if (decision.outcome !== 'allowed-once') {
          return enc(denialResult(decision.outcome, { project: args.project, elevated: true, note: decision.note }))
        }
        if (call.signal.aborted) {
          return enc(denialResult('cancelled', { project: args.project, elevated: true, note: 'the call was cancelled before the guard ran; nothing was executed' }))
        }
        const waitMs = (payload.timeout_sec + 10) * 1000
        const r = await guardExec(args.project, execRootCommand(), waitMs, JSON.stringify(payload))
        let parsed = null
        try { parsed = JSON.parse(r.stdout) } catch { parsed = null }
        if (parsed === null) throw new Error('guard exec-root failed: exit ' + r.exitCode + ' ' + String(redact(r.stderr)).trim().slice(0, 200))
        return enc({
          ok: parsed.ok === true, elevated: true, approval: 'allowed-once',
          project: args.project, exitCode: parsed.exit, timedOut: parsed.timed_out === true,
          truncated: parsed.truncated === true, durationMs: parsed.duration_ms,
          stdout: redact(String(parsed.stdout || '')), stderr: redact(String(parsed.stderr || '')),
          auditId: parsed.audit_id,
        })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'ssh_read',
    description: 'Read a file from the project host. The path is checked against the project root and the local protect list, but reads run in a sandbox that mounts the host filesystem read-only, so any file not masked by the project manifest is readable. Mask sensitive files via paths.protect or sandbox.mask.',
    parameters: {
      project: { type: 'string', required: true, description: 'Project id' },
      path: { type: 'string', required: true, description: 'Path relative to project root' },
      maxBytes: { type: 'number', description: 'Max bytes (default 32768)' },
    },
    output: textOut(),
    async execute(args) {
      try {
        const file = await readProjectFile(args.project, args.path, Math.min(args.maxBytes || maxBytes, maxBytes))
        return enc({ ok: true, size: file.size, bytes: file.data.length, truncated: file.truncated, path: file.path, content: file.data.toString('utf8') })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'ssh_doctor',
    description: 'Verify the remote sandbox: identity, read-only root, masked panel, masked file, writable project root, and sftp upload channel.',
    parameters: { project: { type: 'string', required: true, description: 'Project id' } },
    output: textOut(),
    async execute(args) {
      try {
        const profile = getProject(config.profilesPath, args.project)
        const cmd = [
          'echo id=$(id -un)',
          'echo escape=$( { echo x > /etc/passwd; } 2>&1 )',
          'echo panel=$(ls /www/server/panel 2>/dev/null | wc -l)',
          'echo shadow=$(stat -c %s /etc/shadow 2>/dev/null || echo none)',
          'echo writable=$(touch "$DSH_PROJECT_ROOT/.dsh_doctor" 2>/dev/null && echo yes || echo no)',
          'rm -f "$DSH_PROJECT_ROOT/.dsh_doctor"',
        ].join('; ')
        const r = await exec(args.project, cmd, 20000)
        const raw = r.stdout.trim()
        // sftp 探测走 guard 通道：只是 ls 一下起始目录，不写任何文件。
        let sftp = 'skipped'
        if (profile.guardKeyPath) {
          try {
            const probe = await pool.sftpUpload({ ...profile, keyPath: profile.guardKeyPath }, {
              bin: profile.sftpBin,
              cwd: os.tmpdir(),
              batch: 'ls\n',
              timeoutMs: 15000,
            })
            sftp = probe.exitCode === 0 && !probe.timedOut ? 'ok' : 'fail'
          } catch {
            sftp = 'fail'
          }
        }
        const ok = r.exitCode === 0 && /panel=0/.test(raw) && /shadow=0/.test(raw) && /writable=yes/.test(raw) && !/id=root/.test(raw) && sftp !== 'fail'
        return enc({ ok, sftp, raw, stderr: redact(r.stderr).trim() })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'ssh_manifest',
    description: 'Read the project manifest registry: registered commands with their run_as identity, argument whitelist, confirm flag and timeout. Read-only, no approval.',
    parameters: { project: { type: 'string', required: true, description: 'Project id' } },
    output: textOut(),
    async execute(args) {
      try {
        const spec = await manifestOf(args.project)
        if (spec === null) throw new Error('manifest metadata unavailable: guard describe failed')
        return enc({ ok: true, project: args.project, service_user: spec.service_user, root: spec.root, commands: spec.commands })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'ssh_project_run',
    description: 'Run a command registered in the project manifest through the root-owned guard. Registered entries are pre-approved and run without asking; an entry marked confirm: true asks the DSH user every time. Entries may declare an argument whitelist (pass arg).',
    parameters: {
      project: { type: 'string', required: true, description: 'Project id' },
      action: { type: 'string', required: true, description: 'Registered command name from the project manifest' },
      arg: { type: 'string', description: 'Whitelisted argument for entries that declare one, matching ^[A-Za-z0-9._-]{1,64}$' },
      lines: { type: 'number', description: 'For logs-style entries: number of lines (1-1000)' },
    },
    output: textOut(),
    async execute(args, call) {
      try {
        if (!ACTION_RE.test(String(args.action || ''))) throw new Error('invalid action')
        if (args.arg !== undefined && args.arg !== null && !ARG_RE.test(String(args.arg))) throw new Error('invalid arg')
        // profile 缺 guard 密钥时先失败，避免为一个注定无法执行的调用弹审批。
        if (!getProject(config.profilesPath, args.project).guardKeyPath) throw new Error('profile has no guardKeyPath')
        const spec = await manifestOf(args.project)
        const entry = lookup(spec, args.action)
        if (spec !== null && entry === undefined) {
          return enc({ ok: false, status: 'denied', project: args.project, action: args.action, error: 'action not registered in the project manifest: ' + args.action })
        }
        if (entry !== undefined) {
          const verdict = checkArgument(entry, args.arg)
          if (!verdict.ok) return enc({ ok: false, status: 'denied', project: args.project, action: args.action, error: verdict.reason })
        }
        let approval = 'not-required'
        if (needsConfirm(entry)) {
          const decision = await askApproval(ctx.get('approval'), {
            agent: call.agent,
            callId: call.callId,
            signal: call.signal,
            toolName: 'ssh_project_run',
            ...actionApprovalText({ project: args.project, action: args.action, arg: args.arg, spec: entry }),
          })
          if (decision.outcome !== 'allowed-once') {
            return enc(denialResult(decision.outcome, { project: args.project, action: args.action, note: decision.note }))
          }
          if (call.signal.aborted) {
            return enc(denialResult('cancelled', { project: args.project, action: args.action, note: 'the call was cancelled before the guard ran; nothing was executed' }))
          }
          approval = 'allowed-once'
        }
        const r = await guardExec(args.project, runCommand(args.action, { arg: args.arg, lines: args.lines }))
        let parsed = null
        try { parsed = JSON.parse(r.stdout) } catch { parsed = null }
        if (r.exitCode === 65) manifests.invalidate(args.project)
        const ok = parsed ? r.exitCode === 0 && parsed.ok === true : r.exitCode === 0
        return enc({
          ok, exitCode: r.exitCode, timedOut: r.timedOut, approval, result: parsed,
          raw: parsed ? undefined : redact(r.stdout).slice(0, 4000),
          stderr: redact(r.stderr).trim().slice(0, 2000),
        })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'ssh_action_register',
    description: 'Register (or replace) a project command. Installs the script root-owned on the target host, records its sha256 and rewrites the manifest. The DSH user must approve every registration: the card shows the target path, run_as identity, allow-list, hash and a script preview.',
    parameters: {
      project: { type: 'string', required: true, description: 'Project id' },
      name: { type: 'string', required: true, description: 'Registered command name, ^[a-z][a-z0-9_]{0,31}$' },
      sourcePath: { type: 'string', required: true, description: 'Script path inside the project root (upload it to .incoming/ first), at most 256 KiB' },
      runAs: { type: 'string', description: 'root or service_user (default service_user)' },
      allowed: { type: 'string', description: 'Comma-separated argument whitelist; the entry then requires arg' },
      confirm: { type: 'boolean', description: 'Ask the DSH user on every run of this entry (default false)' },
      timeoutSec: { type: 'number', description: 'Timeout in seconds, 1-3600 (default 120)' },
      overwrite: { type: 'boolean', description: 'Replace an existing registration with the same name' },
      justification: { type: 'string', description: 'One sentence for the user explaining why this registration is needed' },
    },
    output: textOut(),
    async execute(args, call) {
      try {
        if (!ACTION_RE.test(String(args.name || ''))) throw new Error('invalid action name')
        if (!getProject(config.profilesPath, args.project).guardKeyPath) throw new Error('profile has no guardKeyPath')
        const spec = await manifestOf(args.project)
        if (lookup(spec, args.name) !== undefined && args.overwrite !== true) {
          return enc({ ok: false, status: 'denied', project: args.project, action: args.name, error: 'action already registered; pass overwrite: true to replace it' })
        }
        const file = await readProjectFile(args.project, args.sourcePath, MAX_SOURCE_BYTES)
        if (file.truncated) throw new Error('source too large (256 KiB cap): ' + file.path)
        const sha256 = createHash('sha256').update(file.data).digest('hex')
        const payload = registerPayload({
          name: args.name,
          source: args.sourcePath,
          sha256,
          runAs: args.runAs,
          allowed: parseAllowed(args.allowed),
          confirm: args.confirm,
          timeoutSec: args.timeoutSec,
          justification: args.justification,
        })
        const target = '/opt/dsh/projects/' + args.project + '/' + args.name + '.sh'
        const preview = file.data.toString('utf8').split('\n').slice(0, 20).join('\n').slice(0, 1500)
        const decision = await askApproval(ctx.get('approval'), {
          agent: call.agent,
          callId: call.callId,
          signal: call.signal,
          toolName: 'ssh_action_register',
          ...registerApprovalText({ project: args.project, payload, target, preview }),
        })
        if (decision.outcome !== 'allowed-once') {
          return enc(denialResult(decision.outcome, { project: args.project, action: args.name, sha256, note: decision.note }))
        }
        if (call.signal.aborted) {
          return enc(denialResult('cancelled', { project: args.project, action: args.name, note: 'the call was cancelled before the guard ran; nothing was registered' }))
        }
        const applied = await adminApply(args.project, 'register', payload)
        manifests.invalidate(args.project)
        const ok = applied.exitCode === 0 && applied.result.ok === true
        return enc({
          ok, status: ok ? 'registered' : 'failed', approval: 'allowed-once',
          project: args.project, action: args.name, sha256, target: applied.result.script,
          runAs: payload.run_as, allowed: payload.allowed, confirm: payload.confirm,
          auditId: applied.result.audit_id, error: applied.result.error,
        })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'ssh_action_remove',
    description: 'Remove a registered project command and delete its installed script. The DSH user must approve every removal.',
    parameters: {
      project: { type: 'string', required: true, description: 'Project id' },
      name: { type: 'string', required: true, description: 'Registered command name' },
      justification: { type: 'string', description: 'One sentence for the user explaining why this removal is needed' },
    },
    output: textOut(),
    async execute(args, call) {
      try {
        if (!ACTION_RE.test(String(args.name || ''))) throw new Error('invalid action name')
        if (!getProject(config.profilesPath, args.project).guardKeyPath) throw new Error('profile has no guardKeyPath')
        const spec = await manifestOf(args.project)
        const entry = lookup(spec, args.name)
        if (spec !== null && entry === undefined) {
          return enc({ ok: false, status: 'denied', project: args.project, action: args.name, error: 'action not registered in the project manifest: ' + args.name })
        }
        const script = entry === undefined || entry.script === undefined ? undefined : '/opt/dsh/projects/' + args.project + '/' + entry.script
        const decision = await askApproval(ctx.get('approval'), {
          agent: call.agent,
          callId: call.callId,
          signal: call.signal,
          toolName: 'ssh_action_remove',
          ...removeApprovalText({ project: args.project, name: args.name, script }),
        })
        if (decision.outcome !== 'allowed-once') {
          return enc(denialResult(decision.outcome, { project: args.project, action: args.name, note: decision.note }))
        }
        if (call.signal.aborted) {
          return enc(denialResult('cancelled', { project: args.project, action: args.name, note: 'the call was cancelled before the guard ran; nothing was removed' }))
        }
        const applied = await adminApply(args.project, 'remove', removePayload({ name: args.name, justification: args.justification }))
        manifests.invalidate(args.project)
        const ok = applied.exitCode === 0 && applied.result.ok === true
        return enc({
          ok, status: ok ? 'removed' : 'failed', approval: 'allowed-once',
          project: args.project, action: args.name, script: applied.result.script,
          auditId: applied.result.audit_id, error: applied.result.error,
        })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'ssh_upload',
    description: 'Upload a local file into the project remote .incoming directory over the guard channel (SFTP, one connection, atomic rename, sha256 verified).',
    parameters: {
      project: { type: 'string', required: true, description: 'Project id' },
      localPath: { type: 'string', required: true, description: 'Absolute local path under configured uploadRoots' },
      remoteName: { type: 'string', required: true, description: 'Target file name under .incoming/ (no slashes)' },
    },
    output: textOut(),
    async execute(args) {
      let plan = null
      try {
        const roots = config.uploadRoots || []
        const local = path.resolve(args.localPath)
        const inside = roots.some((r) => {
          const baseDir = path.resolve(r)
          return local === baseDir || local.startsWith(baseDir + path.sep)
        })
        if (!inside) throw new Error('localPath is not under uploadRoots')
        if (!REMOTE_NAME_RE.test(String(args.remoteName || ''))) throw new Error('invalid remoteName')
        const st = fs.statSync(local)
        if (!st.isFile()) throw new Error('not a regular file')
        const cap = config.uploadMaxBytes || 268435456
        if (st.size > cap) throw new Error('file too large (' + cap + ' bytes cap)')

        const profile = getProject(config.profilesPath, args.project)
        if (!profile.guardKeyPath) throw new Error('profile has no guardKeyPath (the upload channel runs over the guard key)')

        const sha256 = await localDigest(local)
        plan = planSource(local)
        const transfer = await pool.sftpUpload({ ...profile, keyPath: profile.guardKeyPath }, {
          bin: profile.sftpBin || 'sftp',
          cwd: plan.cwd,
          batch: batchFor(plan.name, args.remoteName),
          timeoutMs: config.uploadTimeoutMs || 600000,
        })
        if (transfer.timedOut) throw new Error('sftp upload timed out after ' + (config.uploadTimeoutMs || 600000) + 'ms')
        if (transfer.exitCode !== 0) {
          const detail = String(redact(transfer.stderr || transfer.stdout)).trim().slice(0, 2000)
          throw new Error('sftp failed (exit ' + transfer.exitCode + '): ' + detail)
        }

        // sftp 不做哈希，完成后回读一次摘要与大小；不一致就删掉，避免留下半个产物。
        const check = await exec(args.project, verifyCommand(args.remoteName), 60000)
        const remote = parseVerify(check.stdout)
        if (check.exitCode !== 0 || remote.sha256 === null) {
          await exec(args.project, cleanupCommand(args.remoteName), 15000).catch(() => {})
          throw new Error('remote verification failed: ' + String(redact(check.stderr || check.stdout)).trim().slice(0, 500))
        }
        if (remote.sha256 !== sha256 || remote.size !== st.size) {
          await exec(args.project, cleanupCommand(args.remoteName), 15000).catch(() => {})
          throw new Error('sha256/size mismatch after upload; the remote file was removed')
        }

        const seconds = Math.max(transfer.durationMs, 1) / 1000
        return enc({
          ok: true,
          bytes: st.size,
          sha256,
          verified: true,
          remote: '.incoming/' + args.remoteName,
          elapsedMs: transfer.durationMs,
          throughputBytesPerSec: Math.round(st.size / seconds),
        })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      } finally {
        if (plan && plan.cleanup) {
          try { fs.unlinkSync(plan.cleanup) } catch {}
        }
      }
    },
  }))
}
