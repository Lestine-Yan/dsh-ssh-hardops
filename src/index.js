import fs from 'node:fs'
import path from 'node:path'
import Schema from '@deepseek-ai/schemastery'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { Pool, getProject, profilesPath, redact } from './lib/ssh.js'
import { ACTION_RE, ARG_RE } from './lib/names.js'
import { askApproval, denialResult, actionApprovalText } from './lib/approval.js'
import { runCommand, DESCRIBE_COMMAND } from './lib/guard-commands.js'
import { createManifestReader } from './lib/describe.js'
import { lookup, checkArgument, needsConfirm } from './lib/gate.js'

export const name = 'dsh-ssh-hardops'
export const inject = ['tools']

export const Config = Schema.object({
  profilesPath: Schema.string().default(''),
  requireStrongSandbox: Schema.boolean().default(true),
  outputMaxBytes: Schema.number().default(32768),
  describeTtlSec: Schema.number().default(60),
  uploadRoots: Schema.array(Schema.string()).default([]),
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

  // 元数据不可得时返回 null：执行路径会跳过本地校验，改由守卫按 manifest 判定。
  const manifestOf = async (project) => {
    try { return await manifests.get(project) } catch { return null }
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
    const cmd = "p=$(printf %s '" + b64p + "' | base64 -d); stat -c %s -- \"$p\"; head -c " + cap + " -- \"$p\" | base64 -w0"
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
    description: 'Run a command inside the project remote sandbox (bwrap workspace-write). Returns exit code and output.',
    parameters: {
      project: { type: 'string', required: true, description: 'Project id' },
      command: { type: 'string', required: true, description: 'Shell command, executed as bash -c inside the sandbox' },
      timeoutMs: { type: 'number', description: 'Timeout in ms (default 60000)' },
    },
    output: textOut(),
    async execute(args) {
      try {
        const r = await exec(args.project, args.command, args.timeoutMs)
        return enc({ ok: !r.timedOut && r.exitCode === 0, exitCode: r.exitCode, timedOut: r.timedOut, truncated: r.truncated, durationMs: r.durationMs, stdout: redact(r.stdout), stderr: redact(r.stderr) })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'ssh_read',
    description: 'Read a file inside the remote project root. Refuses protected paths (config, data, .env, keys).',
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
    description: 'Verify the remote sandbox: identity, read-only root, masked panel, writable project root.',
    parameters: { project: { type: 'string', required: true, description: 'Project id' } },
    output: textOut(),
    async execute(args) {
      try {
        const profile = getProject(config.profilesPath, args.project)
        const cmd = [
          'echo id=$(id -un)',
          'echo escape=$( { echo x > /etc/passwd; } 2>&1 )',
          'echo panel=$(ls /www/server/panel 2>/dev/null | wc -l)',
          'echo writable=$(touch "$DSH_PROJECT_ROOT/.dsh_doctor" 2>/dev/null && echo yes || echo no)',
          'rm -f "$DSH_PROJECT_ROOT/.dsh_doctor"',
        ].join('; ')
        const r = await exec(args.project, cmd, 20000)
        const raw = r.stdout.trim()
        const ok = r.exitCode === 0 && /panel=0/.test(raw) && /writable=yes/.test(raw) && !/id=root/.test(raw)
        return enc({ ok, raw, stderr: redact(r.stderr).trim() })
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
    name: 'ssh_upload',
    description: 'Upload a local file into the project remote .incoming directory (base64 chunks over the sandboxed channel).',
    parameters: {
      project: { type: 'string', required: true, description: 'Project id' },
      localPath: { type: 'string', required: true, description: 'Absolute local path under configured uploadRoots' },
      remoteName: { type: 'string', required: true, description: 'Target file name under .incoming/ (no slashes)' },
    },
    output: textOut(),
    async execute(args) {
      try {
        const roots = config.uploadRoots || []
        const local = path.resolve(args.localPath)
        const inside = roots.some((r) => {
          const baseDir = path.resolve(r)
          return local === baseDir || local.startsWith(baseDir + path.sep)
        })
        if (!inside) throw new Error('localPath is not under uploadRoots')
        if (!/^[A-Za-z0-9._-]{1,128}$/.test(args.remoteName)) throw new Error('invalid remoteName')
        const st = fs.statSync(local)
        if (!st.isFile()) throw new Error('not a regular file')
        if (st.size > 8 * 1024 * 1024) throw new Error('file too large (8MB cap)')
        const buf = fs.readFileSync(local)
        const remote = '.incoming/' + args.remoteName
        await exec(args.project, 'mkdir -p "$DSH_PROJECT_ROOT/.incoming"', 10000)
        const CHUNK = 12000
        let chunks = 0
        for (let off = 0; off < buf.length; off += CHUNK) {
          const b64 = buf.subarray(off, off + CHUNK).toString('base64')
          const redir = off === 0 ? '>' : '>>'
          const cmd = "printf %s '" + b64 + "' | base64 -d " + redir + ' "$DSH_PROJECT_ROOT/' + remote + '"'
          const r = await exec(args.project, cmd, 30000)
          if (r.exitCode !== 0) throw new Error('chunk ' + chunks + ' failed: ' + String(r.stderr).slice(0, 200))
          chunks += 1
        }
        const sum = await exec(args.project, 'sha256sum "$DSH_PROJECT_ROOT/' + remote + '" | cut -d" " -f1', 10000)
        return enc({ ok: true, bytes: buf.length, chunks, remote, sha256: sum.stdout.trim() })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))
}
