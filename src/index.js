import fs from 'node:fs'
import path from 'node:path'
import Schema from '@deepseek-ai/schemastery'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { Pool, getProject, profilesPath, redact } from './lib/ssh.js'
import { CAPABILITIES, ACTION_RE } from './lib/capabilities.js'
import { askApproval, denialResult, actionApprovalText, capabilityApprovalText } from './lib/approval.js'
import { actionCommand, capabilityCommand, DESCRIBE_COMMAND } from './lib/guard-commands.js'
import { createManifestReader } from './lib/describe.js'
import { decideAction, decideCapability } from './lib/gate.js'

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

  // guard 通道：项目密钥进不了 dsh-gateway，只有 guard 密钥能触发 action 与 capability。
  const guardExec = async (project, command, timeoutMs) => {
    const profile = getProject(config.profilesPath, project)
    if (!profile.guardKeyPath) throw new Error('profile has no guardKeyPath')
    const guardProfile = { ...profile, keyPath: profile.guardKeyPath }
    const timeout = timeoutMs === undefined ? (profile.guardTimeoutMs || 300000) : timeoutMs
    return await pool.exec(project + ':guard', guardProfile, command, { timeoutMs: timeout, maxBytes })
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

  // 元数据不可得时返回 null：门禁据此向"要审批"退化，而不是跳过审批。
  const manifestOf = async (project) => {
    try { return await manifests.get(project) } catch { return null }
  }

  const manifestSpec = (spec, group, name) => {
    if (spec === null || spec === undefined) return undefined
    const entries = spec[group]
    return entries === undefined || entries === null ? undefined : entries[name]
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
        const profile = getProject(config.profilesPath, args.project)
        const root = profile.root || ''
        if (!root.startsWith('/')) throw new Error('profile.root missing')
        const full = safePath(root, args.path)
        for (const p of profile.protect || []) {
          const guarded = safePath(root, p)
          if (full === guarded || full.startsWith(guarded + '/')) throw new Error('path is protected: ' + p)
        }
        const limit = Math.min(args.maxBytes || maxBytes, maxBytes)
        const b64p = Buffer.from(full, 'utf8').toString('base64')
        const cmd = "p=$(printf %s '" + b64p + "' | base64 -d); stat -c %s -- \"$p\"; head -c " + limit + " -- \"$p\" | base64 -w0"
        const r = await exec(args.project, cmd, 20000)
        const nl = r.stdout.indexOf('\n')
        const size = parseInt(r.stdout.slice(0, nl), 10)
        const b64 = r.stdout.slice(nl + 1).trim()
        const buf = Buffer.from(b64, 'base64')
        return enc({ ok: r.exitCode === 0, size, bytes: buf.length, truncated: Number.isFinite(size) && size > buf.length, path: full, content: buf.toString('utf8') })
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
    name: 'ssh_project_run',
    description: 'Run a project action through the root-owned guard (dsh-run) via dsh-gateway. Actions the server manifest marks as confirm require DSH user approval before anything executes.',
    parameters: {
      project: { type: 'string', required: true, description: 'Project id' },
      action: { type: 'string', required: true, description: 'Action name declared in the project manifest' },
      lines: { type: 'number', description: 'For logs: number of lines (1-1000)' },
    },
    output: textOut(),
    async execute(args, call) {
      try {
        if (!ACTION_RE.test(String(args.action || ''))) throw new Error('invalid action')
        // profile 缺 guard 密钥时先失败，避免为一个注定无法执行的调用弹审批。
        if (!getProject(config.profilesPath, args.project).guardKeyPath) throw new Error('profile has no guardKeyPath')
        const spec = await manifestOf(args.project)
        const gate = decideAction(spec, args.action)
        if (gate.kind === 'deny') {
          return enc({ ok: false, status: 'denied', project: args.project, action: args.action, error: gate.reason })
        }
        let approval = 'not-required'
        if (gate.kind === 'ask') {
          const decision = await askApproval(ctx.get('approval'), {
            agent: call.agent,
            callId: call.callId,
            signal: call.signal,
            toolName: 'ssh_project_run',
            ...actionApprovalText({ project: args.project, action: args.action, spec: manifestSpec(spec, 'actions', args.action) }),
          })
          if (decision.outcome !== 'allowed-once') {
            return enc(denialResult(decision.outcome, { project: args.project, action: args.action, note: decision.note }))
          }
          if (call.signal.aborted) {
            return enc(denialResult('cancelled', { project: args.project, action: args.action, note: 'the call was cancelled before the guard ran; nothing was executed' }))
          }
          approval = 'allowed-once'
        }
        const r = await guardExec(args.project, actionCommand(args.action, args.lines))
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

  ctx.tools.register(defineTool({
    name: 'ssh_capability',
    description: 'Request one out-of-workspace capability (' + CAPABILITIES.join(', ') + ') and run it only after the DSH user approves this call. The argument must be whitelisted in the server manifest.',
    parameters: {
      project: { type: 'string', required: true, description: 'Project id' },
      capability: { type: 'string', required: true, description: 'One of: ' + CAPABILITIES.join(', ') },
      arg: { type: 'string', required: true, description: 'Capability argument (package name / script name); must be whitelisted server-side' },
    },
    output: textOut(),
    async execute(args, call) {
      try {
        // profile 缺 guard 密钥时先失败，避免为一个注定无法执行的调用弹审批。
        if (!getProject(config.profilesPath, args.project).guardKeyPath) throw new Error('profile has no guardKeyPath')
        const spec = await manifestOf(args.project)
        const gate = decideCapability(spec, args.capability, args.arg)
        if (gate.kind === 'deny') {
          return enc({ ok: false, status: 'denied', project: args.project, capability: args.capability, arg: args.arg, error: gate.reason })
        }
        const decision = await askApproval(ctx.get('approval'), {
          agent: call.agent,
          callId: call.callId,
          signal: call.signal,
          toolName: 'ssh_capability',
          ...capabilityApprovalText({ project: args.project, capability: args.capability, arg: args.arg, spec: manifestSpec(spec, 'capabilities', args.capability) }),
        })
        if (decision.outcome !== 'allowed-once') {
          return enc(denialResult(decision.outcome, { project: args.project, capability: args.capability, arg: args.arg, note: decision.note }))
        }
        if (call.signal.aborted) {
          return enc(denialResult('cancelled', { project: args.project, capability: args.capability, arg: args.arg, note: 'the call was cancelled before the guard ran; nothing was executed' }))
        }
        const r = await guardExec(args.project, capabilityCommand(args.capability, args.arg))
        let parsed = null
        try { parsed = JSON.parse(r.stdout) } catch { parsed = null }
        if (r.exitCode === 65) manifests.invalidate(args.project)
        const ok = r.exitCode === 0 && !!(parsed && parsed.ok)
        return enc({
          ok, status: 'executed', approval: 'allowed-once',
          project: args.project, capability: args.capability, arg: args.arg,
          exitCode: r.exitCode, timedOut: r.timedOut, result: parsed,
          stderr: redact(r.stderr).trim().slice(0, 2000),
        })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))
}
