import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import Schema from '@deepseek-ai/schemastery'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { Pool, getHost, profilesPath, redact } from './lib/ssh.js'
import { askApproval, denialResult, writeApprovalText } from './lib/approval.js'
import { validateWriteRequest } from './lib/write.js'
import { loadApprovalKey, canonicalApproval, signApproval } from './lib/approval-sign.js'
import { REMOTE_NAME_RE, batchFor, planSource, localDigest, parseVerify, removeBatch, remotePath, verifyCommand } from './lib/upload.js'

export const name = 'dsh-ssh-hardops'
export const inject = ['tools']

export const Config = Schema.object({
  profilesPath: Schema.string().default(''),
  outputMaxBytes: Schema.number().default(32768),
  approvalKeyPath: Schema.string().default(''),
  writeExec: Schema.string().default('approve'),
  writeMaxTimeoutSec: Schema.number().default(600),
  uploadRoots: Schema.array(Schema.string()).default([]),
  uploadMaxBytes: Schema.number().default(268435456),
  uploadTimeoutMs: Schema.number().default(600000),
  memoryRoot: Schema.string().default(''),
})

const enc = (v) => JSON.stringify(v, null, 2)
const textOut = (schema = { type: 'string' }) => ({ schema, render: (_a, v) => [{ type: 'text', text: String(v) }] })

function dshHome() {
  return process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
}

function approvalKeyFile(config) {
  return config.approvalKeyPath || path.join(dshHome(), 'dsh-ssh', 'approval-key.pem')
}

function memoryDir(config) {
  return config.memoryRoot || path.join(dshHome(), 'dsh-ssh', 'memory')
}

function memoryFile(config, host) {
  return path.join(memoryDir(config), host + '.md')
}

function parseJson(text) {
  try { return JSON.parse(text) } catch { return null }
}

export function apply(ctx, config) {
  const pool = new Pool()
  const maxBytes = config.outputMaxBytes || 32768
  const writeEnabled = String(config.writeExec || 'approve') !== 'disabled'
  const run = async (host, profile, command, opts = {}) =>
    await pool.exec(host, profile, command, {
      timeoutMs: opts.timeoutMs,
      maxBytes: opts.maxBytes === undefined ? maxBytes : opts.maxBytes,
      stdin: opts.stdin,
    })

  const describeHost = async (id) => {
    const profile = getHost(config.profilesPath, id)
    const r = await run(id, profile, 'describe', { timeoutMs: 15000 })
    const meta = parseJson(r.stdout)
    if (!meta || meta.ok !== true) {
      throw new Error('write channel describe failed: ' + String(redact(r.stderr || r.stdout)).trim().slice(0, 200))
    }
    return meta
  }

  const readHostFile = async (id, rel, limit) => {
    const profile = getHost(config.profilesPath, id)
    let full = String(rel || '')
    if (!full || full.includes('\0')) throw new Error('invalid path')
    if (!full.startsWith('/')) full = '/opt/dsh/' + full
    const cap = Math.min(limit || maxBytes, 256 * 1024)
    const b64p = Buffer.from(full, 'utf8').toString('base64')
    const cmd = "p=$(printf %s '" + b64p + "' | base64 -d); stat -Lc %s -- \"$p\"; head -c " + cap + " -- \"$p\" | base64 -w0"
    const r = await run(id, profile, cmd, {
      timeoutMs: 20000,
      maxBytes: Math.max(maxBytes, Math.ceil(cap * 4 / 3) + 4096),
    })
    if (r.exitCode !== 0) throw new Error('read failed: ' + String(redact(r.stderr)).trim().slice(0, 200))
    const nl = r.stdout.indexOf('\n')
    const size = parseInt(r.stdout.slice(0, nl), 10)
    const buf = Buffer.from(r.stdout.slice(nl + 1).trim(), 'base64')
    return { path: full, size, data: buf, truncated: Number.isFinite(size) && size > buf.length }
  }

  const cleanupStaging = async (id, profile, name) => {
    await pool.sftpUpload(profile, {
      bin: profile.sftpBin || 'sftp',
      cwd: os.tmpdir(),
      batch: removeBatch(name),
      timeoutMs: 15000,
    }).catch(() => {})
  }

  ctx.tools.register(defineTool({
    name: 'ssh_status',
    description: 'Check a host profile: read-only identity, default entry /opt/dsh, /opt/dsh/.incoming staging, write-channel metadata and the local deployment-memory path.',
    parameters: { host: { type: 'string', required: true, description: 'Host id from profiles.json hosts' } },
    output: textOut(),
    async execute(args) {
      try {
        const profile = getHost(config.profilesPath, args.host)
        const r = await run(args.host, profile, [
          'echo id=$(id -un)',
          'echo cwd=$(pwd)',
          'echo incoming=$(test -r /opt/dsh/.incoming && echo yes || echo no)',
        ].join('; '), { timeoutMs: 15000 })
        let meta = null
        let metadataError = ''
        try { meta = await describeHost(args.host) } catch (e) { metadataError = e.message }
        const memoryPath = memoryFile(config, args.host)
        const raw = redact(r.stdout).trim()
        const identity = (raw.match(/id=([^\n]+)/) || [])[1] || ''
        return enc({
          ok: !r.timedOut && r.exitCode === 0,
          host: args.host,
          identity,
          mode: 'readonly',
          defaultCwd: '/opt/dsh',
          incomingDir: '/opt/dsh/.incoming',
          readOnly: true,
          memoryPath,
          memoryExists: fs.existsSync(memoryPath),
          approvalKeyConfigured: fs.existsSync(approvalKeyFile(config)),
          writeAvailable: !!(meta && meta.write_available === true),
          writeUsers: meta ? meta.write_users : null,
          hostId: meta ? meta.host_id : null,
          metadataError: metadataError || undefined,
          raw,
          stderr: redact(r.stderr).trim(),
        })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'ssh_exec',
    description: 'Run a read-only command in the host sandbox. Default entry is /opt/dsh; commands run as bash -c in a fresh session each call. Persistent host writes fail; only private temporary directories are writable. Network is disabled unless the host config enables it. Use absolute paths or "cd <dir> && ..."; each call starts again at /opt/dsh. To change files or services, use ssh_exec_write instead.',
    parameters: {
      host: { type: 'string', required: true, description: 'Host id from profiles.json hosts' },
      command: { type: 'string', required: true, description: 'Shell command, executed as bash -c inside the read-only sandbox' },
      timeoutMs: { type: 'number', description: 'Timeout in ms (default 60000)' },
    },
    output: textOut(),
    async execute(args) {
      try {
        if (typeof args.command !== 'string' || args.command.trim() === '') throw new Error('missing command')
        if (Buffer.byteLength(args.command, 'utf8') > 16 * 1024) throw new Error('command too long (16 KiB byte cap)')
        const profile = getHost(config.profilesPath, args.host)
        const r = await run(args.host, profile, args.command, { timeoutMs: args.timeoutMs })
        return enc({
          ok: !r.timedOut && r.exitCode === 0,
          mode: 'readonly', host: args.host, defaultCwd: '/opt/dsh',
          exitCode: r.exitCode, timedOut: r.timedOut, truncated: r.truncated,
          durationMs: r.durationMs, stdout: redact(r.stdout), stderr: redact(r.stderr),
        })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  if (writeEnabled) {
    ctx.tools.register(defineTool({
      name: 'ssh_exec_write',
      description: 'Run a host command outside the read-only sandbox after DSH approval on every call. The required identity "as" determines file ownership; choose the service user that owns the target (or "root" only when the target requires it), never default to root. The command starts at /opt/dsh as bash -c; use absolute paths or "cd <dir> && ...". Uploads are staged at /opt/dsh/.incoming. Approval is one-time; do not retry blindly after timeout or uncertain failure.',
      parameters: {
        host: { type: 'string', required: true, description: 'Host id from profiles.json hosts' },
        command: { type: 'string', required: true, description: 'Shell command executed outside the sandbox as the explicit "as" identity' },
        as: { type: 'string', required: true, description: 'Execution identity allowed by server write_users; determines file ownership' },
        justification: { type: 'string', required: true, description: 'One sentence for the user explaining this persistent change' },
        timeoutMs: { type: 'number', description: 'Timeout in ms (default 120000, capped by config)' },
      },
      output: textOut(),
      async execute(args, call) {
        try {
          const profile = getHost(config.profilesPath, args.host)
          const request = validateWriteRequest({
            command: args.command, as: args.as, justification: args.justification,
            timeoutMs: args.timeoutMs, maxSec: config.writeMaxTimeoutSec,
          })
          let key
          try { key = loadApprovalKey(approvalKeyFile(config)) } catch (e) {
            throw new Error('approval signing key unavailable: ' + e.message)
          }
          const meta = await describeHost(args.host)
          if (meta.write_available !== true) throw new Error('server has no trusted approval public key')
          if (Array.isArray(meta.approval_keys) && !meta.approval_keys.includes(key.keyId)) {
            throw new Error('local approval key is not trusted by server: ' + key.keyId)
          }
          if (!Array.isArray(meta.write_users) || !meta.write_users.includes(request.as)) {
            throw new Error('execution identity is not allowed by server: ' + request.as)
          }
          if (Number.isInteger(meta.write_timeout_sec) && meta.write_timeout_sec > 0) {
            request.timeout_sec = Math.min(request.timeout_sec, meta.write_timeout_sec)
          }
          const decision = await askApproval(ctx.get('approval'), {
            agent: call.agent, callId: call.callId, signal: call.signal, toolName: 'ssh_exec_write',
            ...writeApprovalText({
              host: args.host, as: request.as, command: request.command,
              justification: request.justification, timeoutSec: request.timeout_sec,
            }),
          })
          if (decision.outcome !== 'allowed-once') {
            return enc(denialResult(decision.outcome, { host: args.host, as: request.as }))
          }
          if (call.signal && call.signal.aborted) {
            return enc(denialResult('cancelled', { host: args.host, as: request.as, note: 'the call was cancelled before the challenge was requested; nothing was executed' }))
          }
          const chRes = await run(args.host, profile, 'dsh:challenge', { timeoutMs: 15000 })
          const challenge = parseJson(chRes.stdout)
          if (!challenge || challenge.ok !== true || typeof challenge.nonce !== 'string' || typeof challenge.host_id !== 'string') {
            throw new Error('approval challenge failed: ' + String(redact(chRes.stderr || chRes.stdout)).trim().slice(0, 200))
          }
          if (meta.host_id && challenge.host_id !== meta.host_id) throw new Error('approval challenge host mismatch')
          if (call.signal && call.signal.aborted) {
            return enc(denialResult('cancelled', { host: args.host, as: request.as, note: 'the call was cancelled before signing; nothing was executed' }))
          }
          const canonical = canonicalApproval({
            hostId: challenge.host_id, keyId: key.keyId, nonce: challenge.nonce,
            as: request.as, timeoutSec: request.timeout_sec, command: request.command,
            justification: request.justification,
          })
          const signature = signApproval(key.privateKeyPem, canonical)
          const payload = {
            command: request.command, as: request.as, timeout_sec: request.timeout_sec,
            justification: request.justification, nonce: challenge.nonce,
            key_id: key.keyId, signature,
          }
          const r = await run(args.host, profile, 'dsh:write', {
            timeoutMs: (request.timeout_sec + 10) * 1000,
            maxBytes: 2 * 1024 * 1024,
            stdin: JSON.stringify(payload),
          })
          const parsed = parseJson(r.stdout)
          if (!parsed) throw new Error('write guard failed: exit ' + r.exitCode + ' ' + String(redact(r.stderr)).trim().slice(0, 200))
          const stdout = redact(String(parsed.stdout || ''))
          const stderr = redact(String(parsed.stderr || ''))
          const localTruncated = stdout.length > maxBytes || stderr.length > maxBytes
          return enc({
            ok: parsed.ok === true,
            mode: 'write', host: args.host, as: request.as, approval: 'allowed-once',
            exitCode: parsed.exit, timedOut: parsed.timed_out === true,
            truncated: parsed.truncated === true || localTruncated, durationMs: parsed.duration_ms,
            stdout: stdout.slice(0, maxBytes), stderr: stderr.slice(0, maxBytes),
            auditId: parsed.audit_id, error: parsed.error,
          })
        } catch (e) {
          return enc({ ok: false, error: e.message })
        }
      },
    }))
  }

  ctx.tools.register(defineTool({
    name: 'ssh_read',
    description: 'Read a file from the host through the read-only sandbox with a byte limit. path may be absolute or relative to /opt/dsh. Global masks and built-in internal masks are enforced by the server; there is no project-root restriction.',
    parameters: {
      host: { type: 'string', required: true, description: 'Host id from profiles.json hosts' },
      path: { type: 'string', required: true, description: 'Absolute path, or path relative to /opt/dsh' },
      maxBytes: { type: 'number', description: 'Max bytes (default outputMaxBytes, capped at 256 KiB)' },
    },
    output: textOut(),
    async execute(args) {
      try {
        const file = await readHostFile(args.host, args.path, Math.min(args.maxBytes || maxBytes, maxBytes))
        return enc({ ok: true, size: file.size, bytes: file.data.length, truncated: file.truncated, path: file.path, content: file.data.toString('utf8') })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'ssh_doctor',
    description: 'Verify the read-only sandbox: non-root identity, default entry /opt/dsh, denied host writes, built-in masks, staging readability, and the describe/challenge write protocol.',
    parameters: { host: { type: 'string', required: true, description: 'Host id from profiles.json hosts' } },
    output: textOut(),
    async execute(args) {
      try {
        const profile = getHost(config.profilesPath, args.host)
        const cmd = [
          'echo id=$(id -un)',
          'echo cwd=$(pwd)',
          'echo etcwrite=$( { echo x > /etc/.dsh_doctor_probe; } 2>&1 )',
          'echo optwrite=$( { touch /opt/dsh/.dsh_doctor_probe; } 2>&1 )',
          'echo bin=$(ls /opt/dsh/bin 2>/dev/null | wc -l)',
          'echo config=$(ls /opt/dsh/config 2>/dev/null | wc -l)',
          'echo log=$(ls /var/log/dsh 2>/dev/null | wc -l)',
          'echo incoming=$(test -r /opt/dsh/.incoming && echo yes || echo no)',
          'echo shadow=$(stat -c %s /etc/shadow 2>/dev/null || echo none)',
        ].join('; ')
        const r = await run(args.host, profile, cmd, { timeoutMs: 20000 })
        const raw = r.stdout.trim()
        let describeOk = false
        let challengeOk = false
        try { const meta = await describeHost(args.host); describeOk = meta.ok === true } catch {}
        try {
          const ch = await run(args.host, profile, 'dsh:challenge', { timeoutMs: 15000 })
          const parsed = parseJson(ch.stdout)
          challengeOk = !!(parsed && parsed.ok === true && typeof parsed.nonce === 'string')
        } catch {}
        const checks = {
          nonRoot: !/id=root\b/.test(raw),
          cwd: /cwd=\/opt\/dsh\b/.test(raw),
          etcReadOnly: /etcwrite=.*(Read-only file system|Permission denied)/.test(raw),
          optReadOnly: /optwrite=.*(Read-only file system|Permission denied)/.test(raw),
          binMasked: /bin=0\b/.test(raw),
          configMasked: /config=0\b/.test(raw),
          logMasked: /log=0\b/.test(raw),
          incomingReadable: /incoming=yes\b/.test(raw),
        }
        const ok = r.exitCode === 0 && !r.timedOut && Object.values(checks).every(Boolean) && describeOk && challengeOk
        return enc({ ok, checks, describe: describeOk, challenge: challengeOk, raw, stderr: redact(r.stderr).trim() })
      } catch (e) {
        return enc({ ok: false, error: e.message })
      }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'ssh_upload',
    description: 'Upload a local file to /opt/dsh/.incoming on the host over the same SSH key (SFTP, atomic rename, sha256 verified). The staging area is the only writable path in this channel; it does not modify target files. Use ssh_exec_write to install or copy the staged file after approval.',
    parameters: {
      host: { type: 'string', required: true, description: 'Host id from profiles.json hosts' },
      localPath: { type: 'string', required: true, description: 'Absolute local path under configured uploadRoots' },
      remoteName: { type: 'string', required: true, description: 'Target file name under /opt/dsh/.incoming/ (bare name, no slashes)' },
    },
    output: textOut(),
    async execute(args) {
      let plan = null
      try {
        const profile = getHost(config.profilesPath, args.host)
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

        const sha256 = await localDigest(local)
        plan = planSource(local)
        const transfer = await pool.sftpUpload(profile, {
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

        const check = await run(args.host, profile, verifyCommand(args.remoteName), { timeoutMs: 60000 })
        const remote = parseVerify(check.stdout)
        if (check.exitCode !== 0 || remote.sha256 === null) {
          await cleanupStaging(args.host, profile, args.remoteName)
          throw new Error('remote verification failed: ' + String(redact(check.stderr || check.stdout)).trim().slice(0, 500))
        }
        if (remote.sha256 !== sha256 || remote.size !== st.size) {
          await cleanupStaging(args.host, profile, args.remoteName)
          throw new Error('sha256/size mismatch after upload; the staged file was removed')
        }

        const seconds = Math.max(transfer.durationMs, 1) / 1000
        return enc({
          ok: true, bytes: st.size, sha256, verified: true, remote: remotePath(args.remoteName),
          elapsedMs: transfer.durationMs, throughputBytesPerSec: Math.round(st.size / seconds),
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
