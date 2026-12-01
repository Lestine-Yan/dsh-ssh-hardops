import { spawn } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export const MAX_OUT = 256 * 1024

export function profilesPath(configPath) {
  if (configPath) return configPath
  const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
  return path.join(home, 'dsh-ssh', 'profiles.json')
}

export function loadProfiles(configPath) {
  const file = profilesPath(configPath)
  try {
    const data = JSON.parse(fs.readFileSync(file, 'utf8'))
    return { projects: (data && data.projects) || {} }
  } catch {
    return { projects: {} }
  }
}

export function getProject(configPath, id) {
  const p = loadProfiles(configPath).projects[id]
  if (!p) throw new Error('unknown project: ' + id)
  if (!p.host || !p.user) throw new Error('project ' + id + ' missing host/user')
  return p
}

const PRIVATE_KEY = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g
const BEARER = /(bearer\s+)[A-Za-z0-9._~+/=-]{16,}/gi
const SK = /\bsk-[A-Za-z0-9]{16,}\b/g
const KV = /(password|passwd|secret|token)\s*=\s*["']?[^\s"']{4,}/gi
const KV_COLON = /(password|passwd|secret|token):\s*\S{12,}/gi

export function redact(text) {
  return String(text)
    .replace(PRIVATE_KEY, '[REDACTED-PRIVATE-KEY]')
    .replace(BEARER, '$1[REDACTED]')
    .replace(SK, '[REDACTED-KEY]')
    .replace(KV, '$1=[REDACTED]')
    .replace(KV_COLON, '$1=[REDACTED]')
}

// 用系统 ssh 客户端，而不是进程内 ssh2：
// 宿主对 CJS 的 ESM 互操作不可控，进程内依赖会被层层包裹；
// 子进程里的 ssh 完全不受影响，也顺带减掉一个运行时依赖。
export function buildArgs(profile, command) {
  if (!profile.host || !profile.user) throw new Error('profile missing host/user')
  if (!profile.keyPath) throw new Error('profile missing keyPath')
  const hostKeyPolicy = profile.hostKeyPolicy || 'accept-new'
  const args = [
    '-i', profile.keyPath,
    '-p', String(profile.port || 22),
    '-o', 'BatchMode=yes',
    '-o', 'IdentitiesOnly=yes',
    '-o', 'StrictHostKeyChecking=' + hostKeyPolicy,
    '-o', 'ConnectTimeout=' + Math.max(3, Math.ceil((profile.readyTimeoutMs || 15000) / 1000)),
    '-o', 'ServerAliveInterval=20',
    '-o', 'ServerAliveCountMax=3',
    '-o', 'LogLevel=ERROR',
  ]
  if (profile.knownHostsPath) args.push('-o', 'UserKnownHostsFile=' + profile.knownHostsPath)
  args.push(profile.user + '@' + profile.host, command)
  return args
}

export class Pool {
  async exec(id, profile, command, opts = {}) {
    const timeoutMs = opts.timeoutMs || 60000
    const maxBytes = opts.maxBytes || MAX_OUT
    const started = Date.now()
    const bin = profile.sshBin || 'ssh'
    const args = buildArgs(profile, command)

    return await new Promise((resolve, reject) => {
      let out = ''
      let err = ''
      let truncated = false
      let timedOut = false
      let settled = false
      const child = spawn(bin, args, { windowsHide: true })
      // 强制命令（describe / admin / exec-root）从 stdin 读 JSON；普通命令立刻收到 EOF，
      // 避免远端读 stdin 的命令把连接挂住。
      try {
        child.stdin.on('error', () => {})
        child.stdin.end(opts.stdin === undefined ? undefined : opts.stdin)
      } catch {}

      const finish = (result) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolve({ ...result, durationMs: Date.now() - started })
      }

      const timer = setTimeout(() => {
        timedOut = true
        try { child.kill('SIGKILL') } catch {}
        finish({ exitCode: null, stdout: out, stderr: err, truncated, timedOut: true })
      }, timeoutMs)

      child.stdout.on('data', (d) => {
        const s = d.toString('utf8')
        if (out.length + s.length > maxBytes) { truncated = true; out += s.slice(0, Math.max(0, maxBytes - out.length)) }
        else out += s
      })
      child.stderr.on('data', (d) => {
        const s = d.toString('utf8')
        if (err.length + s.length > maxBytes) { truncated = true; err += s.slice(0, Math.max(0, maxBytes - err.length)) }
        else err += s
      })
      child.on('error', (e) => { clearTimeout(timer); settled = true; reject(e) })
      child.on('close', (code) => finish({ exitCode: code, stdout: out, stderr: err, truncated, timedOut }))
    })
  }

  close(_id) { /* 每次调用一个子进程，无需关闭 */ }
}
