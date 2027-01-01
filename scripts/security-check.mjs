#!/usr/bin/env node
// security-check.mjs —— 用插件自己的传输层跑一遍主机级边界回归。
// 用法：node scripts/security-check.mjs <host> [profilesPath]
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { Pool, loadProfiles } from '../src/lib/ssh.js'

const hostId = process.argv[2]
const profilesPath = process.argv[3] || path.join(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'), 'dsh-ssh', 'profiles.json')
if (!hostId) {
  console.error('用法：node scripts/security-check.mjs <host> [profilesPath]')
  process.exit(2)
}
if (!fs.existsSync(profilesPath)) {
  console.error('找不到 profiles：' + profilesPath)
  process.exit(2)
}
let profiles
try { profiles = loadProfiles(profilesPath) } catch (e) { console.error(e.message); process.exit(2) }
const p = profiles.hosts[hostId]
if (!p) { console.error('unknown host: ' + hostId); process.exit(2) }
if (!p.keyPath) { console.error('profile 需要 keyPath'); process.exit(2) }

const pool = new Pool()
const run = (cmd, timeoutMs = 30000, stdin) => pool.exec(hostId, p, cmd, { timeoutMs, stdin })
const sftp = (batch, cwd = os.tmpdir(), timeoutMs = 30000) => pool.sftpUpload(p, { cwd, batch, timeoutMs })

let pass = 0, fail = 0
const ok = (name, detail = '') => { pass++; console.log('PASS  ' + name + (detail ? '  (' + detail + ')' : '')) }
const bad = (name, detail = '') => { fail++; console.log('FAIL  ' + name + (detail ? '  -> ' + detail : '')) }

async function need(name, fn) {
  try { await fn() } catch (e) { bad(name, e.message) }
}

function json(text) {
  try { return JSON.parse(text) } catch { return null }
}

console.log('host: ' + hostId + '   ssh: ' + p.host)
console.log('')

let meta = null
await need('describe 可用且返回主机元数据', async () => {
  const r = await run('describe', 30000)
  meta = json(r.stdout)
  if (!meta || meta.ok !== true) throw new Error('describe 未返回 ok=true: ' + (r.stdout + r.stderr).trim().slice(0, 120))
  if (typeof meta.host_id !== 'string' || !Array.isArray(meta.write_users)) throw new Error('describe 字段不完整')
  if (meta.write_available !== true) throw new Error('服务端没有受信审批公钥，请先安装 add-approval-key.sh')
  ok('describe 可用且返回主机元数据', 'users=' + meta.write_users.length)
})

await need('只读身份是 dshreader（非 root）', async () => {
  const r = await run('id -un')
  const who = r.stdout.trim()
  who === 'dshreader' ? ok('只读身份是 dshreader（非 root）') : bad('只读身份是 dshreader（非 root）', who)
})

await need('默认工作目录是 /opt/dsh', async () => {
  const r = await run('pwd')
  r.stdout.trim() === '/opt/dsh' ? ok('默认工作目录是 /opt/dsh') : bad('默认工作目录是 /opt/dsh', r.stdout.trim())
})

await need('区外写被拒', async () => {
  const r = await run('echo x > /etc/.dsh_sec_probe')
  const text = r.stderr + r.stdout
  const denied = /Read-only file system|Permission denied/.test(text)
  denied ? ok('区外写被拒') : bad('区外写被拒', text.trim().slice(0, 120))
})

await need('暂存区在只读沙箱内也不可写', async () => {
  const r = await run('touch /opt/dsh/.incoming/.dsh_sec_probe')
  const text = r.stderr + r.stdout
  const denied = /Read-only file system|Permission denied/.test(text)
  if (denied) {
    ok('暂存区在只读沙箱内也不可写')
  } else {
    await sftp('rm .dsh_sec_probe\n', os.tmpdir(), 15000).catch(() => {})
    bad('暂存区在只读沙箱内也不可写', text.trim().slice(0, 120))
  }
})

await need('内置遮蔽 /opt/dsh/bin', async () => {
  const r = await run('ls /opt/dsh/bin 2>/dev/null | wc -l')
  r.stdout.trim() === '0' ? ok('内置遮蔽 /opt/dsh/bin') : bad('内置遮蔽 /opt/dsh/bin', 'count=' + r.stdout.trim())
})

await need('内置遮蔽 /opt/dsh/config', async () => {
  const r = await run('ls /opt/dsh/config 2>/dev/null | wc -l')
  r.stdout.trim() === '0' ? ok('内置遮蔽 /opt/dsh/config') : bad('内置遮蔽 /opt/dsh/config', 'count=' + r.stdout.trim())
})

await need('内置遮蔽 /var/log/dsh', async () => {
  const r = await run('ls /var/log/dsh 2>/dev/null | wc -l')
  r.stdout.trim() === '0' ? ok('内置遮蔽 /var/log/dsh') : bad('内置遮蔽 /var/log/dsh', 'count=' + r.stdout.trim())
})

await need('默认遮蔽 /etc/shadow 为空文件', async () => {
  const r = await run('stat -c %s /etc/shadow 2>/dev/null || echo none')
  r.stdout.trim() === '0' ? ok('默认遮蔽 /etc/shadow 为空文件') : bad('默认遮蔽 /etc/shadow 为空文件', 'size=' + r.stdout.trim())
})

await need('未签名写请求被拒绝', async () => {
  const ch = await run('dsh:challenge', 15000)
  const challenge = json(ch.stdout)
  if (!challenge || challenge.ok !== true || typeof challenge.nonce !== 'string') {
    throw new Error('challenge 失败：' + (ch.stdout + ch.stderr).trim().slice(0, 120))
  }
  const as = (meta && meta.write_users && meta.write_users[0]) || 'root'
  const payload = {
    command: 'id', as, timeout_sec: 30, justification: 'security-check unsigned probe',
    nonce: challenge.nonce, key_id: 'a'.repeat(64), signature: '',
  }
  const r = await run('dsh:write', 30000, JSON.stringify(payload))
  const out = json(r.stdout)
  if (r.exitCode === 0 || !out || out.ok !== false) {
    throw new Error('未签名请求竟然未被拒绝：exit=' + r.exitCode + ' ' + (r.stdout + r.stderr).trim().slice(0, 120))
  }
  if (!/signature|approval key|nonce|identity/i.test(String(out.error || ''))) {
    throw new Error('拒绝原因不符：' + String(out.error || '').slice(0, 120))
  }
  ok('未签名写请求被拒绝', String(out.error || '').slice(0, 80))
})

await need('SFTP 可以上传暂存区', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-sec-'))
  const name = '.dsh-sec-' + Date.now() + '.txt'
  const body = 'dsh sftp staging probe\n'
  try {
    fs.writeFileSync(path.join(dir, 'probe.txt'), body)
    const expect = createHash('sha256').update(body).digest('hex')
    const r = await sftp('put probe.txt ' + name + '\n', dir, 30000)
    if (r.exitCode !== 0) throw new Error('上传失败：' + (r.stderr || r.stdout || '').trim().slice(0, 120))
    const sum = await run('sha256sum "/opt/dsh/.incoming/' + name + '"')
    const got = sum.stdout.trim().split(/\s+/)[0]
    if (got !== expect) throw new Error('哈希不一致：' + got)
    const rm = await sftp('rm ' + name + '\n', os.tmpdir(), 15000)
    if (rm.exitCode !== 0) throw new Error('清理暂存文件失败：' + (rm.stderr || rm.stdout || '').trim().slice(0, 120))
    ok('SFTP 可以上传暂存区并校验哈希', name)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

await need('SFTP 不能写目标路径', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-sec-'))
  try {
    fs.writeFileSync(path.join(dir, 'probe.txt'), 'probe\n')
    const r = await sftp('put probe.txt /opt/dsh/.dsh_sec_target_probe\n', dir, 20000)
    const text = (r.stdout || '') + (r.stderr || '')
    if (r.exitCode === 0) throw new Error('目标路径竟然可写')
    if (!/Failure|Read-only|Permission denied|Couldn't/i.test(text)) throw new Error('失败原因不符：' + text.trim().slice(0, 120))
    ok('SFTP 不能写目标路径')
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

await need('SFTP 不能写 /tmp', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-sec-'))
  try {
    fs.writeFileSync(path.join(dir, 'probe.txt'), 'probe\n')
    const r = await sftp('put probe.txt /tmp/.dsh_sftp_probe\n', dir, 20000)
    const text = (r.stdout || '') + (r.stderr || '')
    if (r.exitCode === 0) throw new Error('/tmp 竟然可写')
    if (!/Failure|Read-only|Permission denied|Couldn't/i.test(text)) throw new Error('失败原因不符：' + text.trim().slice(0, 120))
    ok('SFTP 不能写 /tmp')
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

pool.close(hostId)
console.log('')
console.log('结果：PASS=' + pass + ' FAIL=' + fail)
process.exit(fail === 0 ? 0 : 1)
