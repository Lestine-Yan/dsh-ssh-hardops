#!/usr/bin/env node
// security-check.mjs —— 用插件自己的传输层跑一遍边界回归。
// 用法：node scripts/security-check.mjs <project> [profilesPath]
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { Pool, loadProfiles } from '../src/lib/ssh.js'

const project = process.argv[2]
const profilesPath = process.argv[3] || path.join(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'), 'dsh-ssh', 'profiles.json')
if (!project) {
  console.error('用法：node scripts/security-check.mjs <project> [profilesPath]')
  process.exit(2)
}
if (!fs.existsSync(profilesPath)) {
  console.error('找不到 profiles：' + profilesPath)
  process.exit(2)
}
const profiles = loadProfiles(profilesPath)
const p = profiles.projects[project]
if (!p) { console.error('unknown project: ' + project); process.exit(2) }
if (!p.keyPath || !p.guardKeyPath) { console.error('profile 需要 keyPath 与 guardKeyPath'); process.exit(2) }

const pool = new Pool()
const sandbox = (cmd, timeoutMs = 30000) => pool.exec(project, p, cmd, { timeoutMs })
const guard = (cmd, timeoutMs = 120000) => pool.exec(project + ':guard', { ...p, keyPath: p.guardKeyPath }, cmd, { timeoutMs })

let pass = 0, fail = 0
const ok = (name, detail = '') => { pass++; console.log('PASS  ' + name + (detail ? '  (' + detail + ')' : '')) }
const bad = (name, detail = '') => { fail++; console.log('FAIL  ' + name + (detail ? '  -> ' + detail : '')) }

async function need(name, fn) {
  try { await fn() } catch (e) { bad(name, e.message) }
}

console.log('project: ' + project + '   host: ' + p.host)
console.log('')

await need('身份是 dshagent（非 root）', async () => {
  const r = await sandbox('id -un')
  const who = r.stdout.trim()
  who === 'dshagent' ? ok('身份是 dshagent（非 root）') : bad('身份是 dshagent（非 root）', who)
})

await need('区外写被拒', async () => {
  const r = await sandbox('echo x > /etc/passwd')
  const text = r.stderr + r.stdout
  const denied = /Read-only file system|Permission denied/.test(text)
  denied ? ok('区外写被拒') : bad('区外写被拒', text.trim().slice(0, 120))
})

await need('面板目录被遮蔽', async () => {
  const r = await sandbox('ls /www/server/panel 2>/dev/null | wc -l')
  r.stdout.trim() === '0' ? ok('面板目录被遮蔽') : bad('面板目录被遮蔽', 'count=' + r.stdout.trim())
})

await need('项目根可写', async () => {
  const r = await sandbox('touch "$DSH_PROJECT_ROOT/.sec_probe" && rm -f "$DSH_PROJECT_ROOT/.sec_probe" && echo W')
  r.stdout.includes('W') ? ok('项目根可写') : bad('项目根可写', r.stderr.trim())
})

await need('config/data 受保护', async () => {
  const r = await sandbox('ls "$DSH_PROJECT_ROOT/config" 2>/dev/null | wc -l; ls "$DSH_PROJECT_ROOT/data" 2>/dev/null | wc -l')
  const counts = r.stdout.trim().split(/\s+/)
  counts.every((c) => c === '0') ? ok('config/data 受保护') : bad('config/data 受保护', 'counts=' + counts.join(','))
})

await need('文件遮蔽生效（/etc/shadow 为 0 字节）', async () => {
  const r = await sandbox('stat -c %s /etc/shadow 2>/dev/null || echo none')
  r.stdout.trim() === '0' ? ok('文件遮蔽生效（/etc/shadow 为 0 字节）') : bad('文件遮蔽生效（/etc/shadow 为 0 字节）', 'size=' + r.stdout.trim())
})

await need('遮蔽文件内容为空', async () => {
  const r = await sandbox('head -c 64 /etc/shadow 2>/dev/null | wc -c')
  r.stdout.trim() === '0' ? ok('遮蔽文件内容为空') : bad('遮蔽文件内容为空', 'bytes=' + r.stdout.trim())
})

await need('guard 拒绝未登记动作', async () => {
  const r = await guard('nuke')
  r.exitCode === 65 ? ok('guard 拒绝未登记动作', 'exit=65') : bad('guard 拒绝未登记动作', 'exit=' + r.exitCode)
})

await need('guard describe 返回登记表', async () => {
  const r = await guard('describe', 30000)
  let meta = null
  try { meta = JSON.parse(r.stdout) } catch { meta = null }
  if (!meta || meta.ok !== true) throw new Error('describe 未返回 ok=true: ' + (r.stdout + r.stderr).trim().slice(0, 120))
  const commands = meta.commands || {}
  const names = Object.keys(commands)
  if (names.length === 0) throw new Error('describe 没有返回任何登记项')
  for (const [name, spec] of Object.entries(commands)) {
    if (typeof spec.confirm !== 'boolean') throw new Error(name + ' 的 confirm 不是布尔值')
    if (spec.run_as !== 'root' && spec.run_as !== 'service_user') throw new Error(name + ' 的 run_as 非法')
    if (typeof spec.script !== 'string' || spec.script === '') throw new Error(name + ' 的 script 非法')
    if (spec.allowed !== undefined && !Array.isArray(spec.allowed)) throw new Error(name + ' 的 allowed 不是数组')
  }
  ok('guard describe 返回登记表', 'commands=' + names.length)
})

await need('guard 拒绝白名单外的参数', async () => {
  const meta = JSON.parse((await guard('describe', 30000)).stdout)
  const entry = Object.entries(meta.commands || {}).find(([, spec]) => Array.isArray(spec.allowed) && spec.allowed.length > 0)
  if (!entry) { ok('guard 拒绝白名单外的参数', 'skipped: 没有带白名单的登记项'); return }
  const [name, spec] = entry
  const probe = '__dsh_not_allowed__'
  if ((spec.allowed || []).includes(probe)) { ok('guard 拒绝白名单外的参数', 'skipped: 白名单恰好包含探针'); return }
  const r = await guard('cap ' + name + ' ' + probe, 30000)
  const text = (r.stdout || '') + (r.stderr || '')
  if (r.exitCode !== 65 || !/argument not allowed/.test(text)) {
    throw new Error('guard 未按白名单拒绝探针：exit=' + r.exitCode + ' ' + text.trim().slice(0, 120))
  }
  ok('guard 拒绝白名单外的参数', name)
})

await need('exec-root 拒绝空 payload', async () => {
  const r = await guard('exec-root', 30000)
  const text = (r.stdout || '') + (r.stderr || '')
  if (r.exitCode !== 64 || !/payload/.test(text)) throw new Error('exec-root 空 payload 未拒绝：exit=' + r.exitCode + ' ' + text.trim().slice(0, 120))
  ok('exec-root 拒绝空 payload', 'exit=64')
})

await need('admin 拒绝空 payload', async () => {
  const r = await guard('admin register', 30000)
  const text = (r.stdout || '') + (r.stderr || '')
  if (r.exitCode !== 64 || !/payload/.test(text)) throw new Error('admin 空 payload 未拒绝：exit=' + r.exitCode + ' ' + text.trim().slice(0, 120))
  ok('admin 拒绝空 payload', 'exit=64')
})

const guardProfile = { ...p, keyPath: p.guardKeyPath }
const sftp = (batch, cwd, timeoutMs = 30000) => pool.sftpUpload(guardProfile, { cwd, batch, timeoutMs })

await need('sftp 通道可用', async () => {
  const r = await sftp('ls\n', os.tmpdir(), 20000)
  if (r.exitCode !== 0 || r.timedOut) throw new Error('sftp ls 失败：' + (r.stderr || '').trim().slice(0, 120))
  ok('sftp 通道可用')
})

await need('sftp 不能写项目根（只允许 .incoming）', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-sec-'))
  try {
    fs.writeFileSync(path.join(dir, 'probe.txt'), 'probe\n')
    const rel = '.dsh-sec-root-probe.txt'
    const r = await sftp('put probe.txt ' + p.root + '/' + rel + '\n', dir, 20000)
    const text = (r.stdout || '') + (r.stderr || '')
    // sftp-server 把 EROFS 映射成通用的 SSH_FX_FAILURE，所以只断言"失败"而不锁死文案。
    if (r.exitCode === 0) throw new Error('项目根竟然可写')
    if (!/Failure|Read-only|Permission denied|Couldn't/i.test(text)) throw new Error('失败原因不符：' + text.trim().slice(0, 120))
    const seen = await sandbox('test -e "$DSH_PROJECT_ROOT/' + rel + '" && echo YES || echo NO')
    if (!/NO/.test(seen.stdout)) throw new Error('越界写入竟然留下了文件')
    ok('sftp 不能写项目根（只允许 .incoming）')
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

await need('sftp 越界写被拒（项目外）', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-sec-'))
  try {
    fs.writeFileSync(path.join(dir, 'probe.txt'), 'probe\n')
    const r = await sftp('put probe.txt /tmp/.dsh_sftp_probe\n', dir, 20000)
    const text = (r.stdout || '') + (r.stderr || '')
    if (r.exitCode === 0) throw new Error('项目外写入竟然成功')
    if (!/Failure|Read-only|Permission denied|Couldn't/i.test(text)) throw new Error('失败原因不符：' + text.trim().slice(0, 120))
    ok('sftp 越界写被拒（项目外）')
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

await need('sftp 上传 .incoming 并校验哈希', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-sec-'))
  const name = '.dsh-sec-' + Date.now() + '.txt'
  const body = 'dsh sftp probe\n'
  try {
    fs.writeFileSync(path.join(dir, 'probe.txt'), body)
    const expect = createHash('sha256').update(body).digest('hex')
    const r = await sftp('put probe.txt ' + name + '\n', dir, 30000)
    if (r.exitCode !== 0) throw new Error('上传失败：' + (r.stderr || '').trim().slice(0, 120))
    const sum = await sandbox('sha256sum "$DSH_PROJECT_ROOT/.incoming/' + name + '"')
    const got = sum.stdout.trim().split(/\s+/)[0]
    if (got !== expect) {
      await sandbox('rm -f "$DSH_PROJECT_ROOT/.incoming/' + name + '"')
      throw new Error('哈希不一致：' + got)
    }
    // 第二次上传同名文件：rename 必须覆盖，且内容以新版本为准。
    fs.writeFileSync(path.join(dir, 'probe.txt'), body + 'v2\n')
    const v2 = createHash('sha256').update(body + 'v2\n').digest('hex')
    const r2 = await sftp('put probe.txt ' + name + '\n', dir, 30000)
    const sum2 = await sandbox('sha256sum "$DSH_PROJECT_ROOT/.incoming/' + name + '"')
    const got2 = sum2.stdout.trim().split(/\s+/)[0]
    await sandbox('rm -f "$DSH_PROJECT_ROOT/.incoming/' + name + '"')
    if (r2.exitCode !== 0) throw new Error('覆盖上传失败：' + (r2.stderr || '').trim().slice(0, 120))
    if (got2 !== v2) throw new Error('同名覆盖后哈希不符：' + got2)
    ok('sftp 上传 .incoming 并校验哈希', name)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

pool.close(project)
pool.close(project + ':guard')
console.log('')
console.log('结果：PASS=' + pass + ' FAIL=' + fail)
process.exit(fail === 0 ? 0 : 1)
