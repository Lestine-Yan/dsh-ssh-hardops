#!/usr/bin/env node
// security-check.mjs —— 用插件自己的传输层跑一遍边界回归。
// 用法：node scripts/security-check.mjs <project> [profilesPath]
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

await need('guard 拒绝未登记动作', async () => {
  const r = await guard('nuke')
  r.exitCode === 65 ? ok('guard 拒绝未登记动作', 'exit=65') : bad('guard 拒绝未登记动作', 'exit=' + r.exitCode)
})

await need('guard 拒绝白名单外的能力参数', async () => {
  const r = await guard('cap install_package openssh-server')
  const text = r.stdout + r.stderr
  const rejected = /argument not allowed|capability not allowed/.test(text)
  rejected ? ok('guard 拒绝白名单外的能力参数') : bad('guard 拒绝白名单外的能力参数', text.trim().slice(0, 120))
})

await need('guard describe 返回动作与能力元数据', async () => {
  const r = await guard('describe', 30000)
  let meta = null
  try { meta = JSON.parse(r.stdout) } catch { meta = null }
  if (!meta || meta.ok !== true) throw new Error('describe 未返回 ok=true: ' + (r.stdout + r.stderr).trim().slice(0, 120))
  const actions = meta.actions || {}
  const caps = meta.capabilities || {}
  if (Object.keys(actions).length === 0) throw new Error('describe 没有返回任何 action')
  for (const [name, spec] of Object.entries(actions)) {
    if (typeof spec.confirm !== 'boolean') throw new Error('action ' + name + ' 的 confirm 不是布尔值')
  }
  for (const [name, spec] of Object.entries(caps)) {
    if (!Array.isArray(spec.allowed)) throw new Error('capability ' + name + ' 的 allowed 不是数组')
  }
  ok('guard describe 返回动作与能力元数据', 'actions=' + Object.keys(actions).length + ' capabilities=' + Object.keys(caps).length)
})

await need('describe 的能力白名单与 guard 的实际拒绝一致', async () => {
  const meta = JSON.parse((await guard('describe', 30000)).stdout)
  const caps = Object.entries(meta.capabilities || {})
  if (caps.length === 0) { ok('describe 的能力白名单与 guard 的实际拒绝一致', 'skipped: 没有登记 capability'); return }
  const [name, spec] = caps[0]
  const probe = '__dsh_not_allowed__'
  if ((spec.allowed || []).includes(probe)) { ok('describe 的能力白名单与 guard 的实际拒绝一致', 'skipped: 白名单恰好包含探针'); return }
  const r = await guard('cap ' + name + ' ' + probe, 30000)
  const text = (r.stdout || '') + (r.stderr || '')
  if (r.exitCode !== 65 || !/argument not allowed|capability not allowed/.test(text)) {
    throw new Error('guard 未按白名单拒绝探针：exit=' + r.exitCode + ' ' + text.trim().slice(0, 120))
  }
  ok('describe 的能力白名单与 guard 的实际拒绝一致', name)
})

pool.close(project)
pool.close(project + ':guard')
console.log('')
console.log('结果：PASS=' + pass + ' FAIL=' + fail)
process.exit(fail === 0 ? 0 : 1)
