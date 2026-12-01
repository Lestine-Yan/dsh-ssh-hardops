#!/usr/bin/env node
// dsh-ssh-approve —— 人工审批 CLI。必须在交互式终端里运行。
import readline from 'node:readline/promises'
import { listRequests, readRequest, decide, isExpired } from '../lib/approvals.js'

const args = process.argv.slice(2)
const cmd = args[0] || 'list'

if (!process.stdin.isTTY) {
  console.error('approval requires an interactive TTY（请在终端里手动运行，不要由程序调用）')
  process.exit(2)
}

function show(req) {
  const left = Math.max(0, Math.round((Date.parse(req.expiresAt) - Date.now()) / 1000))
  console.log('# ' + req.id)
  console.log('  status    : ' + req.status + (isExpired(req) ? ' (expired)' : '') + ', left ' + left + 's')
  console.log('  project   : ' + req.project)
  console.log('  capability: ' + req.capability)
  console.log('  argument  : ' + req.arg)
  console.log('  created   : ' + req.createdAt)
}

if (cmd === 'list') {
  const rows = listRequests().filter((r) => r.status === 'pending')
  if (!rows.length) { console.log('没有待审批请求'); process.exit(0) }
  rows.forEach((r) => { show(r); console.log('') })
  process.exit(0)
}

if (cmd === 'show') {
  show(readRequest(args[1]))
  process.exit(0)
}

if (cmd === 'approve' || cmd === 'deny') {
  const id = args[1]
  if (!id) { console.error('用法：dsh-ssh-approve ' + cmd + ' <requestId>'); process.exit(1) }
  const req = readRequest(id)
  show(req)
  if (isExpired(req)) { console.error('请求已过期'); process.exit(3) }
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout })
  const word = cmd === 'approve' ? 'approve' : 'deny'
  const answer = await rl.question('输入 ' + word + ' 确认：')
  rl.close()
  if (answer.trim() !== word) { console.error('未确认，未做任何修改'); process.exit(4) }
  const done = decide(id, cmd === 'approve', 'by CLI')
  console.log('已' + (cmd === 'approve' ? '批准' : '拒绝') + '：' + done.id)
  process.exit(0)
}

console.error('用法：dsh-ssh-approve [list|show <id>|approve <id>|deny <id>]')
process.exit(1)
