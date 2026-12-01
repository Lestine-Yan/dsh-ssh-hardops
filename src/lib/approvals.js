import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export const CAPABILITIES = ['install_package', 'script_read', 'read_other_project']
const ID_RE = /^[a-f0-9]{16}$/
const ARG_RE = /^[A-Za-z0-9._-]{1,64}$/

export function approvalsDir() {
  const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
  const dir = path.join(home, 'dsh-ssh', 'approvals')
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  return dir
}

function reqFile(id) {
  if (!ID_RE.test(id)) throw new Error('invalid request id')
  return path.join(approvalsDir(), id + '.json')
}

export function createRequest({ project, capability, arg, ttlSec = 300, display }) {
  if (!CAPABILITIES.includes(capability)) throw new Error('unsupported capability: ' + capability)
  if (!ARG_RE.test(arg)) throw new Error('invalid capability argument')
  const id = crypto.randomBytes(8).toString('hex')
  const now = Date.now()
  const req = {
    id, project, capability, arg,
    status: 'pending',
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + ttlSec * 1000).toISOString(),
    display: display || { project, capability, arg },
  }
  fs.writeFileSync(reqFile(id), JSON.stringify(req, null, 2), { mode: 0o600 })
  return req
}

export function readRequest(id) {
  return JSON.parse(fs.readFileSync(reqFile(id), 'utf8'))
}

export function isExpired(req) {
  return Date.now() > Date.parse(req.expiresAt)
}

export function decide(id, allow, note = '') {
  const req = readRequest(id)
  if (req.status !== 'pending') throw new Error('request is not pending: ' + req.status)
  req.status = allow ? 'approved' : 'denied'
  req.decidedAt = new Date().toISOString()
  req.decisionNote = String(note || '').slice(0, 200)
  fs.writeFileSync(reqFile(id), JSON.stringify(req, null, 2), { mode: 0o600 })
  return req
}

export function markExecuted(id, result) {
  const req = readRequest(id)
  req.status = 'executed'
  req.executedAt = new Date().toISOString()
  req.result = { ok: !!result.ok, exitCode: result.exitCode, auditId: result.auditId }
  fs.writeFileSync(reqFile(id), JSON.stringify(req, null, 2), { mode: 0o600 })
  return req
}

export function listRequests() {
  const dir = approvalsDir()
  const out = []
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith('.json')) continue
    try { out.push(JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'))) } catch {}
  }
  return out.sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1))
}
