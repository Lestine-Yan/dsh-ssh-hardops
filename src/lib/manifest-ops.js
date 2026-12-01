// manifest 变更 payload：只做词法组装与校验，真正的权限判断在守卫侧。
import { ACTION_RE, ARG_RE } from './names.js'

export const SHA_RE = /^[a-f0-9]{64}$/
export const RUN_AS = ['root', 'service_user']
export const MAX_SOURCE_BYTES = 256 * 1024

function normalizeAllowed(list) {
  const out = []
  for (const item of list) {
    const text = String(item)
    if (!ARG_RE.test(text)) throw new Error('invalid allowed argument: ' + text)
    if (!out.includes(text)) out.push(text)
  }
  return out
}

export function parseAllowed(value) {
  if (value === undefined || value === null || value === '') return []
  if (Array.isArray(value)) return normalizeAllowed(value)
  return normalizeAllowed(String(value).split(',').map((part) => part.trim()).filter((part) => part !== ''))
}

export function registerPayload({ name, source, sha256, runAs, allowed, confirm, timeoutSec, justification }) {
  if (!ACTION_RE.test(String(name || ''))) throw new Error('invalid action name: ' + String(name))
  if (typeof source !== 'string' || source === '') throw new Error('missing source path')
  if (!SHA_RE.test(String(sha256 || ''))) throw new Error('invalid sha256')
  const run_as = runAs === undefined || runAs === null ? 'service_user' : String(runAs)
  if (!RUN_AS.includes(run_as)) throw new Error('runAs must be root or service_user')
  const list = parseAllowed(allowed)
  const timeout = timeoutSec === undefined || timeoutSec === null ? 120 : Number(timeoutSec)
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 3600) throw new Error('timeoutSec must be an integer in [1,3600]')
  const payload = {
    name,
    source,
    expect_sha256: sha256,
    timeout_sec: timeout,
    run_as,
    confirm: confirm === true,
  }
  if (list.length > 0) payload.allowed = list
  if (typeof justification === 'string' && justification !== '') payload.justification = justification.slice(0, 200)
  return payload
}

export function removePayload({ name, justification }) {
  if (!ACTION_RE.test(String(name || ''))) throw new Error('invalid action name: ' + String(name))
  const payload = { name }
  if (typeof justification === 'string' && justification !== '') payload.justification = justification.slice(0, 200)
  return payload
}
