// manifest 元数据 → 是否需要人工审批。元数据不可得时向"要审批"退化，绝不跳过审批。
import { CAPABILITIES, ARG_RE } from './capabilities.js'

export function deny(reason) {
  return { kind: 'deny', reason }
}

export function decideAction(spec, action) {
  if (spec === null || spec === undefined) return { kind: 'ask' }
  const entry = (spec.actions || {})[action]
  if (entry === undefined || entry === null) return deny('action not registered in the project manifest: ' + action)
  return entry.confirm === false ? { kind: 'allow' } : { kind: 'ask' }
}

export function decideCapability(spec, capability, arg) {
  if (!CAPABILITIES.includes(capability)) return deny('unsupported capability: ' + String(capability))
  if (typeof arg !== 'string' || !ARG_RE.test(arg)) return deny('invalid capability argument')
  if (spec === null || spec === undefined) return { kind: 'ask' }
  const entry = (spec.capabilities || {})[capability]
  if (entry === undefined || entry === null) return deny('capability not registered in the project manifest: ' + capability)
  if (!Array.isArray(entry.allowed) || !entry.allowed.includes(arg)) return deny('argument not allowed for capability: ' + arg)
  return { kind: 'ask' }
}
