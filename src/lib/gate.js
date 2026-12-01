// manifest 登记表查询：登记即授权，执行已登记项不再询问；
// confirm 是运维给个别破坏性动作保留的例外开关。

export function lookup(spec, name) {
  if (spec === null || spec === undefined) return undefined
  const commands = spec.commands
  if (commands === null || commands === undefined || typeof commands !== 'object') return undefined
  const entry = commands[name]
  return entry === undefined || entry === null ? undefined : entry
}

export function needsConfirm(entry) {
  return entry !== undefined && entry !== null && entry.confirm === true
}

export function checkArgument(entry, arg) {
  const allowed = entry !== undefined && entry !== null && Array.isArray(entry.allowed) ? entry.allowed : undefined
  if (allowed === undefined) {
    return arg === undefined || arg === null
      ? { ok: true }
      : { ok: false, reason: 'this entry does not take an argument' }
  }
  if (arg === undefined || arg === null || arg === '') {
    return { ok: false, reason: 'this entry requires an argument from its whitelist' }
  }
  if (!allowed.includes(arg)) {
    return { ok: false, reason: 'argument not allowed for this entry: ' + arg }
  }
  return { ok: true }
}
