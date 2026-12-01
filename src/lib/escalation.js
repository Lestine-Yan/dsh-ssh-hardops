// 提权参数：语义与 DSH 的 sandbox_permissions/justification 一致——
// 重复当前模式不审批；请求更宽（root）必须有理由，并由调用方每次询问用户。

export const STANDING_MODE = 'sandbox'
export const ESCALATION_TARGETS = ['root']
export const MAX_EXEC_COMMAND = 16 * 1024
export const MAX_EXEC_TIMEOUT_SEC = 600

export function validateEscalationArgs(mode, justification) {
  const hasMode = mode !== undefined && mode !== null && mode !== ''
  const text = typeof justification === 'string' ? justification.trim() : ''
  if (!hasMode) {
    if (text !== '') throw new Error('justification requires sandbox_permissions')
    return { escalate: false }
  }
  if (mode === STANDING_MODE) return { escalate: false }
  if (!ESCALATION_TARGETS.includes(mode)) {
    throw new Error('unsupported sandbox_permissions: ' + String(mode) + ' (allowed: ' + STANDING_MODE + ', ' + ESCALATION_TARGETS.join(', ') + ')')
  }
  if (text === '') throw new Error('sandbox_permissions "' + mode + '" requires a justification')
  return { escalate: true, mode, justification: text.slice(0, 200) }
}

export function execRootPayload({ command, timeoutMs, justification, maxSec }) {
  if (typeof command !== 'string' || command.trim() === '') throw new Error('missing command')
  if (command.length > MAX_EXEC_COMMAND) throw new Error('command too long (' + MAX_EXEC_COMMAND + ' byte cap)')
  const ceiling = Number.isInteger(maxSec) && maxSec > 0 ? Math.min(maxSec, 3600) : MAX_EXEC_TIMEOUT_SEC
  const requested = timeoutMs === undefined || timeoutMs === null ? 120 : Math.round(Number(timeoutMs) / 1000)
  const seconds = Number.isFinite(requested) && requested > 0 ? Math.min(requested, ceiling) : 120
  const payload = { command, timeout_sec: seconds }
  if (typeof justification === 'string' && justification !== '') payload.justification = justification.slice(0, 200)
  return payload
}
