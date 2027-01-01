// 写通道参数校验：命令、身份、理由和超时都在审批前冻结。

export const MAX_WRITE_COMMAND = 16 * 1024
export const MAX_WRITE_TIMEOUT_SEC = 600
export const DEFAULT_WRITE_TIMEOUT_SEC = 120
export const WRITE_USER_RE = /^[a-z_][a-z0-9_-]{0,31}$/

export function validateWriteRequest({ command, as, justification, timeoutMs, maxSec }) {
  if (typeof command !== 'string' || command.trim() === '') throw new Error('missing command')
  if (Buffer.byteLength(command, 'utf8') > MAX_WRITE_COMMAND) {
    throw new Error('command too long (' + MAX_WRITE_COMMAND + ' byte cap)')
  }
  if (typeof as !== 'string' || !WRITE_USER_RE.test(as)) throw new Error('invalid execution identity')
  const why = typeof justification === 'string' ? justification.trim() : ''
  if (why === '') throw new Error('justification is required')
  const ceiling = Number.isInteger(maxSec) && maxSec > 0
    ? Math.min(maxSec, 3600)
    : MAX_WRITE_TIMEOUT_SEC
  let requested = DEFAULT_WRITE_TIMEOUT_SEC
  if (timeoutMs !== undefined && timeoutMs !== null) {
    const seconds = Math.round(Number(timeoutMs) / 1000)
    if (Number.isFinite(seconds) && seconds > 0) requested = seconds
  }
  const timeout_sec = Math.max(1, Math.min(ceiling, requested))
  return { command, as, justification: why.slice(0, 200), timeout_sec }
}
