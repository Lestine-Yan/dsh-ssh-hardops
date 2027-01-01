// DSH approval 接入：把"这次调用要不要执行"交给 Harness 的 ApprovalService。
// outcome 是封闭集合，只有 allowed-once 是一次性授权；其余必须失败关闭。

export const OUTCOMES = ['allowed-once', 'rejected', 'cancelled', 'unavailable']

const NOTES = {
  unavailable: 'no DSH approval answerer can decide this call; it was not executed',
  noAgent: 'this call has no agent to route an approval request through; it was not executed',
  cancelled: 'the approval request was withdrawn before it was answered; nothing was executed',
  failed: 'the approval request failed before it produced an outcome; nothing was executed',
  rogue: 'the approval request returned an outcome outside the closed vocabulary; nothing was executed',
  rejected: 'the call was not approved; nothing was executed — do not retry unless the user asks',
}

export function approvalNote(outcome) {
  return NOTES[outcome] === undefined ? NOTES.rogue : NOTES[outcome]
}

export function statusOf(outcome) {
  if (outcome === 'rejected') return 'denied'
  if (outcome === 'cancelled') return 'cancelled'
  return 'unavailable'
}

export function denialResult(outcome, extra = {}) {
  const note = typeof extra.note === 'string' && extra.note !== '' ? extra.note : approvalNote(outcome)
  return { ok: false, status: statusOf(outcome), approval: outcome, ...extra, note }
}

// 语义与内置工具的 approveEscalation 一致：服务缺失、无 agent、已取消、抛错、
// 返回越界值，全部归一为不可用，绝不返回授权。
export async function askApproval(approver, request) {
  if (approver === undefined || approver === null || typeof approver.request !== 'function') {
    return { outcome: 'unavailable', note: NOTES.unavailable }
  }
  if (request.agent === undefined) return { outcome: 'unavailable', note: NOTES.noAgent }
  if (request.signal !== undefined && request.signal.aborted) return { outcome: 'cancelled', note: NOTES.cancelled }
  let outcome
  try {
    outcome = await approver.request({
      agent: request.agent,
      toolName: request.toolName,
      ...(request.callId === undefined ? {} : { callId: request.callId }),
      ...(request.reason === undefined ? {} : { reason: request.reason }),
      ...(request.displayReason === undefined ? {} : { displayReason: request.displayReason }),
      ...(request.signal === undefined ? {} : { signal: request.signal }),
    })
  } catch {
    return { outcome: 'unavailable', note: NOTES.failed }
  }
  if (!OUTCOMES.includes(outcome)) return { outcome: 'unavailable', note: NOTES.rogue }
  return { outcome }
}

// 写命令必须显示完整意图：主机、执行身份、命令、理由和超时。
// 审批通过后仍会被本地和远端重新校验；文案只负责让人看清要授权什么。
export function writeApprovalText({ host, as, command, justification, timeoutSec }) {
  const shown = command.length > 1500 ? command.slice(0, 1500) + '…（已截断）' : command
  const why = justification === undefined || justification === '' ? '' : ' Reason: ' + justification + '.'
  const whyZh = justification === undefined || justification === '' ? '' : '理由：' + justification + '。'
  const seconds = timeoutSec === undefined ? '' : ' with a ' + timeoutSec + 's timeout'
  const secondsZh = timeoutSec === undefined ? '' : '，超时 ' + timeoutSec + ' 秒'
  const en = 'Run on host "' + host + '" as ' + as + ' outside the read-only sandbox' + seconds +
    ' from /opt/dsh. This will persistently modify the host; approval is valid for this call only. Command:\n' +
    shown + '\n' + why
  const zh = '在主机「' + host + '」上以 ' + as + ' 身份、跳过只读沙箱执行命令' + secondsZh +
    '，默认工作目录 /opt/dsh。该操作会持久修改主机，审批仅对本次调用有效。命令：\n' + shown + '\n' + whyZh
  return { reason: en.slice(0, 2000), displayReason: { en, zh } }
}
