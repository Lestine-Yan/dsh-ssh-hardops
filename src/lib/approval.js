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

function timeoutOf(spec) {
  const value = Number(spec && spec.timeout_sec)
  return Number.isFinite(value) && value > 0 ? value : undefined
}

// reason 是审计文本（英文，与 DSH 内置工具一致），displayReason 是本地化提示。
export function actionApprovalText({ project, action, spec }) {
  const timeout = timeoutOf(spec)
  const tail = timeout === undefined ? '' : ' (timeout ' + timeout + 's)'
  const en = 'Run action "' + action + '" on project "' + project + '" through the root-owned guard as the project service user' + tail + '.'
  const zhTail = timeout === undefined ? '' : '（超时 ' + timeout + ' 秒）'
  const zh = '在项目「' + project + '」上通过 root 守卫执行动作「' + action + '」，以项目服务用户身份运行' + zhTail + '。'
  return { reason: en, displayReason: { en, zh } }
}

export function capabilityApprovalText({ project, capability, arg, spec }) {
  const timeout = timeoutOf(spec)
  const root = spec !== undefined && spec !== null && spec.run_as === 'root'
  const tail = timeout === undefined ? '' : ' (timeout ' + timeout + 's)'
  const en = 'Run capability "' + capability + '" with argument "' + arg + '" on project "' + project + '" as ' + (root ? 'root' : 'the project service user') + tail + '.'
  const who = root ? ' root ' : '项目服务用户'
  const zhTail = timeout === undefined ? '' : '（超时 ' + timeout + ' 秒）'
  const zh = '在项目「' + project + '」上执行越界能力「' + capability + '」，参数「' + arg + '」，以' + who + '身份运行' + zhTail + '。'
  return { reason: en, displayReason: { en, zh } }
}
