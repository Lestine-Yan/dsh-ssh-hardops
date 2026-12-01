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
// 已登记的条目默认不审批，这段文案只用在运维标记了 confirm: true 的动作上。
export function actionApprovalText({ project, action, arg, spec }) {
  const timeout = timeoutOf(spec)
  const root = spec !== undefined && spec !== null && spec.run_as === 'root'
  const args = arg === undefined || arg === null ? '' : ' with argument "' + arg + '"'
  const tail = timeout === undefined ? '' : ' (timeout ' + timeout + 's)'
  const who = root ? 'root' : 'the project service user'
  const en = 'Run the registered action "' + action + '"' + args + ' on project "' + project + '" through the root-owned guard as ' + who + tail + '. This action is marked confirm, so it asks every time.'
  const zhArgs = arg === undefined || arg === null ? '' : '，参数「' + arg + '」'
  const zhTail = timeout === undefined ? '' : '（超时 ' + timeout + ' 秒）'
  const zh = '在项目「' + project + '」上通过 root 守卫执行已登记动作「' + action + '」' + zhArgs + '，以' + (root ? ' root ' : '项目服务用户') + '身份运行' + zhTail + '。该动作被标记为需要确认，因此每次都会询问。'
  return { reason: en, displayReason: { en, zh } }
}

function withPreview(line, preview, header) {
  return preview === undefined || preview === '' ? line : line + '\n\n' + header + '\n' + preview
}

// 登记审批必须让人看见要装什么：目标路径、运行身份、参数白名单、哈希与脚本预览。
export function registerApprovalText({ project, payload, target, preview }) {
  const root = payload.run_as === 'root'
  const allowedEn = Array.isArray(payload.allowed) && payload.allowed.length > 0 ? ', allow-list ' + payload.allowed.join(', ') : ''
  const allowedZh = Array.isArray(payload.allowed) && payload.allowed.length > 0 ? '，参数白名单 ' + payload.allowed.join(', ') : ''
  const confirmEn = payload.confirm ? ', confirm every run' : ''
  const confirmZh = payload.confirm ? '，每次执行前确认' : ''
  const en = 'Register "' + payload.name + '" on project "' + project + '": install the script root-owned at ' + target + ', run it as ' + (root ? 'root' : 'the project service user') + ' with a ' + payload.timeout_sec + 's timeout' + allowedEn + confirmEn + ', sha256 ' + payload.expect_sha256 + '.'
  const zh = '把脚本登记为项目「' + project + '」的动作「' + payload.name + '」：由 root 安装到 ' + target + '，以' + (root ? ' root ' : '项目服务用户') + '身份运行，超时 ' + payload.timeout_sec + ' 秒' + allowedZh + confirmZh + '，sha256 ' + payload.expect_sha256 + '。'
  return {
    reason: en,
    displayReason: { en: withPreview(en, preview, '--- script preview ---'), zh: withPreview(zh, preview, '—— 脚本预览 ——') },
  }
}

export function removeApprovalText({ project, name, script }) {
  const target = script === undefined || script === '' ? '' : ' ' + script
  const en = 'Remove "' + name + '" from project "' + project + '" and delete its installed script' + target + '.'
  const zh = '从项目「' + project + '」移除动作「' + name + '」' + (target === '' ? '' : '并删除已安装脚本 ' + target) + '。'
  return { reason: en, displayReason: { en, zh } }
}

// 提权是每次都要人点头的动作：提示里必须出现命令原文与理由。
export function execApprovalText({ project, command, justification }) {
  const shown = command.length > 1500 ? command.slice(0, 1500) + '…（已截断）' : command
  const why = justification === undefined || justification === '' ? '' : ' Reason: ' + justification + '.'
  const whyZh = justification === undefined || justification === '' ? '' : '理由：' + justification + '。'
  const en = 'Run as root on project "' + project + '", outside the project sandbox. Command:\n' + shown + '\n' + why
  const zh = '在项目「' + project + '」上以 root 身份、跳过项目沙箱执行命令：\n' + shown + '\n' + whyZh
  return { reason: en.slice(0, 2000), displayReason: { en, zh } }
}
