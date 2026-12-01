// guard 命令拼装：动作名与能力参数已在调用方通过正则校验，这里只做语法拼装。

export const DESCRIBE_COMMAND = 'describe'

export function actionCommand(action, lines) {
  if (action === 'logs' && lines !== undefined && lines !== null && Number(lines) > 0) {
    const count = Math.floor(Number(lines))
    if (Number.isFinite(count)) return 'logs --lines ' + Math.min(Math.max(1, count), 1000)
  }
  return action
}

export function capabilityCommand(capability, arg) {
  return 'cap ' + capability + ' ' + arg
}
