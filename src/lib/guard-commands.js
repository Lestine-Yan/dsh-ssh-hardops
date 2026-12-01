// guard 命令拼装：登记名与参数已在调用方通过正则校验，这里只做语法拼装。

export const DESCRIBE_COMMAND = 'describe'

export function adminCommand(verb) {
  return 'admin ' + verb
}

export function execRootCommand() {
  return 'exec-root'
}

export function runCommand(action, { arg, lines } = {}) {
  let command = action
  if (arg !== undefined && arg !== null && arg !== '') command += ' --arg ' + arg
  if (lines !== undefined && lines !== null && Number(lines) > 0) {
    const count = Math.floor(Number(lines))
    if (Number.isFinite(count)) command += ' --lines ' + Math.min(Math.max(1, count), 1000)
  }
  return command
}
