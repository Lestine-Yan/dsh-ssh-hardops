// 动作名与能力参数的白名单词法：工具侧先拒绝，服务端 dsh-run 再校验一次。
export const CAPABILITIES = ['install_package', 'script_read', 'read_other_project']
export const ARG_RE = /^[A-Za-z0-9._-]{1,64}$/
export const ACTION_RE = /^[a-z][a-z0-9_-]{0,31}$/
