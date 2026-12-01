// 登记名与参数的白名单词法：工具侧先拒绝，服务端 dsh-run 再校验一次。
export const ACTION_RE = /^[a-z][a-z0-9_-]{0,31}$/
export const ARG_RE = /^[A-Za-z0-9._-]{1,64}$/
