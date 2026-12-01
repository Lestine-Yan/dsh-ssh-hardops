import test from 'node:test'
import assert from 'node:assert/strict'
import {
  OUTCOMES, askApproval, approvalNote, statusOf, denialResult,
  actionApprovalText,
  registerApprovalText,
  removeApprovalText,
  execApprovalText,
} from '../src/lib/approval.js'

const agent = { id: 'agent-1' }
const callId = 'call-1'
const signal = new AbortController().signal

function approverReturning(outcome) {
  const seen = []
  return {
    seen,
    request: async (req) => { seen.push(req); return outcome },
  }
}

test('allowed-once is the only grant and carries the full request', async () => {
  const approver = approverReturning('allowed-once')
  const result = await askApproval(approver, { agent, callId, signal, toolName: 'ssh_project_run', reason: 'r', displayReason: { en: 'e', zh: 'z' } })
  assert.equal(result.outcome, 'allowed-once')
  assert.equal(result.note, undefined)
  assert.deepEqual(approver.seen, [{ agent, toolName: 'ssh_project_run', callId, reason: 'r', displayReason: { en: 'e', zh: 'z' }, signal }])
})

test('optional request fields are omitted instead of serialized as undefined', async () => {
  const approver = approverReturning('allowed-once')
  await askApproval(approver, { agent, toolName: 'ssh_project_run' })
  assert.deepEqual(Object.keys(approver.seen[0]).sort(), ['agent', 'toolName'])
})

for (const outcome of ['rejected', 'cancelled', 'unavailable']) {
  test(outcome + ' is returned verbatim', async () => {
    const result = await askApproval(approverReturning(outcome), { agent, toolName: 'ssh_project_run' })
    assert.equal(result.outcome, outcome)
  })
}

test('a denial result always carries an explanation, even without a requester note', () => {
  for (const outcome of ['rejected', 'cancelled', 'unavailable']) {
    assert.equal(denialResult(outcome).note, approvalNote(outcome))
  }
  assert.match(denialResult('rejected').note, /not approved/)
})

test('an outcome outside the closed vocabulary fails closed to unavailable', async () => {
  const result = await askApproval(approverReturning('allowed'), { agent, toolName: 'ssh_project_run' })
  assert.equal(result.outcome, 'unavailable')
  assert.match(result.note, /closed vocabulary/)
})

test('a missing approval service fails closed without asking anyone', async () => {
  for (const approver of [undefined, null, {}, { request: 'nope' }]) {
    const result = await askApproval(approver, { agent, toolName: 'ssh_project_run' })
    assert.equal(result.outcome, 'unavailable')
    assert.match(result.note, /no DSH approval answerer/)
  }
})

test('a call without an agent fails closed', async () => {
  const approver = approverReturning('allowed-once')
  const result = await askApproval(approver, { toolName: 'ssh_project_run' })
  assert.equal(result.outcome, 'unavailable')
  assert.match(result.note, /no agent/)
  assert.equal(approver.seen.length, 0)
})

test('an already aborted signal is cancelled without asking', async () => {
  const approver = approverReturning('allowed-once')
  const controller = new AbortController()
  controller.abort()
  const result = await askApproval(approver, { agent, signal: controller.signal, toolName: 'ssh_project_run' })
  assert.equal(result.outcome, 'cancelled')
  assert.equal(approver.seen.length, 0)
})

test('a throwing approval service fails closed', async () => {
  const approver = { request: async () => { throw new Error('boom') } }
  const result = await askApproval(approver, { agent, toolName: 'ssh_project_run' })
  assert.equal(result.outcome, 'unavailable')
  assert.match(result.note, /failed before it produced an outcome/)
})

test('status mapping separates denial from cancellation and unavailability', () => {
  assert.equal(statusOf('rejected'), 'denied')
  assert.equal(statusOf('cancelled'), 'cancelled')
  assert.equal(statusOf('unavailable'), 'unavailable')
  assert.equal(statusOf('rogue'), 'unavailable')
  assert.equal(OUTCOMES.length, 4)
})

test('denialResult is a JSON-safe failure that keeps extra fields', () => {
  const result = denialResult('rejected', { project: 'demo', action: 'deploy' })
  assert.deepEqual(result, { ok: false, status: 'denied', approval: 'rejected', note: approvalNote('rejected'), project: 'demo', action: 'deploy' })
  const overridden = denialResult('cancelled', { note: 'cancelled before the guard ran' })
  assert.equal(overridden.note, 'cancelled before the guard ran')
})

test('confirm approval text explains the target and stays localized', () => {
  const text = actionApprovalText({ project: 'demo', action: 'deploy', spec: { confirm: true, timeout_sec: 180, run_as: 'service_user' } })
  assert.match(text.reason, /deploy/)
  assert.match(text.reason, /demo/)
  assert.match(text.reason, /180s/)
  assert.match(text.reason, /service user/)
  assert.equal(text.displayReason.en, text.reason)
  assert.match(text.displayReason.zh, /deploy/)
  assert.match(text.displayReason.zh, /180 秒/)
})

test('register approval text shows target, identity, whitelist and preview', () => {
  const sha = 'a'.repeat(64)
  const text = registerApprovalText({
    project: 'demo',
    payload: { name: 'deploy', run_as: 'root', timeout_sec: 180, confirm: true, allowed: ['git'], expect_sha256: sha },
    target: '/opt/dsh/projects/demo/deploy.sh',
    preview: '#!/bin/bash\necho hi',
  })
  assert.match(text.reason, /Register "deploy"/)
  assert.match(text.reason, /root/)
  assert.match(text.reason, /allow-list git/)
  assert.match(text.reason, /confirm every run/)
  assert.match(text.reason, new RegExp(sha))
  assert.doesNotMatch(text.reason, /echo hi/)
  assert.match(text.displayReason.en, /script preview/)
  assert.match(text.displayReason.en, /echo hi/)
  assert.match(text.displayReason.zh, /脚本预览/)
  assert.match(text.displayReason.zh, /root/)
})

test('exec approval text shows the command and the reason', () => {
  const text = execApprovalText({ project: 'demo', command: 'id -u', justification: 'probe identity' })
  assert.match(text.reason, /root/)
  assert.match(text.reason, /id -u/)
  assert.match(text.reason, /probe identity/)
  assert.match(text.displayReason.zh, /root/)
  assert.match(text.displayReason.zh, /id -u/)
  assert.match(text.displayReason.zh, /probe identity/)
})

test('exec approval text truncates a huge command', () => {
  const text = execApprovalText({ project: 'demo', command: 'x'.repeat(3000) })
  assert.match(text.displayReason.en, /truncated|已截断/)
  assert.ok(text.reason.length <= 2000)
})

test('remove approval text names the script to delete', () => {
  const text = removeApprovalText({ project: 'demo', name: 'deploy', script: '/opt/dsh/projects/demo/deploy.sh' })
  assert.match(text.reason, /Remove "deploy"/)
  assert.match(text.reason, /deploy\.sh/)
  assert.match(text.displayReason.zh, /deploy/)
})

test('confirm approval text carries the argument and the root identity', () => {
  const text = actionApprovalText({ project: 'demo', action: 'install_package', arg: 'git', spec: { run_as: 'root', timeout_sec: 300 } })
  assert.match(text.reason, /install_package/)
  assert.match(text.reason, /"git"/)
  assert.match(text.reason, /as root/)
  assert.match(text.displayReason.zh, /git/)
  assert.match(text.displayReason.zh, /root/)
})
