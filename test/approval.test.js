import test from 'node:test'
import assert from 'node:assert/strict'
import {
  OUTCOMES, askApproval, approvalNote, statusOf, denialResult, writeApprovalText,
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
  const result = await askApproval(approver, { agent, callId, signal, toolName: 'ssh_exec_write', reason: 'r', displayReason: { en: 'e', zh: 'z' } })
  assert.equal(result.outcome, 'allowed-once')
  assert.equal(result.note, undefined)
  assert.deepEqual(approver.seen, [{ agent, toolName: 'ssh_exec_write', callId, reason: 'r', displayReason: { en: 'e', zh: 'z' }, signal }])
})

test('optional request fields are omitted instead of serialized as undefined', async () => {
  const approver = approverReturning('allowed-once')
  await askApproval(approver, { agent, toolName: 'ssh_exec_write' })
  assert.deepEqual(Object.keys(approver.seen[0]).sort(), ['agent', 'toolName'])
})

for (const outcome of ['rejected', 'cancelled', 'unavailable']) {
  test(outcome + ' is returned verbatim', async () => {
    const result = await askApproval(approverReturning(outcome), { agent, toolName: 'ssh_exec_write' })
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
  const result = await askApproval(approverReturning('allowed'), { agent, toolName: 'ssh_exec_write' })
  assert.equal(result.outcome, 'unavailable')
  assert.match(result.note, /closed vocabulary/)
})

test('a missing approval service fails closed without asking anyone', async () => {
  for (const approver of [undefined, null, {}, { request: 'nope' }]) {
    const result = await askApproval(approver, { agent, toolName: 'ssh_exec_write' })
    assert.equal(result.outcome, 'unavailable')
    assert.match(result.note, /no DSH approval answerer/)
  }
})

test('a call without an agent fails closed', async () => {
  const approver = approverReturning('allowed-once')
  const result = await askApproval(approver, { toolName: 'ssh_exec_write' })
  assert.equal(result.outcome, 'unavailable')
  assert.match(result.note, /no agent/)
  assert.equal(approver.seen.length, 0)
})

test('an already aborted signal is cancelled without asking', async () => {
  const approver = approverReturning('allowed-once')
  const controller = new AbortController()
  controller.abort()
  const result = await askApproval(approver, { agent, signal: controller.signal, toolName: 'ssh_exec_write' })
  assert.equal(result.outcome, 'cancelled')
  assert.equal(approver.seen.length, 0)
})

test('a throwing approval service fails closed', async () => {
  const approver = { request: async () => { throw new Error('boom') } }
  const result = await askApproval(approver, { agent, toolName: 'ssh_exec_write' })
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
  const result = denialResult('rejected', { host: 'prod-web', as: 'www' })
  assert.deepEqual(result, { ok: false, status: 'denied', approval: 'rejected', note: approvalNote('rejected'), host: 'prod-web', as: 'www' })
  const overridden = denialResult('cancelled', { note: 'cancelled before the guard ran' })
  assert.equal(overridden.note, 'cancelled before the guard ran')
})

test('write approval text shows host, identity, command, reason and timeout', () => {
  const text = writeApprovalText({
    host: 'prod-web', as: 'www', command: 'cat /opt/dsh/.incoming/a > /srv/app/a',
    justification: 'update config', timeoutSec: 120,
  })
  assert.match(text.reason, /prod-web/)
  assert.match(text.reason, /as www/)
  assert.match(text.reason, /persistently modify/)
  assert.match(text.reason, /cat \/opt\/dsh\/\.incoming\/a/)
  assert.match(text.reason, /update config/)
  assert.match(text.reason, /120s/)
  assert.match(text.reason, /from \/opt\/dsh/)
  assert.match(text.displayReason.zh, /主机「prod-web」/)
  assert.match(text.displayReason.zh, /www/)
  assert.match(text.displayReason.zh, /默认工作目录 \/opt\/dsh/)
  assert.match(text.displayReason.zh, /持久修改/)
  assert.match(text.displayReason.zh, /120 秒/)
})

test('write approval text truncates a huge command', () => {
  const text = writeApprovalText({ host: 'prod-web', as: 'root', command: 'x'.repeat(4000), justification: 'why' })
  assert.match(text.displayReason.en, /已截断/)
  assert.ok(text.reason.length <= 2000)
})
