import test from 'node:test'
import assert from 'node:assert/strict'
import { validateEscalationArgs, execRootPayload, STANDING_MODE } from '../src/lib/escalation.js'

test('omitting both fields keeps the sandbox', () => {
  assert.deepEqual(validateEscalationArgs(undefined, undefined), { escalate: false })
  assert.deepEqual(validateEscalationArgs(null, undefined), { escalate: false })
})

test('a justification without a mode is rejected', () => {
  assert.throws(() => validateEscalationArgs(undefined, 'because'), /justification requires sandbox_permissions/)
})

test('repeating the standing mode does not escalate', () => {
  assert.deepEqual(validateEscalationArgs(STANDING_MODE, undefined), { escalate: false })
  assert.deepEqual(validateEscalationArgs(STANDING_MODE, 'legacy note'), { escalate: false })
})

test('requesting root requires a non-empty justification', () => {
  assert.throws(() => validateEscalationArgs('root', undefined), /requires a justification/)
  assert.throws(() => validateEscalationArgs('root', '   '), /requires a justification/)
  assert.deepEqual(validateEscalationArgs('root', '  install nginx  '), { escalate: true, mode: 'root', justification: 'install nginx' })
})

test('an unknown mode is rejected', () => {
  assert.throws(() => validateEscalationArgs('danger-full-access', 'why'), /unsupported sandbox_permissions/)
})

test('the exec-root payload converts ms to clamped seconds', () => {
  assert.deepEqual(execRootPayload({ command: 'id -u', timeoutMs: 30000 }), { command: 'id -u', timeout_sec: 30 })
  assert.deepEqual(execRootPayload({ command: 'id -u', timeoutMs: 900000, justification: 'probe' }), { command: 'id -u', timeout_sec: 600, justification: 'probe' })
  assert.deepEqual(execRootPayload({ command: 'id -u' }), { command: 'id -u', timeout_sec: 120 })
})

test('the exec-root payload rejects empty and oversized commands', () => {
  assert.throws(() => execRootPayload({ command: '   ' }), /missing command/)
  assert.throws(() => execRootPayload({ command: 'x'.repeat(16 * 1024 + 1) }), /command too long/)
})
