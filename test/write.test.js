import test from 'node:test'
import assert from 'node:assert/strict'
import { validateWriteRequest } from '../src/lib/write.js'

test('write request trims justification and defaults to 120 seconds', () => {
  const request = validateWriteRequest({ command: ' id -u ', as: 'www', justification: '  inspect  ', maxSec: 600 })
  assert.deepEqual(request, { command: ' id -u ', as: 'www', justification: 'inspect', timeout_sec: 120 })
})

test('write timeout is converted from milliseconds and clamped', () => {
  assert.equal(validateWriteRequest({ command: 'id', as: 'www', justification: 'why', timeoutMs: 30000, maxSec: 600 }).timeout_sec, 30)
  assert.equal(validateWriteRequest({ command: 'id', as: 'www', justification: 'why', timeoutMs: 900000, maxSec: 600 }).timeout_sec, 600)
  assert.equal(validateWriteRequest({ command: 'id', as: 'www', justification: 'why', timeoutMs: 900000, maxSec: 60 }).timeout_sec, 60)
  assert.equal(validateWriteRequest({ command: 'id', as: 'www', justification: 'why', timeoutMs: 0, maxSec: 600 }).timeout_sec, 120)
})

test('write request rejects missing command, justification, and invalid identity', () => {
  assert.throws(() => validateWriteRequest({ command: '  ', as: 'www', justification: 'why' }), /missing command/)
  assert.throws(() => validateWriteRequest({ command: 'id', as: 'root;id', justification: 'why' }), /invalid execution identity/)
  assert.throws(() => validateWriteRequest({ command: 'id', as: 'www', justification: '  ' }), /justification is required/)
})

test('write request rejects an oversized command', () => {
  assert.throws(() => validateWriteRequest({ command: 'x'.repeat(16 * 1024 + 1), as: 'www', justification: 'why' }), /command too long/)
})
