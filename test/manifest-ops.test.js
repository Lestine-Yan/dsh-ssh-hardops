import test from 'node:test'
import assert from 'node:assert/strict'
import { parseAllowed, registerPayload, removePayload, SHA_RE } from '../src/lib/manifest-ops.js'

const sha = 'a'.repeat(64)

test('allowed is parsed from a comma list and validated', () => {
  assert.deepEqual(parseAllowed(undefined), [])
  assert.deepEqual(parseAllowed(''), [])
  assert.deepEqual(parseAllowed('git, nginx ,git'), ['git', 'nginx'])
  assert.throws(() => parseAllowed('bad arg'), /invalid allowed argument/)
})

test('a register payload carries the approval-critical fields', () => {
  const payload = registerPayload({ name: 'deploy', source: '.incoming/deploy.sh', sha256: sha, runAs: 'root', allowed: 'git', confirm: true, timeoutSec: 180, justification: 'release' })
  assert.deepEqual(payload, {
    name: 'deploy',
    source: '.incoming/deploy.sh',
    expect_sha256: sha,
    timeout_sec: 180,
    run_as: 'root',
    confirm: true,
    allowed: ['git'],
    justification: 'release',
  })
})

test('a register payload defaults to the service user and no confirmation', () => {
  const payload = registerPayload({ name: 'status', source: '.incoming/status.sh', sha256: sha })
  assert.equal(payload.run_as, 'service_user')
  assert.equal(payload.confirm, false)
  assert.equal(payload.timeout_sec, 120)
  assert.equal(payload.allowed, undefined)
})

test('register rejects bad names, hashes, run_as and timeouts', () => {
  assert.throws(() => registerPayload({ name: 'Bad Name', source: 'x', sha256: sha }), /invalid action name/)
  assert.throws(() => registerPayload({ name: 'ok', source: 'x', sha256: 'zz' }), /invalid sha256/)
  assert.throws(() => registerPayload({ name: 'ok', source: 'x', sha256: sha, runAs: 'nobody' }), /runAs/)
  assert.throws(() => registerPayload({ name: 'ok', source: 'x', sha256: sha, timeoutSec: 0 }), /timeoutSec/)
  assert.throws(() => registerPayload({ name: 'ok', source: '', sha256: sha }), /missing source/)
  assert.equal(SHA_RE.test(sha), true)
})

test('a remove payload only carries the name and an optional reason', () => {
  assert.deepEqual(removePayload({ name: 'deploy' }), { name: 'deploy' })
  assert.deepEqual(removePayload({ name: 'deploy', justification: 'cleanup' }), { name: 'deploy', justification: 'cleanup' })
  assert.throws(() => removePayload({ name: '../etc' }), /invalid action name/)
})
