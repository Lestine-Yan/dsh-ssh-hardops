import test from 'node:test'
import assert from 'node:assert/strict'
import { decideAction, decideCapability } from '../src/lib/gate.js'

const spec = {
  actions: {
    deploy: { confirm: true, timeout_sec: 180 },
    status: { confirm: false, timeout_sec: 30 },
    legacy: { timeout_sec: 60 },
  },
  capabilities: {
    install_package: { allowed: ['nginx', 'redis'], run_as: 'root' },
  },
}

test('unknown metadata falls back to asking, never to allowing', () => {
  assert.deepEqual(decideAction(null, 'deploy'), { kind: 'ask' })
  assert.deepEqual(decideAction(undefined, 'status'), { kind: 'ask' })
})

test('a confirm action asks and an explicit false skips the prompt', () => {
  assert.deepEqual(decideAction(spec, 'deploy'), { kind: 'ask' })
  assert.deepEqual(decideAction(spec, 'status'), { kind: 'allow' })
})

test('a missing confirm field defaults to asking', () => {
  assert.deepEqual(decideAction(spec, 'legacy'), { kind: 'ask' })
})

test('an action outside the manifest is denied before any prompt', () => {
  const gate = decideAction(spec, 'nuke')
  assert.equal(gate.kind, 'deny')
  assert.match(gate.reason, /action not registered/)
})

test('capability lexical checks run before metadata', () => {
  const unsupported = decideCapability(null, 'format_disk', 'x')
  assert.equal(unsupported.kind, 'deny')
  const badArg = decideCapability(null, 'install_package', '../../etc/passwd')
  assert.equal(badArg.kind, 'deny')
  assert.match(badArg.reason, /invalid capability argument/)
})

test('a whitelisted capability argument asks', () => {
  assert.deepEqual(decideCapability(spec, 'install_package', 'nginx'), { kind: 'ask' })
})

test('a capability missing from the manifest is denied without a prompt', () => {
  const gate = decideCapability(spec, 'script_read', 'deploy.sh')
  assert.equal(gate.kind, 'deny')
  assert.match(gate.reason, /capability not registered/)
})

test('an argument outside the whitelist is denied without a prompt', () => {
  const gate = decideCapability(spec, 'install_package', 'openssh-server')
  assert.equal(gate.kind, 'deny')
  assert.match(gate.reason, /argument not allowed/)
})

test('unknown capability metadata asks only after lexical validation', () => {
  assert.deepEqual(decideCapability(null, 'install_package', 'nginx'), { kind: 'ask' })
})
