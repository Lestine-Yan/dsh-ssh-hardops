import test from 'node:test'
import assert from 'node:assert/strict'
import { lookup, needsConfirm, checkArgument } from '../src/lib/gate.js'

const spec = {
  commands: {
    deploy: { script: 'deploy.sh', confirm: true, run_as: 'service_user', timeout_sec: 180 },
    status: { script: 'status.sh', confirm: false, run_as: 'service_user', timeout_sec: 30 },
    install_package: { script: 'install_package.sh', confirm: false, run_as: 'root', allowed: ['git', 'nginx'] },
  },
}

test('a registered name resolves and an unknown one does not', () => {
  assert.equal(lookup(spec, 'status').script, 'status.sh')
  assert.equal(lookup(spec, 'nuke'), undefined)
  assert.equal(lookup(null, 'status'), undefined)
  assert.equal(lookup({}, 'status'), undefined)
})

test('confirm is an opt-in exception, absent means no prompt', () => {
  assert.equal(needsConfirm(lookup(spec, 'deploy')), true)
  assert.equal(needsConfirm(lookup(spec, 'status')), false)
  assert.equal(needsConfirm(undefined), false)
})

test('an entry without a whitelist refuses any argument', () => {
  assert.deepEqual(checkArgument(lookup(spec, 'status'), undefined), { ok: true })
  assert.deepEqual(checkArgument(lookup(spec, 'status'), null), { ok: true })
  const refused = checkArgument(lookup(spec, 'status'), 'x')
  assert.equal(refused.ok, false)
  assert.match(refused.reason, /does not take an argument/)
})

test('an entry with a whitelist requires a listed argument', () => {
  const entry = lookup(spec, 'install_package')
  assert.equal(checkArgument(entry, 'git').ok, true)
  assert.match(checkArgument(entry, undefined).reason, /requires an argument/)
  assert.match(checkArgument(entry, 'openssh-server').reason, /not allowed/)
})
