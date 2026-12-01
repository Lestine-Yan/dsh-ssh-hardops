import test from 'node:test'
import assert from 'node:assert/strict'
import { buildArgs, redact } from '../src/lib/ssh.js'
import { actionCommand, capabilityCommand, DESCRIBE_COMMAND } from '../src/lib/guard-commands.js'

test('buildArgs pins key, port and no prompts', () => {
  const args = buildArgs({ host: 'example.com', user: 'dshagent', keyPath: 'C:/k', port: 2222 }, 'id')
  assert.deepEqual(args.slice(0, 2), ['-i', 'C:/k'])
  assert.ok(args.includes('BatchMode=yes'))
  assert.ok(args.includes('IdentitiesOnly=yes'))
  assert.ok(args.includes('StrictHostKeyChecking=accept-new'))
  assert.deepEqual(args.slice(-2), ['dshagent@example.com', 'id'])
})

test('buildArgs rejects incomplete profile', () => {
  assert.throws(() => buildArgs({ host: 'h', user: 'u' }, 'id'), /keyPath/)
})

test('redact removes secrets but keeps error text', () => {
  assert.equal(redact('password=hunter2'), 'password=[REDACTED]')
  assert.match(redact('/etc/passwd: Read-only file system'), /Read-only file system/)
  assert.doesNotMatch(redact('sk-abcdefghijklmnop'), /sk-abcdef/)
})

test('logs carries a clamped --lines and other actions stay bare', () => {
  assert.equal(actionCommand('logs', 400), 'logs --lines 400')
  assert.equal(actionCommand('logs', 5000), 'logs --lines 1000')
  assert.equal(actionCommand('logs', 0), 'logs')
  assert.equal(actionCommand('logs'), 'logs')
  assert.equal(actionCommand('deploy', 400), 'deploy')
  assert.equal(actionCommand('status'), 'status')
})

test('capability commands carry the capability and its argument', () => {
  assert.equal(capabilityCommand('install_package', 'nginx'), 'cap install_package nginx')
  assert.equal(capabilityCommand('script_read', 'deploy.sh'), 'cap script_read deploy.sh')
})

test('describe is a fixed read-only guard command', () => {
  assert.equal(DESCRIBE_COMMAND, 'describe')
})
