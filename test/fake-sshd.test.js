import test from 'node:test'
import assert from 'node:assert/strict'
import { buildArgs, redact } from '../src/lib/ssh.js'
import { runCommand } from '../src/lib/guard-commands.js'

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

test('a bare action stays bare', () => {
  assert.equal(runCommand('status'), 'status')
  assert.equal(runCommand('deploy', {}), 'deploy')
  assert.equal(runCommand('deploy', { lines: 0 }), 'deploy')
})

test('an argument and clamped lines follow the action', () => {
  assert.equal(runCommand('install_package', { arg: 'git' }), 'install_package --arg git')
  assert.equal(runCommand('logs', { lines: 400 }), 'logs --lines 400')
  assert.equal(runCommand('logs', { lines: 5000 }), 'logs --lines 1000')
  assert.equal(runCommand('install_package', { arg: 'git', lines: 10 }), 'install_package --arg git --lines 10')
})
