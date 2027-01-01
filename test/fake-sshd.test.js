import test from 'node:test'
import assert from 'node:assert/strict'
import { buildArgs, redact } from '../src/lib/ssh.js'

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
