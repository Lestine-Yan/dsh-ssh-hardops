import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { loadProfiles, getHost } from '../src/lib/ssh.js'

function withProfiles(content, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-prof-'))
  const file = path.join(dir, 'profiles.json')
  fs.writeFileSync(file, JSON.stringify(content))
  try { return fn(file) } finally { fs.rmSync(dir, { recursive: true, force: true }) }
}

test('hosts profiles load a single SSH key per host', () => {
  withProfiles({
    hosts: { prod: { host: '203.0.113.10', user: 'dshagent', keyPath: 'C:/k/prod' } },
  }, (file) => {
    const profiles = loadProfiles(file)
    assert.equal(profiles.hosts.prod.host, '203.0.113.10')
    assert.equal(getHost(file, 'prod').keyPath, 'C:/k/prod')
  })
})

test('legacy per-project profiles fail with migration guidance', () => {
  withProfiles({
    projects: { demo: { host: 'example.com', user: 'dshagent', keyPath: 'C:/k' } },
  }, (file) => {
    assert.throws(() => loadProfiles(file), /legacy per-project profiles/)
    assert.throws(() => getHost(file, 'demo'), /legacy per-project profiles/)
  })
})

test('unknown host is rejected', () => {
  withProfiles({ hosts: {} }, (file) => {
    assert.throws(() => getHost(file, 'missing'), /unknown host/)
  })
})
