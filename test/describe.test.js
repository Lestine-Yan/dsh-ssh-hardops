import test from 'node:test'
import assert from 'node:assert/strict'
import { createManifestReader } from '../src/lib/describe.js'

function counter(spec) {
  const calls = []
  return {
    calls,
    readManifest: async (project) => { calls.push(project); return spec },
  }
}

test('a manifest is read once inside the ttl window', async () => {
  const source = counter({ actions: {} })
  let clock = 0
  const reader = createManifestReader({ readManifest: source.readManifest, ttlSec: 60, now: () => clock })
  const first = await reader.get('demo')
  clock = 30_000
  const second = await reader.get('demo')
  assert.equal(second, first)
  assert.deepEqual(source.calls, ['demo'])
})

test('an expired entry is read again', async () => {
  const source = counter({ actions: {} })
  let clock = 0
  const reader = createManifestReader({ readManifest: source.readManifest, ttlSec: 60, now: () => clock })
  await reader.get('demo')
  clock = 60_001
  await reader.get('demo')
  assert.deepEqual(source.calls, ['demo', 'demo'])
})

test('concurrent readers share one in-flight request', async () => {
  const calls = []
  let release
  const gate = new Promise((resolve) => { release = resolve })
  const reader = createManifestReader({
    readManifest: async (project) => { calls.push(project); await gate; return { actions: {} } },
    ttlSec: 60,
  })
  const both = Promise.all([reader.get('demo'), reader.get('demo'), reader.get('demo')])
  release()
  const [a, b, c] = await both
  assert.equal(a, b)
  assert.equal(b, c)
  assert.deepEqual(calls, ['demo'])
})

test('a failed read is not cached and can be retried', async () => {
  let attempt = 0
  const reader = createManifestReader({
    readManifest: async () => {
      attempt += 1
      if (attempt === 1) throw new Error('manifest describe failed')
      return { actions: {} }
    },
    ttlSec: 60,
  })
  await assert.rejects(reader.get('demo'), /manifest describe failed/)
  assert.deepEqual(await reader.get('demo'), { actions: {} })
  assert.equal(attempt, 2)
})

test('invalidate forces the next read and projects stay independent', async () => {
  const source = counter({ actions: {} })
  const reader = createManifestReader({ readManifest: source.readManifest, ttlSec: 60 })
  await reader.get('demo')
  await reader.get('other')
  reader.invalidate('demo')
  await reader.get('demo')
  await reader.get('other')
  assert.deepEqual(source.calls, ['demo', 'other', 'demo'])
})

test('ttlSec 0 always reads but still coalesces a pending read', async () => {
  const calls = []
  let release
  const gate = new Promise((resolve) => { release = resolve })
  const reader = createManifestReader({
    readManifest: async (project) => { calls.push(project); await gate; return { actions: {} } },
    ttlSec: 0,
  })
  const both = Promise.all([reader.get('demo'), reader.get('demo')])
  release()
  await both
  await reader.get('demo')
  assert.deepEqual(calls, ['demo', 'demo'])
})
