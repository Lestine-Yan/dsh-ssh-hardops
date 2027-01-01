import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { approvalKeyId, canonicalApproval, loadApprovalKey, signApproval, verifyApproval } from '../src/lib/approval-sign.js'

function keyPair() {
  return generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  })
}

test('canonical approval binds host, key, nonce, identity, timeout, command and justification', () => {
  const args = {
    hostId: 'host-12345678', keyId: 'a'.repeat(64), nonce: 'b'.repeat(64),
    as: 'www', timeoutSec: 30, command: 'echo hello', justification: 'probe',
  }
  const canonical = canonicalApproval(args)
  assert.match(canonical, /^dsh-approval-v1\n/)
  assert.match(canonical, /host_id=host-12345678/)
  assert.match(canonical, /command_sha256=[a-f0-9]{64}/)
  assert.match(canonical, /justification_sha256=[a-f0-9]{64}/)
  const changed = canonicalApproval({ ...args, command: 'echo other' })
  assert.notEqual(canonical, changed)
})

test('RSA approval signatures verify and reject modified payloads', () => {
  const { publicKey, privateKey } = keyPair()
  const args = {
    hostId: 'host-12345678', keyId: approvalKeyId(publicKey), nonce: 'b'.repeat(64),
    as: 'www', timeoutSec: 30, command: 'echo hello', justification: 'probe',
  }
  const canonical = canonicalApproval(args)
  const signature = signApproval(privateKey, canonical)
  assert.equal(verifyApproval(publicKey, canonical, signature), true)
  assert.equal(verifyApproval(publicKey, canonical + 'x', signature), false)
  assert.equal(verifyApproval(publicKey, canonical, signApproval(keyPair().privateKey, canonical)), false)
})

test('loadApprovalKey derives a stable key id from a private key file', () => {
  const { publicKey, privateKey } = keyPair()
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-ak-'))
  try {
    const file = path.join(dir, 'approval-key.pem')
    fs.writeFileSync(file, privateKey, { mode: 0o600 })
    const loaded = loadApprovalKey(file)
    assert.equal(loaded.keyId, approvalKeyId(publicKey))
    assert.equal(loaded.publicKeyPem.trim(), publicKey.trim())
    const der = createPublicKey(createPrivateKey(privateKey)).export({ type: 'spki', format: 'der' })
    assert.equal(loaded.keyId, createHash('sha256').update(der).digest('hex'))
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})
