import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'

export function approvalKeyId(publicKeyPem) {
  const key = createPublicKey(publicKeyPem)
  const der = key.export({ type: 'spki', format: 'der' })
  return createHash('sha256').update(der).digest('hex')
}

export function loadApprovalKey(filePath) {
  const privateKeyPem = readFileSync(filePath, 'utf8')
  const privateKey = createPrivateKey(privateKeyPem)
  const publicKey = createPublicKey(privateKey)
  if (publicKey.asymmetricKeyType !== 'rsa') {
    throw new Error('approval key must be an RSA key')
  }
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' })
  return { privateKeyPem, publicKeyPem, keyId: approvalKeyId(publicKeyPem) }
}

function sha256(text) {
  return createHash('sha256').update(Buffer.from(text, 'utf8')).digest('hex')
}

export function canonicalApproval({ hostId, keyId, nonce, as, timeoutSec, command, justification }) {
  return (
    'dsh-approval-v1\n' +
    'host_id=' + hostId + '\n' +
    'key_id=' + keyId + '\n' +
    'nonce=' + nonce + '\n' +
    'as=' + as + '\n' +
    'timeout_sec=' + String(timeoutSec) + '\n' +
    'command_sha256=' + sha256(command) + '\n' +
    'justification_sha256=' + sha256(justification) + '\n'
  )
}

export function signApproval(privateKeyPem, canonical) {
  return sign('sha256', Buffer.from(canonical, 'utf8'), createPrivateKey(privateKeyPem)).toString('base64')
}

export function verifyApproval(publicKeyPem, canonical, signatureB64) {
  return verify(
    'sha256',
    Buffer.from(canonical, 'utf8'),
    createPublicKey(publicKeyPem),
    Buffer.from(signatureB64, 'base64'),
  )
}
