import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { buildArgs, buildSftpArgs } from '../src/lib/ssh.js'
import { STAGING_DIR, batchFor, localDigest, parseVerify, planSource, remotePath, removeBatch, tempName, verifyCommand } from '../src/lib/upload.js'

const profile = { host: 'example.com', user: 'dshagent', keyPath: 'C:/k', port: 2222 }

test('sftp args use -P and the same hardened options as ssh', () => {
  const args = buildSftpArgs(profile)
  assert.deepEqual(args.slice(0, 4), ['-i', 'C:/k', '-P', '2222'])
  assert.ok(args.includes('BatchMode=yes'))
  assert.ok(args.includes('IdentitiesOnly=yes'))
  assert.ok(args.includes('StrictHostKeyChecking=accept-new'))
  assert.ok(args.includes('-b'))
  assert.deepEqual(args.slice(-1), ['dshagent@example.com'])
  assert.ok(!args.includes('-p'), 'sftp must not be given the ssh port flag')
})

test('ssh args keep -p so the two builders cannot be swapped', () => {
  const args = buildArgs(profile, 'id')
  assert.deepEqual(args.slice(2, 4), ['-p', '2222'])
  assert.deepEqual(args.slice(-2), ['dshagent@example.com', 'id'])
})

test('the batch writes a temp name and renames onto the target', () => {
  assert.equal(tempName('app.tgz'), '.dsh-tmp-app.tgz')
  assert.equal(
    batchFor('app.tgz', 'app.tgz'),
    'put app.tgz .dsh-tmp-app.tgz\nrename .dsh-tmp-app.tgz app.tgz\n',
  )
})

test('an unsafe staging name is refused instead of quoted', () => {
  assert.throws(() => batchFor('my file.tgz', 'app.tgz'), /not safe/)
  assert.throws(() => batchFor('app.tgz', '../escape'), /remoteName/)
  assert.throws(() => batchFor('app.tgz', 'dir/app.tgz'), /remoteName/)
})

test('a safe local name is used as is', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-plan-'))
  try {
    const file = path.join(dir, 'app.tgz')
    fs.writeFileSync(file, 'x')
    const plan = planSource(file)
    assert.equal(plan.cwd, dir)
    assert.equal(plan.name, 'app.tgz')
    assert.equal(plan.cleanup, null)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

test('a local name with spaces gets a safe staging link', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-plan-'))
  try {
    const file = path.join(dir, 'my build.tgz')
    fs.writeFileSync(file, 'x')
    const plan = planSource(file)
    assert.match(plan.name, /^[A-Za-z0-9._-]+$/)
    assert.equal(plan.cwd, dir)
    assert.ok(plan.cleanup)
    assert.ok(fs.existsSync(plan.cleanup))
    assert.equal(fs.readFileSync(plan.cleanup, 'utf8'), 'x')
    fs.unlinkSync(plan.cleanup)
    assert.ok(fs.existsSync(file), 'the source file must survive cleanup')
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

test('the local digest streams the file instead of reading it whole', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-digest-'))
  try {
    const file = path.join(dir, 'blob.bin')
    const body = Buffer.alloc(200000, 7)
    fs.writeFileSync(file, body)
    const expected = createHash('sha256').update(body).digest('hex')
    assert.equal(await localDigest(file), expected)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

test('verify output carries the hash and the size', () => {
  const sha = 'a'.repeat(64)
  assert.deepEqual(parseVerify(sha + '\n' + '20971520' + '\n'), { sha256: sha, size: 20971520 })
  assert.deepEqual(parseVerify(sha + '  /www/wwwroot/app/.incoming/app.tgz\n20971520\n'), { sha256: sha, size: 20971520 })
  assert.deepEqual(parseVerify('sha256sum: no such file\n'), { sha256: null, size: null })
  assert.deepEqual(parseVerify(''), { sha256: null, size: null })
})

test('the remote commands only accept a bare file name', () => {
  assert.equal(STAGING_DIR, '/opt/dsh/.incoming')
  assert.equal(remotePath('app.tgz'), '/opt/dsh/.incoming/app.tgz')
  assert.equal(verifyCommand('app.tgz'), 'sha256sum "/opt/dsh/.incoming/app.tgz"; stat -c %s "/opt/dsh/.incoming/app.tgz"')
  assert.equal(removeBatch('app.tgz'), 'rm app.tgz\n')
  assert.throws(() => verifyCommand('a b'), /remoteName/)
  assert.throws(() => removeBatch('../escape'), /remoteName/)
  assert.throws(() => remotePath('..'), /remoteName/)
  assert.throws(() => remotePath('.'), /remoteName/)
})
