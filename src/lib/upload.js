import { createHash, randomBytes } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export const REMOTE_NAME_RE = /^(?!\.{1,2}$)[A-Za-z0-9._-]{1,128}$/
const SAFE_NAME_RE = /^[A-Za-z0-9._-]{1,128}$/
export const TMP_PREFIX = '.dsh-tmp-'
export const STAGING_DIR = '/opt/dsh/.incoming'

export function tempName(remoteName) {
  return TMP_PREFIX + remoteName
}

// sftp 批处理命令：先写临时名再 rename，失败时正式文件不会被破坏。
// sftp 的批处理解析器不保证支持引号，所以两个参数都必须是安全字符集内的裸文件名。
export function batchFor(localName, remoteName) {
  if (!SAFE_NAME_RE.test(localName)) throw new Error('local staging name is not safe: ' + localName)
  if (!REMOTE_NAME_RE.test(remoteName)) throw new Error('invalid remoteName: ' + remoteName)
  const tmp = tempName(remoteName)
  return 'put ' + localName + ' ' + tmp + '\nrename ' + tmp + ' ' + remoteName + '\n'
}

// 本地名含空格或非 ASCII 时，先落一个安全别名再上传：硬链接优先，跨卷时退化为复制。
export function planSource(localPath) {
  const dir = path.dirname(localPath)
  const base = path.basename(localPath)
  if (SAFE_NAME_RE.test(base)) return { cwd: dir, name: base, cleanup: null }
  const staged = path.join(dir, '.dsh-up-' + randomBytes(6).toString('hex'))
  try {
    fs.linkSync(localPath, staged)
    return { cwd: dir, name: path.basename(staged), cleanup: staged }
  } catch {
    const tmp = path.join(os.tmpdir(), 'dsh-up-' + randomBytes(6).toString('hex'))
    fs.copyFileSync(localPath, tmp)
    return { cwd: path.dirname(tmp), name: path.basename(tmp), cleanup: tmp }
  }
}

export async function localDigest(file) {
  return await new Promise((resolve, reject) => {
    const hash = createHash('sha256')
    const stream = fs.createReadStream(file)
    stream.on('data', (chunk) => hash.update(chunk))
    stream.on('error', reject)
    stream.on('end', () => resolve(hash.digest('hex')))
  })
}

export function remotePath(remoteName) {
  if (!REMOTE_NAME_RE.test(remoteName)) throw new Error('invalid remoteName: ' + remoteName)
  return STAGING_DIR + '/' + remoteName
}

export function verifyCommand(remoteName) {
  const target = '"' + remotePath(remoteName) + '"'
  return 'sha256sum ' + target + '; stat -c %s ' + target
}

export function removeBatch(remoteName) {
  if (!REMOTE_NAME_RE.test(remoteName)) throw new Error('invalid remoteName: ' + remoteName)
  return 'rm ' + remoteName + '\n'
}

export function parseVerify(stdout) {
  const lines = String(stdout || '').trim().split('\n')
  // sha256sum 的默认输出是「摘要 + 两个空格 + 文件名」，只取第一列。
  const sha = ((lines[0] || '').trim().split(/\s+/)[0] || '')
  const size = parseInt((lines[1] || '').trim(), 10)
  return {
    sha256: /^[0-9a-f]{64}$/.test(sha) ? sha : null,
    size: Number.isFinite(size) && size >= 0 ? size : null,
  }
}
