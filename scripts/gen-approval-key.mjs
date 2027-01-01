#!/usr/bin/env node
// gen-approval-key.mjs —— 生成本地审批签名密钥对（RSA-3072）。
// 私钥只保存在本地；公钥用 server/add-approval-key.sh 安装到目标主机。
import { generateKeyPairSync } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { approvalKeyId } from '../src/lib/approval-sign.js'

const target = process.argv[2] || path.join(
  process.env.DSH_HOME || path.join(os.homedir(), '.dsh'),
  'dsh-ssh',
  'approval-key.pem',
)
const publicPath = target + '.pub'
if (fs.existsSync(target) || fs.existsSync(publicPath)) {
  console.error('目标文件已存在，拒绝覆盖：' + target)
  process.exit(1)
}
fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 })
const { publicKey, privateKey } = generateKeyPairSync('rsa', {
  modulusLength: 3072,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
})
fs.writeFileSync(target, privateKey, { mode: 0o600, flag: 'wx' })
fs.writeFileSync(publicPath, publicKey, { mode: 0o644 })
console.log('审批私钥：' + target + '（保持 0600，不进入工作区或工具输出）')
console.log('审批公钥：' + publicPath)
console.log('key_id：' + approvalKeyId(publicKey))
console.log('下一步：sudo bash server/add-approval-key.sh ' + publicPath)
