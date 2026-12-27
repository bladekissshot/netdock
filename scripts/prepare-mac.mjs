import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'

if (process.arch !== 'arm64') throw new Error('此构建使用 Apple Silicon 版 sing-box')
const folder = 'src-tauri/gen'
const name = 'sing-box-1.13.14-darwin-arm64'
const archive = join(folder, name + '.tar.gz')
const core = join(folder, name, 'sing-box')
const checksum = '73e8967b0fc08e17bce4263ca56ebc394822401a16497a1c4e02316c888202ab'
const binary = '813d8effd02a19572a8d75aef29fc073101404ca535b2496be86f21827c7684d'
const digest = path => createHash('sha256').update(readFileSync(path)).digest('hex')

if (!existsSync(core) || digest(core) !== binary || !existsSync(join(folder, name, 'LICENSE'))) {
  mkdirSync(folder, { recursive: true })
  if (!existsSync(archive) || digest(archive) !== checksum) {
    const url = 'https://github.com/SagerNet/sing-box/releases/download/v1.13.14/' + name + '.tar.gz'
    execFileSync('/usr/bin/curl', ['-q', '-fL', '--proto', '=https', '--retry', '2', '-o', archive, url], { stdio: 'inherit' })
  }
  if (digest(archive) !== checksum) {
    rmSync(archive)
    throw new Error('sing-box 压缩包 SHA-256 不匹配')
  }
  execFileSync('/usr/bin/tar', ['-xzf', archive, '-C', folder])
  if (digest(core) !== binary) throw new Error('sing-box 可执行文件 SHA-256 不匹配')
}
