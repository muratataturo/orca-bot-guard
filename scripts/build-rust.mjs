import { execFileSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { getNativeBinaryPath, getReleaseTargetTriple } from '../src/core/provisioner.mjs'
import { VERSION } from '../src/core/version.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(__dirname, '..')
const CACHE_ROOT = path.join(os.homedir(), '.cache', 'orca-bot-guard')
const TARGET_DIR = process.env.CARGO_TARGET_DIR || path.join(CACHE_ROOT, 'cargo-target')
const DIST_DIR = process.env.ORCA_BOT_GUARD_DIST_DIR || path.join(CACHE_ROOT, 'dist')
fs.mkdirSync(TARGET_DIR, { recursive: true, mode: 0o700 })

const doPackage = process.argv.includes('--package')
const doInstall = process.argv.includes('--install')

execFileSync('cargo', ['build', '--release', '--manifest-path', 'rust/Cargo.toml'], {
  cwd: ROOT,
  env: { ...process.env, CARGO_TARGET_DIR: TARGET_DIR },
  stdio: 'inherit'
})

const binName = process.platform === 'win32' ? 'orca-bot-guard.exe' : 'orca-bot-guard'
const builtBin = path.join(TARGET_DIR, 'release', binName)
if (!fs.existsSync(builtBin)) {
  throw new Error(`Built binary missing at ${builtBin}`)
}
const size = fs.statSync(builtBin).size
console.log(`Built ${builtBin} (${(size / 1024 / 1024).toFixed(2)} MiB)`)

if (doInstall) {
  const dst = getNativeBinaryPath()
  fs.mkdirSync(path.dirname(dst), { recursive: true, mode: 0o755 })
  const tmp = `${dst}.tmp-${process.pid}`
  fs.copyFileSync(builtBin, tmp)
  fs.chmodSync(tmp, 0o755)
  fs.renameSync(tmp, dst)
  console.log(`Installed native binary to ${dst}`)
}

if (doPackage) {
  const triple = getReleaseTargetTriple()
  if (!triple) throw new Error(`Unsupported target triple for ${process.platform}/${process.arch}`)
  fs.mkdirSync(DIST_DIR, { recursive: true, mode: 0o700 })
  const archiveName = `orca-bot-guard-v${VERSION}-${triple}.tar.gz`
  const archivePath = path.join(DIST_DIR, archiveName)
  execFileSync('tar', ['-czf', archivePath, '-C', path.dirname(builtBin), binName], { stdio: 'inherit' })
  const hash = crypto.createHash('sha256').update(fs.readFileSync(archivePath)).digest('hex')
  const sumsPath = path.join(DIST_DIR, 'SHA256SUMS.txt')
  fs.writeFileSync(sumsPath, `${hash}  ${archiveName}\n`, 'utf8')
  console.log(`Packaged ${archivePath}`)
  console.log(`SHA-256: ${hash}`)
}
