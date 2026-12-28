import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(__dirname, '..')
const CARGO_TARGET_DIR = process.env.CARGO_TARGET_DIR || path.join(os.homedir(), '.cache', 'orca-bot-guard', 'cargo-target')
fs.mkdirSync(CARGO_TARGET_DIR, { recursive: true, mode: 0o700 })

const version = process.argv[2]
if (!version || !/^\d+\.\d+\.\d+$/.test(version)) {
  console.error('Usage: node scripts/release.mjs <X.Y.Z> [--tag]')
  process.exit(1)
}
const doTag = process.argv.includes('--tag')

// 1. Update orca-plugin.json
const manifestPath = path.join(ROOT, 'orca-plugin.json')
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
manifest.version = version
fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8')

// 2. Update package.json
const pkgPath = path.join(ROOT, 'package.json')
const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'))
pkg.version = version
fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n', 'utf8')

// 3. Update src/core/version.mjs
const verPath = path.join(ROOT, 'src', 'core', 'version.mjs')
fs.writeFileSync(verPath, `export const VERSION = '${version}'\n`, 'utf8')

// 4. Update rust/Cargo.toml version lockstep
const cargoPath = path.join(ROOT, 'rust', 'Cargo.toml')
const cargoTxt = fs.readFileSync(cargoPath, 'utf8')
fs.writeFileSync(
  cargoPath,
  cargoTxt.replace(/^version\s*=\s*"[^"]+"/m, `version = "${version}"`),
  'utf8'
)

// 4b. Update NATIVE_RELEASE_TAG in src/core/provisioner.mjs (RELEASE_ARCHIVE_SHA256 is pinned after Release Binaries completes)
const provPath = path.join(ROOT, 'src', 'core', 'provisioner.mjs')
const provTxt = fs.readFileSync(provPath, 'utf8')
fs.writeFileSync(
  provPath,
  provTxt.replace(/^export const NATIVE_RELEASE_TAG = 'native-v[^']+'/m, `export const NATIVE_RELEASE_TAG = 'native-v${version}'`),
  'utf8'
)

// 5. Build & verify Rust + Node + Orca plugin checks
execFileSync('cargo', ['test', '--manifest-path', 'rust/Cargo.toml'], {
  cwd: ROOT,
  env: { ...process.env, CARGO_TARGET_DIR },
  stdio: 'inherit'
})
execFileSync('cargo', ['build', '--release', '--manifest-path', 'rust/Cargo.toml'], {
  cwd: ROOT,
  env: { ...process.env, CARGO_TARGET_DIR },
  stdio: 'inherit'
})
execFileSync(process.execPath, ['--test', 'test/defense-in-depth.test.mjs', 'test/rust-parity.test.mjs'], {
  cwd: ROOT,
  stdio: 'inherit'
})
execFileSync('orca', ['plugin', 'validate', '.', '--json'], { cwd: ROOT, stdio: 'inherit' })
execFileSync('orca', ['plugin', 'test', '.', '--json'], { cwd: ROOT, stdio: 'inherit' })
execFileSync('orca', ['plugin', 'check', '.', '--json'], { cwd: ROOT, stdio: 'inherit' })

console.log(`Updated version lockstep to ${version} and verified Rust + Node + Orca plugin checks.`)

if (doTag) {
  execFileSync('git', ['add', 'orca-plugin.json', 'package.json', 'src/core/version.mjs', 'rust/Cargo.toml'], {
    cwd: ROOT,
    stdio: 'inherit'
  })
  execFileSync('git', ['commit', '-m', `chore: release v${version}`], { cwd: ROOT, stdio: 'inherit' })
  execFileSync('git', ['tag', '-a', `v${version}`, '-m', `v${version}`], { cwd: ROOT, stdio: 'inherit' })
  console.log(`Created commit and tag v${version}. Push with: git push origin main v${version}`)
}
