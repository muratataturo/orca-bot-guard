# Changelog

All notable changes to `orca-bot-guard` will be documented in this file.

## [0.4.0] - 2026-12-25

### Security (Addresses Orca Community Plugin Directory Review #1 Follow-up)
- **Pinned native binary SHA-256 digests in committed source**:
  - `.github/workflows/release.yml` now builds and publishes multi-OS native binaries under separate immutable `native-v*` tags without `--clobber`.
  - `downloadReleaseBinaryIfMissing()` in `src/core/provisioner.mjs` no longer fetches `SHA256SUMS.txt` from the remote release; it verifies fail-closed with `crypto.timingSafeEqual` against per-target 64-hex SHA-256 digests hardcoded in `RELEASE_ARCHIVE_SHA256` before writing, extracting, or executing any downloaded file.
  - `validateHttpsDownloadUrl()` / `fetchBuffer()` enforces `https:` and GitHub release hosts (`github.com` / `*.githubusercontent.com`) on both initial URLs and all `3xx` redirects, with a 25 MiB download cap.
  - `.github/workflows/ci.yml` verifies on every `v*` tag that `NATIVE_RELEASE_TAG` matches `native-v<version>` and all 4 target digests in `RELEASE_ARCHIVE_SHA256` are valid 64-hex SHA-256 values.
- **Removed shared `/tmp` binary lookup**:
  - Deleted `DEFAULT_CARGO_TARGET_BIN` (`/tmp/orca-bot-guard-cargo-target/...`) from `ensureNativeBinary()`, leaving only `~/.orca/bot-guard/bin/orca-bot-guard`, explicit `ORCA_BOT_GUARD_NATIVE_BIN`, and trusted paths inside `pluginRoot`.
  - `checkNativeBinaryVersion()` rejects symlinks and non-regular files before executing `--version`.
  - Build/release/parity scripts now default to user-owned `~/.cache/orca-bot-guard/` (`0700`).
- **Status bar & `botGuard.syncNow` strictly respect opt-in disclosure**:
  - `contributes.statusBarItems[0].command` now invokes the read-only `botGuard.scanMemory` command instead of enabling Host Integration.
  - `botGuard.syncNow` refuses to flip `enableHostIntegration` on when disabled, keeping opt-in strictly inside the Bot Guard panel disclosure card and Settings.

## [0.3.0] - 2026-12-25

### Changed (Addresses Orca Community Plugin Directory Review #1)
- **Strict opt-in for all external host writes and downloads**:
  - Added `enableHostIntegration` (default: `false`) and `enableNativeBinaryDownload` (default: `false`) in `orca-plugin.json`.
  - Default `activate()` makes **zero writes** outside Orca (`~/.gemini/config/hooks.json`, `~/.claude/settings.json`, `~/.codex/hooks.json`, `codex-runtime-home/home/hooks.json`, `~/.orca/bots/*`, and `~/.orca/bot-guard/*` are untouched until the user explicitly enables Host Integration in the panel, command palette, Settings, or via CLI `sync`).
  - Worker-side audit events are stored in `orca.storage` (`storage:own`) while host integration is off.
  - Lazy Turn-1 bot provisioning in `bin/orca-bot-guard.mjs` and the Rust engine now runs only when `hostIntegrationEnabled` is `true`.
- **Consistent `bots-only` scoping across all worker hooks**:
  - `terminal.send` and `agent.prompt.before` now enforce `scope === "bots-only"` using cached bot terminal/workspace mapping from `workspace.list` + `terminal.list`.
  - `agent.launch.before` now only sets `ORCA_BOT_GUARD=1` and prepends `~/.orca/bot-guard/shims` to `PATH` when `enableHostIntegration` is `true` AND the target workspace is an Orca bot (or `scope === "all-workspaces"`).

### Added
- **Complete uninstall / cleanup action** across UI, command palette, Settings toggle, and CLI:
  - Panel: **"Host Integration (Opt-In)"** card disclosing exact paths modified, with **Enable Host Integration** and **Disable & Remove Host Files** actions.
  - Command Palette: `botGuard.uninstallHostIntegration`.
  - CLI: `orca-bot-guard uninstall` (JS & Rust; `uninstall-hooks` also runs full cleanup unless `--hooks-only` is passed).
  - Marker tracking (`schemaVersion: 2` in `.orca-bot-guard.json`) records `createdClaudeSettings` and `addedClaudeDenyPatterns` so uninstall removes only Bot Guard–owned hooks, managed files, shims, and `permissions.deny` rules without touching unrelated user entries.

### Fixed
- `agent.launch.before`: switched injected marker env var from reserved `ORCA_BOT_GUARD` to `BOT_GUARD_ACTIVE` so Orca's strict `ORCA_*` env validator accepts the shim `PATH` update.
- `worker.ts`: omit `wouldDecision` when unset so `orca.storage.set` always receives strict JSON with zero `invalid_params` refusals.
- `.github/workflows/release.yml`: pass `--repo "${GITHUB_REPOSITORY}"` explicitly to `gh release` commands in the `publish` job (which runs without a `.git` checkout).

## [0.2.0] - 2026-12-25

### Added
- **Native Rust 7-layer defense-in-depth engine** (`rust/`, compiled with `regex::RegexSet`, `aho-corasick`, `serde`, `serde_json`, `sha2` — zero OpenSSL/network dependencies, 1.7 MiB stripped release binary, linear-time $O(N)$ ReDoS-free scanning).
- **Native-first hook & CLI shim dispatch** (`exec ~/.orca/bot-guard/bin/orca-bot-guard`) with seamless automatic fallback to Node.js (`orca-bot-guard.mjs`) if the binary is unavailable.
- **Automatic SHA-256-verified GitHub Release binary installer** (`downloadReleaseBinaryIfMissing`) in `worker.ts` / `provisioner.mjs`.
- **Multi-platform GitHub Actions release pipeline** (`.github/workflows/release.yml`) building `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` tarballs + `SHA256SUMS.txt`.
- **Engine visibility in sidebar panel & status bar** (`Engine: rust-native (fast)` / `js-fallback`).
- **Rust parity test suite** (`test/rust-parity.test.mjs`) and release build helper (`scripts/build-rust.mjs`).

### Performance (measured on Darwin arm64)
- Fast-path `PreToolUse` hook cold-start: **`33.13 ms` → `3.18 ms`** (avg of 50 via Python subprocess; **`1.82 ms`** via Node `spawnSync`) — **10.4x–18x faster**.
- Deep 3.8 MiB `--text-file` outbound scan: **`114.03 ms` → `2.91 ms`** (avg of 10) — **39.2x faster**.

### Notes
- `orca-plugin.json` capabilities and contributions are unchanged from `v0.1.0`, allowing seamless in-place `orca plugin update muratataturo.bot-guard`.

## [0.1.0] - 2026-12-25

### Added
- Native Orca extension (`orca-plugin.json`, install ID `muratataturo.bot-guard`) with sidebar dashboard panel (`Overview`, `Audit Log`, `Live Scanner`), status bar indicator, commands, and settings.
- 7-layer DLP & PII defense-in-depth runtime (`bin/orca-bot-guard.mjs` + `src/core/*.mjs`).
- Zero-secret audit log (`~/.orca/bot-guard/audit.jsonl`) with `audit-verify` self-check.
- Japanese & international PII validation (Luhn credit cards, Japanese Mod-11 MyNumber, phone numbers, postal/addresses, bank accounts, emails).
- Lockstep release helper (`scripts/release.mjs`) and GitHub Actions CI.
