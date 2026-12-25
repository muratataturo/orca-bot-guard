# Changelog

All notable changes to `orca-bot-guard` will be documented in this file.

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
