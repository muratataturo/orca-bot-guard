# Changelog

All notable changes to `orca-bot-guard` will be documented in this file.

## [0.5.3] - 2026-12-30

### Fixed
- **Tokenized pipeline/heredoc `CLI-ENV-EXFIL` detection & `env` unwrapping (JS & Rust parity)**:
  - Replaced raw-string regex matching for `CLI-ENV-EXFIL` with `tokenizePipelines` / `tokenize_pipelines` (skipping heredoc bodies) and `unwrapCommandStage` / `unwrap_command_stage`.
  - Eliminates false positives on heredocs mentioning `env`/`.env`, JS arrow functions (`x => process.env.NODE_ENV`), stderr redirections (`2>/dev/null`, `2>&1`), `export VAR=val`, and `env VAR=val <subcommand> > file`, while preserving blocks on `printenv | curl`, `env | base64`, `export -p > file`, `export > file`, `/usr/bin/env -0 > file`, `FOO=1 env | orca ...`, and unwrapped `env FOO=1 cat .env`.
- **`inspectNearMisses` precision tuning & Orca routing handle filtering (JS & Rust parity)**:
  - Filtered internal Orca routing handles (`--id`, `--for`, `--chat`, `--run`, `--from`, `--thread-id`, `--task-id`, `--dispatch-id`, `--retry-request`, `--environment`, `--on`, `--on-client`, `--thread-ts`, `orca orchestration --to`, and `orca bot item comment <id>`) from `nearMisses` evaluation only (raw security scanning and `egressMeta` remain unfiltered).
  - Refined `NM-HIGH-ENTROPY-TOKEN` to ignore public Stripe event/catalog IDs (`evt_`, `price_`, `prod_`, `plink_`, `req_`), camelCase prose identifiers, and non-random hyphen/underscore rule/PR labels while retaining recall on contiguous and multi-segment Base64URL random tokens.
  - Refined `NM-STRUCTURED-KV-LINE` to require specific sensitive number nouns (`電話番号`, `個人番号`, etc.), ignore technical prefixes (`cache key:`, `test pass:`, `sort order:`, `http client:`), expand benign operational report suffixes (`処理`, `変更`, `連携`, etc.), and skip completion/boolean status values (`正常完了`, `完了`, `有効`, etc.).

## [0.5.2] - 2026-12-29

### Fixed
- **Atomic `SessionState` lockfile & temp-rename serialization (JS & Rust parity)**:
  - Added exclusive `.lock` file coordination with stale-lock recovery (2s) and atomic temp-file rename in `saveSessionState` / `updateSessionState` (JS) and `save_session_state` / `update_session_state` (Rust).
  - Prevents parallel `PreToolUse` hook invocations in a single turn from double-consuming `recoveredFromRules`, clobbering `recentEvents` dedup keys, or dropping concurrent `denyCount` increments toward `autoLockdownThreshold`.
- **`inspectNearMisses` precision tuning (JS & Rust parity)**:
  - Excluded `YYYY-MM-DD`, `YYYY-MM`, and `YYYYMMDD` calendar dates from `NM-DIGIT-SEQUENCE`.
  - Stripped URLs prior to `NM-STRUCTURED-KV-LINE` so `https://` inside Markdown links (e.g. `[注文詳細](https://...)`) cannot match as KV separators.
  - Ignored already-redacted (`[REDACTED:...]`) and masked (`****`, `非公開`, etc.) KV values even when followed by trailing notes, and exempted non-PII operational summary keys (`注文ステータス`, `請求金額`, `アカウント状態`, `order status`, etc.).

## [0.5.1] - 2026-12-28

### Fixed
- **False positive on local file-path flags (`--text-file`, `--body-file`, `--card-file`, `--pairs-file`, `--file`, `gh gist create`, `curl -T/-F/-d @file`)**:
  - Excluded local filesystem path arguments from outbound inline text scans in both JS and Rust engines while keeping deep referenced-file content scans intact. Prevents global rules like `LOCAL_USER_PATH` (`/Users/<name>`) from blocking clean outbound files purely because the file lives under the user's home directory.
- **Regex validator non-capturing group false rejection**:
  - Fixed `validateCustomRule` / `validate_custom_rule` so safe linear-time optional non-capturing groups (e.g. `(?:初期|仮)?パスワード`) pass validation while true nested quantifiers (`(a+)+`, `(?:a+)+`) remain rejected.

### Added
- **Zero-config, zero-raw-data observability for problem-driven rule evolution (JS & Rust parity)**:
  - `matchSource` on audit entries (`prompt`, `sensitive-path`, `bot-memory-write`, `inline-args`, `referenced-file`, `stdin`, `tool-url-query`, `mcp-args`, `final-reply`, `cli-exfil-pipe`, `session-lockdown`).
  - Allowed outbound egress telemetry (`egressMeta`: `{ chars, urls, files }`) and retry-recovery tracking (`recoveredFromRules` when a session retries and succeeds within 5 minutes of a block).
  - Structural slip-through near-miss signals (`NM-MASKED-OR-ALLOWED-EMAIL`, `NM-URL-QUERY-PARAM`, `NM-HIGH-ENTROPY-TOKEN`, `NM-STRUCTURED-KV-LINE`, `NM-DIGIT-SEQUENCE`) storing only signal IDs with zero raw payload text.
  - New `orca-bot-guard insights` CLI subcommand (JS & Rust) and **`Operational Insights`** card in the **`Audit & Insights`** panel tab highlighting false-positive/friction suspects (including repeat-deny bursts within 30s), near-miss signals, and cross-bot promotion candidates.
  - Worker hot-reload for `~/.orca/bot-guard/config.json` and `~/.orca/bot-guard/policies/` during periodic reconciliation so CLI edits apply without manual plugin restart.

## [0.5.0] - 2026-12-26

### Added
- **Obfuscation-resistant DLP & PII decoding (JS & Rust exact parity)**:
  - Full-width ASCII, full-width space, zero-width formatting (`U+200B/200C/200D/2060/FEFF/00AD`), and digit-adjacent dash normalization (`ー`, `−`, `–`, `—` → `-` while preserving katakana words such as `マイナンバー`).
  - Single-step lossy UTF-8 URL percent-encoding (`%XX`) scan (`OBF-URL-ENCODED`) including multi-token `%20` prompt injection detection.
  - Single-step strict Base64 / Base64URL decode scan (`OBF-BASE64`, excluding pure hex / non-printable payloads).
- **In-App MCP & WebFetch egress parity**:
  - `agent.tool.before` in `src/worker.ts` now scans `WebFetch` / `WebSearch` URLs/queries and `mcp__*` / `mcp:` / `mcp.` tool arguments even when Host Integration is off (`scope: "bots-only"` still leaves regular workspaces untouched).
- **Per-bot policies & ReDoS-safe custom NG rules (All-A design)**:
  - Stored outside bot folders in `~/.orca/bot-guard/policies/` (`_global.json` + `<bot>.json`, `0700`/`0600`) when Host Integration is on, and strictly inside `orca.storage` (`storage:own`) when off.
  - Layer-2 self-tampering guard (`PATH-GUARD-CONFIG`) blocks agents from reading/editing `~/.orca/bot-guard/` via file tools, symlinks, shell commands, inline scripts, or Claude `permissions.deny`.
  - Additive Global + per-bot custom NG rules (`keyword` and linear-time ReDoS-validated `regex` with custom `[REDACTED:LABEL:HASH]` tags) applied identically across plain, obfuscated, CLI shim, Stop gate, and memory audits.
  - Per-bot overrides for `mode`, `piiStrictness`, and email domain allowlist merge mode (`extend` vs `replace`, where blank `replace` blocks all email domains including `example.com`).
  - New **`Policies` tab** inside the **Bot Guard** sidebar panel + **Simulate as Bot** selector in **Live Scanner**.
- **Desktop block notifications**:
  - New `desktopNotifications` setting (`important-only` default, `all-blocks`, `off`) using existing `notifications:show` capability with a 30s per-session/bot cooldown and zero raw secret/PII content.
  - Tails newly appended external CLI/Rust hook entries in `audit.jsonl` when Host Integration is active so external blocks also trigger notifications and live UI refreshes.

### Notes
- Adds no new capabilities, hooks, commands, or panels in `orca-plugin.json`, enabling seamless updates from `v0.4.0` without re-approval.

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
