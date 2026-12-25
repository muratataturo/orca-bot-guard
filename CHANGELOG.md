# Changelog

All notable changes to `orca-bot-guard` will be documented in this file.

## [0.1.0] - 2026-12-25

### Added
- Native Orca extension (`orca-plugin.json`, install ID `muratataturo.bot-guard`) with sidebar dashboard panel (`Overview`, `Audit Log`, `Live Scanner`), status bar indicator, commands, and settings.
- 7-layer DLP & PII defense-in-depth runtime (`bin/orca-bot-guard.mjs` + `src/core/*.mjs`):
  - **L1**: Inbound prompt firewall (EN/JP injection, invisible Unicode tag smuggling, BiDi overrides) + Turn-1 policy injection.
  - **L2**: Sensitive file & symlink evasion blocker (`.env`, `*.pem`, `*.key`, SSH/AWS/GCP creds, Keychain, OAuth tokens, Orca vault/keypair) while allowing `.env.example`/`.env.sample`/`.env.template`/`.env.dist`.
  - **L3**: Outbound connector & deep referenced-file scanner (`orca bot reply`, `orca slack`, `orca gmail`, `orca docs/sheets/drive/calendar`, `orca linear/jira`, `gh`, `curl`, `wget`, `nc`, DNS/env/encoded exfil).
  - **L4**: Final assistant message egress gate (`Stop` hook reading `last_assistant_message` and Antigravity `transcript_full.jsonl`).
  - **L5**: Bot persistent memory guard (`MEMORY.md`, `memory/*.md`, `SOUL.md`, `editor.save.before`).
  - **L6**: Session probing auto-lockdown & native Orca fail-closed hooks (`onError: "deny"`).
  - **L7**: Triple-redundant auto-protection for all current and future Orca bots (always-on plugin worker watcher + global Antigravity/Claude/Codex hooks with lazy Turn-1 provisioning + guarded CLI shims `orca`/`gh`/`curl`).
- Zero-secret audit log (`~/.orca/bot-guard/audit.jsonl`) with `audit-verify` self-check.
- Japanese & international PII validation (Luhn credit cards, Japanese Mod-11 MyNumber, phone numbers, postal/addresses, bank accounts, emails).
- Lockstep release helper (`scripts/release.mjs`) and GitHub Actions CI.
