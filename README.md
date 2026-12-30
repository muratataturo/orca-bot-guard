# Orca Bot Guard (`muratataturo.bot-guard`)

**すべての既存・新規 Orca Bots に機密情報（シークレット・鍵・トークン）と個人情報（PII）の漏えいを防ぐ 7 層多層防御を導入する、Rust ネイティブエンジン搭載 Orca Extension です。**

Multi-layer DLP & PII defense-in-depth extension for **all current and future Orca bots** (`~/.orca/bots/*`), powered by a linear-time $O(N)$ **native Rust core binary** (`v0.5.3`) with automatic JS fallback.

---

## パフォーマンス実測（Darwin arm64）

| 計測項目 | `v0.1.0` (Node.js) | `v0.2.0+` (Rust native) | 高速化倍率 |
| :--- | ---: | ---: | ---: |
| `PreToolUse` 高速パス（非 Bot コールドスタート） | `33.13 ms/回` | **`3.18 ms/回`**（Node `spawnSync`: `1.82 ms`） | **10.4x – 18x** |
| 3.8 MiB 参照ファイル深部検査（`--text-file`） | `114.03 ms/回` | **`2.91 ms/回`** | **39.2x** |

- `regex::RegexSet` + `aho-corasick` による 1 パス線形時間 $O(N)$ 走査で ReDoS を構造的に排除。
- バイナリサイズ: 約 `1.8 MiB`（stripped release binary）。
- 未対応プラットフォームやオフライン時は自動的に JS ランタイムへフォールバック。

---

## 主な機能（`v0.5.0` – `v0.5.3`）

- **難読化耐性デコード（JS / Rust 完全パリティ）**: 全角英数・ゼロ幅文字・数字隣接ダッシュ正規化（カタカナ保持）、URL `%XX` デコード（`OBF-URL-ENCODED`）、厳密 Base64/Base64URL デコード（`OBF-BASE64`）。
- **Bot 別ポリシー & カスタム NG ルール**: Global（`_global.json`）+ Bot 別（`<bot>.json`）の追加式キーワード / 線形時間 ReDoS 検証済み正規表現ルール（`(?:...)?` 安全グループ対応）、`mode` / `piiStrictness` / メールドメイン許可リスト上書き（`extend` / `replace`）、`~/.orca/bot-guard/` 自己改ざん防止（`PATH-GUARD-CONFIG`）。
- **In-App MCP / WebFetch 防御 & デスクトップ通知**: Host Integration OFF 時も `agent.tool.before` で `mcp__*` / `WebFetch` / `WebSearch` を保護し、重要遮断時は生データゼロ・30秒クールダウンで通知。
- **問題駆動サイクル向け観測基盤（`v0.5.1` – `v0.5.3`・設定追加ゼロ・生データゼロ）**:
  - `--text-file` 等のローカルファイルパス引数を本文スキャンから除外し、参照ファイル中身のみ深部検査することで誤検知を解消。
  - トークン化パイプライン / ヒアドキュメント解析による `CLI-ENV-EXFIL` 誤検知解消と `env` ラッパ展開検査（JS / Rust、`v0.5.3`）。
  - `SessionState` の排他ロック＋原子的リネーム（JS / Rust）により、並列 `PreToolUse` 呼び出し時の `recoveredFromRules` 多重計上・`recentEvents` 上書き・`denyCount` 欠落を防止（`v0.5.2`）。
  - `matchSource`（検知元）・`egressMeta`（通過文字数/URL数/ファイル数）・`recoveredFromRules`（5分以内のリトライ通過）・`nearMisses`（すり抜け構造シグナル 5 種；日付・Markdown URL・マスク済/非機密サマリキー・Orca 内部ルーティングハンドル・非秘密識別子除外済み）を `audit.jsonl` に記録。
  - `orca-bot-guard insights`（JS / Rust）およびパネルの **「Audit & Insights」** タブで、誤検知疑い・ニアミス・複数 Bot 共通の昇格候補を一覧表示。
  - Host Integration 有効時は `policies/` / `config.json` の変更を定期ポーリングで自動ホットリロード。

---

## 7 層多層防御アーキテクチャ / 7-Layer Defense-in-Depth

| Layer | 保護対象 | 仕組み |
| :--- | :--- | :--- |
| **L1. 入力プロンプト防火壁** | `SessionStart`, `PreInvocation`, `UserPromptSubmit`, `agent.prompt.before` | 日英プロンプトインジェクション、不可視 Unicode タグ（`U+E0000..U+E007F`）、BiDi 制御文字（`U+202A..U+202E`）を遮断。毎ターン初回に DLP/PII 保護ポリシーを注入。 |
| **L2. 機密ファイル・シンボリックリンク遮断** | `PreToolUse`（file/shell）+ Claude `permissions.deny` | `realpath` 解決でシンボリックリンク回避を無効化し、`.env` / `*.pem` / `*.key` / `~/.ssh` / `~/.aws` / `~/.config/gcloud` / Keychain / OAuth token / `orca-e2ee-keypair.json` などの読込を拒否（`.env.example` 等は許可）。 |
| **L3. 外部送信コマンド & 参照ファイル深部検査** | `PreToolUse` + CLI shim（`orca` / `gh` / `curl`） | `orca bot reply`, `orca slack`, `orca gmail`, `orca docs/sheets/drive/calendar`, `orca linear/jira`, `gh`, `curl`, `wget`, `nc` 等の引数・stdin に加え、`--text-file` / `--body-file` / `--file` / `--card-file` / `-d @file` の参照ファイル中身（最大 4 MiB）まで走査して遮断。 |
| **L4. 最終回答（Stop）ゲート** | Antigravity / Claude Code / Codex `Stop` hook | Orca が自動投稿する最終メッセージ（`last_assistant_message` および Antigravity `transcript_full.jsonl`）にシークレット・PII が含まれる場合は停止をブロックし、マスク再出力または `NO_REPLY` を強制。 |
| **L5. Bot メモリ・エディタ保存ゲート** | `MEMORY.md`, `memory/*.md`, `SOUL.md`, `editor.save.before` | Bot の永続メモリにシークレット・PII を保存する操作を拒否。パネルから既存メモリの健全性監査も可能。 |
| **L6. セッション自動ロックダウン & Fail-Closed** | `orca-plugin.json` 全フック `onError: "deny"` | 同一セッション内で拒否がしきい値（デフォルト 2 回）に達すると以降の外部送信をロックダウン。Orca 側フックは例外・タイムアウト時に Fail-Closed で拒否。 |
| **L7. 既存・新規すべての Orca Bot への自動適用** | Worker 監視 + グローバルフック + CLI shim | (1) 常駐 Worker が `~/.orca/bots/` を監視して新規 Bot 作成時に自動プロビジョニング、(2) グローバルフック（Antigravity / Claude Code / Codex / Orca Codex Runtime）が初回ターン 0ms で保護＆遅延プロビジョニング、(3) `agent.launch.before` がローカル端末へガード付き shim を注入。 |

> **Orca 管理ファイルへの配慮**: `AGENTS.md` / `CLAUDE.md` / `bot.json` / `SOUL.md` / `MEMORY.md` は一切上書きしません。既存フック（`orca-status` 等）も非破壊マージで保持し、初回編集時に `.bak-orca-bot-guard` を自動作成します。

---

## インストール / Install as an Orca Extension

```bash
# 最新リリースタグからインストール（初回は承認フィンガープリントが返ります）
orca plugin install muratataturo/orca-bot-guard@v0.5.3 --json

# 表示された権限・公開元を確認した上で、返されたフィンガープリントで承認
orca plugin install muratataturo/orca-bot-guard@v0.5.3 --approve <fingerprint> --json

# アップデート（バージョン管理）
orca plugin update muratataturo.bot-guard --json
```

> **オプトイン設計（v0.3.0+）**: インストール直後は **外部エージェント設定・`~/.orca/bots/*`・CLI shim へ一切書き込みません**。Bot Guard パネルの **「Enable Host Integration」** ボタン（またはコマンドパレット / Settings `enableHostIntegration` / `orca-bot-guard sync`）で明示的に有効化したときのみ、以下のパスへプロビジョニングします。いつでも **「Disable & Remove Host Files」** または `orca-bot-guard uninstall` でユーザー設定を残したまま完全撤去できます。

> **Plugin ID について**: Orca の予約ルール（`orca-*` は公式カタログ専用）に従い、マニフェスト上の `id` は `bot-guard`、インストール ID は `muratataturo.bot-guard` になります。

---

## 設定（Settings → Plugins → Bot Guard）

| Setting | Default | 説明 |
| :--- | :--- | :--- |
| `enableHostIntegration` | `false` | グローバルフック・CLI shim・`~/.orca/bots/*` への書込みを明示的に許可（OFF に戻すと自動撤去） |
| `enableNativeBinaryDownload` | `false` | Host Integration 有効時、未導入なら GitHub Releases（`native-v*`）からソース内に固定された SHA-256 で厳密検証して Rust バイナリを取得 |
| `mode` | `enforce` | `enforce`（遮断）/ `audit-only`（ログ記録のみ） |
| `scope` | `bots-only` | `bots-only`（既存・新規のすべての Orca Bot）/ `all-workspaces`（通常ワークスペースにも適用） |
| `piiStrictness` | `strict` | `strict`（文脈なしの 12 桁マイナンバー候補も検査）/ `standard`（ハイフンまたは近傍語必須） |
| `allowedEmailDomains` | `example.com,example.org,users.noreply.github.com` | 誤検知防止用の許可メールドメイン |
| `autoLockdownThreshold` | `2` | 同一セッション内で拒否がこの回数に達すると外部送信をロックダウン |
| `desktopNotifications` | `important-only` | 遮断時のデスクトップ通知（`important-only` / `all-blocks` / `off`、30秒クールダウン、生データゼロ） |

---

## CLI コマンド

```bash
node ~/.orca/bot-guard/bin/orca-bot-guard.mjs status          # 保護中 Bot・フック状態・集計を表示
node ~/.orca/bot-guard/bin/orca-bot-guard.mjs insights        # 誤検知疑い・ニアミス・昇格候補を集計表示
node ~/.orca/bot-guard/bin/orca-bot-guard.mjs sync            # グローバルフック・shim・全 Bot を再同期
node ~/.orca/bot-guard/bin/orca-bot-guard.mjs audit-verify    # 監査ログに生機密/PII が 0 件か検証
node ~/.orca/bot-guard/bin/orca-bot-guard.mjs reset-lockdowns # セッションロックダウンを解除
node ~/.orca/bot-guard/bin/orca-bot-guard.mjs uninstall       # グローバルフック・shim・Bot内管理ファイル・runtime を完全撤去（ユーザー設定は保持）
node ~/.orca/bot-guard/bin/orca-bot-guard.mjs uninstall-hooks # 完全撤去（--hooks-only でグローバルフックのみ削除）
```

---

## バージョン管理・開発・テスト / Versioning & Development

```bash
npm run build:rust        # Rust リリースバイナリをビルド（-- --install --package 可）
npm test                  # JS + Rust パリティ E2E テスト実行
npm run validate          # orca plugin validate
npm run plugin-test       # orca plugin test（Panel + Worker + Core + Rust）
npm run check             # orca plugin check（全パネルシナリオ描画検証）
node scripts/release.mjs 0.5.3 --tag  # バージョン同期更新（manifest/package/version/Cargo.toml）・全検証・タグ作成
```

## License

MIT
