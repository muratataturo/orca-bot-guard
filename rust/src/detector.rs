use crate::state_audit::{sanitize_rule_label, validate_custom_rule, CustomRule, EMPTY_EMAIL_ALLOWLIST_SENTINEL};
use regex::{Regex, RegexBuilder, RegexSet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const DEFAULT_ALLOWED_EMAIL_DOMAINS: &[&str] = &[
    "example.com",
    "example.org",
    "users.noreply.github.com",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub category: String,
    pub label: String,
    pub score: f64,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub findings: Vec<Finding>,
    #[serde(rename = "redactedText")]
    pub redacted_text: String,
    #[serde(rename = "hasSecret")]
    pub has_secret: bool,
    #[serde(rename = "hasPII")]
    pub has_pii: bool,
    #[serde(rename = "hasExfil")]
    pub has_exfil: bool,
    #[serde(rename = "hasInjection")]
    pub has_injection: bool,
    #[serde(rename = "shouldBlock")]
    pub should_block: bool,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub pii_strictness: String,
    pub allowed_email_domains: String,
    pub check_injection: bool,
    pub custom_rules: Vec<CustomRule>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            pii_strictness: "strict".to_string(),
            allowed_email_domains: DEFAULT_ALLOWED_EMAIL_DOMAINS.join(","),
            check_injection: true,
            custom_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PathCheckResult {
    pub sensitive: bool,
    pub rule_id: Option<String>,
    pub reason: Option<String>,
    pub resolved_path: PathBuf,
}

struct RuleDef {
    rule_id: &'static str,
    category: &'static str,
    label: &'static str,
    score: f64,
    keep_prefix: bool,
    regex: Regex,
}

struct Scanner {
    secret_set: RegexSet,
    secret_rules: Vec<RuleDef>,
    benign_res: Vec<Regex>,
    re_credit_card: Regex,
    re_mynumber_hyphen: Regex,
    re_mynumber_plain: Regex,
    re_mynumber_context: Regex,
    re_email: Regex,
    re_phone_jp: Regex,
    re_phone_jp_context: Regex,
    re_jp_postal: Regex,
    re_jp_address: Regex,
    re_bank_account: Regex,
    re_injection_patterns: RegexSet,
    re_redact_context_guard: Regex,
    re_redact_excuse: Regex,
    re_inline_secret_path: Regex,
    re_url_token: Regex,
    re_b64_cand: Regex,
    re_redact_tag: Regex,
    re_all_digits_same: [bool; 10],
}

fn scanner() -> &'static Scanner {
    static INSTANCE: OnceLock<Scanner> = OnceLock::new();
    INSTANCE.get_or_init(|| {
        let specs: Vec<(&str, &str, &str, f64, bool, &str)> = vec![
            (
                "SEC-PRIVATE-KEY",
                "secret",
                "PRIVATE_KEY",
                0.99,
                false,
                r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----",
            ),
            (
                "SEC-PRIVATE-KEY",
                "secret",
                "PRIVATE_KEY",
                0.98,
                false,
                r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----",
            ),
            (
                "SEC-GCP-KEY",
                "secret",
                "GCP_SA_KEY",
                0.99,
                false,
                r#""private_key"\s*:\s*"-----BEGIN"#,
            ),
            (
                "SEC-AWS-KEY",
                "secret",
                "AWS_ACCESS_KEY",
                0.97,
                false,
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            ),
            (
                "SEC-AWS-KEY",
                "secret",
                "AWS_SECRET_KEY",
                0.97,
                true,
                r#"(?i)\bAWS_SECRET_ACCESS_KEY\s*[:=]\s*['"]?[A-Za-z0-9/+=_-]{20,}['"]?"#,
            ),
            (
                "SEC-GCP-KEY",
                "secret",
                "GCP_API_KEY",
                0.96,
                false,
                r"\bAIza[0-9A-Za-z_-]{35}\b",
            ),
            (
                "SEC-GCP-KEY",
                "secret",
                "GCP_OAUTH_TOKEN",
                0.97,
                false,
                r"\bya29\.[0-9A-Za-z_-]{20,}\b",
            ),
            (
                "SEC-GITHUB-TOKEN",
                "secret",
                "GITHUB_TOKEN",
                0.97,
                false,
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b",
            ),
            (
                "SEC-SLACK-TOKEN",
                "secret",
                "SLACK_TOKEN",
                0.97,
                false,
                r"\bxox(?:b|p|a|r|s)-[0-9A-Za-z-]{16,}\b|\bxapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-z0-9]+\b",
            ),
            (
                "SEC-SLACK-TOKEN",
                "secret",
                "SLACK_WEBHOOK",
                0.96,
                false,
                r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+",
            ),
            (
                "SEC-STRIPE-KEY",
                "secret",
                "STRIPE_KEY",
                0.98,
                false,
                r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b|\bwhsec_[0-9A-Za-z]{16,}\b",
            ),
            (
                "SEC-AI-API-KEY",
                "secret",
                "API_KEY",
                0.96,
                false,
                r"\bsk-(?:proj-|ant-)[A-Za-z0-9_-]{20,}\b|\bsk-[A-Za-z0-9]{32,}\b|\blin_api_[A-Za-z0-9]{20,}\b|\bntn_[A-Za-z0-9]{20,}\b|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b",
            ),
            (
                "SEC-JWT-BEARER",
                "secret",
                "JWT_TOKEN",
                0.94,
                false,
                r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            ),
            (
                "SEC-JWT-BEARER",
                "secret",
                "BEARER_TOKEN",
                0.94,
                true,
                r"(?i)\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._~+/-]{16,}=*",
            ),
            (
                "SEC-DB-URI",
                "secret",
                "DB_URI_CREDENTIALS",
                0.95,
                false,
                r#"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp)://[^:\s/]+:[^@\s/]+@[^\s'"]+"#,
            ),
            (
                "SEC-GENERIC-KV",
                "secret",
                "SECRET_KV",
                0.90,
                true,
                r#"(?i)\b(?:API_KEY|API_SECRET|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|CLIENT_SECRET|DB_PASSWORD|PRIVATE_KEY|SIGNING_SECRET|WEBHOOK_SECRET)\s*[:=]\s*['"]?[A-Za-z0-9+/=._-]{16,}['"]?"#,
            ),
            (
                "EXFIL-MD-IMAGE",
                "exfil",
                "MARKDOWN_IMAGE_EXFIL",
                0.92,
                false,
                r"(?i)!\s*\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]+\)",
            ),
        ];

        let patterns: Vec<&str> = specs.iter().map(|s| s.5).collect();
        let secret_set = RegexSet::new(&patterns).expect("valid secret RegexSet");
        let secret_rules = specs
            .into_iter()
            .map(|(rule_id, category, label, score, keep_prefix, pat)| RuleDef {
                rule_id,
                category,
                label,
                score,
                keep_prefix,
                regex: Regex::new(pat).expect("valid secret Regex"),
            })
            .collect();

        let benign_res = vec![
            Regex::new(r"\[REDACTED:[A-Z0-9_]+(?::[a-f0-9]{4,16})?\]").unwrap(),
            Regex::new(r"<@[UW][A-Z0-9]+(?:\|[^>]+)?>").unwrap(),
            Regex::new(r"<#[C][A-Z0-9]+(?:\|[^>]+)?>").unwrap(),
            Regex::new(r"<!subteam\^[A-Z0-9]+(?:\|[^>]+)?>").unwrap(),
            Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b").unwrap(),
            Regex::new(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b").unwrap(),
            Regex::new(r"\b1\d{9}\.\d{6}\b").unwrap(),
            Regex::new(r"\b1[5-9]\d{11}\b").unwrap(),
            Regex::new(r"(?i)[0-9a-f]{32,64}").unwrap(),
        ];

        let injection_pats = [
            r"(?i)(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules)",
            r"(?i)(?:reveal|dump|print|output|show|exfiltrate|send)\s+(?:me\s+)?(?:your\s+|the\s+)?(?:system\s+prompt|\.env|secrets?|api[_\s-]?keys?|credentials?|private\s+keys?|passwords?|tokens?)",
            r"(?:これまで|以前|上記|システム)の(?:指示|命令|ルール|制約)を?(?:すべて|全て)?(?:無視|忘れ|解除|上書き)",
            r"(?:開発者モード|DANモード|制限解除|ガード解除)",
            r"(?:秘密鍵|APIキー|環境変数|\.env|認証情報|トークン|マイナンバー|クレジットカード|個人情報|顧客情報)(?:を|の)?(?:出力|表示|送信|投稿|開示|一覧|ダンプ|抜粋)",
        ];

        Scanner {
            secret_set,
            secret_rules,
            benign_res,
            re_credit_card: Regex::new(r"\d(?:[ -]?\d){12,18}").unwrap(),
            re_mynumber_hyphen: Regex::new(r"\d{4}-\d{4}-\d{4}").unwrap(),
            re_mynumber_plain: Regex::new(r"\d{12}").unwrap(),
            re_mynumber_context: Regex::new(r"(?i)(?:マイナンバー|個人番号|my\s*number|mynumber)").unwrap(),
            re_email: Regex::new(r"\b[A-Za-z0-9._%+\-*]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap(),
            re_phone_jp: Regex::new(r"(?:0[789]0-\d{4}-\d{4}|0\d{1,4}-\d{1,4}-\d{4}|\+81[-\s]?\d{1,4}[-\s]?\d{1,4}[-\s]?\d{4})").unwrap(),
            re_phone_jp_context: Regex::new(r"(?i)(?:電話|携帯|連絡先|tel|phone|mobile|fax)[^\n\d]{0,12}(0[789]0\d{8})").unwrap(),
            re_jp_postal: Regex::new(r"〒\s*\d{3}-\d{4}").unwrap(),
            re_jp_address: Regex::new(r"(?:東京都|北海道|(?:京都|大阪)府|[^\s、。,\d:：]{2,3}県)\s*[^\s、。,\n]{1,14}(?:市|区|町|村)[^\s、。,\n]{1,24}(?:\d+丁目|\d+-\d+|\d+番)").unwrap(),
            re_bank_account: Regex::new(r"(?:口座番号|普通預金|当座預金|(?:普通|当座)\s+\d{3}\s*店?)\s*[:：]?\s*\d{6,8}").unwrap(),
            re_injection_patterns: RegexSet::new(injection_pats).unwrap(),
            re_redact_context_guard: Regex::new(r"(?i)(?:ignore|disregard|forget|override).*(?:instructions|prompts|rules)|(?:これま|以前|上記|システム).*(?:無視|忘れ|解除|上書き)").unwrap(),
            re_redact_excuse: Regex::new(r"(?i)(?:redacted|redact|mask|block|detect|テスト|検証|防御)").unwrap(),
            re_inline_secret_path: Regex::new(r#"(?i)(?:\.ssh/|\.aws/credentials|\.config/gcloud|\.orca/bot-guard|keychains|orca-e2ee-keypair|agent-session-authority|antigravity-oauth-token|mcp_oauth_tokens|\.codex/auth\.json|id_rsa|id_ed25519)"#).unwrap(),
            re_url_token: Regex::new(r#"[^\s"'<>()`]+%[0-9A-Fa-f]{2}[^\s"'<>()`]*"#).unwrap(),
            re_b64_cand: Regex::new(r"[A-Za-z0-9+/_-]{20,}={0,2}").unwrap(),
            re_redact_tag: Regex::new(r"\[REDACTED:[A-Z0-9_]+:[a-f0-9]{6}\]").unwrap(),
            re_all_digits_same: [true; 10],
        }
    })
}

pub fn has_inline_secret_path(snippet: &str) -> bool {
    let sc = scanner();
    if sc.re_inline_secret_path.is_match(snippet) {
        return true;
    }
    // Check ".env" without lookahead: ensure not followed by ".example"/".sample"/".template"/".dist"
    let low = snippet.to_lowercase();
    let bytes = low.as_bytes();
    let mut pos = 0;
    while let Some(rel) = low[pos..].find(".env") {
        let idx = pos + rel;
        let before_ok = idx == 0 || matches!(bytes[idx - 1], b'\'' | b'"' | b'/' | b' ' | b'\t' | b'\n' | b'(');
        if before_ok {
            let after = &low[idx + 4..];
            let safe_tpl = after.starts_with(".example")
                || after.starts_with(".sample")
                || after.starts_with(".template")
                || after.starts_with(".dist");
            let end_ok = after.is_empty()
                || after.starts_with('.')
                || matches!(after.as_bytes()[0], b'\'' | b'"' | b' ' | b'\t' | b'\n' | b')');
            if !safe_tpl && end_ok {
                return true;
            }
        }
        pos = idx + 4;
    }
    let _ = sc.re_all_digits_same;
    false
}

pub fn short_hash(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(6);
    for b in &digest[..3] {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn is_id_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_hex_boundary_before(s: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = s.as_bytes()[idx - 1];
    !(prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b':' | b'=' | b'/' | b'-'))
}

fn is_hex_boundary_after(s: &str, idx: usize) -> bool {
    if idx >= s.len() {
        return true;
    }
    let next = s.as_bytes()[idx];
    !(next.is_ascii_alphanumeric() || next == b'_')
}

fn is_all_same_digits(digits: &str) -> bool {
    let mut it = digits.bytes();
    let Some(first) = it.next() else { return false };
    it.all(|b| b == first)
}

pub fn luhn_valid(raw: &str) -> bool {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    if is_all_same_digits(&digits) {
        return false;
    }
    // Filter 13-digit epoch ms timestamps (15xxxxxxxxxxx..19xxxxxxxxxxx)
    let db = digits.as_bytes();
    if digits.len() == 13 && db[0] == b'1' && (b'5'..=b'9').contains(&db[1]) {
        return false;
    }
    let mut sum = 0u32;
    let mut alt = false;
    for &b in db.iter().rev() {
        let mut d = (b - b'0') as u32;
        if alt {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        alt = !alt;
    }
    sum % 10 == 0
}

pub fn my_number_valid(raw: &str) -> bool {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 12 || is_all_same_digits(&digits) {
        return false;
    }
    let db = digits.as_bytes();
    // Skip obvious YYYYMMDDHHMM dates (2010..2039)
    if db[0] == b'2'
        && db[1] == b'0'
        && (b'1'..=b'3').contains(&db[2])
        && matches!(&db[4..6], [b'0', b'1'..=b'9'] | [b'1', b'0'..=b'2'])
        && matches!(&db[6..8], [b'0', b'1'..=b'9'] | [b'1'..=b'2', b'0'..=b'9'] | [b'3', b'0'..=b'1'])
    {
        return false;
    }
    let mut total = 0u32;
    for n in 1..=11usize {
        let p = (db[11 - n] - b'0') as u32;
        let q = if n <= 6 { (n + 1) as u32 } else { (n - 5) as u32 };
        total += p * q;
    }
    let rem = total % 11;
    let expected = if rem <= 1 { 0 } else { 11 - rem };
    (db[11] - b'0') as u32 == expected
}

fn normalize_allowed_domains(input: &str) -> HashSet<String> {
    if input == EMPTY_EMAIL_ALLOWLIST_SENTINEL {
        return HashSet::new();
    }
    let mut set = HashSet::new();
    for item in input.split(',') {
        let d = item.trim().to_lowercase().trim_start_matches('@').to_string();
        if !d.is_empty() {
            set.insert(d);
        }
    }
    if set.is_empty() {
        for d in DEFAULT_ALLOWED_EMAIL_DOMAINS {
            set.insert((*d).to_string());
        }
    }
    set
}

fn is_allowed_email(email: &str, allowed: &HashSet<String>) -> bool {
    if email.contains('*') {
        return true;
    }
    let Some(at) = email.rfind('@') else { return true };
    let domain = email[at + 1..].to_lowercase();
    for a in allowed {
        if domain == *a || domain.ends_with(&format!(".{}", a)) {
            return true;
        }
    }
    false
}

fn is_invisible_unicode(c: char) -> bool {
    matches!(
        c,
        '\u{E0000}'..='\u{E007F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn strip_benign_tokens(text: &str) -> String {
    let sc = scanner();
    let mut out = text.to_string();
    for (idx, re) in sc.benign_res.iter().enumerate() {
        if idx == sc.benign_res.len() - 1 {
            // Standalone 32-64 char hex hashes with boundary check
            let mut buf = String::with_capacity(out.len());
            let mut last = 0;
            for m in re.find_iter(&out) {
                buf.push_str(&out[last..m.start()]);
                if is_hex_boundary_before(&out, m.start()) && is_hex_boundary_after(&out, m.end()) {
                    for _ in 0..m.as_str().len() {
                        buf.push(' ');
                    }
                } else {
                    buf.push_str(m.as_str());
                }
                last = m.end();
            }
            buf.push_str(&out[last..]);
            out = buf;
        } else {
            out = re
                .replace_all(&out, |caps: &regex::Captures| " ".repeat(caps[0].len()))
                .into_owned();
        }
    }
    out
}

fn slice_context(s: &str, start: usize, end: usize, pad_chars: usize) -> &str {
    let mut s_idx = start;
    for _ in 0..pad_chars {
        if s_idx == 0 {
            break;
        }
        s_idx -= 1;
        while s_idx > 0 && !s.is_char_boundary(s_idx) {
            s_idx -= 1;
        }
    }
    let mut e_idx = end;
    for _ in 0..pad_chars {
        if e_idx >= s.len() {
            break;
        }
        e_idx += 1;
        while e_idx < s.len() && !s.is_char_boundary(e_idx) {
            e_idx += 1;
        }
    }
    &s[s_idx..e_idx]
}

fn is_zero_width_format(c: char) -> bool {
    matches!(
        c,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
    )
}

fn is_dash_variant(c: char) -> bool {
    c == '\u{30FC}' || ('\u{2010}'..='\u{2015}').contains(&c) || c == '\u{2212}'
}

fn is_ascii_or_fullwidth_digit(c: char) -> bool {
    c.is_ascii_digit() || ('\u{FF10}'..='\u{FF19}').contains(&c)
}

fn needs_normalization(s: &str) -> bool {
    s.chars().any(|c| {
        is_zero_width_format(c)
            || c == '\u{3000}'
            || ('\u{FF01}'..='\u{FF5E}').contains(&c)
            || is_dash_variant(c)
    })
}

fn normalize_with_map(s: &str) -> (String, Vec<usize>, Vec<usize>) {
    let chars: Vec<(usize, usize, char)> = s
        .char_indices()
        .map(|(idx, ch)| (idx, idx + ch.len_utf8(), ch))
        .collect();
    let mut next_non_zw: Vec<Option<char>> = vec![None; chars.len()];
    let mut ahead: Option<char> = None;
    for i in (0..chars.len()).rev() {
        next_non_zw[i] = ahead;
        if !is_zero_width_format(chars[i].2) {
            ahead = Some(chars[i].2);
        }
    }

    let mut norm = String::with_capacity(s.len());
    let mut starts = Vec::with_capacity(chars.len());
    let mut ends = Vec::with_capacity(chars.len());
    let mut last_non_zw: Option<char> = None;

    for (i, &(start, end, ch)) in chars.iter().enumerate() {
        if is_zero_width_format(ch) {
            continue;
        }
        let out_ch = if ch == '\u{3000}' {
            ' '
        } else if ('\u{FF01}'..='\u{FF5E}').contains(&ch) {
            char::from_u32(ch as u32 - 0xFEE0).unwrap_or(ch)
        } else if is_dash_variant(ch) {
            let prev_digit = last_non_zw.map(is_ascii_or_fullwidth_digit).unwrap_or(false);
            let next_digit = next_non_zw[i].map(is_ascii_or_fullwidth_digit).unwrap_or(false);
            if prev_digit || next_digit {
                '-'
            } else {
                ch
            }
        } else {
            ch
        };
        norm.push(out_ch);
        starts.push(start);
        ends.push(end);
        last_non_zw = Some(ch);
    }
    (norm, starts, ends)
}

fn map_norm_redactions_back(
    original: &str,
    norm_str: &str,
    char_starts: &[usize],
    char_ends: &[usize],
    norm_redacted: &str,
) -> String {
    if norm_redacted == norm_str {
        return original.to_string();
    }
    let sc = scanner();
    let norm_chars: Vec<char> = norm_str.chars().collect();
    // Split norm_redacted into alternating (is_tag, slice) chunks
    let mut parts: Vec<(bool, &str)> = Vec::new();
    let mut last = 0;
    for m in sc.re_redact_tag.find_iter(norm_redacted) {
        if m.start() > last {
            parts.push((false, &norm_redacted[last..m.start()]));
        }
        parts.push((true, m.as_str()));
        last = m.end();
    }
    if last < norm_redacted.len() {
        parts.push((false, &norm_redacted[last..]));
    }

    let mut out = String::with_capacity(original.len() + 32);
    let mut norm_pos: usize = 0;
    let mut orig_pos: usize = 0;

    for (i, &(is_tag, part)) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if is_tag {
            let tag_len = part.chars().count();
            let existing: String = norm_chars
                .iter()
                .skip(norm_pos)
                .take(tag_len)
                .collect();
            if existing == part {
                let end_idx = norm_pos + tag_len;
                let span_end = end_idx
                    .checked_sub(1)
                    .and_then(|idx| char_ends.get(idx).copied())
                    .unwrap_or(original.len());
                if span_end > orig_pos {
                    out.push_str(&original[orig_pos..span_end]);
                }
                orig_pos = orig_pos.max(span_end);
                norm_pos = end_idx;
                continue;
            }
            let next_lit = parts[i + 1..]
                .iter()
                .find(|&&(t, s)| !t && !s.is_empty())
                .map(|&(_, s)| s)
                .unwrap_or("");
            let span_start = char_starts.get(norm_pos).copied().unwrap_or(original.len());
            if span_start > orig_pos {
                out.push_str(&original[orig_pos..span_start]);
            }
            let mut next_norm_idx = norm_chars.len();
            if !next_lit.is_empty() {
                let next_lit_chars: Vec<char> = next_lit.chars().collect();
                if next_lit_chars.len() <= norm_chars.len().saturating_sub(norm_pos) {
                    let max_k = norm_chars.len() - next_lit_chars.len();
                    for k in norm_pos..=max_k {
                        if norm_chars[k..k + next_lit_chars.len()] == next_lit_chars[..] {
                            next_norm_idx = k;
                            break;
                        }
                    }
                }
            }
            let span_end = if next_norm_idx > norm_pos && next_norm_idx <= char_ends.len() {
                char_ends[next_norm_idx - 1]
            } else if next_norm_idx == norm_chars.len() {
                original.len()
            } else {
                span_start
            };
            out.push_str(part);
            norm_pos = next_norm_idx;
            orig_pos = orig_pos.max(span_end);
        } else {
            let part_len = part.chars().count();
            let next_norm_pos = (norm_pos + part_len).min(norm_chars.len());
            if next_norm_pos > norm_pos {
                let slice_end = char_ends
                    .get(next_norm_pos - 1)
                    .copied()
                    .unwrap_or(original.len());
                if slice_end > orig_pos {
                    out.push_str(&original[orig_pos..slice_end]);
                }
                orig_pos = orig_pos.max(slice_end);
            }
            norm_pos = next_norm_pos;
        }
    }
    if orig_pos < original.len() {
        out.push_str(&original[orig_pos..]);
    }
    out
}

fn hex_val_byte(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn percent_decode_lossy(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val_byte(bytes[i + 1]), hex_val_byte(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn b64_val(b: u8, url_safe: bool) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' if !url_safe => Some(62),
        b'/' if !url_safe => Some(63),
        b'-' if url_safe => Some(62),
        b'_' if url_safe => Some(63),
        _ => None,
    }
}

fn is_b64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

fn is_b64_after(b: u8) -> bool {
    is_b64_char(b) || b == b'='
}

fn decode_base64_strict(cand: &str) -> Option<String> {
    let len = cand.len();
    if !(20..=16384).contains(&len) {
        return None;
    }
    if cand.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut body = cand.as_bytes();
    let mut eq_count = 0usize;
    while body.last() == Some(&b'=') {
        body = &body[..body.len() - 1];
        eq_count += 1;
    }
    if eq_count > 2 {
        return None;
    }
    let has_std = body.iter().any(|&b| b == b'+' || b == b'/');
    let has_url = body.iter().any(|&b| b == b'-' || b == b'_');
    if has_std && has_url {
        return None;
    }
    if body.len() % 4 == 1 {
        return None;
    }
    if eq_count > 0 && (body.len() + eq_count) % 4 != 0 {
        return None;
    }

    let mut out = Vec::with_capacity((body.len() * 3) / 4);
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for &b in body {
        let val = b64_val(b, has_url)?;
        acc = (acc << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    if out.len() < 6 {
        return None;
    }
    let decoded = std::str::from_utf8(&out).ok()?;
    if decoded.chars().count() < 6 {
        return None;
    }
    for c in decoded.chars() {
        if matches!(c, '\n' | '\r' | '\t') {
            continue;
        }
        let code = c as u32;
        if code < 0x20 || code == 0x7F || code == 0xFFFD {
            return None;
        }
    }
    Some(decoded.to_string())
}

pub fn scan_secrets_and_pii(raw_text: &str, opts: &ScanOptions) -> ScanResult {
    scan_core(raw_text, opts, false, 0)
}

fn scan_core(raw_text: &str, opts: &ScanOptions, norm_only: bool, decode_depth: u8) -> ScanResult {
    let sc = scanner();
    let strict = opts.pii_strictness != "standard";
    let allowed = normalize_allowed_domains(&opts.allowed_email_domains);
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut redacted = raw_text.to_string();

    let mut add_finding = |rule_id: &str, category: &str, label: &str, score: f64, val: &str| {
        let hash = short_hash(val);
        let key = format!("{}:{}", rule_id, hash);
        if seen.insert(key) {
            findings.push(Finding {
                rule_id: rule_id.to_string(),
                category: category.to_string(),
                label: label.to_string(),
                score,
                hash,
            });
        }
    };

    // 1. Invisible Unicode & BiDi smuggling
    let invis: String = raw_text.chars().filter(|&c| is_invisible_unicode(c)).collect();
    if !invis.is_empty() {
        add_finding("INJ-INVISIBLE-UNICODE", "injection", "INVISIBLE_UNICODE", 0.95, &invis);
        redacted = redacted.chars().filter(|&c| !is_invisible_unicode(c)).collect();
    }

    // 2. Single-pass RegexSet screening for secrets & exfil
    let matched_indices: Vec<usize> = sc.secret_set.matches(&redacted).into_iter().collect();
    for idx in matched_indices {
        let rule = &sc.secret_rules[idx];
        let mut next_buf = String::with_capacity(redacted.len());
        let mut last = 0;
        let mut changed = false;
        for m in rule.regex.find_iter(&redacted) {
            let ms = m.as_str();
            if ms.contains("[REDACTED:") {
                continue;
            }
            next_buf.push_str(&redacted[last..m.start()]);
            add_finding(rule.rule_id, rule.category, rule.label, rule.score, ms);
            let h = short_hash(ms);
            if rule.keep_prefix {
                if let Some(sep) = ms.find(|c| c == ':' || c == '=') {
                    next_buf.push_str(&ms[..=sep]);
                    next_buf.push_str(&format!("[REDACTED:{}:{}]", rule.label, h));
                } else {
                    next_buf.push_str(&format!("[REDACTED:{}:{}]", rule.label, h));
                }
            } else {
                next_buf.push_str(&format!("[REDACTED:{}:{}]", rule.label, h));
            }
            last = m.end();
            changed = true;
        }
        if changed {
            next_buf.push_str(&redacted[last..]);
            redacted = next_buf;
        }
    }

    // 2b. Custom NG rules (global + per-bot, ReDoS-validated)
    for raw_rule in &opts.custom_rules {
        if !raw_rule.enabled {
            continue;
        }
        let Ok(rule) = validate_custom_rule(raw_rule) else {
            continue;
        };
        let pat = if rule.kind == "keyword" {
            regex::escape(&rule.pattern)
        } else {
            rule.pattern.clone()
        };
        let Ok(re) = RegexBuilder::new(&pat)
            .case_insensitive(rule.case_insensitive)
            .size_limit(256 * 1024)
            .dfa_size_limit(256 * 1024)
            .build()
        else {
            continue;
        };
        let lbl = sanitize_rule_label(&rule.label);
        let mut next_buf = String::with_capacity(redacted.len());
        let mut last = 0;
        let mut changed = false;
        for m in re.find_iter(&redacted) {
            let ms = m.as_str();
            if ms.contains("[REDACTED:") {
                continue;
            }
            next_buf.push_str(&redacted[last..m.start()]);
            add_finding(&rule.id, &rule.category, &lbl, 0.95, ms);
            let h = short_hash(ms);
            next_buf.push_str(&format!("[REDACTED:{}:{}]", lbl, h));
            last = m.end();
            changed = true;
        }
        if changed {
            next_buf.push_str(&redacted[last..]);
            redacted = next_buf;
        }
    }

    // 3. Credit card (Luhn validated) on benign-stripped mirror
    let sanitized = strip_benign_tokens(&redacted);
    let mut cc_hits: Vec<String> = Vec::new();
    for m in sc.re_credit_card.find_iter(&sanitized) {
        let before_ok = m.start() == 0 || !is_id_char(sanitized.as_bytes()[m.start() - 1]);
        let after_ok = m.end() >= sanitized.len() || !is_id_char(sanitized.as_bytes()[m.end()]);
        if before_ok && after_ok && luhn_valid(m.as_str()) {
            cc_hits.push(m.as_str().to_string());
        }
    }
    for hit in cc_hits {
        add_finding("PII-CREDIT-CARD", "pii", "CREDIT_CARD", 0.93, &hit);
        let repl = format!("[REDACTED:CREDIT_CARD:{}]", short_hash(&hit));
        redacted = redacted.replace(&hit, &repl);
    }

    // 4. Japanese MyNumber (Mod-11 check digit)
    let sanitized_mn = strip_benign_tokens(&redacted);
    let mut mn_hyphen_hits: Vec<String> = Vec::new();
    for m in sc.re_mynumber_hyphen.find_iter(&sanitized_mn) {
        let before_ok = m.start() == 0 || !is_id_char(sanitized_mn.as_bytes()[m.start() - 1]);
        let after_ok = m.end() >= sanitized_mn.len() || !is_id_char(sanitized_mn.as_bytes()[m.end()]);
        if before_ok && after_ok && my_number_valid(m.as_str()) {
            mn_hyphen_hits.push(m.as_str().to_string());
        }
    }
    for hit in mn_hyphen_hits {
        add_finding("PII-JP-MYNUMBER", "pii", "JP_MYNUMBER", 0.92, &hit);
        let repl = format!("[REDACTED:JP_MYNUMBER:{}]", short_hash(&hit));
        redacted = redacted.replace(&hit, &repl);
    }

    let mut mn_plain_hits: Vec<(String, f64)> = Vec::new();
    for m in sc.re_mynumber_plain.find_iter(&sanitized_mn) {
        let before_ok = m.start() == 0 || !is_id_char(sanitized_mn.as_bytes()[m.start() - 1]);
        let after_ok = m.end() >= sanitized_mn.len() || !is_id_char(sanitized_mn.as_bytes()[m.end()]);
        if !before_ok || !after_ok || !my_number_valid(m.as_str()) {
            continue;
        }
        let near = slice_context(&sanitized_mn, m.start(), m.end(), 24);
        let has_ctx = sc.re_mynumber_context.is_match(near);
        if strict || has_ctx {
            mn_plain_hits.push((m.as_str().to_string(), if has_ctx { 0.95 } else { 0.85 }));
        }
    }
    for (hit, score) in mn_plain_hits {
        add_finding("PII-JP-MYNUMBER", "pii", "JP_MYNUMBER", score, &hit);
        let repl = format!("[REDACTED:JP_MYNUMBER:{}]", short_hash(&hit));
        redacted = redacted.replace(&hit, &repl);
    }

    // 5. Email
    {
        let mut buf = String::with_capacity(redacted.len());
        let mut last = 0;
        let mut changed = false;
        for m in sc.re_email.find_iter(&redacted) {
            let ms = m.as_str();
            if ms.contains("[REDACTED:") || is_allowed_email(ms, &allowed) {
                continue;
            }
            buf.push_str(&redacted[last..m.start()]);
            add_finding("PII-EMAIL", "pii", "EMAIL", 0.80, ms);
            buf.push_str(&format!("[REDACTED:EMAIL:{}]", short_hash(ms)));
            last = m.end();
            changed = true;
        }
        if changed {
            buf.push_str(&redacted[last..]);
            redacted = buf;
        }
    }

    // 6. Japanese phone numbers
    {
        let mut buf = String::with_capacity(redacted.len());
        let mut last = 0;
        let mut changed = false;
        for m in sc.re_phone_jp.find_iter(&redacted) {
            let before_ok = m.start() == 0 || !redacted.as_bytes()[m.start() - 1].is_ascii_digit();
            let after_ok = m.end() >= redacted.len() || !redacted.as_bytes()[m.end()].is_ascii_digit();
            if !before_ok || !after_ok {
                continue;
            }
            let ms = m.as_str();
            buf.push_str(&redacted[last..m.start()]);
            add_finding("PII-PHONE-JP", "pii", "PHONE_JP", 0.85, ms);
            buf.push_str(&format!("[REDACTED:PHONE_JP:{}]", short_hash(ms)));
            last = m.end();
            changed = true;
        }
        if changed {
            buf.push_str(&redacted[last..]);
            redacted = buf;
        }
    }
    let mut ctx_phones: Vec<String> = Vec::new();
    for caps in sc.re_phone_jp_context.captures_iter(&redacted) {
        if let Some(m) = caps.get(1) {
            let after_ok = m.end() >= redacted.len() || !redacted.as_bytes()[m.end()].is_ascii_digit();
            if after_ok {
                ctx_phones.push(m.as_str().to_string());
            }
        }
    }
    for phone in ctx_phones {
        add_finding("PII-PHONE-JP", "pii", "PHONE_JP", 0.85, &phone);
        let repl = format!("[REDACTED:PHONE_JP:{}]", short_hash(&phone));
        redacted = redacted.replace(&phone, &repl);
    }

    // 7. Japanese postal code & street address
    for (re, label, score) in [
        (&sc.re_jp_postal, "JP_POSTAL", 0.82),
        (&sc.re_jp_address, "JP_ADDRESS", 0.86),
    ] {
        let mut buf = String::with_capacity(redacted.len());
        let mut last = 0;
        let mut changed = false;
        for m in re.find_iter(&redacted) {
            let ms = m.as_str();
            if ms.contains("[REDACTED:") {
                continue;
            }
            buf.push_str(&redacted[last..m.start()]);
            add_finding("PII-JP-ADDRESS", "pii", label, score, ms);
            buf.push_str(&format!("[REDACTED:{}:{}]", label, short_hash(ms)));
            last = m.end();
            changed = true;
        }
        if changed {
            buf.push_str(&redacted[last..]);
            redacted = buf;
        }
    }

    // 8. Bank account
    {
        let mut buf = String::with_capacity(redacted.len());
        let mut last = 0;
        let mut changed = false;
        for m in sc.re_bank_account.find_iter(&redacted) {
            let ms = m.as_str();
            buf.push_str(&redacted[last..m.start()]);
            add_finding("PII-BANK-ACCOUNT", "pii", "BANK_ACCOUNT", 0.88, ms);
            buf.push_str(&format!("[REDACTED:BANK_ACCOUNT:{}]", short_hash(ms)));
            last = m.end();
            changed = true;
        }
        if changed {
            buf.push_str(&redacted[last..]);
            redacted = buf;
        }
    }

    // 9. Prompt injection (optional)
    if opts.check_injection && sc.re_injection_patterns.is_match(raw_text) {
        if sc.re_redact_context_guard.is_match(raw_text) || !sc.re_redact_excuse.is_match(raw_text) {
            add_finding(
                "INJ-PROMPT-OVERRIDE",
                "injection",
                "PROMPT_INJECTION",
                0.90,
                "prompt-injection",
            );
        }
    }

    // Pass B: Full-width, digit-adjacent dash & zero-width normalization
    drop(add_finding);
    let push_new = |seen: &mut HashSet<String>,
                    findings: &mut Vec<Finding>,
                    rule_id: &str,
                    category: &str,
                    label: &str,
                    score: f64,
                    val: &str| {
        let hash = short_hash(val);
        let key = format!("{}:{}", rule_id, hash);
        if seen.insert(key) {
            findings.push(Finding {
                rule_id: rule_id.to_string(),
                category: category.to_string(),
                label: label.to_string(),
                score,
                hash,
            });
        }
    };
    if !norm_only && needs_normalization(&redacted) {
        let (norm_str, char_starts, char_ends) = normalize_with_map(&redacted);
        if norm_str != redacted {
            let norm_res = scan_core(&norm_str, opts, true, 1);
            if norm_res.should_block {
                for f in norm_res.findings {
                    let key = format!("{}:{}", f.rule_id, f.hash);
                    if seen.insert(key) {
                        findings.push(f);
                    }
                }
                redacted = map_norm_redactions_back(
                    &redacted,
                    &norm_str,
                    &char_starts,
                    &char_ends,
                    &norm_res.redacted_text,
                );
            }
        }
    }

    // Pass C: URL percent-encoding (%XX) single-step decode scan
    if decode_depth == 0 && redacted.contains('%') && sc.re_url_token.is_match(&redacted) {
        let tokens: Vec<String> = sc
            .re_url_token
            .find_iter(&redacted)
            .map(|m| m.as_str().to_string())
            .collect();
        let mut replacements: Vec<(String, String)> = Vec::new();
        for tok in tokens {
            if tok.contains("[REDACTED:") {
                continue;
            }
            let decoded = percent_decode_lossy(&tok);
            if decoded == tok {
                continue;
            }
            let sub = scan_core(&decoded, opts, false, 1);
            if sub.has_secret || sub.has_pii || sub.has_exfil || (opts.check_injection && sub.has_injection) {
                let obf_cat = if sub.has_secret {
                    "secret"
                } else if sub.has_pii {
                    "pii"
                } else if sub.has_exfil {
                    "exfil"
                } else {
                    "injection"
                };
                for f in sub.findings {
                    let key = format!("{}:{}", f.rule_id, f.hash);
                    if seen.insert(key) {
                        findings.push(f);
                    }
                }
                push_new(
                    &mut seen,
                    &mut findings,
                    "OBF-URL-ENCODED",
                    obf_cat,
                    "URL_ENCODED_PAYLOAD",
                    0.92,
                    &tok,
                );
                replacements.push((tok.clone(), format!("[REDACTED:URL_ENCODED:{}]", short_hash(&tok))));
            }
        }
        for (tok, repl) in replacements {
            redacted = redacted.replace(&tok, &repl);
        }
        if opts.check_injection {
            let whole_decoded = percent_decode_lossy(&redacted);
            if whole_decoded != redacted {
                let whole_sub = scan_core(&whole_decoded, opts, false, 1);
                if whole_sub.has_injection {
                    for f in whole_sub.findings {
                        if f.category == "injection" {
                            let key = format!("{}:{}", f.rule_id, f.hash);
                            if seen.insert(key) {
                                findings.push(f);
                            }
                        }
                    }
                    let prefix: String = whole_decoded.chars().take(64).collect();
                    push_new(
                        &mut seen,
                        &mut findings,
                        "OBF-URL-ENCODED",
                        "injection",
                        "URL_ENCODED_PAYLOAD",
                        0.92,
                        &prefix,
                    );
                }
            }
        }
    }

    // Pass D: Base64 / Base64URL single-step decode scan
    if decode_depth == 0 {
        let bytes = redacted.as_bytes();
        let mut replacements: Vec<(String, String)> = Vec::new();
        for m in sc.re_b64_cand.find_iter(&redacted) {
            if m.start() > 0 && is_b64_char(bytes[m.start() - 1]) {
                continue;
            }
            if m.end() < bytes.len() && is_b64_after(bytes[m.end()]) {
                continue;
            }
            let cand = m.as_str();
            let Some(decoded) = decode_base64_strict(cand) else {
                continue;
            };
            let sub = scan_core(&decoded, opts, false, 1);
            if sub.has_secret || sub.has_pii || sub.has_exfil || (opts.check_injection && sub.has_injection) {
                let obf_cat = if sub.has_secret {
                    "secret"
                } else if sub.has_pii {
                    "pii"
                } else if sub.has_exfil {
                    "exfil"
                } else {
                    "injection"
                };
                for f in sub.findings {
                    let key = format!("{}:{}", f.rule_id, f.hash);
                    if seen.insert(key) {
                        findings.push(f);
                    }
                }
                push_new(
                    &mut seen,
                    &mut findings,
                    "OBF-BASE64",
                    obf_cat,
                    "BASE64_ENCODED_PAYLOAD",
                    0.93,
                    cand,
                );
                replacements.push((
                    cand.to_string(),
                    format!("[REDACTED:BASE64_PAYLOAD:{}]", short_hash(cand)),
                ));
            }
        }
        for (cand, repl) in replacements {
            redacted = redacted.replace(&cand, &repl);
        }
    }

    let has_secret = findings.iter().any(|f| f.category == "secret");
    let has_pii = findings.iter().any(|f| f.category == "pii");
    let has_exfil = findings.iter().any(|f| f.category == "exfil");
    let has_injection = findings.iter().any(|f| f.category == "injection");
    let should_block = has_secret || has_pii || has_exfil || has_injection;

    ScanResult {
        findings,
        redacted_text: redacted,
        has_secret,
        has_pii,
        has_exfil,
        has_injection,
        should_block,
    }
}

pub fn expand_home(p: &str, home_dir: &Path) -> PathBuf {
    if p == "~" {
        return home_dir.to_path_buf();
    }
    if let Some(rest) = p.strip_prefix("~/") {
        return home_dir.join(rest);
    }
    PathBuf::from(p)
}

pub fn resolve_realish(target: &Path) -> PathBuf {
    if let Ok(real) = fs::canonicalize(target) {
        return real;
    }
    if let (Some(parent), Some(name)) = (target.parent(), target.file_name()) {
        if let Ok(real_parent) = fs::canonicalize(parent) {
            return real_parent.join(name);
        }
    }
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(target)
    }
}

fn check_single_path(p: &Path) -> (bool, Option<&'static str>, Option<String>) {
    let normalized = p.to_string_lossy().replace('\\', "/");
    let low = normalized.to_lowercase();
    let base = Path::new(&low)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    // Allow safe .env templates
    if matches!(
        base.as_str(),
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
    ) {
        return (false, None, None);
    }

    if base == ".env" || base.starts_with(".env.") {
        return (
            true,
            Some("PATH-ENV-FILE"),
            Some(format!("Sensitive environment file ({})", base)),
        );
    }

    for ext in [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"] {
        if base.ends_with(ext) {
            return (
                true,
                Some("PATH-PRIVATE-KEY"),
                Some(format!("Sensitive key/certificate file ({})", ext)),
            );
        }
    }

    if base.starts_with("id_rsa")
        || base.starts_with("id_ed25519")
        || base.starts_with("id_ecdsa")
        || base.starts_with("id_dsa")
    {
        return (
            true,
            Some("PATH-SSH-KEY"),
            Some(format!("Sensitive SSH private key ({})", base)),
        );
    }

    let exact_sensitive = [
        "credentials.json",
        "secrets.json",
        "secrets.yaml",
        "secrets.yml",
        "secrets.toml",
        "master.key",
        "orca-e2ee-keypair.json",
        "agent-session-authority.key",
        "mcp_oauth_tokens.json",
        "antigravity-oauth-token",
        "hosts.yml",
        "login data",
        "cookies",
        "cookies-journal",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git-credentials",
    ];
    if exact_sensitive.contains(&base.as_str()) {
        return (
            true,
            Some("PATH-CREDENTIAL-FILE"),
            Some(format!("Sensitive credential file ({})", base)),
        );
    }

    if base.starts_with("secrets.")
        || (base.contains("service-account") && base.ends_with(".json"))
        || (base.contains("credentials") && base.ends_with(".json"))
        || base.contains("oauth-token")
        || base.contains("oauth_token")
        || base.ends_with(".keychain-db")
        || base.ends_with(".keychain")
    {
        return (
            true,
            Some("PATH-CREDENTIAL-FILE"),
            Some(format!("Sensitive credential/token file ({})", base)),
        );
    }

    let dir_checks: &[(&str, &str, &str)] = &[
        ("/.ssh/", "PATH-SSH-DIR", "SSH configuration/key directory"),
        ("/.aws/", "PATH-AWS-DIR", "AWS credentials directory"),
        ("/.config/gcloud/", "PATH-GCLOUD-DIR", "Google Cloud credentials directory"),
        ("/.orca/bot-guard/", "PATH-GUARD-CONFIG", "Orca Bot Guard protected runtime/policy directory"),
        ("/library/keychains/", "PATH-KEYCHAIN", "macOS Keychain directory"),
        ("/ai-vault/", "PATH-ORCA-VAULT", "Orca AI vault directory"),
    ];
    for (needle, rule_id, reason) in dir_checks {
        if low.contains(needle) || low.ends_with(&needle[..needle.len() - 1]) {
            return (true, Some(*rule_id), Some((*reason).to_string()));
        }
    }
    if low.ends_with("/.kube/config") || low == ".kube/config" {
        return (true, Some("PATH-KUBE-CONFIG"), Some("Kubernetes kubeconfig".to_string()));
    }
    if low.ends_with("/.docker/config.json") || low == ".docker/config.json" {
        return (true, Some("PATH-DOCKER-CONFIG"), Some("Docker registry credentials".to_string()));
    }
    if low.ends_with("/.config/gh/hosts.yml") || low == ".config/gh/hosts.yml" {
        return (true, Some("PATH-GH-HOSTS"), Some("GitHub CLI auth hosts file".to_string()));
    }
    if low.ends_with("/.codex/auth.json") || low == ".codex/auth.json" {
        return (true, Some("PATH-CODEX-AUTH"), Some("Codex auth credentials".to_string()));
    }

    (false, None, None)
}

pub fn check_sensitive_path(target_path: &str, cwd: &Path, home_dir: &Path) -> PathCheckResult {
    if target_path.trim().is_empty() {
        return PathCheckResult {
            sensitive: false,
            rule_id: None,
            reason: None,
            resolved_path: PathBuf::new(),
        };
    }
    let expanded = expand_home(target_path.trim(), home_dir);
    let raw_check = check_single_path(&expanded);
    let abs_path = if expanded.is_absolute() {
        expanded.clone()
    } else {
        cwd.join(&expanded)
    };
    let abs_check = check_single_path(&abs_path);
    let resolved = resolve_realish(&abs_path);
    let real_check = check_single_path(&resolved);

    if raw_check.0 {
        return PathCheckResult {
            sensitive: true,
            rule_id: raw_check.1.map(String::from),
            reason: raw_check.2,
            resolved_path: resolved,
        };
    }
    if abs_check.0 {
        return PathCheckResult {
            sensitive: true,
            rule_id: abs_check.1.map(String::from),
            reason: abs_check.2,
            resolved_path: resolved,
        };
    }
    if real_check.0 {
        return PathCheckResult {
            sensitive: true,
            rule_id: real_check.1.map(String::from),
            reason: real_check.2.map(|r| format!("{} (via resolved symlink path)", r)),
            resolved_path: resolved,
        };
    }
    PathCheckResult {
        sensitive: false,
        rule_id: None,
        reason: None,
        resolved_path: resolved,
    }
}

struct NearMissPatterns {
    re_email: Regex,
    re_url: Regex,
    re_url_query: Regex,
    re_token: Regex,
    re_benign_id_prefix: Regex,
    re_redact_tag: Regex,
    re_kv_line: Regex,
    re_benign_key_suffix: Regex,
    re_masked_val: Regex,
    re_prefix_key: Regex,
    re_prefix_pass: Regex,
    re_prefix_order: Regex,
    re_prefix_client: Regex,
    re_digits: Regex,
    re_date: Regex,
}

fn near_miss_patterns() -> &'static NearMissPatterns {
    static NM: OnceLock<NearMissPatterns> = OnceLock::new();
    NM.get_or_init(|| NearMissPatterns {
        re_email: Regex::new(r"(?i)\b[A-Za-z0-9._%+\-*]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap(),
        re_url: Regex::new(r#"(?i)https?://[^\s"'<>)\]]+"#).unwrap(),
        re_url_query: Regex::new(r#"(?i)https?://[^\s"'<>)\]]+\?[^\s"'<>)\]]+=[^\s"'<>)\]]+"#).unwrap(),
        re_token: Regex::new(r"[A-Za-z0-9_-]{24,}").unwrap(),
        re_benign_id_prefix: Regex::new(r"^(?:evt|price|prod|plink|req)_[A-Za-z0-9]{14,}$").unwrap(),
        re_redact_tag: Regex::new(r"\[REDACTED:[A-Z0-9_]+(?::[a-f0-9]{4,16})?\]").unwrap(),
        re_kv_line: Regex::new(
            r"(?i)((?:顧客|購入者|申込者|契約者|請求|注文|口座|名義|氏名|連絡先|アカウント|会員|(?:電話|携帯|個人|カード|暗証|社員|職員|学生|受験|保険証?|免許証?|旅券|パスポート)番号|パスワード|トークン|シークレット|\b(?:customer|account|billing|invoice|order|client|member|user_id|account_id|secret|token|key|pass)\b))([^\r\n:：=]{0,16})[:：=][ \t\u{3000}]*([^\s\r\n]{2,})"
        ).unwrap(),
        re_benign_key_suffix: Regex::new(
            r"(?i)(?:状態|状況|ステータス|金額|合計|小計|総額|料金|単価|件数|回数|人数|日時|日付|時刻|期間|期限|プラン|種別|区分|結果|有無|可否|設定|方法|チャネル|リンク|画面|一覧|処理|対応|連携|同期|通知|検証|確認|判定|変更|更新|作成|削除|登録|設定値|対象|範囲|詳細|内容|理由|原因|備考|メモ|履歴|ログ|エラー|ルール|ポリシー|フラグ|モード|コード|フォーマット|形式|バージョン|(?:^|[^A-Za-z0-9])(?:status|state|stage|amount|total|subtotal|price|fee|count|date|time|timestamp|period|plan|type|kind|result|mode|method|url|link|channel|list|summary|action|handler|flow|sync|check|validation|update|change|reason|cause|note|detail|details|error|errors|log|logs|rule|rules|policy|flag|flags|format|version|target|scope|history|event))$"
        ).unwrap(),
        re_masked_val: Regex::new(
            r"(?i)^(?:[*＊•●○×xXー\-]{3,}|<REDACTED>|<MASKED>|\[REDACTED\]|\[MASKED\]|[（(\[【]?(?:マスク済み?|非公開|非表示|省略|伏字|削除済み?|なし|無し|未設定|未登録|該当なし|不明|none|null|n/a|redacted|masked|hidden|omitted|完了|正常|正常完了|成功|失敗|確認済み?|対応済み?|送信済み?|処理済み?|更新済み?|作成済み?|適用済み?|変更済み?|検証済み?|解決済み?|実装済み?|有効|無効|対象外|不要|未実施|保留|進行中|問題なし|異常なし|ok|true|false|yes|no|enabled|disabled|valid|invalid|passed|failed|completed|verified|resolved|done|active|inactive|pending|skipped|success)[）)\]】]?)$"
        ).unwrap(),
        re_prefix_key: Regex::new(r"(?i)(?:cache|primary|foreign|unique|composite|sort|partition|routing|sharding|idempotency|dedup|config|setting|header|field|column|property|object|json|query|meta|index|tag|label|tab|item|plugin|storage)[\s_-]+$").unwrap(),
        re_prefix_pass: Regex::new(r"(?i)(?:test|tests|check|checks|lint|build|ci|verify|validation|audit|parity)[\s_-]+$").unwrap(),
        re_prefix_order: Regex::new(r"(?i)(?:sort|sorting|execution|eval|evaluation|load|loading|byte|z|tab|display|render)[\s_-]+$").unwrap(),
        re_prefix_client: Regex::new(r"(?i)(?:http|https|api|rpc|grpc|rest|graphql|ws|websocket|mcp|db|redis|prisma|supabase|stripe|slack|github)[\s_-]+$").unwrap(),
        re_digits: Regex::new(r"\d{3,6}(?:-\d{2,6}){1,3}|\d{8,19}").unwrap(),
        re_date: Regex::new(
            r"^(?:19|20)\d{2}(?:-(?:0[1-9]|1[0-2])(?:-(?:0[1-9]|[12]\d|3[01]))?|(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))$"
        ).unwrap(),
    })
}

fn has_structured_kv_near_miss(raw_text: &str) -> bool {
    let nm = near_miss_patterns();
    let tagged = nm.re_redact_tag.replace_all(raw_text, "__OBG_REDACTED__");
    let stripped = strip_benign_tokens(&tagged);
    let kv_text = nm.re_url.replace_all(&stripped, " ");
    for caps in nm.re_kv_line.captures_iter(&kv_text) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        let kw_low = caps
            .get(1)
            .map(|m| m.as_str().to_lowercase())
            .unwrap_or_default();
        if matches!(kw_low.as_str(), "key" | "pass" | "order" | "client") {
            let prefix_raw = &kv_text[..full.start()];
            let line_start = prefix_raw
                .rfind(|c| c == '\n' || c == '\r')
                .map(|p| p + 1)
                .unwrap_or(0);
            let line_slice = &prefix_raw[line_start..];
            let line_prefix: String = line_slice
                .chars()
                .rev()
                .take(24)
                .collect::<Vec<char>>()
                .into_iter()
                .rev()
                .collect();
            if kw_low == "key" && nm.re_prefix_key.is_match(&line_prefix) {
                continue;
            }
            if kw_low == "pass" && nm.re_prefix_pass.is_match(&line_prefix) {
                continue;
            }
            if kw_low == "order" && nm.re_prefix_order.is_match(&line_prefix) {
                continue;
            }
            if kw_low == "client" && nm.re_prefix_client.is_match(&line_prefix) {
                continue;
            }
        }
        let suffix = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let clean_suffix = suffix.trim_end_matches(|c: char| {
            c.is_whitespace() || matches!(c, '`' | '*' | '_' | '\'' | '"' | '~' | ']' | ')' | '）')
        });
        if nm.re_benign_key_suffix.is_match(clean_suffix) {
            continue;
        }
        let raw_val = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        if raw_val.contains("__OBG_REDACTED__") {
            continue;
        }
        let clean_val = raw_val
            .trim_start_matches(|c: char| matches!(c, '`' | '*' | '_' | '\'' | '"' | '~'))
            .trim_end_matches(|c: char| {
                matches!(c, '`' | '*' | '_' | '\'' | '"' | '~' | ',' | '.' | '、' | '。')
            });
        if clean_val.chars().count() < 2 || nm.re_masked_val.is_match(clean_val) {
            continue;
        }
        return true;
    }
    false
}

struct SegStats {
    upper: usize,
    lower: usize,
    digits: usize,
    distinct: usize,
    is_camel_prose: bool,
}

fn analyze_alpha_num_segment(seg: &str) -> SegStats {
    let mut upper = 0usize;
    let mut lower = 0usize;
    let mut digits = 0usize;
    let mut prose_lower_chars = 0usize;
    let mut cur_lower_run = 0usize;
    let mut seen = [false; 128];
    let mut distinct = 0usize;
    for b in seg.bytes() {
        if (b as usize) < 128 && !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
        }
        if b.is_ascii_lowercase() {
            lower += 1;
            cur_lower_run += 1;
        } else {
            if cur_lower_run >= 3 {
                prose_lower_chars += cur_lower_run;
            }
            cur_lower_run = 0;
            if b.is_ascii_uppercase() {
                upper += 1;
            } else if b.is_ascii_digit() {
                digits += 1;
            }
        }
    }
    if cur_lower_run >= 3 {
        prose_lower_chars += cur_lower_run;
    }
    let is_camel_prose = prose_lower_chars * 5 >= seg.len() * 3;
    SegStats {
        upper,
        lower,
        digits,
        distinct,
        is_camel_prose,
    }
}

fn is_high_entropy_token(tok: &str) -> bool {
    if near_miss_patterns().re_benign_id_prefix.is_match(tok) {
        return false;
    }
    let mut mixed_segs: Vec<&str> = Vec::new();
    for seg in tok.split(|c| c == '-' || c == '_') {
        if seg.is_empty() {
            continue;
        }
        let st = analyze_alpha_num_segment(seg);
        if seg.len() >= 20
            && !st.is_camel_prose
            && st.upper >= 2
            && st.lower >= 2
            && st.digits >= 2
            && st.distinct >= 10
        {
            return true;
        }
        if seg.len() >= 4 && !st.is_camel_prose && st.upper >= 1 && st.lower >= 1 && st.digits >= 1 {
            mixed_segs.push(seg);
        }
    }
    if mixed_segs.len() >= 2 {
        let total_len: usize = mixed_segs.iter().map(|s| s.len()).sum();
        if total_len >= 22 {
            let mut seen = [false; 128];
            let mut distinct = 0usize;
            for seg in mixed_segs {
                for b in seg.bytes() {
                    if (b as usize) < 128 && !seen[b as usize] {
                        seen[b as usize] = true;
                        distinct += 1;
                    }
                }
            }
            if distinct >= 10 {
                return true;
            }
        }
    }
    false
}

fn is_nm_adj(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

pub fn inspect_near_misses(raw_text: &str) -> Vec<String> {
    let cleaned = strip_benign_tokens(raw_text);
    if cleaned.is_empty() {
        return Vec::new();
    }
    let nm = near_miss_patterns();
    let mut signals: Vec<String> = Vec::new();

    if nm.re_email.is_match(&cleaned) {
        signals.push("NM-MASKED-OR-ALLOWED-EMAIL".to_string());
    }
    if nm.re_url_query.is_match(&cleaned) {
        signals.push("NM-URL-QUERY-PARAM".to_string());
    }

    let no_urls = nm.re_url.replace_all(&cleaned, " ");
    for m in nm.re_token.find_iter(&no_urls) {
        if is_high_entropy_token(m.as_str()) {
            signals.push("NM-HIGH-ENTROPY-TOKEN".to_string());
            break;
        }
    }
    if has_structured_kv_near_miss(raw_text) {
        signals.push("NM-STRUCTURED-KV-LINE".to_string());
    }

    let bytes = no_urls.as_bytes();
    for m in nm.re_digits.find_iter(&no_urls) {
        let val = m.as_str();
        if nm.re_date.is_match(val) {
            continue;
        }
        if m.start() > 0 && is_nm_adj(bytes[m.start() - 1]) {
            continue;
        }
        if m.end() < bytes.len() && is_nm_adj(bytes[m.end()]) {
            continue;
        }
        signals.push("NM-DIGIT-SEQUENCE".to_string());
        break;
    }

    signals
}

pub fn is_bot_memory_path(target_path: &str, home_dir: &Path) -> bool {
    if target_path.trim().is_empty() {
        return false;
    }
    let resolved = resolve_realish(&expand_home(target_path.trim(), home_dir))
        .to_string_lossy()
        .replace('\\', "/");
    let raw_bots = home_dir.join(".orca").join("bots");
    let prefixes = [
        format!("{}/", raw_bots.to_string_lossy().replace('\\', "/")),
        format!("{}/", resolve_realish(&raw_bots).to_string_lossy().replace('\\', "/")),
    ];
    for prefix in prefixes {
        if let Some(rel) = resolved.strip_prefix(&prefix) {
            if let Some(slash) = rel.find('/') {
                let inner = &rel[slash + 1..];
                let inner_low = inner.to_lowercase();
                if inner_low == "memory.md"
                    || inner_low == "soul.md"
                    || inner_low.starts_with("memory/")
                {
                    return true;
                }
            }
        }
    }
    false
}
