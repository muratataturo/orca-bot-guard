use crate::detector::{scan_secrets_and_pii, ScanOptions};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub const EMPTY_EMAIL_ALLOWLIST_SENTINEL: &str = "__NONE__";

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardConfig {
    #[serde(default, rename = "hostIntegrationEnabled")]
    pub host_integration_enabled: bool,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default = "default_strictness", rename = "piiStrictness")]
    pub pii_strictness: String,
    #[serde(default = "default_domains", rename = "allowedEmailDomains")]
    pub allowed_email_domains: String,
    #[serde(default = "default_threshold", rename = "autoLockdownThreshold")]
    pub auto_lockdown_threshold: u32,
    #[serde(default = "default_notifications", rename = "desktopNotifications")]
    pub desktop_notifications: String,
}

fn default_mode() -> String {
    "enforce".to_string()
}
fn default_scope() -> String {
    "bots-only".to_string()
}
fn default_strictness() -> String {
    "strict".to_string()
}
fn default_domains() -> String {
    "example.com,example.org,users.noreply.github.com".to_string()
}
fn default_threshold() -> u32 {
    2
}
fn default_notifications() -> String {
    "important-only".to_string()
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            host_integration_enabled: false,
            mode: default_mode(),
            scope: default_scope(),
            pii_strictness: default_strictness(),
            allowed_email_domains: default_domains(),
            auto_lockdown_threshold: default_threshold(),
            desktop_notifications: default_notifications(),
        }
    }
}

impl GuardConfig {
    pub fn to_scan_options(&self, check_injection: bool) -> ScanOptions {
        ScanOptions {
            pii_strictness: self.pii_strictness.clone(),
            allowed_email_domains: self.allowed_email_domains.clone(),
            check_injection,
            custom_rules: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub label: String,
    #[serde(default, rename = "caseInsensitive")]
    pub case_insensitive: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BotPolicy {
    #[serde(default, rename = "botName")]
    pub bot_name: String,
    #[serde(default = "default_inherit")]
    pub mode: String,
    #[serde(default = "default_inherit", rename = "piiStrictness")]
    pub pii_strictness: String,
    #[serde(default = "default_extend", rename = "emailDomainPolicy")]
    pub email_domain_policy: String,
    #[serde(default, rename = "allowedEmailDomains")]
    pub allowed_email_domains: String,
    #[serde(default, rename = "customRules")]
    pub custom_rules: Vec<CustomRule>,
}

fn default_inherit() -> String {
    "inherit".to_string()
}
fn default_extend() -> String {
    "extend".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct GlobalPolicyFile {
    #[serde(default, rename = "customRules")]
    custom_rules: Vec<CustomRule>,
}

#[derive(Debug, Clone)]
pub struct EffectivePolicy {
    pub mode: String,
    pub pii_strictness: String,
    pub allowed_email_domains: String,
    pub custom_rules: Vec<CustomRule>,
}

impl EffectivePolicy {
    pub fn to_scan_options(&self, check_injection: bool) -> ScanOptions {
        ScanOptions {
            pii_strictness: self.pii_strictness.clone(),
            allowed_email_domains: self.allowed_email_domains.clone(),
            check_injection,
            custom_rules: self.custom_rules.clone(),
        }
    }
}

pub fn sanitize_rule_label(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_us = false;
    for ch in raw.trim().chars() {
        let up = ch.to_ascii_uppercase();
        if up.is_ascii_alphanumeric() || up == '_' {
            if up == '_' {
                if !out.is_empty() && !prev_us {
                    out.push('_');
                    prev_us = true;
                }
            } else {
                out.push(up);
                prev_us = false;
            }
        } else if !out.is_empty() && !prev_us {
            out.push('_');
            prev_us = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "CUSTOM".to_string()
    } else {
        trimmed
    }
}

fn short_policy_hash(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    let d = hasher.finalize();
    let mut out = String::with_capacity(8);
    for b in &d[..4] {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

pub fn validate_custom_rule(raw: &CustomRule) -> Result<CustomRule, String> {
    if raw.kind != "keyword" && raw.kind != "regex" {
        return Err("Rule kind must be \"keyword\" or \"regex\".".to_string());
    }
    if raw.category != "secret" && raw.category != "pii" {
        return Err("Rule category must be \"secret\" or \"pii\".".to_string());
    }
    let pattern = raw.pattern.trim().to_string();
    let max_len = if raw.kind == "keyword" { 128 } else { 256 };
    let plen = pattern.chars().count();
    if plen < 2 || plen > max_len {
        return Err(format!("Pattern length must be between 2 and {} characters.", max_len));
    }
    let label = sanitize_rule_label(&raw.label);
    if raw.kind == "regex" {
        let re_backref = Regex::new(r"\\[1-9]|\\k<").unwrap();
        if re_backref.is_match(&pattern) {
            return Err("Backreferences (e.g. \\1) are not allowed for linear-time safety.".to_string());
        }
        let re_look = Regex::new(r"\(\?(?:=|<[=!]|!)").unwrap();
        if re_look.is_match(&pattern) {
            return Err("Lookarounds (?=, ?!, ?<=, ?<!) are not allowed for linear-time safety.".to_string());
        }
        let nested_check = pattern.replace("(?:", "(");
        let re_nested = Regex::new(r"\([^()]*[+*?{][^()]*\)\s*(?:[+*?]|\{\d)").unwrap();
        if re_nested.is_match(&nested_check) {
            return Err("Nested quantifiers (e.g. (a+)+) are not allowed due to ReDoS risk.".to_string());
        }
        let compiled = RegexBuilder::new(&pattern)
            .case_insensitive(raw.case_insensitive)
            .size_limit(256 * 1024)
            .dfa_size_limit(256 * 1024)
            .build()
            .map_err(|e| format!("Invalid regex: {}", e))?;
        if compiled.is_match("") {
            return Err("Regex pattern must not match an empty string.".to_string());
        }
    }
    let id = if !raw.id.trim().is_empty() {
        raw.id.trim().to_string()
    } else {
        format!(
            "CUSTOM-{}-{}",
            label,
            short_policy_hash(&format!("{}:{}:{}:{}", raw.kind, raw.category, raw.case_insensitive, pattern))
        )
    };
    Ok(CustomRule {
        id,
        kind: raw.kind.clone(),
        category: raw.category.clone(),
        pattern,
        label,
        case_insensitive: raw.case_insensitive,
        enabled: raw.enabled,
    })
}

pub fn get_policies_dir(home_dir: &Path) -> PathBuf {
    get_guard_dir(home_dir).join("policies")
}

pub fn bot_policy_filename(bot_name: &str) -> String {
    let name = bot_name.trim();
    let safe = !name.is_empty()
        && name != "_global"
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if safe {
        format!("{}.json", name)
    } else {
        format!("bot_{}.json", short_policy_hash(name))
    }
}

fn split_domains(input: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for item in input.split(',') {
        let d = item.trim().to_lowercase().trim_start_matches('@').to_string();
        if !d.is_empty() && d != "__none__" && seen.insert(d.clone()) {
            out.push(d);
        }
    }
    out
}

pub fn load_effective_bot_policy(home_dir: &Path, cfg: &GuardConfig, bot_name: &str) -> EffectivePolicy {
    let dir = get_policies_dir(home_dir);
    let mut custom_rules: Vec<CustomRule> = Vec::new();

    if let Ok(raw) = fs::read_to_string(dir.join("_global.json")) {
        if let Ok(gf) = serde_json::from_str::<GlobalPolicyFile>(&raw) {
            for r in gf.custom_rules {
                if r.enabled {
                    if let Ok(vr) = validate_custom_rule(&r) {
                        custom_rules.push(vr);
                    }
                }
            }
        }
    }

    let clean_bot = bot_name.trim();
    let bot_pol: Option<BotPolicy> = if !clean_bot.is_empty() {
        fs::read_to_string(dir.join(bot_policy_filename(clean_bot)))
            .ok()
            .and_then(|raw| serde_json::from_str::<BotPolicy>(&raw).ok())
    } else {
        None
    };

    let mode = match bot_pol.as_ref().map(|p| p.mode.as_str()) {
        Some("enforce") => "enforce".to_string(),
        Some("audit-only") => "audit-only".to_string(),
        _ => cfg.mode.clone(),
    };
    let pii_strictness = match bot_pol.as_ref().map(|p| p.pii_strictness.as_str()) {
        Some("strict") => "strict".to_string(),
        Some("standard") => "standard".to_string(),
        _ => cfg.pii_strictness.clone(),
    };

    let base_domains = split_domains(&cfg.allowed_email_domains);
    let allowed_email_domains = if let Some(ref bp) = bot_pol {
        let bot_domains = split_domains(&bp.allowed_email_domains);
        for r in &bp.custom_rules {
            if r.enabled {
                if let Ok(vr) = validate_custom_rule(r) {
                    custom_rules.push(vr);
                }
            }
        }
        if bp.email_domain_policy == "replace" {
            if bot_domains.is_empty() {
                EMPTY_EMAIL_ALLOWLIST_SENTINEL.to_string()
            } else {
                bot_domains.join(",")
            }
        } else {
            let mut merged = base_domains;
            let mut seen: HashSet<String> = merged.iter().cloned().collect();
            for d in bot_domains {
                if seen.insert(d.clone()) {
                    merged.push(d);
                }
            }
            merged.join(",")
        }
    } else {
        base_domains.join(",")
    };

    EffectivePolicy {
        mode,
        pii_strictness,
        allowed_email_domains,
        custom_rules,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionState {
    #[serde(default, rename = "denyCount")]
    pub deny_count: u32,
    #[serde(default, rename = "lockedDown")]
    pub locked_down: bool,
    #[serde(default, rename = "stopRetryCount")]
    pub stop_retry_count: u32,
    #[serde(default, rename = "recentEvents")]
    pub recent_events: BTreeMap<String, u64>,
    #[serde(default, rename = "lastDeniedRules")]
    pub last_denied_rules: Vec<String>,
    #[serde(default, rename = "lastDeniedSurface")]
    pub last_denied_surface: String,
    #[serde(default, rename = "lastDeniedAt")]
    pub last_denied_at: u64,
    #[serde(default, rename = "updatedAt")]
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressMeta {
    pub chars: usize,
    pub urls: usize,
    pub files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub timestamp: u64,
    #[serde(rename = "botName")]
    pub bot_name: String,
    pub agent: String,
    pub layer: String,
    pub surface: String,
    pub event: String,
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none", rename = "wouldDecision")]
    pub would_decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "matchSource")]
    pub match_source: Option<String>,
    #[serde(rename = "ruleIds")]
    pub rule_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "nearMisses")]
    pub near_misses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "recoveredFromRules")]
    pub recovered_from_rules: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "egressMeta")]
    pub egress_meta: Option<EgressMeta>,
    pub summary: String,
    #[serde(rename = "sessionLockedDown")]
    pub session_locked_down: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleHitInsight {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    #[serde(rename = "isCustom")]
    pub is_custom: bool,
    #[serde(rename = "deniedCount")]
    pub denied_count: usize,
    #[serde(rename = "recoveredCount")]
    pub recovered_count: usize,
    pub bots: Vec<String>,
    #[serde(rename = "topSources")]
    pub top_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NearMissInsight {
    #[serde(rename = "signalId")]
    pub signal_id: String,
    pub count: usize,
    pub bots: Vec<String>,
    pub surfaces: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FalsePositiveSuspect {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub bots: Vec<String>,
    #[serde(rename = "deniedCount")]
    pub denied_count: usize,
    #[serde(rename = "recoveredCount")]
    pub recovered_count: usize,
    #[serde(rename = "topSources")]
    pub top_sources: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PromotionCandidate {
    pub label: String,
    pub kind: String,
    pub category: String,
    pub bots: Vec<String>,
    #[serde(rename = "deniedCount")]
    pub denied_count: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GuardInsights {
    #[serde(rename = "egressAllowedCount")]
    pub egress_allowed_count: usize,
    #[serde(rename = "nearMissEventCount")]
    pub near_miss_event_count: usize,
    #[serde(rename = "recoveryCount")]
    pub recovery_count: usize,
    #[serde(rename = "ruleHits")]
    pub rule_hits: Vec<RuleHitInsight>,
    #[serde(rename = "nearMissHits")]
    pub near_miss_hits: Vec<NearMissInsight>,
    #[serde(rename = "falsePositiveSuspects")]
    pub false_positive_suspects: Vec<FalsePositiveSuspect>,
    #[serde(rename = "promotionCandidates")]
    pub promotion_candidates: Vec<PromotionCandidate>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditVerifyLeak {
    pub line: usize,
    #[serde(rename = "ruleIds")]
    pub rule_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditVerifyResult {
    pub ok: bool,
    pub path: String,
    pub lines: usize,
    #[serde(rename = "invalidLines")]
    pub invalid_lines: usize,
    pub leaks: Vec<AuditVerifyLeak>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditStats {
    pub total: usize,
    pub blocked: usize,
    #[serde(rename = "wouldBlock")]
    pub would_block: usize,
    pub allowed: usize,
    #[serde(rename = "lockedSessions")]
    pub locked_sessions: usize,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn get_home_dir() -> PathBuf {
    if let Ok(v) = std::env::var("ORCA_BOT_GUARD_HOME") {
        if !v.trim().is_empty() {
            return PathBuf::from(v);
        }
    }
    if let Ok(v) = std::env::var("HOME") {
        if !v.trim().is_empty() {
            return PathBuf::from(v);
        }
    }
    PathBuf::from(".")
}

pub fn get_guard_dir(home_dir: &Path) -> PathBuf {
    home_dir.join(".orca").join("bot-guard")
}

pub fn get_config_path(home_dir: &Path) -> PathBuf {
    get_guard_dir(home_dir).join("config.json")
}

pub fn get_audit_path(home_dir: &Path) -> PathBuf {
    get_guard_dir(home_dir).join("audit.jsonl")
}

pub fn get_state_dir(home_dir: &Path) -> PathBuf {
    get_guard_dir(home_dir).join("state")
}

fn chmod_private(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        if let Ok(meta) = fs::metadata(path) {
            let mut perm = meta.permissions();
            perm.set_mode(mode);
            let _ = fs::set_permissions(path, perm);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

pub fn ensure_guard_dirs(home_dir: &Path) -> PathBuf {
    let g = get_guard_dir(home_dir);
    let s = get_state_dir(home_dir);
    let _ = fs::create_dir_all(&g);
    let _ = fs::create_dir_all(&s);
    chmod_private(&g, 0o700);
    chmod_private(&s, 0o700);
    g
}

pub fn load_config(home_dir: &Path) -> GuardConfig {
    let Ok(raw) = fs::read_to_string(get_config_path(home_dir)) else {
        return GuardConfig::default();
    };
    let mut cfg: GuardConfig = serde_json::from_str(&raw).unwrap_or_default();
    cfg.mode = if cfg.mode == "audit-only" {
        "audit-only".to_string()
    } else {
        "enforce".to_string()
    };
    cfg.scope = if cfg.scope == "all-workspaces" {
        "all-workspaces".to_string()
    } else {
        "bots-only".to_string()
    };
    cfg.pii_strictness = if cfg.pii_strictness == "standard" {
        "standard".to_string()
    } else {
        "strict".to_string()
    };
    cfg.auto_lockdown_threshold = cfg.auto_lockdown_threshold.clamp(1, 10);
    cfg.desktop_notifications = match cfg.desktop_notifications.as_str() {
        "all-blocks" => "all-blocks".to_string(),
        "off" => "off".to_string(),
        _ => "important-only".to_string(),
    };
    cfg
}

fn session_file_path(session_id: &str, home_dir: &Path) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(if session_id.is_empty() { "global" } else { session_id }.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(24);
    for b in &digest[..12] {
        hex.push_str(&format!("{:02x}", b));
    }
    get_state_dir(home_dir).join(format!("{}.json", hex))
}

pub fn load_session_state(session_id: &str, home_dir: &Path) -> SessionState {
    let Ok(raw) = fs::read_to_string(session_file_path(session_id, home_dir)) else {
        return SessionState::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_session_state(session_id: &str, state: &mut SessionState, home_dir: &Path) {
    ensure_guard_dirs(home_dir);
    let now = now_ms();
    state.recent_events.retain(|_, ts| now.saturating_sub(*ts) < 60_000);
    state.updated_at = now;
    let p = session_file_path(session_id, home_dir);
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = p.with_extension(format!("json.tmp-{}-{}-{}", std::process::id(), now, seq));
    if let Ok(json) = serde_json::to_string(state) {
        if fs::write(&tmp, json).is_ok() {
            chmod_private(&tmp, 0o600);
            if fs::rename(&tmp, &p).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
}

struct LockGuard {
    path: PathBuf,
    acquired: bool,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        if self.acquired {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub fn update_session_state<R, F>(session_id: &str, home_dir: &Path, f: F) -> (SessionState, R)
where
    F: FnOnce(&mut SessionState) -> (bool, R),
{
    ensure_guard_dirs(home_dir);
    let lock_path = session_file_path(session_id, home_dir).with_extension("json.lock");
    let mut acquired = false;
    for _ in 0..120 {
        match OpenOptions::new().write(true).create_new(true).open(&lock_path) {
            Ok(file) => {
                chmod_private(&lock_path, 0o600);
                drop(file);
                acquired = true;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let stale = fs::metadata(&lock_path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|mt| SystemTime::now().duration_since(mt).ok())
                    .map(|age| age > Duration::from_millis(2000))
                    .unwrap_or(false);
                if stale {
                    let _ = fs::remove_file(&lock_path);
                    continue;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => break,
        }
    }
    let _guard = LockGuard {
        path: lock_path,
        acquired,
    };
    let mut fresh = load_session_state(session_id, home_dir);
    let (should_save, val) = f(&mut fresh);
    if should_save {
        save_session_state(session_id, &mut fresh, home_dir);
    }
    (fresh, val)
}

pub fn clear_all_lockdowns(home_dir: &Path) -> usize {
    let mut cleared = 0;
    if let Ok(rd) = fs::read_dir(get_state_dir(home_dir)) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json") {
                if fs::remove_file(p).is_ok() {
                    cleared += 1;
                }
            }
        }
    }
    cleared
}

#[allow(clippy::too_many_arguments)]
pub fn append_audit(
    home_dir: &Path,
    bot_name: &str,
    agent: &str,
    layer: &str,
    surface: &str,
    event: &str,
    decision: &str,
    would_decision: Option<&str>,
    match_source: Option<&str>,
    rule_ids: &[String],
    near_misses: &[String],
    recovered_from_rules: &[String],
    egress_meta: Option<EgressMeta>,
    summary: &str,
    session_locked_down: bool,
) {
    ensure_guard_dirs(home_dir);
    let truncated: String = summary.chars().take(240).collect();
    let scrubbed = scan_secrets_and_pii(
        &truncated,
        &ScanOptions {
            check_injection: false,
            ..ScanOptions::default()
        },
    )
    .redacted_text;

    let uniq = |items: &[String]| -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for item in items {
            if !item.is_empty() && seen.insert(item.as_str()) {
                out.push(item.clone());
            }
        }
        out
    };

    let rec = AuditRecord {
        timestamp: now_ms(),
        bot_name: bot_name.to_string(),
        agent: agent.to_string(),
        layer: layer.to_string(),
        surface: surface.to_string(),
        event: event.to_string(),
        decision: decision.to_string(),
        would_decision: would_decision.map(String::from),
        match_source: match_source.filter(|s| !s.is_empty()).map(String::from),
        rule_ids: uniq(rule_ids),
        near_misses: uniq(near_misses),
        recovered_from_rules: uniq(recovered_from_rules),
        egress_meta,
        summary: scrubbed,
        session_locked_down,
    };

    let p = get_audit_path(home_dir);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&p) {
        if let Ok(line) = serde_json::to_string(&rec) {
            let _ = writeln!(f, "{}", line);
        }
        chmod_private(&p, 0o600);
    }
}

pub fn compute_guard_insights(home_dir: &Path) -> GuardInsights {
    use std::collections::BTreeSet;

    let mut records: Vec<AuditRecord> = Vec::new();
    if let Ok(text) = fs::read_to_string(get_audit_path(home_dir)) {
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            if let Ok(rec) = serde_json::from_str::<AuditRecord>(line) {
                records.push(rec);
            }
        }
    }

    // Load policy store (global + per-bot rules)
    let dir = get_policies_dir(home_dir);
    let mut global_rules: Vec<CustomRule> = Vec::new();
    let mut bot_policies: BTreeMap<String, BotPolicy> = BTreeMap::new();
    if let Ok(raw) = fs::read_to_string(dir.join("_global.json")) {
        if let Ok(gf) = serde_json::from_str::<GlobalPolicyFile>(&raw) {
            for r in gf.custom_rules {
                if let Ok(vr) = validate_custom_rule(&r) {
                    global_rules.push(vr);
                }
            }
        }
    }
    if let Ok(rd) = fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if !fname.ends_with(".json") || fname == "_global.json" {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(entry.path()) {
                if let Ok(bp) = serde_json::from_str::<BotPolicy>(&raw) {
                    let bname = if bp.bot_name.trim().is_empty() {
                        fname.trim_end_matches(".json").to_string()
                    } else {
                        bp.bot_name.trim().to_string()
                    };
                    bot_policies.insert(bname, bp);
                }
            }
        }
    }

    let mut rule_meta_by_id: BTreeMap<String, (String, String, String)> = BTreeMap::new();
    for r in &global_rules {
        rule_meta_by_id.insert(r.id.clone(), (r.label.clone(), r.kind.clone(), r.category.clone()));
    }
    for bp in bot_policies.values() {
        for r in &bp.custom_rules {
            if let Ok(vr) = validate_custom_rule(r) {
                rule_meta_by_id.insert(vr.id.clone(), (vr.label.clone(), vr.kind.clone(), vr.category.clone()));
            }
        }
    }

    struct RuleAgg {
        denied_count: usize,
        recovered_count: usize,
        bots: BTreeSet<String>,
        sources: BTreeMap<String, usize>,
    }
    struct NearAgg {
        count: usize,
        bots: BTreeSet<String>,
        surfaces: BTreeSet<String>,
    }

    let mut egress_allowed_count = 0usize;
    let mut near_miss_event_count = 0usize;
    let mut recovery_count = 0usize;
    let mut rule_map: BTreeMap<String, RuleAgg> = BTreeMap::new();
    let mut nm_map: BTreeMap<String, NearAgg> = BTreeMap::new();
    let mut burst_times: BTreeMap<(String, String, String), Vec<u64>> = BTreeMap::new();

    for rec in &records {
        let is_deny = rec.decision == "deny" || rec.decision == "block";
        let is_would = rec.would_decision.as_deref() == Some("deny")
            || rec.would_decision.as_deref() == Some("block");
        let bot = if rec.bot_name.trim().is_empty() {
            "unknown".to_string()
        } else {
            rec.bot_name.clone()
        };
        let src = rec
            .match_source
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("unspecified")
            .to_string();

        if is_deny || is_would {
            for rid in &rec.rule_ids {
                let agg = rule_map.entry(rid.clone()).or_insert(RuleAgg {
                    denied_count: 0,
                    recovered_count: 0,
                    bots: BTreeSet::new(),
                    sources: BTreeMap::new(),
                });
                agg.denied_count += 1;
                agg.bots.insert(bot.clone());
                *agg.sources.entry(src.clone()).or_insert(0) += 1;
                burst_times
                    .entry((bot.clone(), rec.surface.clone(), rid.clone()))
                    .or_default()
                    .push(rec.timestamp);
            }
        } else if rec.decision == "allow" {
            if rec.egress_meta.is_some() {
                egress_allowed_count += 1;
            }
            if !rec.near_misses.is_empty() {
                near_miss_event_count += 1;
                for sig in &rec.near_misses {
                    let agg = nm_map.entry(sig.clone()).or_insert(NearAgg {
                        count: 0,
                        bots: BTreeSet::new(),
                        surfaces: BTreeSet::new(),
                    });
                    agg.count += 1;
                    agg.bots.insert(bot.clone());
                    agg.surfaces.insert(rec.surface.clone());
                }
            }
            if !rec.recovered_from_rules.is_empty() {
                recovery_count += 1;
                for rid in &rec.recovered_from_rules {
                    let agg = rule_map.entry(rid.clone()).or_insert(RuleAgg {
                        denied_count: 0,
                        recovered_count: 0,
                        bots: BTreeSet::new(),
                        sources: BTreeMap::new(),
                    });
                    agg.recovered_count += 1;
                    agg.bots.insert(bot.clone());
                }
            }
        }
    }

    let mut burst_rules: HashSet<String> = HashSet::new();
    for ((_bot, _surf, rid), mut times) in burst_times {
        if times.len() < 2 {
            continue;
        }
        times.sort_unstable();
        for w in times.windows(2) {
            if w[1].saturating_sub(w[0]) <= 30_000 {
                burst_rules.insert(rid);
                break;
            }
        }
    }

    let mut rule_hits: Vec<RuleHitInsight> = rule_map
        .into_iter()
        .map(|(rid, agg)| {
            let mut src_vec: Vec<(String, usize)> = agg.sources.into_iter().collect();
            src_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let top_sources: Vec<String> = src_vec.into_iter().take(3).map(|(s, _)| s).collect();
            RuleHitInsight {
                is_custom: rid.starts_with("CUSTOM-") || rule_meta_by_id.contains_key(&rid),
                rule_id: rid,
                denied_count: agg.denied_count,
                recovered_count: agg.recovered_count,
                bots: agg.bots.into_iter().collect(),
                top_sources,
            }
        })
        .collect();
    rule_hits.sort_by(|a, b| {
        b.denied_count
            .cmp(&a.denied_count)
            .then_with(|| b.recovered_count.cmp(&a.recovered_count))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let mut near_miss_hits: Vec<NearMissInsight> = nm_map
        .into_iter()
        .map(|(signal_id, agg)| NearMissInsight {
            signal_id,
            count: agg.count,
            bots: agg.bots.into_iter().collect(),
            surfaces: agg.surfaces.into_iter().collect(),
        })
        .collect();
    near_miss_hits.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.signal_id.cmp(&b.signal_id)));

    let mut false_positive_suspects: Vec<FalsePositiveSuspect> = Vec::new();
    for rh in &rule_hits {
        let is_burst = burst_rules.contains(&rh.rule_id);
        if rh.recovered_count > 0 || is_burst {
            let reason = if rh.recovered_count > 0 && is_burst {
                "retry-recovery-and-repeat-burst"
            } else if rh.recovered_count > 0 {
                "retry-recovery"
            } else {
                "repeat-deny-burst"
            };
            false_positive_suspects.push(FalsePositiveSuspect {
                rule_id: rh.rule_id.clone(),
                bots: rh.bots.clone(),
                denied_count: rh.denied_count,
                recovered_count: rh.recovered_count,
                top_sources: rh.top_sources.clone(),
                reason: reason.to_string(),
            });
        }
    }

    // Promotion candidates from duplicated bot definitions + multi-bot / proven custom rule hits
    let mut promo_map: BTreeMap<String, PromotionCandidate> = BTreeMap::new();
    struct DefAgg {
        label: String,
        kind: String,
        category: String,
        bots: BTreeSet<String>,
    }
    let mut dup_by_pattern: BTreeMap<String, DefAgg> = BTreeMap::new();
    let mut dup_by_label: BTreeMap<String, DefAgg> = BTreeMap::new();

    for (bot_name, bp) in &bot_policies {
        for r in &bp.custom_rules {
            if !r.enabled {
                continue;
            }
            if let Ok(vr) = validate_custom_rule(r) {
                let pkey = format!("{}:{}", vr.kind, vr.pattern.to_lowercase());
                let pa = dup_by_pattern.entry(pkey).or_insert(DefAgg {
                    label: vr.label.clone(),
                    kind: vr.kind.clone(),
                    category: vr.category.clone(),
                    bots: BTreeSet::new(),
                });
                pa.bots.insert(bot_name.clone());

                let la = dup_by_label.entry(vr.label.clone()).or_insert(DefAgg {
                    label: vr.label.clone(),
                    kind: vr.kind.clone(),
                    category: vr.category.clone(),
                    bots: BTreeSet::new(),
                });
                la.bots.insert(bot_name.clone());
            }
        }
    }

    for agg in dup_by_pattern.into_values().chain(dup_by_label.into_values()) {
        if agg.bots.len() >= 2 {
            let key = format!("{}:{}:{}", agg.label, agg.kind, agg.category);
            promo_map.entry(key).or_insert(PromotionCandidate {
                label: agg.label,
                kind: agg.kind,
                category: agg.category,
                bots: agg.bots.into_iter().collect(),
                denied_count: 0,
                reason: "defined-in-multiple-bots".to_string(),
            });
        }
    }

    for rh in &rule_hits {
        if !rh.is_custom {
            continue;
        }
        let (label, kind, category) = rule_meta_by_id.get(&rh.rule_id).cloned().unwrap_or_else(|| {
            let lbl = rh
                .rule_id
                .strip_prefix("CUSTOM-")
                .and_then(|s| s.rsplit_once('-').map(|(a, _)| a.to_string()))
                .unwrap_or_else(|| rh.rule_id.clone());
            (lbl, "custom".to_string(), "unknown".to_string())
        });
        let key = format!("{}:{}:{}", label, kind, category);
        if rh.bots.len() >= 2 {
            if let Some(existing) = promo_map.get_mut(&key) {
                existing.denied_count = existing.denied_count.max(rh.denied_count);
                let mut merged: BTreeSet<String> = existing.bots.iter().cloned().collect();
                for b in &rh.bots {
                    merged.insert(b.clone());
                }
                existing.bots = merged.into_iter().collect();
            } else {
                promo_map.insert(
                    key,
                    PromotionCandidate {
                        label,
                        kind,
                        category,
                        bots: rh.bots.clone(),
                        denied_count: rh.denied_count,
                        reason: "triggered-across-multiple-bots".to_string(),
                    },
                );
            }
        } else if rh.denied_count >= 3 && rh.recovered_count == 0 {
            if let Some(existing) = promo_map.get_mut(&key) {
                existing.denied_count = existing.denied_count.max(rh.denied_count);
            } else {
                promo_map.insert(
                    key,
                    PromotionCandidate {
                        label,
                        kind,
                        category,
                        bots: rh.bots.clone(),
                        denied_count: rh.denied_count,
                        reason: "proven-custom-rule".to_string(),
                    },
                );
            }
        }
    }

    let mut promotion_candidates: Vec<PromotionCandidate> = promo_map.into_values().collect();
    promotion_candidates.sort_by(|a, b| {
        b.bots
            .len()
            .cmp(&a.bots.len())
            .then_with(|| b.denied_count.cmp(&a.denied_count))
            .then_with(|| a.label.cmp(&b.label))
    });

    GuardInsights {
        egress_allowed_count,
        near_miss_event_count,
        recovery_count,
        rule_hits,
        near_miss_hits,
        false_positive_suspects,
        promotion_candidates,
    }
}

pub fn verify_audit_file(home_dir: &Path, custom_path: Option<&Path>) -> AuditVerifyResult {
    let audit_path = custom_path
        .map(PathBuf::from)
        .unwrap_or_else(|| get_audit_path(home_dir));
    if !audit_path.exists() {
        return AuditVerifyResult {
            ok: true,
            path: audit_path.to_string_lossy().to_string(),
            lines: 0,
            invalid_lines: 0,
            leaks: Vec::new(),
        };
    }
    let text = fs::read_to_string(&audit_path).unwrap_or_default();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let mut invalid_lines = 0usize;
    let mut leaks: Vec<AuditVerifyLeak> = Vec::new();
    let scan_opts = ScanOptions {
        check_injection: false,
        ..ScanOptions::default()
    };

    for (idx, line) in lines.iter().enumerate() {
        if serde_json::from_str::<serde_json::Value>(line).is_err() {
            invalid_lines += 1;
        }
        let scan = scan_secrets_and_pii(line, &scan_opts);
        if scan.has_secret || scan.has_pii || scan.has_exfil {
            leaks.push(AuditVerifyLeak {
                line: idx + 1,
                rule_ids: scan.findings.into_iter().map(|f| f.rule_id).collect(),
            });
        }
    }

    AuditVerifyResult {
        ok: invalid_lines == 0 && leaks.is_empty(),
        path: audit_path.to_string_lossy().to_string(),
        lines: lines.len(),
        invalid_lines,
        leaks,
    }
}

pub fn get_audit_stats(home_dir: &Path) -> AuditStats {
    let mut stats = AuditStats {
        total: 0,
        blocked: 0,
        would_block: 0,
        allowed: 0,
        locked_sessions: 0,
    };
    if let Ok(text) = fs::read_to_string(get_audit_path(home_dir)) {
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            stats.total += 1;
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                let dec = v.get("decision").and_then(|x| x.as_str()).unwrap_or("");
                let wdec = v.get("wouldDecision").and_then(|x| x.as_str()).unwrap_or("");
                if dec == "deny" || dec == "block" {
                    stats.blocked += 1;
                } else if wdec == "deny" || wdec == "block" {
                    stats.would_block += 1;
                } else {
                    stats.allowed += 1;
                }
            }
        }
    }
    if let Ok(rd) = fs::read_dir(get_state_dir(home_dir)) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(p) {
                if let Ok(st) = serde_json::from_str::<SessionState>(&raw) {
                    if st.locked_down {
                        stats.locked_sessions += 1;
                    }
                }
            }
        }
    }
    stats
}
