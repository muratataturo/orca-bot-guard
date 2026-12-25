use crate::detector::{scan_secrets_and_pii, ScanOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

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

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            host_integration_enabled: false,
            mode: default_mode(),
            scope: default_scope(),
            pii_strictness: default_strictness(),
            allowed_email_domains: default_domains(),
            auto_lockdown_threshold: default_threshold(),
        }
    }
}

impl GuardConfig {
    pub fn to_scan_options(&self, check_injection: bool) -> ScanOptions {
        ScanOptions {
            pii_strictness: self.pii_strictness.clone(),
            allowed_email_domains: self.allowed_email_domains.clone(),
            check_injection,
        }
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
    #[serde(default, rename = "updatedAt")]
    pub updated_at: u64,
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
    #[serde(rename = "ruleIds")]
    pub rule_ids: Vec<String>,
    pub summary: String,
    #[serde(rename = "sessionLockedDown")]
    pub session_locked_down: bool,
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
    if let Ok(json) = serde_json::to_string(state) {
        let _ = fs::write(&p, json);
        chmod_private(&p, 0o600);
    }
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

pub fn append_audit(
    home_dir: &Path,
    bot_name: &str,
    agent: &str,
    layer: &str,
    surface: &str,
    event: &str,
    decision: &str,
    would_decision: Option<&str>,
    rule_ids: &[String],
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

    let mut uniq_rules: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for r in rule_ids {
        if seen.insert(r.as_str()) {
            uniq_rules.push(r.clone());
        }
    }

    let rec = AuditRecord {
        timestamp: now_ms(),
        bot_name: bot_name.to_string(),
        agent: agent.to_string(),
        layer: layer.to_string(),
        surface: surface.to_string(),
        event: event.to_string(),
        decision: decision.to_string(),
        would_decision: would_decision.map(String::from),
        rule_ids: uniq_rules,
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
