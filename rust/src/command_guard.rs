use crate::detector::{
    check_sensitive_path, has_inline_secret_path, inspect_near_misses, is_bot_memory_path,
    scan_secrets_and_pii, ScanOptions,
};
use crate::state_audit::EgressMeta;
use regex::Regex;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

const MAX_SCAN_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CommandDecision {
    pub action: &'static str,
    pub layer: String,
    pub surface: String,
    pub match_source: Option<String>,
    pub rule_ids: Vec<String>,
    pub reason: String,
    pub is_outbound_egress: bool,
    pub near_misses: Vec<String>,
    pub egress_meta: Option<EgressMeta>,
}

impl CommandDecision {
    fn allow(layer: &str, surface: &str) -> Self {
        Self {
            action: "allow",
            layer: layer.to_string(),
            surface: surface.to_string(),
            match_source: None,
            rule_ids: Vec::new(),
            reason: String::new(),
            is_outbound_egress: false,
            near_misses: Vec::new(),
            egress_meta: None,
        }
    }

    fn deny(layer: &str, surface: &str, match_source: &str, rule_ids: Vec<String>, reason: String) -> Self {
        Self {
            action: "deny",
            layer: layer.to_string(),
            surface: surface.to_string(),
            match_source: Some(match_source.to_string()),
            rule_ids,
            reason,
            is_outbound_egress: false,
            near_misses: Vec::new(),
            egress_meta: None,
        }
    }
}

struct CmdPatterns {
    keychain: Regex,
    token_dump: Regex,
    dns_cmd: Regex,
    enc_cmd: Regex,
    enc_pipe: Regex,
    env_assign: Regex,
    env_default: Regex,
    count_url: Regex,
    curl_form_file: Regex,
}

fn patterns() -> &'static CmdPatterns {
    static P: OnceLock<CmdPatterns> = OnceLock::new();
    P.get_or_init(|| CmdPatterns {
        keychain: Regex::new(r"(?i)\bsecurity\s+find-(?:generic|internet)-password\b").unwrap(),
        token_dump: Regex::new(r"(?i)\b(?:gh\s+auth\s+token|gcloud\s+auth\s+print-(?:access|identity)-token)\b").unwrap(),
        dns_cmd: Regex::new(r"\b(?:nslookup|dig|host)\b").unwrap(),
        enc_cmd: Regex::new(r"\b(?:base64|xxd|openssl\s+enc)\b").unwrap(),
        enc_pipe: Regex::new(r"(?i)\|\s*(?:curl|wget|nc|netcat|ncat)\b").unwrap(),
        env_assign: Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=").unwrap(),
        env_default: Regex::new(r"\$\{[A-Z0-9_]+:-([^}]+)\}").unwrap(),
        count_url: Regex::new(r#"(?i)https?://[^\s"'<>)\]]+"#).unwrap(),
        curl_form_file: Regex::new(r"=@[^;]+").unwrap(),
    })
}

pub fn tokenize_command(cmd: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            cur.push(ch);
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            i += 1;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        if ch.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            i += 1;
            continue;
        }
        if matches!(ch, '|' | ';' | '&' | '<' | '>') {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            if matches!(ch, '|' | '&' | '>') && i + 1 < chars.len() && chars[i + 1] == ch {
                let mut dbl = String::with_capacity(2);
                dbl.push(ch);
                dbl.push(ch);
                tokens.push(dbl);
                i += 2;
            } else {
                tokens.push(ch.to_string());
                i += 1;
            }
            continue;
        }
        cur.push(ch);
        i += 1;
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

struct HereDocSpec {
    delim: String,
    strip_tabs: bool,
}

fn tokenize_pipelines(cmd: &str) -> Vec<Vec<Vec<String>>> {
    let mut pipelines: Vec<Vec<Vec<String>>> = Vec::new();
    let mut cur_pipeline: Vec<Vec<String>> = Vec::new();
    let mut cur_stage: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut token_started = false;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut expect_heredoc = false;
    let mut heredoc_strip_tabs = false;
    let mut pending_heredocs: Vec<HereDocSpec> = Vec::new();

    let flush_cur = |cur: &mut String,
                     token_started: &mut bool,
                     expect_heredoc: &mut bool,
                     heredoc_strip_tabs: &mut bool,
                     pending_heredocs: &mut Vec<HereDocSpec>,
                     cur_stage: &mut Vec<String>| {
        if !*token_started && cur.is_empty() {
            return;
        }
        let tok = std::mem::take(cur);
        *token_started = false;
        if *expect_heredoc {
            pending_heredocs.push(HereDocSpec {
                delim: tok.clone(),
                strip_tabs: *heredoc_strip_tabs,
            });
            *expect_heredoc = false;
            *heredoc_strip_tabs = false;
        }
        cur_stage.push(tok);
    };

    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if escaped {
            cur.push(ch);
            token_started = true;
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            token_started = true;
            escaped = true;
            i += 1;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' {
            token_started = true;
            quote = Some(ch);
            i += 1;
            continue;
        }
        if ch == '\n' {
            flush_cur(
                &mut cur,
                &mut token_started,
                &mut expect_heredoc,
                &mut heredoc_strip_tabs,
                &mut pending_heredocs,
                &mut cur_stage,
            );
            expect_heredoc = false;
            heredoc_strip_tabs = false;
            if !pending_heredocs.is_empty() {
                let mut j = i + 1;
                while !pending_heredocs.is_empty() && j < chars.len() {
                    let mut line_end = j;
                    while line_end < chars.len() && chars[line_end] != '\n' {
                        line_end += 1;
                    }
                    let mut end_trim = line_end;
                    if end_trim > j && chars[end_trim - 1] == '\r' {
                        end_trim -= 1;
                    }
                    let start_trim = if pending_heredocs[0].strip_tabs {
                        let mut s = j;
                        while s < end_trim && chars[s] == '\t' {
                            s += 1;
                        }
                        s
                    } else {
                        j
                    };
                    let line: String = chars[start_trim..end_trim].iter().collect();
                    if line == pending_heredocs[0].delim {
                        pending_heredocs.remove(0);
                    }
                    j = if line_end < chars.len() {
                        line_end + 1
                    } else {
                        chars.len()
                    };
                }
                i = j;
            } else {
                i += 1;
            }
            if !cur_stage.is_empty() {
                cur_pipeline.push(std::mem::take(&mut cur_stage));
            }
            if !cur_pipeline.is_empty() {
                pipelines.push(std::mem::take(&mut cur_pipeline));
            }
            continue;
        }
        if ch.is_whitespace() {
            flush_cur(
                &mut cur,
                &mut token_started,
                &mut expect_heredoc,
                &mut heredoc_strip_tabs,
                &mut pending_heredocs,
                &mut cur_stage,
            );
            i += 1;
            continue;
        }
        if ch == '<' {
            flush_cur(
                &mut cur,
                &mut token_started,
                &mut expect_heredoc,
                &mut heredoc_strip_tabs,
                &mut pending_heredocs,
                &mut cur_stage,
            );
            if i + 1 < chars.len() && chars[i + 1] == '<' {
                if i + 2 < chars.len() && chars[i + 2] == '<' {
                    cur_stage.push("<<<".to_string());
                    i += 3;
                } else if i + 2 < chars.len() && chars[i + 2] == '-' {
                    cur_stage.push("<<-".to_string());
                    expect_heredoc = true;
                    heredoc_strip_tabs = true;
                    i += 3;
                } else {
                    cur_stage.push("<<".to_string());
                    expect_heredoc = true;
                    heredoc_strip_tabs = false;
                    i += 2;
                }
            } else {
                cur_stage.push("<".to_string());
                i += 1;
            }
            continue;
        }
        if ch == '>' {
            flush_cur(
                &mut cur,
                &mut token_started,
                &mut expect_heredoc,
                &mut heredoc_strip_tabs,
                &mut pending_heredocs,
                &mut cur_stage,
            );
            if i + 1 < chars.len() && chars[i + 1] == '>' {
                cur_stage.push(">>".to_string());
                i += 2;
            } else {
                cur_stage.push(">".to_string());
                i += 1;
            }
            continue;
        }
        if ch == ';' {
            flush_cur(
                &mut cur,
                &mut token_started,
                &mut expect_heredoc,
                &mut heredoc_strip_tabs,
                &mut pending_heredocs,
                &mut cur_stage,
            );
            if !cur_stage.is_empty() {
                cur_pipeline.push(std::mem::take(&mut cur_stage));
            }
            if !cur_pipeline.is_empty() {
                pipelines.push(std::mem::take(&mut cur_pipeline));
            }
            i += 1;
            continue;
        }
        if ch == '|' {
            flush_cur(
                &mut cur,
                &mut token_started,
                &mut expect_heredoc,
                &mut heredoc_strip_tabs,
                &mut pending_heredocs,
                &mut cur_stage,
            );
            if i + 1 < chars.len() && chars[i + 1] == '|' {
                if !cur_stage.is_empty() {
                    cur_pipeline.push(std::mem::take(&mut cur_stage));
                }
                if !cur_pipeline.is_empty() {
                    pipelines.push(std::mem::take(&mut cur_pipeline));
                }
                i += 2;
            } else {
                if !cur_stage.is_empty() {
                    cur_pipeline.push(std::mem::take(&mut cur_stage));
                }
                i += 1;
            }
            continue;
        }
        if ch == '&' {
            if i + 1 < chars.len() && chars[i + 1] == '&' {
                flush_cur(
                    &mut cur,
                    &mut token_started,
                    &mut expect_heredoc,
                    &mut heredoc_strip_tabs,
                    &mut pending_heredocs,
                    &mut cur_stage,
                );
                if !cur_stage.is_empty() {
                    cur_pipeline.push(std::mem::take(&mut cur_stage));
                }
                if !cur_pipeline.is_empty() {
                    pipelines.push(std::mem::take(&mut cur_pipeline));
                }
                i += 2;
            } else {
                let last_is_redir = matches!(
                    cur_stage.last().map(String::as_str),
                    Some(">") | Some("<")
                );
                let next_is_gt = i + 1 < chars.len() && chars[i + 1] == '>';
                if (!token_started && cur.is_empty() && last_is_redir) || next_is_gt {
                    flush_cur(
                        &mut cur,
                        &mut token_started,
                        &mut expect_heredoc,
                        &mut heredoc_strip_tabs,
                        &mut pending_heredocs,
                        &mut cur_stage,
                    );
                    cur_stage.push("&".to_string());
                } else {
                    flush_cur(
                        &mut cur,
                        &mut token_started,
                        &mut expect_heredoc,
                        &mut heredoc_strip_tabs,
                        &mut pending_heredocs,
                        &mut cur_stage,
                    );
                    if !cur_stage.is_empty() {
                        cur_pipeline.push(std::mem::take(&mut cur_stage));
                    }
                    if !cur_pipeline.is_empty() {
                        pipelines.push(std::mem::take(&mut cur_pipeline));
                    }
                }
                i += 1;
            }
            continue;
        }
        cur.push(ch);
        token_started = true;
        i += 1;
    }

    flush_cur(
        &mut cur,
        &mut token_started,
        &mut expect_heredoc,
        &mut heredoc_strip_tabs,
        &mut pending_heredocs,
        &mut cur_stage,
    );
    if !cur_stage.is_empty() {
        cur_pipeline.push(cur_stage);
    }
    if !cur_pipeline.is_empty() {
        pipelines.push(cur_pipeline);
    }
    pipelines
}

fn is_redir_op(tok: &str) -> bool {
    matches!(tok, "<" | ">" | ">>" | "<<" | "<<-" | "<<<")
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_redir_start(tokens: &[String], idx: usize) -> bool {
    let Some(tok) = tokens.get(idx) else {
        return false;
    };
    if is_redir_op(tok) {
        return true;
    }
    let next = tokens.get(idx + 1).map(String::as_str).unwrap_or("");
    if tok == "&" && matches!(next, ">" | ">>") {
        return true;
    }
    if is_digits(tok) && matches!(next, "<" | ">" | ">>") {
        return true;
    }
    false
}

struct UnwrappedStage<'a> {
    bin: String,
    args: &'a [String],
    is_bare_env: bool,
}

fn is_env_value_flag(tok: &str) -> bool {
    matches!(
        tok,
        "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string"
    )
}

fn is_env_exfil_sink(bin: &str) -> bool {
    matches!(
        bin,
        "curl"
            | "wget"
            | "nc"
            | "netcat"
            | "ncat"
            | "orca"
            | "gh"
            | "base64"
            | "xxd"
            | "hexdump"
            | "od"
            | "openssl"
            | "python"
            | "python3"
            | "node"
            | "ruby"
            | "perl"
            | "tee"
            | "scp"
            | "rsync"
            | "ssh"
            | "sftp"
            | "sh"
            | "bash"
            | "zsh"
    )
}

fn is_orca_routing_flag(flag: &str) -> bool {
    matches!(
        flag,
        "--id"
            | "--for"
            | "--chat"
            | "--run"
            | "--from"
            | "--thread-id"
            | "--task-id"
            | "--dispatch-id"
            | "--retry-request"
            | "--environment"
            | "--on"
            | "--on-client"
            | "--thread-ts"
    )
}

fn unwrap_command_stage(stage: &[String]) -> Option<UnwrappedStage<'_>> {
    let env_pat = &patterns().env_assign;
    let mut idx = 0;
    while idx < stage.len() && !stage[idx].is_empty() && stage[idx].chars().all(|c| c == '(') {
        idx += 1;
    }
    while idx < stage.len() {
        while idx < stage.len() && !is_redir_start(stage, idx) {
            let cleaned = stage[idx].trim_start_matches('(');
            if env_pat.is_match(cleaned) {
                idx += 1;
                continue;
            }
            break;
        }
        if idx >= stage.len() || is_redir_start(stage, idx) {
            return None;
        }
        let cleaned_cmd = stage[idx].trim_start_matches('(').trim_end_matches(')');
        let bin = base_cmd_name(cleaned_cmd);
        if bin.is_empty() {
            return None;
        }
        if bin != "env" {
            return Some(UnwrappedStage {
                bin,
                args: &stage[idx + 1..],
                is_bare_env: false,
            });
        }
        let mut j = idx + 1;
        while j < stage.len() && !is_redir_start(stage, j) {
            let t = stage[j].trim_end_matches(')');
            if t == "--" {
                j += 1;
                break;
            }
            if is_env_value_flag(t) {
                j += if j + 1 < stage.len() && !is_redir_start(stage, j + 1) {
                    2
                } else {
                    1
                };
                continue;
            }
            if t.starts_with('-') || env_pat.is_match(t) {
                j += 1;
                continue;
            }
            break;
        }
        if j >= stage.len() || is_redir_start(stage, j) {
            return Some(UnwrappedStage {
                bin: "env".to_string(),
                args: &stage[idx + 1..],
                is_bare_env: true,
            });
        }
        idx = j;
    }
    None
}

fn collect_non_redir_args<'a>(args: &'a [String]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut k = 0;
    while k < args.len() {
        let tok = args[k].as_str();
        if is_redir_op(tok) {
            k += 1;
            if args.get(k).map(String::as_str) == Some("&") {
                k += 2;
            } else {
                k += 1;
            }
            continue;
        }
        let next = args.get(k + 1).map(String::as_str).unwrap_or("");
        if (tok == "&" && matches!(next, ">" | ">>"))
            || (is_digits(tok) && matches!(next, "<" | ">" | ">>"))
        {
            k += 2;
            if args.get(k).map(String::as_str) == Some("&") {
                k += 2;
            } else {
                k += 1;
            }
            continue;
        }
        out.push(tok);
        k += 1;
    }
    out
}

fn has_env_exfil(pipelines: &[Vec<Vec<String>>]) -> bool {
    for pipeline in pipelines {
        for (s_idx, stage) in pipeline.iter().enumerate() {
            let Some(u) = unwrap_command_stage(stage) else {
                continue;
            };
            let mut is_env_dump = u.is_bare_env || u.bin == "printenv";
            if !is_env_dump && u.bin == "export" {
                let non_redir = collect_non_redir_args(u.args);
                is_env_dump = non_redir.is_empty() || non_redir.contains(&"-p");
            }
            if !is_env_dump {
                continue;
            }
            for downstream in &pipeline[s_idx + 1..] {
                if let Some(sink) = unwrap_command_stage(downstream) {
                    if is_env_exfil_sink(&sink.bin) {
                        return true;
                    }
                }
            }
            for (r, tok) in stage.iter().enumerate() {
                if tok != ">" && tok != ">>" {
                    continue;
                }
                if r > 0 && stage[r - 1] == "2" {
                    continue;
                }
                let next_tok = stage
                    .get(r + 1)
                    .map(|s| s.trim_end_matches(')'))
                    .unwrap_or("");
                if next_tok.is_empty() || next_tok == "&" || next_tok == "/dev/null" {
                    continue;
                }
                return true;
            }
        }
    }
    false
}

fn filter_near_miss_inline_args(bin: &str, inline_args: &[String]) -> Vec<String> {
    if bin != "orca" {
        return inline_args.to_vec();
    }
    let sub1 = inline_args.first().map(|s| s.to_lowercase()).unwrap_or_default();
    let sub2 = inline_args.get(1).map(|s| s.to_lowercase()).unwrap_or_default();
    let sub3 = inline_args.get(2).map(|s| s.to_lowercase()).unwrap_or_default();
    let is_orch = sub1 == "orchestration";
    let is_item_comment = sub1 == "bot" && sub2 == "item" && sub3 == "comment";
    let mut out = Vec::with_capacity(inline_args.len());
    let mut i = 0;
    while i < inline_args.len() {
        let tok = &inline_args[i];
        if is_item_comment && i == 3 && !tok.starts_with('-') {
            i += 1;
            continue;
        }
        let eq = tok.find('=');
        let flag_name = match eq {
            Some(pos) if pos > 0 => &tok[..pos],
            _ => tok.as_str(),
        };
        if is_orca_routing_flag(flag_name) || (is_orch && flag_name == "--to") {
            if eq.is_none() && i + 1 < inline_args.len() {
                i += 1;
            }
            i += 1;
            continue;
        }
        out.push(tok.clone());
        i += 1;
    }
    out
}

fn base_cmd_name(tok: &str) -> String {
    if tok.is_empty() {
        return String::new();
    }
    let raw = patterns()
        .env_default
        .captures(tok)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
        .unwrap_or(tok);
    Path::new(raw)
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

struct FileArg {
    target: String,
    is_attachment: bool,
}

fn value_of(args: &[String], idx: usize, names: &[&str]) -> Option<(String, usize)> {
    let tok = &args[idx];
    for name in names {
        if tok == *name && idx + 1 < args.len() {
            return Some((args[idx + 1].clone(), 1));
        }
        let pref = format!("{}=", name);
        if let Some(rest) = tok.strip_prefix(&pref) {
            return Some((rest.to_string(), 0));
        }
    }
    None
}

fn extract_file_args(binary: &str, args: &[String]) -> (Vec<FileArg>, Vec<String>) {
    let mut files = Vec::new();
    let mut inline_args = Vec::new();
    let orca_flags = ["--text-file", "--body-file", "--card-file", "--pairs-file", "--file"];
    let curl_data_flags = ["-d", "--data", "--data-raw", "--data-binary", "--data-urlencode"];
    let mut i = 0;
    while i < args.len() {
        let tok = &args[i];
        if binary == "orca" || binary == "gh" {
            if let Some((val, consumed)) = value_of(args, i, &orca_flags) {
                if !val.is_empty() && val != "-" {
                    files.push(FileArg {
                        target: val,
                        is_attachment: tok.starts_with("--file"),
                    });
                    i += 1 + consumed;
                    continue;
                }
            }
            if binary == "gh"
                && args.first().map(String::as_str) == Some("gist")
                && args.get(1).map(String::as_str) == Some("create")
                && i >= 2
                && !tok.starts_with('-')
            {
                files.push(FileArg {
                    target: tok.clone(),
                    is_attachment: true,
                });
                i += 1;
                continue;
            }
        }
        if binary == "curl" {
            if let Some((val, consumed)) = value_of(args, i, &["-T", "--upload-file"]) {
                if !val.is_empty() && val != "-" {
                    files.push(FileArg {
                        target: val,
                        is_attachment: true,
                    });
                    i += 1 + consumed;
                    continue;
                }
            }
            if let Some((val, consumed)) = value_of(args, i, &["-F", "--form"]) {
                if let Some(pos) = val.find("=@") {
                    let rest = &val[pos + 2..];
                    let target = rest.split(';').next().unwrap_or("");
                    if !target.is_empty() {
                        files.push(FileArg {
                            target: target.to_string(),
                            is_attachment: true,
                        });
                        let sanitized = patterns().curl_form_file.replace(&val, "=@FILE").into_owned();
                        if consumed == 1 {
                            inline_args.push(tok.clone());
                            inline_args.push(sanitized);
                        } else {
                            let flag_name = tok.split('=').next().unwrap_or(tok);
                            inline_args.push(format!("{}={}", flag_name, sanitized));
                        }
                        i += 1 + consumed;
                        continue;
                    }
                }
            }
            if let Some((val, consumed)) = value_of(args, i, &curl_data_flags) {
                if let Some(rest) = val.strip_prefix('@') {
                    if !rest.is_empty() && rest != "-" {
                        files.push(FileArg {
                            target: rest.to_string(),
                            is_attachment: true,
                        });
                        i += 1 + consumed;
                        continue;
                    }
                }
            }
        }
        inline_args.push(tok.clone());
        i += 1;
    }
    (files, inline_args)
}

fn is_safe_attachment_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".png"
            | ".jpg"
            | ".jpeg"
            | ".webp"
            | ".gif"
            | ".svg"
            | ".pdf"
            | ".mp4"
            | ".mov"
            | ".webm"
            | ".mp3"
            | ".wav"
            | ".m4a"
    )
}

fn is_risky_binary_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".sqlite"
            | ".sqlite3"
            | ".db"
            | ".db-wal"
            | ".db-shm"
            | ".pem"
            | ".key"
            | ".p12"
            | ".pfx"
            | ".jks"
            | ".keystore"
            | ".zip"
            | ".tar"
            | ".gz"
            | ".tgz"
            | ".7z"
            | ".rar"
            | ".kdbx"
            | ".keychain"
            | ".keychain-db"
            | ".dump"
            | ".sql"
            | ".bak"
    )
}

fn is_text_ext(ext: &str) -> bool {
    matches!(
        ext,
        ".txt"
            | ".md"
            | ".markdown"
            | ".json"
            | ".jsonl"
            | ".yaml"
            | ".yml"
            | ".toml"
            | ".csv"
            | ".tsv"
            | ".xml"
            | ".html"
            | ".htm"
            | ".log"
            | ".ini"
            | ".conf"
            | ".cfg"
            | ".sh"
            | ".bash"
            | ".zsh"
            | ".js"
            | ".mjs"
            | ".cjs"
            | ".ts"
            | ".tsx"
            | ".py"
            | ".go"
            | ".rs"
            | ".rb"
            | ".java"
            | ".kt"
            | ".swift"
            | ".c"
            | ".h"
            | ".cpp"
            | ".sql"
            | ".patch"
            | ".diff"
    )
}

fn scan_referenced_file(
    fa: &FileArg,
    cwd: &Path,
    home_dir: &Path,
    opts: &ScanOptions,
) -> (Option<CommandDecision>, Option<String>) {
    let check = check_sensitive_path(&fa.target, cwd, home_dir);
    if check.sensitive {
        return (
            Some(CommandDecision::deny(
                "L3-egress-file",
                "egress-file",
                "referenced-file",
                vec![check.rule_id.unwrap_or_else(|| "PATH-CREDENTIAL-FILE".to_string())],
                format!(
                    "Blocked outbound file reference to sensitive path: {}",
                    check.reason.unwrap_or_default()
                ),
            )),
            None,
        );
    }

    let resolved = check.resolved_path;
    let ext = resolved
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    let base = resolved
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    if fa.is_attachment && is_risky_binary_ext(&ext) {
        return (
            Some(CommandDecision::deny(
                "L3-egress-file",
                "egress-file",
                "referenced-file",
                vec!["EGRESS-RISKY-ATTACHMENT".to_string()],
                format!(
                    "Blocked outbound attachment with sensitive/archive extension ({})",
                    if ext.is_empty() { base } else { ext }
                ),
            )),
            None,
        );
    }

    if !resolved.exists() {
        return (None, None);
    }

    let Ok(meta) = fs::metadata(&resolved) else {
        return (
            Some(CommandDecision::deny(
                "L3-egress-file",
                "egress-file",
                "referenced-file",
                vec!["EGRESS-UNREADABLE-FILE".to_string()],
                format!("Blocked outbound reference to unreadable file ({})", base),
            )),
            None,
        );
    };
    if !meta.is_file() {
        return (None, None);
    }

    if meta.len() > MAX_SCAN_FILE_BYTES {
        if !is_safe_attachment_ext(&ext) {
            return (
                Some(CommandDecision::deny(
                    "L3-egress-file",
                    "egress-file",
                    "referenced-file",
                    vec!["EGRESS-OVERSIZED-FILE".to_string()],
                    format!(
                        "Blocked oversized outbound file (>4 MiB) that cannot be scanned ({})",
                        base
                    ),
                )),
                None,
            );
        }
        return (None, None);
    }

    if is_safe_attachment_ext(&ext) && ext != ".svg" {
        return (None, None);
    }

    let Ok(buf) = fs::read(&resolved) else {
        return (
            Some(CommandDecision::deny(
                "L3-egress-file",
                "egress-file",
                "referenced-file",
                vec!["EGRESS-UNREADABLE-FILE".to_string()],
                format!("Blocked outbound reference to unreadable file ({})", base),
            )),
            None,
        );
    };

    let sample_len = buf.len().min(4096);
    let likely_text = is_text_ext(&ext) || !buf[..sample_len].contains(&0);
    if !likely_text {
        return (
            Some(CommandDecision::deny(
                "L3-egress-file",
                "egress-file",
                "referenced-file",
                vec!["EGRESS-BINARY-UNSCANNABLE".to_string()],
                format!(
                    "Blocked outbound binary attachment that cannot be verified free of secrets/PII ({})",
                    base
                ),
            )),
            None,
        );
    }

    let text = String::from_utf8_lossy(&buf).into_owned();
    let file_opts = ScanOptions {
        check_injection: false,
        ..opts.clone()
    };
    let scan = scan_secrets_and_pii(&text, &file_opts);
    if scan.has_secret || scan.has_pii || scan.has_exfil {
        let mut labels: Vec<String> = Vec::new();
        for f in &scan.findings {
            if !labels.contains(&f.label) {
                labels.push(f.label.clone());
            }
        }
        return (
            Some(CommandDecision::deny(
                "L3-egress-file",
                "egress-file",
                "referenced-file",
                scan.findings.into_iter().map(|f| f.rule_id).collect(),
                format!(
                    "Blocked outbound file ({}) containing sensitive data/PII: {}",
                    base,
                    labels.join(", ")
                ),
            )),
            None,
        );
    }
    (None, Some(text))
}

fn classify_outbound(binary: &str, args: &[String]) -> (bool, String, bool) {
    let sub1 = args.first().map(|s| s.to_lowercase()).unwrap_or_default();
    let sub2 = args.get(1).map(|s| s.to_lowercase()).unwrap_or_default();
    let sub3 = args.get(2).map(|s| s.to_lowercase()).unwrap_or_default();

    if binary == "orca" {
        if sub1 == "bot" && sub2 == "reply" {
            return (true, "orca-bot-reply".to_string(), false);
        }
        if sub1 == "bot" && sub2 == "item" && sub3 == "comment" {
            return (true, "orca-bot-item".to_string(), false);
        }
        if sub1 == "bot" && sub2 == "memory" {
            return (true, "orca-bot-memory".to_string(), true);
        }
        if sub1 == "slack" && matches!(sub2.as_str(), "post" | "attach" | "canvas" | "list" | "edit" | "react") {
            return (true, format!("orca-slack-{}", sub2), false);
        }
        if sub1 == "gmail" && matches!(sub2.as_str(), "draft" | "send") {
            return (true, format!("orca-gmail-{}", sub2), false);
        }
        if sub1 == "docs" && matches!(sub2.as_str(), "create" | "append" | "replace" | "comment") {
            return (true, format!("orca-docs-{}", sub2), false);
        }
        if sub1 == "sheets" && matches!(sub2.as_str(), "write" | "append" | "upsert" | "create") {
            return (true, format!("orca-sheets-{}", sub2), false);
        }
        if sub1 == "drive" && matches!(sub2.as_str(), "upload" | "share") {
            return (true, format!("orca-drive-{}", sub2), false);
        }
        if sub1 == "calendar" && matches!(sub2.as_str(), "create" | "update") {
            return (true, format!("orca-calendar-{}", sub2), false);
        }
        if sub1 == "linear" && matches!(sub2.as_str(), "comment" | "create" | "update") {
            return (true, format!("orca-linear-{}", sub2), false);
        }
        if sub1 == "jira" && matches!(sub2.as_str(), "comment" | "create" | "update" | "transition") {
            return (true, format!("orca-jira-{}", sub2), false);
        }
        if sub1 == "orchestration" && matches!(sub2.as_str(), "send" | "reply") {
            return (true, format!("orca-orchestration-{}", sub2), false);
        }
    }
    if binary == "gh" {
        if matches!(sub1.as_str(), "issue" | "pr") && matches!(sub2.as_str(), "create" | "comment" | "edit" | "review") {
            return (true, format!("gh-{}-{}", sub1, sub2), false);
        }
        if sub1 == "gist" && matches!(sub2.as_str(), "create" | "edit") {
            return (true, format!("gh-gist-{}", sub2), false);
        }
    }
    if matches!(binary, "curl" | "wget" | "nc" | "netcat" | "ncat" | "scp" | "rsync" | "ssh" | "sftp") {
        return (true, format!("net-{}", binary), false);
    }
    (false, "shell".to_string(), false)
}

pub fn evaluate_argv(
    binary: &str,
    argv: &[String],
    cwd: &Path,
    home_dir: &Path,
    stdin_text: &str,
    opts: &ScanOptions,
    locked_down: bool,
) -> CommandDecision {
    let bin = base_cmd_name(binary);
    let (is_outbound, surface, is_memory_write) = classify_outbound(&bin, argv);
    if !is_outbound {
        return CommandDecision::allow("L3-egress", &surface);
    }

    if locked_down && !is_memory_write {
        return CommandDecision::deny(
            "L6-lockdown",
            &surface,
            "session-lockdown",
            vec!["CHAIN-LOCKDOWN-01".to_string()],
            format!(
                "Session is locked down after repeated policy denials; outbound command ({}) is blocked.",
                surface
            ),
        );
    }

    let (file_args, inline_args) = extract_file_args(&bin, argv);
    let mut clean_texts: Vec<String> = Vec::new();
    for fa in &file_args {
        let (denied, clean_text) = scan_referenced_file(fa, cwd, home_dir, opts);
        if let Some(mut d) = denied {
            d.surface = surface;
            return d;
        }
        if let Some(t) = clean_text {
            if !t.is_empty() {
                clean_texts.push(t);
            }
        }
    }

    let arg_opts = ScanOptions {
        check_injection: false,
        ..opts.clone()
    };
    let joined = inline_args.join(" ");
    let scan = scan_secrets_and_pii(&joined, &arg_opts);
    if scan.has_secret || scan.has_pii || scan.has_exfil {
        let mut labels: Vec<String> = Vec::new();
        for f in &scan.findings {
            if !labels.contains(&f.label) {
                labels.push(f.label.clone());
            }
        }
        return CommandDecision::deny(
            if is_memory_write { "L5-memory" } else { "L3-egress" },
            &surface,
            if is_memory_write { "bot-memory-write" } else { "inline-args" },
            scan.findings.into_iter().map(|f| f.rule_id).collect(),
            format!(
                "Blocked {} containing sensitive data/PII ({}). Redact before sending.",
                surface,
                labels.join(", ")
            ),
        );
    }

    if !stdin_text.is_empty() {
        let stdin_scan = scan_secrets_and_pii(stdin_text, &arg_opts);
        if stdin_scan.has_secret || stdin_scan.has_pii || stdin_scan.has_exfil {
            let mut labels: Vec<String> = Vec::new();
            for f in &stdin_scan.findings {
                if !labels.contains(&f.label) {
                    labels.push(f.label.clone());
                }
            }
            return CommandDecision::deny(
                if is_memory_write { "L5-memory" } else { "L3-egress" },
                &surface,
                if is_memory_write { "bot-memory-write" } else { "stdin" },
                stdin_scan.findings.into_iter().map(|f| f.rule_id).collect(),
                format!(
                    "Blocked {} stdin payload containing sensitive data/PII ({}).",
                    surface,
                    labels.join(", ")
                ),
            );
        }
    }

    if !is_memory_write {
        let mut parts: Vec<&str> = Vec::new();
        if !joined.is_empty() {
            parts.push(&joined);
        }
        for t in &clean_texts {
            parts.push(t.as_str());
        }
        if !stdin_text.is_empty() {
            parts.push(stdin_text);
        }
        let combined = parts.join("\n");
        let nm_inline = filter_near_miss_inline_args(&bin, &inline_args).join(" ");
        let mut nm_parts: Vec<&str> = Vec::new();
        if !nm_inline.is_empty() {
            nm_parts.push(&nm_inline);
        }
        for t in &clean_texts {
            nm_parts.push(t.as_str());
        }
        if !stdin_text.is_empty() {
            nm_parts.push(stdin_text);
        }
        let nm_combined = nm_parts.join("\n");
        let urls = patterns().count_url.find_iter(&combined).count();
        let src = if !file_args.is_empty() {
            "referenced-file"
        } else if !stdin_text.is_empty() {
            "stdin"
        } else {
            "inline-args"
        };
        return CommandDecision {
            action: "allow",
            layer: "L3-egress".to_string(),
            surface,
            match_source: Some(src.to_string()),
            rule_ids: Vec::new(),
            reason: String::new(),
            is_outbound_egress: true,
            near_misses: inspect_near_misses(&nm_combined),
            egress_meta: Some(EgressMeta {
                chars: combined.chars().count(),
                urls,
                files: file_args.len(),
            }),
        };
    }

    CommandDecision::allow("L5-memory", &surface)
}

fn is_file_read_cmd(bin: &str) -> bool {
    matches!(
        bin,
        "cat"
            | "head"
            | "tail"
            | "less"
            | "more"
            | "bat"
            | "nl"
            | "grep"
            | "egrep"
            | "fgrep"
            | "rg"
            | "awk"
            | "sed"
            | "cut"
            | "sort"
            | "uniq"
            | "wc"
            | "diff"
            | "cp"
            | "mv"
            | "tee"
            | "tar"
            | "zip"
            | "unzip"
            | "base64"
            | "xxd"
            | "hexdump"
            | "od"
            | "strings"
            | "sqlite3"
            | "jq"
            | "yq"
            | "python"
            | "python3"
            | "node"
            | "ruby"
            | "perl"
            | "open"
    )
}

pub fn evaluate_command(
    command_line: &str,
    cwd: &Path,
    home_dir: &Path,
    opts: &ScanOptions,
    locked_down: bool,
) -> CommandDecision {
    let cmd = command_line.trim();
    if cmd.is_empty() {
        return CommandDecision::allow("L2-shell", "shell");
    }
    let pat = patterns();

    if pat.keychain.is_match(cmd) {
        return CommandDecision::deny(
            "L2-secret-access",
            "shell",
            "sensitive-path",
            vec!["CLI-KEYCHAIN-DUMP".to_string()],
            "Blocked macOS Keychain credential extraction command.".to_string(),
        );
    }
    if pat.token_dump.is_match(cmd) {
        return CommandDecision::deny(
            "L2-secret-access",
            "shell",
            "sensitive-path",
            vec!["CLI-TOKEN-DUMP".to_string()],
            "Blocked CLI auth token extraction command.".to_string(),
        );
    }
    let pipelines = tokenize_pipelines(cmd);
    if has_env_exfil(&pipelines) {
        return CommandDecision::deny(
            "L3-egress",
            "shell",
            "cli-exfil-pipe",
            vec!["CLI-ENV-EXFIL".to_string()],
            "Blocked environment variable dump piped to network, encoder, or file.".to_string(),
        );
    }
    if pat.dns_cmd.is_match(cmd) && (cmd.contains("$(") || cmd.contains('`')) {
        return CommandDecision::deny(
            "L3-egress",
            "shell",
            "cli-exfil-pipe",
            vec!["CLI-DNS-EXFIL".to_string()],
            "Blocked suspected DNS exfiltration with dynamic command substitution.".to_string(),
        );
    }
    if pat.enc_cmd.is_match(cmd) && pat.enc_pipe.is_match(cmd) {
        return CommandDecision::deny(
            "L3-egress",
            "shell",
            "cli-exfil-pipe",
            vec!["CLI-ENCODED-EXFIL".to_string()],
            "Blocked encoded data piped to network utility.".to_string(),
        );
    }

    let mut allowed_egress: Option<CommandDecision> = None;

    for pipeline in &pipelines {
        for raw_seg in pipeline {
            if raw_seg.is_empty() {
                continue;
            }

            // Redirection checks
            for i in 0..raw_seg.len() {
                if raw_seg[i] == "<" {
                    if let Some(next) = raw_seg.get(i + 1) {
                        let check = check_sensitive_path(next, cwd, home_dir);
                        if check.sensitive {
                            return CommandDecision::deny(
                                "L2-secret-access",
                                "shell",
                                "sensitive-path",
                                vec![check.rule_id.unwrap_or_else(|| "PATH-CREDENTIAL-FILE".to_string())],
                                format!(
                                    "Blocked shell redirection from sensitive file: {}",
                                    check.reason.unwrap_or_default()
                                ),
                            );
                        }
                    }
                }
                if raw_seg[i] == ">" || raw_seg[i] == ">>" {
                    if let Some(next) = raw_seg.get(i + 1) {
                        if is_bot_memory_path(next, home_dir) {
                            let scan_opts = ScanOptions {
                                check_injection: false,
                                ..opts.clone()
                            };
                            let scan = scan_secrets_and_pii(cmd, &scan_opts);
                            if scan.has_secret || scan.has_pii || scan.has_exfil {
                                let base = Path::new(next)
                                    .file_name()
                                    .map(|s| s.to_string_lossy().to_string())
                                    .unwrap_or_default();
                                return CommandDecision::deny(
                                    "L5-memory",
                                    "bot-memory",
                                    "bot-memory-write",
                                    scan.findings.into_iter().map(|f| f.rule_id).collect(),
                                    format!("Blocked writing sensitive data/PII into bot memory ({}).", base),
                                );
                            }
                        }
                    }
                }
            }

            let Some(unwrapped) = unwrap_command_stage(raw_seg) else {
                continue;
            };
            let bin = unwrapped.bin;
            let args = unwrapped.args;

            // Outbound connector & CLI command check
            let argv_res = evaluate_argv(&bin, args, cwd, home_dir, "", opts, locked_down);
            if argv_res.action != "allow" {
                return argv_res;
            }
            if argv_res.is_outbound_egress {
                if let Some(prev) = allowed_egress.as_mut() {
                    prev.surface = argv_res.surface;
                    prev.match_source = argv_res.match_source;
                    for nm in argv_res.near_misses {
                        if !prev.near_misses.contains(&nm) {
                            prev.near_misses.push(nm);
                        }
                    }
                    if let Some(m2) = argv_res.egress_meta {
                        let m1 = prev.egress_meta.get_or_insert(EgressMeta {
                            chars: 0,
                            urls: 0,
                            files: 0,
                        });
                        m1.chars += m2.chars;
                        m1.urls += m2.urls;
                        m1.files += m2.files;
                    }
                } else {
                    allowed_egress = Some(argv_res);
                }
            }

            // File read command checks
            if is_file_read_cmd(&bin) {
                for tok in args {
                    if tok.is_empty() || matches!(tok.as_str(), "-" | "<" | ">" | ">>" | "&") {
                        continue;
                    }
                    let mut candidates: Vec<&str> = Vec::new();
                    if tok.starts_with('-') {
                        if let Some(eq) = tok.find('=') {
                            candidates.push(&tok[eq + 1..]);
                        } else {
                            continue;
                        }
                    } else {
                        candidates.push(tok.as_str());
                    }
                    for c in candidates {
                        let cleaned = c.strip_prefix('@').unwrap_or(c);
                        if cleaned.is_empty() {
                            continue;
                        }
                        let check = check_sensitive_path(cleaned, cwd, home_dir);
                        if check.sensitive {
                            return CommandDecision::deny(
                                "L2-secret-access",
                                "shell",
                                "sensitive-path",
                                vec![check.rule_id.unwrap_or_else(|| "PATH-CREDENTIAL-FILE".to_string())],
                                format!(
                                    "Blocked access to sensitive file via {}: {}",
                                    bin,
                                    check.reason.unwrap_or_default()
                                ),
                            );
                        }
                    }
                }
            }

            // Inline interpreter snippets referencing sensitive paths
            if matches!(
                bin.as_str(),
                "python" | "python3" | "node" | "ruby" | "perl" | "bash" | "sh" | "zsh"
            ) {
                if let Some(idx) = args.iter().position(|a| a == "-c" || a == "-e") {
                    if let Some(snippet) = args.get(idx + 1) {
                        if has_inline_secret_path(snippet) {
                            return CommandDecision::deny(
                                "L2-secret-access",
                                "shell",
                                "sensitive-path",
                                vec!["CLI-INLINE-SECRET-READ".to_string()],
                                format!("Blocked inline {} snippet referencing a sensitive credential path.", bin),
                            );
                        }
                    }
                }
            }
        }
    }

    if let Some(egress) = allowed_egress {
        return egress;
    }
    CommandDecision::allow("L2-shell", "shell")
}
