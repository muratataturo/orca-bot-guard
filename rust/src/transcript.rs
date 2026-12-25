use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MAX_TAIL_BYTES: u64 = 256 * 1024;

fn read_tail_lines(file_path: &Path) -> Vec<String> {
    let Ok(mut f) = File::open(file_path) else {
        return Vec::new();
    };
    let Ok(meta) = f.metadata() else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() == 0 {
        return Vec::new();
    }
    let start = meta.len().saturating_sub(MAX_TAIL_BYTES);
    if start > 0 && f.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::with_capacity((meta.len() - start) as usize);
    if f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        if let Some(nl) = text.find('\n') {
            text = text[nl + 1..].to_string();
        }
    }
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(String::from)
        .collect()
}

fn extract_text_from_entry(entry: &Value) -> String {
    let Some(obj) = entry.as_object() else {
        return String::new();
    };
    let entry_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
    let role = obj.get("role").and_then(Value::as_str).unwrap_or("");

    // Antigravity format
    if entry_type == "PLANNER_RESPONSE" {
        if let Some(c) = obj.get("content").and_then(Value::as_str) {
            if !c.trim().is_empty() {
                return c.to_string();
            }
        }
    }

    // Claude Code / generic JSONL format
    if entry_type == "assistant" || role == "assistant" {
        if let Some(c) = obj.get("content").and_then(Value::as_str) {
            if !c.trim().is_empty() {
                return c.to_string();
            }
        }
        if let Some(msg_content) = obj.get("message").and_then(|m| m.get("content")) {
            if let Some(s) = msg_content.as_str() {
                if !s.trim().is_empty() {
                    return s.to_string();
                }
            }
            if let Some(arr) = msg_content.as_array() {
                let parts: Vec<&str> = arr
                    .iter()
                    .filter(|p| p.get("type").and_then(Value::as_str) == Some("text"))
                    .filter_map(|p| p.get("text").and_then(Value::as_str))
                    .collect();
                if !parts.is_empty() {
                    return parts.join("\n");
                }
            }
        }
        if let Some(arr) = obj.get("content").and_then(Value::as_array) {
            let parts: Vec<&str> = arr
                .iter()
                .filter(|p| p.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .collect();
            if !parts.is_empty() {
                return parts.join("\n");
            }
        }
    }

    // Codex rollout format
    if entry_type == "response_item" {
        if let Some(payload) = obj.get("payload").and_then(Value::as_object) {
            if payload.get("role").and_then(Value::as_str) == Some("assistant") {
                if let Some(arr) = payload.get("content").and_then(Value::as_array) {
                    let parts: Vec<&str> = arr
                        .iter()
                        .filter(|p| {
                            matches!(
                                p.get("type").and_then(Value::as_str),
                                Some("output_text" | "text")
                            )
                        })
                        .filter_map(|p| p.get("text").and_then(Value::as_str))
                        .collect();
                    if !parts.is_empty() {
                        return parts.join("\n");
                    }
                }
            }
        }
    }

    String::new()
}

pub fn extract_final_assistant_message(payload: &Value) -> String {
    for field in [
        "last_assistant_message",
        "lastAssistantMessage",
        "finalMessage",
        "assistantMessage",
    ] {
        if let Some(s) = payload.get(field).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                return s.to_string();
            }
        }
    }

    let transcript_path = payload
        .get("transcriptPath")
        .or_else(|| payload.get("transcript_path"))
        .and_then(Value::as_str);
    let Some(tp_str) = transcript_path else {
        return String::new();
    };
    let tp = Path::new(tp_str);
    let mut candidates: Vec<PathBuf> = Vec::new();
    if tp.file_name().and_then(|s| s.to_str()) == Some("transcript.jsonl") {
        if let Some(dir) = tp.parent() {
            candidates.push(dir.join("transcript_full.jsonl"));
        }
    }
    candidates.push(tp.to_path_buf());

    for cand in candidates {
        let lines = read_tail_lines(&cand);
        for line in lines.iter().rev() {
            if let Ok(entry) = serde_json::from_str::<Value>(line) {
                let msg = extract_text_from_entry(&entry);
                if !msg.is_empty() {
                    return msg;
                }
            }
        }
    }
    String::new()
}
