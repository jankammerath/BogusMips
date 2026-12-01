//! Local persistence for AI agent chat logs, keyed by `(apk_key, agent_id)`.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::ChatMessage;
use super::client::Role;
use super::config::Provider;
use super::json::JsonValue;
use super::tools::{ToolTarget, ToolTrace};
use crate::package::Package;

/// Key used for chat logs when no APK/XAPK package is currently open.
pub const GLOBAL_APK_KEY: &str = "_global";

/// Returns the default directory where per-APK, per-agent chat logs are stored.
pub fn default_chats_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(dir).join("bogusmips/chats");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".config/bogusmips/chats");
    }
    std::env::temp_dir().join("bogusmips-chats")
}

/// Computes a stable, filesystem-safe key identifying an opened APK/XAPK package.
pub fn apk_key_for_package(pkg: &Package) -> String {
    if let Some(hash) = pkg
        .archives
        .first()
        .map(|a| a.sha256.trim())
        .filter(|s| !s.is_empty())
    {
        return hash.to_ascii_lowercase();
    }
    sha256_hex(pkg.path.to_string_lossy().as_bytes())
}

/// Returns the JSON file path for a specific `(apk_key, agent_id)` chat log.
pub fn chat_file_path(chats_dir: &Path, apk_key: &str, agent_id: &str) -> PathBuf {
    chats_dir
        .join(sanitize_segment(apk_key))
        .join(format!("{}.json", sanitize_segment(agent_id)))
}

/// Loads saved chat messages from `path`, returning an empty list if absent or unreadable.
pub fn load_messages(path: &Path) -> Vec<ChatMessage> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(json) = JsonValue::parse(&raw) else {
        return Vec::new();
    };
    messages_from_json(&json)
}

/// Saves chat messages for `(apk_key, agent_id)` to `path`.
/// If `messages` is empty, removes the file if it exists.
pub fn save_messages(
    path: &Path,
    apk_key: &str,
    agent_id: &str,
    messages: &[ChatMessage],
) -> Result<(), String> {
    if messages.is_empty() {
        if path.exists() {
            std::fs::remove_file(path).map_err(|e| e.to_string())?;
        }
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json = messages_to_json(apk_key, agent_id, messages);
    std::fs::write(path, json.to_json_string()).map_err(|e| e.to_string())
}

pub fn messages_to_json(apk_key: &str, agent_id: &str, messages: &[ChatMessage]) -> JsonValue {
    let items: Vec<JsonValue> = messages.iter().map(message_to_json).collect();
    JsonValue::obj([
        ("apk_key", JsonValue::str(apk_key)),
        ("agent_id", JsonValue::str(agent_id)),
        ("messages", JsonValue::Array(items)),
    ])
}

pub fn messages_from_json(val: &JsonValue) -> Vec<ChatMessage> {
    let Some(items) = val.get("messages").and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    items.iter().filter_map(message_from_json).collect()
}

fn message_to_json(msg: &ChatMessage) -> JsonValue {
    let role = match msg.role {
        Role::User => "user",
        Role::Assistant => "assistant",
    };
    let traces: Vec<JsonValue> = msg
        .traces
        .iter()
        .map(|t| {
            let mut fields = vec![
                ("name".to_owned(), JsonValue::str(&t.name)),
                ("summary".to_owned(), JsonValue::str(&t.summary)),
            ];
            if let Some(ToolTarget::Node(node_id)) = t.target {
                fields.push(("node".to_owned(), JsonValue::Number(node_id as f64)));
            }
            JsonValue::Object(fields)
        })
        .collect();

    let mut fields = vec![
        ("role".to_owned(), JsonValue::str(role)),
        ("text".to_owned(), JsonValue::str(&msg.text)),
        ("is_error".to_owned(), JsonValue::Bool(msg.is_error)),
        ("traces".to_owned(), JsonValue::Array(traces)),
    ];
    if let Some(provider) = msg.provider {
        fields.push(("provider".to_owned(), JsonValue::str(provider.id())));
    }
    if let Some(name) = &msg.provider_name {
        fields.push(("provider_name".to_owned(), JsonValue::str(name)));
    }
    if let Some(model) = &msg.model {
        fields.push(("model".to_owned(), JsonValue::str(model)));
    }
    JsonValue::Object(fields)
}

fn message_from_json(val: &JsonValue) -> Option<ChatMessage> {
    let role = match val.get("role").and_then(JsonValue::as_str)? {
        "user" => Role::User,
        "assistant" => Role::Assistant,
        _ => return None,
    };
    let text = val.get("text").and_then(JsonValue::as_str)?.to_owned();
    let is_error = val
        .get("is_error")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let provider = val
        .get("provider")
        .and_then(JsonValue::as_str)
        .and_then(Provider::from_id);
    let provider_name = val
        .get("provider_name")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let model = val
        .get("model")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let traces = val
        .get("traces")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|t| {
                    let name = t.get("name").and_then(JsonValue::as_str)?.to_owned();
                    let summary = t.get("summary").and_then(JsonValue::as_str)?.to_owned();
                    let target = t
                        .get("node")
                        .and_then(JsonValue::as_u64)
                        .map(|n| ToolTarget::Node(n as usize));
                    Some(ToolTrace {
                        name,
                        summary,
                        target,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Some(ChatMessage {
        role,
        text,
        provider,
        provider_name,
        model,
        traces,
        is_error,
    })
}

fn sanitize_segment(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return trimmed.to_owned();
    }
    let mut cleaned: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    if cleaned.is_empty() {
        cleaned.push_str("item");
    }
    let hash = sha256_hex(raw.as_bytes());
    format!("{cleaned}_{}", &hash[..8])
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_chat_messages_json_and_disk() {
        let dir = std::env::temp_dir().join(format!(
            "bogusmips-chat-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let messages = vec![
            ChatMessage {
                role: Role::User,
                text: "What permissions does this APK request?".to_owned(),
                provider: None,
                provider_name: None,
                model: None,
                traces: Vec::new(),
                is_error: false,
            },
            ChatMessage {
                role: Role::Assistant,
                text: "It requests INTERNET and ACCESS_NETWORK_STATE.".to_owned(),
                provider: Some(Provider::Claude),
                provider_name: Some("Work Claude".to_owned()),
                model: Some("claude-sonnet-4-5".to_owned()),
                traces: vec![ToolTrace {
                    name: "read_node".to_owned(),
                    summary: "Read AndroidManifest.xml".to_owned(),
                    target: Some(ToolTarget::Node(3)),
                }],
                is_error: false,
            },
        ];

        let path = chat_file_path(&dir, "deadbeef1234", "claude-2");
        save_messages(&path, "deadbeef1234", "claude-2", &messages).unwrap();
        assert!(path.exists());

        let loaded = load_messages(&path);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].role, Role::User);
        assert_eq!(loaded[0].text, messages[0].text);
        assert_eq!(loaded[1].role, Role::Assistant);
        assert_eq!(loaded[1].provider, Some(Provider::Claude));
        assert_eq!(loaded[1].provider_name.as_deref(), Some("Work Claude"));
        assert_eq!(loaded[1].model.as_deref(), Some("claude-sonnet-4-5"));
        assert_eq!(loaded[1].traces.len(), 1);
        assert_eq!(loaded[1].traces[0].target, Some(ToolTarget::Node(3)));

        // Saving an empty list removes the file.
        save_messages(&path, "deadbeef1234", "claude-2", &[]).unwrap();
        assert!(!path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitizes_unsafe_segments_without_collisions() {
        let p1 = sanitize_segment("../etc/passwd");
        let p2 = sanitize_segment(".._etc_passwd");
        assert!(!p1.contains('/'));
        assert!(!p1.contains(".."));
        assert_ne!(p1, p2);
    }
}
