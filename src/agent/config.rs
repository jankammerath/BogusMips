//! AI agent configuration: list of configurable providers (Grok, Gemini,
//! Claude, OpenAI, Custom — including multiple entries of the same type),
//! models, API keys, endpoints, and persistence.

use std::path::{Path, PathBuf};

use super::json::JsonValue;

/// Supported AI provider protocol types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Provider {
    #[default]
    Claude,
    Gemini,
    Grok,
    OpenAi,
    Custom,
}

impl Provider {
    pub const ALL: [Provider; 5] = [
        Provider::Grok,
        Provider::Gemini,
        Provider::Claude,
        Provider::OpenAi,
        Provider::Custom,
    ];

    pub fn index(self) -> usize {
        match self {
            Provider::Grok => 0,
            Provider::Gemini => 1,
            Provider::Claude => 2,
            Provider::OpenAi => 3,
            Provider::Custom => 4,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Provider::Grok => "grok",
            Provider::Gemini => "gemini",
            Provider::Claude => "claude",
            Provider::OpenAi => "openai",
            Provider::Custom => "custom",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "grok" | "xai" => Some(Provider::Grok),
            "gemini" | "google" => Some(Provider::Gemini),
            "claude" | "anthropic" => Some(Provider::Claude),
            "openai" | "chatgpt" | "gpt" => Some(Provider::OpenAi),
            "custom" | "ollama" | "local" => Some(Provider::Custom),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Provider::Grok => "Grok (xAI)",
            Provider::Gemini => "Gemini (Google)",
            Provider::Claude => "Claude (Anthropic)",
            Provider::OpenAi => "OpenAI (ChatGPT)",
            Provider::Custom => "Custom (OpenAI API)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Provider::Grok => "Grok",
            Provider::Gemini => "Gemini",
            Provider::Claude => "Claude",
            Provider::OpenAi => "OpenAI",
            Provider::Custom => "Custom",
        }
    }

    pub fn default_model(self) -> &'static str {
        match self {
            Provider::Grok => "grok-3",
            Provider::Gemini => "gemini-2.5-flash",
            Provider::Claude => "claude-sonnet-4-5",
            Provider::OpenAi => "gpt-4.1",
            Provider::Custom => "llama3.3",
        }
    }

    pub fn preset_models(self) -> &'static [&'static str] {
        match self {
            Provider::Grok => &[
                "grok-4",
                "grok-3",
                "grok-3-mini",
                "grok-2-latest",
            ],
            Provider::Gemini => &[
                "gemini-2.5-flash",
                "gemini-2.5-pro",
                "gemini-2.0-flash",
                "gemini-1.5-pro",
            ],
            Provider::Claude => &[
                "claude-sonnet-4-5",
                "claude-opus-4-5",
                "claude-haiku-4-5",
                "claude-3-7-sonnet-latest",
                "claude-3-5-sonnet-latest",
            ],
            Provider::OpenAi => &[
                "gpt-4.1",
                "gpt-4.1-mini",
                "gpt-4o",
                "gpt-4o-mini",
                "o3-mini",
            ],
            Provider::Custom => &[
                "llama3.3",
                "qwen2.5-coder:32b",
                "deepseek-r1",
            ],
        }
    }

    pub fn default_endpoint(self) -> &'static str {
        match self {
            Provider::Grok => "https://api.x.ai/v1/chat/completions",
            Provider::Gemini => "https://generativelanguage.googleapis.com/v1beta/models",
            Provider::Claude => "https://api.anthropic.com/v1/messages",
            Provider::OpenAi => "https://api.openai.com/v1/chat/completions",
            Provider::Custom => "http://127.0.0.1:11434/v1/chat/completions",
        }
    }

    pub fn env_vars(self) -> &'static [&'static str] {
        match self {
            Provider::Grok => &["XAI_API_KEY", "GROK_API_KEY"],
            Provider::Gemini => &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
            Provider::Claude => &["ANTHROPIC_API_KEY"],
            Provider::OpenAi => &["OPENAI_API_KEY"],
            Provider::Custom => &["OPENAI_API_KEY", "OPENROUTER_API_KEY"],
        }
    }

    pub fn env_api_key(self) -> Option<(&'static str, String)> {
        for &var in self.env_vars() {
            if let Ok(val) = std::env::var(var) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some((var, trimmed.to_owned()));
                }
            }
        }
        None
    }
}

/// One configured AI provider entry in the user's provider list.
/// Multiple entries may share the same [`Provider`] protocol type (for example,
/// several OpenAI-compatible endpoints or separate work/personal accounts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSettings {
    pub id: String,
    pub name: String,
    pub provider: Provider,
    pub api_key: String,
    pub model: String,
    pub endpoint: String,
}

impl ProviderSettings {
    pub fn for_provider(provider: Provider) -> Self {
        Self {
            id: provider.id().to_owned(),
            name: provider.short_label().to_owned(),
            provider,
            api_key: String::new(),
            model: provider.default_model().to_owned(),
            endpoint: provider.default_endpoint().to_owned(),
        }
    }

    /// Display name for UI dropdowns and badges.
    pub fn display_name(&self) -> &str {
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            self.provider.short_label()
        } else {
            trimmed
        }
    }

    /// The effective API key: user-configured key, or environment variable fallback.
    pub fn effective_api_key(&self) -> String {
        let trimmed = self.api_key.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
        self.provider.env_api_key().map_or_else(String::new, |(_, k)| k)
    }

    pub fn has_api_key(&self) -> bool {
        self.provider == Provider::Custom || !self.effective_api_key().is_empty()
    }

    pub fn effective_model(&self) -> &str {
        let trimmed = self.model.trim();
        if trimmed.is_empty() {
            self.provider.default_model()
        } else {
            trimmed
        }
    }

    pub fn effective_endpoint(&self) -> &str {
        let trimmed = self.endpoint.trim();
        if trimmed.is_empty() {
            self.provider.default_endpoint()
        } else {
            trimmed
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentConfig {
    /// ID of the active entry in [`Self::providers`].
    pub active_id: String,
    /// Ordered list of configured provider entries. Always contains at least one entry.
    pub providers: Vec<ProviderSettings>,
    pub include_source: bool,
    pub include_resources: bool,
    pub include_network: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        let providers: Vec<ProviderSettings> = Provider::ALL
            .into_iter()
            .map(ProviderSettings::for_provider)
            .collect();
        // Pick the first provider that has an environment variable set, or Grok by default.
        let active_provider = Provider::ALL
            .into_iter()
            .find(|p| *p != Provider::Custom && p.env_api_key().is_some())
            .unwrap_or(Provider::Grok);
        Self {
            active_id: active_provider.id().to_owned(),
            providers,
            include_source: true,
            include_resources: true,
            include_network: true,
        }
    }
}

impl AgentConfig {
    pub fn active_index(&self) -> usize {
        self.providers
            .iter()
            .position(|p| p.id == self.active_id)
            .unwrap_or(0)
    }

    pub fn active(&self) -> &ProviderSettings {
        &self.providers[self.active_index()]
    }

    pub fn active_mut(&mut self) -> &mut ProviderSettings {
        let idx = self.active_index();
        &mut self.providers[idx]
    }

    pub fn find_by_id(&self, id: &str) -> Option<&ProviderSettings> {
        self.providers.iter().find(|p| p.id == id)
    }

    pub fn find_by_id_mut(&mut self, id: &str) -> Option<&mut ProviderSettings> {
        self.providers.iter_mut().find(|p| p.id == id)
    }

    /// Selects the first provider entry matching `provider` (if any) and returns it.
    pub fn select_provider_kind(&mut self, provider: Provider) -> &mut ProviderSettings {
        if let Some(pos) = self.providers.iter().position(|p| p.provider == provider) {
            self.active_id = self.providers[pos].id.clone();
            &mut self.providers[pos]
        } else {
            self.add_provider(provider, None)
        }
    }

    /// Appends a new provider entry of the given type, selects it as active,
    /// and returns a mutable reference to it.
    pub fn add_provider(
        &mut self,
        provider: Provider,
        name: Option<String>,
    ) -> &mut ProviderSettings {
        let id = self.next_unique_id(provider);
        let default_name = match name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(custom) => custom.to_owned(),
            None => self.next_default_name(provider),
        };
        let mut entry = ProviderSettings::for_provider(provider);
        entry.id = id.clone();
        entry.name = default_name;
        self.providers.push(entry);
        self.active_id = id;
        self.providers.last_mut().expect("just pushed")
    }

    /// Removes the provider entry with `id`. Keeps at least one entry in the list.
    pub fn remove_provider(&mut self, id: &str) -> bool {
        if self.providers.len() <= 1 {
            return false;
        }
        let Some(pos) = self.providers.iter().position(|p| p.id == id) else {
            return false;
        };
        self.providers.remove(pos);
        if self.active_id == id {
            let next_idx = pos.min(self.providers.len() - 1);
            self.active_id = self.providers[next_idx].id.clone();
        }
        true
    }

    fn next_unique_id(&self, provider: Provider) -> String {
        let base = provider.id();
        if !self.providers.iter().any(|p| p.id == base) {
            return base.to_owned();
        }
        let mut n = 2usize;
        loop {
            let candidate = format!("{base}-{n}");
            if !self.providers.iter().any(|p| p.id == candidate) {
                return candidate;
            }
            n += 1;
        }
    }

    fn next_default_name(&self, provider: Provider) -> String {
        let base = provider.short_label();
        if !self
            .providers
            .iter()
            .any(|p| p.display_name().eq_ignore_ascii_case(base))
        {
            return base.to_owned();
        }
        let mut n = 2usize;
        loop {
            let candidate = format!("{base} {n}");
            if !self
                .providers
                .iter()
                .any(|p| p.display_name().eq_ignore_ascii_case(&candidate))
            {
                return candidate;
            }
            n += 1;
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let entries: Vec<JsonValue> = self
            .providers
            .iter()
            .map(|s| {
                JsonValue::obj([
                    ("id", JsonValue::str(&s.id)),
                    ("name", JsonValue::str(&s.name)),
                    ("type", JsonValue::str(s.provider.id())),
                    ("api_key", JsonValue::str(&s.api_key)),
                    ("model", JsonValue::str(&s.model)),
                    ("endpoint", JsonValue::str(&s.endpoint)),
                ])
            })
            .collect();
        JsonValue::obj([
            ("active_id", JsonValue::str(&self.active_id)),
            ("include_source", JsonValue::Bool(self.include_source)),
            ("include_resources", JsonValue::Bool(self.include_resources)),
            ("include_network", JsonValue::Bool(self.include_network)),
            ("providers", JsonValue::Array(entries)),
        ])
    }

    pub fn from_json(val: &JsonValue) -> Self {
        let mut cfg = Self::default();
        if let Some(b) = val.get("include_source").and_then(JsonValue::as_bool) {
            cfg.include_source = b;
        }
        if let Some(b) = val.get("include_resources").and_then(JsonValue::as_bool) {
            cfg.include_resources = b;
        }
        if let Some(b) = val.get("include_network").and_then(JsonValue::as_bool) {
            cfg.include_network = b;
        }

        if let Some(arr) = val.get("providers").and_then(JsonValue::as_array) {
            // New array format supporting multiple entries of the same provider type.
            let mut loaded = Vec::new();
            for item in arr {
                let kind = item
                    .get("type")
                    .or_else(|| item.get("provider"))
                    .and_then(JsonValue::as_str)
                    .and_then(Provider::from_id)
                    .unwrap_or(Provider::Custom);
                let mut entry = ProviderSettings::for_provider(kind);
                if let Some(id) = item.get("id").and_then(JsonValue::as_str) {
                    let trimmed = id.trim();
                    if !trimmed.is_empty() {
                        entry.id = trimmed.to_owned();
                    }
                }
                // Guarantee unique IDs even if hand-edited.
                if loaded.iter().any(|e: &ProviderSettings| e.id == entry.id) {
                    let base = entry.id.clone();
                    let mut n = 2usize;
                    while loaded
                        .iter()
                        .any(|e: &ProviderSettings| e.id == format!("{base}-{n}"))
                    {
                        n += 1;
                    }
                    entry.id = format!("{base}-{n}");
                }
                if let Some(name) = item.get("name").and_then(JsonValue::as_str) {
                    if !name.trim().is_empty() {
                        entry.name = name.to_owned();
                    }
                }
                if let Some(k) = item.get("api_key").and_then(JsonValue::as_str) {
                    entry.api_key = k.to_owned();
                }
                if let Some(m) = item.get("model").and_then(JsonValue::as_str) {
                    if !m.trim().is_empty() {
                        entry.model = m.to_owned();
                    }
                }
                if let Some(e) = item.get("endpoint").and_then(JsonValue::as_str) {
                    if !e.trim().is_empty() {
                        entry.endpoint = e.to_owned();
                    }
                }
                loaded.push(entry);
            }
            if !loaded.is_empty() {
                cfg.providers = loaded;
            }
            if let Some(active) = val.get("active_id").and_then(JsonValue::as_str) {
                if cfg.providers.iter().any(|p| p.id == active) {
                    cfg.active_id = active.to_owned();
                } else {
                    cfg.active_id = cfg.providers[0].id.clone();
                }
            } else {
                cfg.active_id = cfg.providers[0].id.clone();
            }
        } else if let Some(providers_obj) = val.get("providers") {
            // Legacy object format: `{ "provider": "grok", "providers": { "grok": {...}, ... } }`.
            if let Some(p) = val
                .get("provider")
                .and_then(JsonValue::as_str)
                .and_then(Provider::from_id)
            {
                cfg.active_id = p.id().to_owned();
            }
            for p in Provider::ALL {
                if let Some(entry) = providers_obj.get(p.id()) {
                    if let Some(slot) = cfg.find_by_id_mut(p.id()) {
                        if let Some(k) = entry.get("api_key").and_then(JsonValue::as_str) {
                            slot.api_key = k.to_owned();
                        }
                        if let Some(m) = entry.get("model").and_then(JsonValue::as_str) {
                            if !m.trim().is_empty() {
                                slot.model = m.to_owned();
                            }
                        }
                        if let Some(e) = entry.get("endpoint").and_then(JsonValue::as_str) {
                            if !e.trim().is_empty() {
                                slot.endpoint = e.to_owned();
                            }
                        }
                    }
                }
            }
        }
        cfg
    }

    pub fn config_path() -> PathBuf {
        if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
            return PathBuf::from(dir).join("bogusmips/agent.json");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(".config/bogusmips/agent.json");
        }
        std::env::temp_dir().join("bogusmips-agent.json")
    }

    pub fn load() -> Self {
        Self::load_from(&Self::config_path())
    }

    pub fn load_from(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| JsonValue::parse(&s).ok())
            .map(|v| Self::from_json(&v))
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        self.save_to(&Self::config_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(path, self.to_json().to_json_string()).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_config_json_with_multiple_providers_of_same_type() {
        let mut cfg = AgentConfig::default();
        cfg.select_provider_kind(Provider::Grok).api_key = "xai-key".to_owned();
        cfg.select_provider_kind(Provider::Grok).model = "grok-4".to_owned();

        let p2 = cfg.add_provider(Provider::Custom, Some("OpenRouter".to_owned()));
        p2.endpoint = "https://openrouter.ai/api/v1/chat/completions".to_owned();
        p2.api_key = "or-key".to_owned();
        p2.model = "anthropic/claude-3.5-sonnet".to_owned();

        let p3 = cfg.add_provider(Provider::Custom, None);
        p3.endpoint = "http://localhost:1234/v1/chat/completions".to_owned();
        assert_eq!(p3.name, "Custom 2");
        assert_ne!(p3.id, "custom");

        cfg.include_network = false;

        let json = cfg.to_json().to_json_string();
        let parsed = AgentConfig::from_json(&JsonValue::parse(&json).unwrap());
        assert_eq!(parsed, cfg);
        assert_eq!(
            parsed.providers.iter().filter(|p| p.provider == Provider::Custom).count(),
            3
        );
    }

    #[test]
    fn migrates_legacy_object_config_json() {
        let legacy = r#"{
            "provider": "gemini",
            "include_source": false,
            "providers": {
                "grok": { "api_key": "xai-old", "model": "grok-4", "endpoint": "https://api.x.ai/v1/chat/completions" },
                "gemini": { "api_key": "gem-old", "model": "gemini-2.5-pro", "endpoint": "https://generativelanguage.googleapis.com/v1beta/models" }
            }
        }"#;
        let parsed = AgentConfig::from_json(&JsonValue::parse(legacy).unwrap());
        assert_eq!(parsed.active().provider, Provider::Gemini);
        assert_eq!(parsed.active().api_key, "gem-old");
        assert_eq!(parsed.active().model, "gemini-2.5-pro");
        assert!(!parsed.include_source);
        assert_eq!(parsed.find_by_id("grok").unwrap().api_key, "xai-old");
    }

    #[test]
    fn remove_provider_keeps_at_least_one() {
        let mut cfg = AgentConfig::default();
        let added_id = cfg.add_provider(Provider::OpenAi, Some("Work OpenAI".to_owned())).id.clone();
        assert_eq!(cfg.active_id, added_id);
        assert!(cfg.remove_provider(&added_id));
        assert_ne!(cfg.active_id, added_id);

        while cfg.providers.len() > 1 {
            let id = cfg.providers[0].id.clone();
            assert!(cfg.remove_provider(&id));
        }
        let last_id = cfg.providers[0].id.clone();
        assert!(!cfg.remove_provider(&last_id));
    }

    #[test]
    fn provider_presets_and_defaults_are_valid() {
        for p in Provider::ALL {
            assert_eq!(Provider::from_id(p.id()), Some(p));
            assert!(!p.preset_models().is_empty());
            assert!(p.default_endpoint().starts_with("http"));
        }
    }
}
