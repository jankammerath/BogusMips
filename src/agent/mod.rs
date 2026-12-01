//! Built-in AI agent for querying disassembled source code, resource files,
//! and captured network traffic across configurable LLM providers (Grok,
//! Gemini, Claude, OpenAI, and custom OpenAI-compatible endpoints).

pub mod client;
pub mod config;
pub mod history;
pub mod json;
pub mod tools;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};

use eframe::egui;

pub use client::{
    HistoryTurn, HttpTransport, Role, TlsHttpTransport, fetch_models, models_url, run_agent_turn,
};
pub use config::{AgentConfig, Provider, ProviderSettings};
pub use history::{GLOBAL_APK_KEY, apk_key_for_package, default_chats_dir};
pub use tools::{AgentContext, ToolTarget, ToolTrace};

/// One message in the agent chat history.
#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub role: Role,
    pub text: String,
    pub provider: Option<Provider>,
    pub provider_name: Option<String>,
    pub model: Option<String>,
    pub traces: Vec<ToolTrace>,
    pub is_error: bool,
}

/// Cached API-fetched model list state for one provider entry.
#[derive(Debug, Clone, Default)]
pub struct ModelListState {
    pub models: Vec<String>,
    pub loading: bool,
    pub error: Option<String>,
    /// `(endpoint, api_key)` used for the most recent fetch attempt.
    fetched_for: Option<(String, String)>,
}

struct ModelFetchJob {
    provider_id: String,
    rx: Receiver<Result<Vec<String>, String>>,
}

enum WorkerEvent {
    Status(String),
    Trace(ToolTrace),
    Done(Result<String, String>),
}

struct RunningJob {
    apk_key: String,
    agent_id: String,
    provider: Provider,
    provider_name: String,
    model: String,
    status: String,
    traces: Vec<ToolTrace>,
    rx: Receiver<WorkerEvent>,
    cancel: Arc<AtomicBool>,
}

/// Manages the AI agent configuration, per-APK / per-agent conversation
/// history, API model lists, and background request execution.
pub struct AgentController {
    pub config: AgentConfig,
    pub messages: Vec<ChatMessage>,
    transport: Arc<dyn HttpTransport>,
    job: Option<RunningJob>,
    model_lists: HashMap<String, ModelListState>,
    model_jobs: Vec<ModelFetchJob>,
    chats_dir: Option<PathBuf>,
    active_apk_key: String,
    active_agent_id: String,
    chat_cache: HashMap<(String, String), Vec<ChatMessage>>,
}

impl Default for AgentController {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentController {
    pub fn new() -> Self {
        let config = AgentConfig::load();
        let active_agent_id = config.active().id.clone();
        Self {
            config,
            messages: Vec::new(),
            transport: Arc::new(TlsHttpTransport::new()),
            job: None,
            model_lists: HashMap::new(),
            model_jobs: Vec::new(),
            chats_dir: None,
            active_apk_key: GLOBAL_APK_KEY.to_owned(),
            active_agent_id,
            chat_cache: HashMap::new(),
        }
    }

    pub fn with_transport(config: AgentConfig, transport: Arc<dyn HttpTransport>) -> Self {
        let active_agent_id = config.active().id.clone();
        Self {
            config,
            messages: Vec::new(),
            transport,
            job: None,
            model_lists: HashMap::new(),
            model_jobs: Vec::new(),
            chats_dir: None,
            active_apk_key: GLOBAL_APK_KEY.to_owned(),
            active_agent_id,
            chat_cache: HashMap::new(),
        }
    }

    /// Enables local disk persistence of per-APK / per-agent chat logs under `dir`
    /// and loads any existing log for the currently active `(apk, agent)` pair.
    pub fn enable_chat_persistence(&mut self, dir: PathBuf) {
        self.chats_dir = Some(dir);
        self.active_agent_id = self.config.active().id.clone();
        if self.messages.is_empty() {
            self.messages = self.load_active_chat();
        } else {
            self.persist_active_chat();
        }
    }

    pub fn active_apk_key(&self) -> &str {
        &self.active_apk_key
    }

    pub fn active_agent_id(&self) -> &str {
        &self.active_agent_id
    }

    /// Switches the active APK context (`None` when no package is open),
    /// retaining the outgoing chat log and restoring the incoming one.
    pub fn set_active_apk(&mut self, apk_key: Option<&str>) {
        self.sync_active_chat();
        let target = apk_key.unwrap_or(GLOBAL_APK_KEY);
        if self.active_apk_key == target {
            return;
        }
        let outgoing_key = (self.active_apk_key.clone(), self.active_agent_id.clone());
        let outgoing = std::mem::take(&mut self.messages);
        self.persist_chat(&outgoing_key.0, &outgoing_key.1, &outgoing);
        self.chat_cache.insert(outgoing_key, outgoing);

        self.active_apk_key = target.to_owned();
        self.messages = self.load_active_chat();
    }

    /// Ensures `self.messages` matches the currently selected agent in `self.config`.
    /// When the user switches to a different provider/agent, saves the previous
    /// agent's chat log and loads the newly selected agent's chat log for the
    /// current APK.
    pub fn sync_active_chat(&mut self) {
        let target_agent = self.config.active().id.clone();
        if self.active_agent_id == target_agent {
            return;
        }
        let outgoing_key = (self.active_apk_key.clone(), self.active_agent_id.clone());
        let outgoing = std::mem::take(&mut self.messages);
        self.persist_chat(&outgoing_key.0, &outgoing_key.1, &outgoing);
        self.chat_cache.insert(outgoing_key, outgoing);

        self.active_agent_id = target_agent;
        self.messages = self.load_active_chat();
    }

    fn load_active_chat(&mut self) -> Vec<ChatMessage> {
        let apk = self.active_apk_key.clone();
        let agent = self.active_agent_id.clone();
        self.load_chat(&apk, &agent)
    }

    fn load_chat(&mut self, apk_key: &str, agent_id: &str) -> Vec<ChatMessage> {
        let key = (apk_key.to_owned(), agent_id.to_owned());
        if let Some(cached) = self.chat_cache.get(&key) {
            return cached.clone();
        }
        let loaded = match &self.chats_dir {
            Some(dir) => history::load_messages(&history::chat_file_path(dir, apk_key, agent_id)),
            None => Vec::new(),
        };
        self.chat_cache.insert(key, loaded.clone());
        loaded
    }

    fn persist_active_chat(&mut self) {
        let key = (self.active_apk_key.clone(), self.active_agent_id.clone());
        self.chat_cache.insert(key.clone(), self.messages.clone());
        self.persist_chat(&key.0, &key.1, &self.messages);
    }

    fn persist_chat(&self, apk_key: &str, agent_id: &str, messages: &[ChatMessage]) {
        if let Some(dir) = &self.chats_dir {
            let path = history::chat_file_path(dir, apk_key, agent_id);
            let _ = history::save_messages(&path, apk_key, agent_id, messages);
        }
    }

    pub fn is_busy(&self) -> bool {
        self.job.is_some()
    }

    pub fn current_status(&self) -> Option<&str> {
        self.job.as_ref().map(|j| j.status.as_str())
    }

    pub fn pending_traces(&self) -> &[ToolTrace] {
        self.job.as_ref().map_or(&[], |j| j.traces.as_slice())
    }

    pub fn cancel(&mut self) {
        if let Some(job) = self.job.take() {
            job.cancel.store(true, Ordering::Relaxed);
        }
    }

    pub fn clear(&mut self) {
        self.sync_active_chat();
        self.cancel();
        self.messages.clear();
        self.persist_active_chat();
    }

    /// Returns the cached API model list state for `provider_id`, if any.
    pub fn models_for(&self, provider_id: &str) -> Option<&ModelListState> {
        self.model_lists.get(provider_id)
    }

    /// Clears cached model list state for `provider_id` (e.g. after removal or reset).
    pub fn invalidate_models(&mut self, provider_id: &str) {
        self.model_lists.remove(provider_id);
    }

    /// Fetches models in the background if not yet fetched for the provider's
    /// current `(endpoint, api_key)` and credentials are available.
    pub fn ensure_models_loaded(&mut self, provider_id: &str, egui_ctx: &egui::Context) {
        let Some(settings) = self.config.find_by_id(provider_id) else {
            return;
        };
        if !settings.has_api_key() {
            return;
        }
        let fingerprint = (
            settings.effective_endpoint().to_owned(),
            settings.effective_api_key(),
        );
        if let Some(state) = self.model_lists.get(provider_id) {
            if state.loading || state.fetched_for.as_ref() == Some(&fingerprint) {
                return;
            }
        }
        self.fetch_models_for(provider_id, egui_ctx);
    }

    /// Explicitly triggers a background API fetch of available models for `provider_id`.
    pub fn fetch_models_for(&mut self, provider_id: &str, egui_ctx: &egui::Context) {
        let Some(settings) = self.config.find_by_id(provider_id).cloned() else {
            return;
        };
        let fingerprint = (
            settings.effective_endpoint().to_owned(),
            settings.effective_api_key(),
        );
        let entry = self
            .model_lists
            .entry(provider_id.to_owned())
            .or_default();
        if entry.loading {
            return;
        }
        entry.loading = true;
        entry.error = None;
        entry.fetched_for = Some(fingerprint);

        let transport = self.transport.clone();
        let repaint = egui_ctx.clone();
        let (tx, rx) = channel();

        std::thread::spawn(move || {
            let result = fetch_models(&*transport, &settings);
            let _ = tx.send(result);
            repaint.request_repaint();
        });

        self.model_jobs.push(ModelFetchJob {
            provider_id: provider_id.to_owned(),
            rx,
        });
    }

    /// Sends a user prompt to the currently configured AI provider in the
    /// background.
    pub fn send(&mut self, prompt: String, workspace_ctx: AgentContext, egui_ctx: &egui::Context) {
        self.sync_active_chat();
        let trimmed = prompt.trim();
        if trimmed.is_empty() || self.is_busy() {
            return;
        }
        self.messages.push(ChatMessage {
            role: Role::User,
            text: trimmed.to_owned(),
            provider: None,
            provider_name: None,
            model: None,
            traces: Vec::new(),
            is_error: false,
        });
        self.persist_active_chat();

        let history: Vec<HistoryTurn> = self
            .messages
            .iter()
            .filter(|m| !m.is_error)
            .map(|m| HistoryTurn {
                role: m.role,
                text: m.text.clone(),
            })
            .collect();

        let config = self.config.clone();
        let active = config.active();
        let provider = active.provider;
        let provider_name = active.display_name().to_owned();
        let model = active.effective_model().to_owned();
        let transport = self.transport.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let repaint = egui_ctx.clone();
        let (tx, rx) = channel();

        std::thread::spawn(move || {
            let mut on_status = |s: &str| {
                let _ = tx.send(WorkerEvent::Status(s.to_owned()));
                repaint.request_repaint();
            };
            let mut on_trace = |t: ToolTrace| {
                let _ = tx.send(WorkerEvent::Trace(t));
                repaint.request_repaint();
            };
            let result = run_agent_turn(
                &*transport,
                &config,
                &history,
                &workspace_ctx,
                &worker_cancel,
                &mut on_status,
                &mut on_trace,
            );
            let _ = tx.send(WorkerEvent::Done(result));
            repaint.request_repaint();
        });

        self.job = Some(RunningJob {
            apk_key: self.active_apk_key.clone(),
            agent_id: self.active_agent_id.clone(),
            provider,
            provider_name: provider_name.clone(),
            model,
            status: format!("Asking {provider_name}…"),
            traces: Vec::new(),
            rx,
            cancel,
        });
    }

    fn record_assistant_message(&mut self, apk_key: String, agent_id: String, msg: ChatMessage) {
        if apk_key == self.active_apk_key && agent_id == self.active_agent_id {
            self.messages.push(msg);
            self.persist_active_chat();
        } else {
            let mut list = self.load_chat(&apk_key, &agent_id);
            list.push(msg);
            self.persist_chat(&apk_key, &agent_id, &list);
            self.chat_cache.insert((apk_key, agent_id), list);
        }
    }

    /// Polls running background requests (chat turns and model list fetches)
    /// and keeps the active chat log synchronized with the active agent.
    pub fn poll(&mut self) {
        self.sync_active_chat();

        // Poll pending model fetch jobs.
        let mut i = 0;
        while i < self.model_jobs.len() {
            match self.model_jobs[i].rx.try_recv() {
                Ok(result) => {
                    let job = self.model_jobs.remove(i);
                    let state = self.model_lists.entry(job.provider_id).or_default();
                    state.loading = false;
                    match result {
                        Ok(models) => {
                            state.models = models;
                            state.error = None;
                        }
                        Err(err) => {
                            state.error = Some(err);
                        }
                    }
                }
                Err(TryRecvError::Empty) => {
                    i += 1;
                }
                Err(TryRecvError::Disconnected) => {
                    let job = self.model_jobs.remove(i);
                    let state = self.model_lists.entry(job.provider_id).or_default();
                    state.loading = false;
                    state.error = Some("Model fetch worker disconnected.".to_owned());
                }
            }
        }

        let Some(job) = &mut self.job else {
            return;
        };
        loop {
            match job.rx.try_recv() {
                Ok(WorkerEvent::Status(s)) => {
                    job.status = s;
                }
                Ok(WorkerEvent::Trace(t)) => {
                    job.traces.push(t);
                }
                Ok(WorkerEvent::Done(result)) => {
                    let finished = self.job.take().unwrap();
                    let msg = match result {
                        Ok(answer) => ChatMessage {
                            role: Role::Assistant,
                            text: answer,
                            provider: Some(finished.provider),
                            provider_name: Some(finished.provider_name),
                            model: Some(finished.model),
                            traces: finished.traces,
                            is_error: false,
                        },
                        Err(err) => ChatMessage {
                            role: Role::Assistant,
                            text: err,
                            provider: Some(finished.provider),
                            provider_name: Some(finished.provider_name),
                            model: Some(finished.model),
                            traces: finished.traces,
                            is_error: true,
                        },
                    };
                    self.record_assistant_message(finished.apk_key, finished.agent_id, msg);
                    return;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    let finished = self.job.take().unwrap();
                    let msg = ChatMessage {
                        role: Role::Assistant,
                        text: "Agent worker disconnected unexpectedly.".to_owned(),
                        provider: Some(finished.provider),
                        provider_name: Some(finished.provider_name),
                        model: Some(finished.model),
                        traces: finished.traces,
                        is_error: true,
                    };
                    self.record_assistant_message(finished.apk_key, finished.agent_id, msg);
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    struct CannedTransport(Mutex<Vec<(u16, String)>>);

    impl HttpTransport for CannedTransport {
        fn post_json(
            &self,
            _url: &str,
            _headers: &[(&str, &str)],
            _body: &str,
        ) -> Result<(u16, String), String> {
            Ok(self.0.lock().unwrap().remove(0))
        }
    }

    fn wait_until_idle(ctl: &mut AgentController) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while ctl.is_busy() && Instant::now() < deadline {
            ctl.poll();
            std::thread::sleep(Duration::from_millis(5));
        }
        ctl.poll();
    }

    #[test]
    fn retains_chat_logs_per_apk_and_per_agent_on_disk() {
        let chats_dir = std::env::temp_dir().join(format!(
            "bogusmips-agent-chat-persist-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&chats_dir);

        let mut cfg = AgentConfig::default();
        cfg.select_provider_kind(Provider::Claude).api_key = "sk-ant".to_owned();
        cfg.select_provider_kind(Provider::Grok).api_key = "xai-key".to_owned();

        let transport = Arc::new(CannedTransport(Mutex::new(vec![
            (
                200,
                r#"{"choices":[{"message":{"role":"assistant","content":"Grok reply for APK A"}}]}"#
                    .to_owned(),
            ),
            (
                200,
                r#"{"content":[{"type":"text","text":"Claude reply for APK A"}]}"#.to_owned(),
            ),
            (
                200,
                r#"{"choices":[{"message":{"role":"assistant","content":"Grok reply for APK B"}}]}"#
                    .to_owned(),
            ),
        ])));

        let ctx = egui::Context::default();
        let empty_workspace = AgentContext::from_config(&cfg, None, None, None, None);

        let mut ctl = AgentController::with_transport(cfg.clone(), transport.clone());
        ctl.enable_chat_persistence(chats_dir.clone());

        // 1. APK A + Grok
        ctl.set_active_apk(Some("apk_a_sha256"));
        ctl.send("Hello Grok A".to_owned(), empty_workspace.clone(), &ctx);
        wait_until_idle(&mut ctl);
        assert_eq!(ctl.messages.len(), 2);
        assert_eq!(ctl.messages[1].text, "Grok reply for APK A");

        // 2. Switch to Claude on the same APK A -> starts fresh, does not mix with Grok
        ctl.config.select_provider_kind(Provider::Claude);
        ctl.sync_active_chat();
        assert!(ctl.messages.is_empty());
        ctl.send("Hello Claude A".to_owned(), empty_workspace.clone(), &ctx);
        wait_until_idle(&mut ctl);
        assert_eq!(ctl.messages.len(), 2);
        assert_eq!(ctl.messages[1].text, "Claude reply for APK A");

        // 3. Switch to APK B + Grok -> starts fresh
        ctl.config.select_provider_kind(Provider::Grok);
        ctl.set_active_apk(Some("apk_b_sha256"));
        assert!(ctl.messages.is_empty());
        ctl.send("Hello Grok B".to_owned(), empty_workspace, &ctx);
        wait_until_idle(&mut ctl);
        assert_eq!(ctl.messages.len(), 2);
        assert_eq!(ctl.messages[1].text, "Grok reply for APK B");

        // 4. Simulate a full app restart with a fresh AgentController pointing at the same chats_dir.
        let mut reloaded = AgentController::with_transport(cfg, transport);
        reloaded.enable_chat_persistence(chats_dir.clone());

        reloaded.set_active_apk(Some("apk_a_sha256"));
        assert_eq!(reloaded.messages.len(), 2);
        assert_eq!(reloaded.messages[0].text, "Hello Grok A");
        assert_eq!(reloaded.messages[1].text, "Grok reply for APK A");

        reloaded.config.select_provider_kind(Provider::Claude);
        reloaded.sync_active_chat();
        assert_eq!(reloaded.messages.len(), 2);
        assert_eq!(reloaded.messages[0].text, "Hello Claude A");
        assert_eq!(reloaded.messages[1].text, "Claude reply for APK A");

        reloaded.config.select_provider_kind(Provider::Grok);
        reloaded.set_active_apk(Some("apk_b_sha256"));
        assert_eq!(reloaded.messages.len(), 2);
        assert_eq!(reloaded.messages[0].text, "Hello Grok B");
        assert_eq!(reloaded.messages[1].text, "Grok reply for APK B");

        // 5. Clearing removes the persisted log for APK B + Grok while keeping APK A intact.
        reloaded.clear();
        assert!(reloaded.messages.is_empty());
        assert!(!history::chat_file_path(&chats_dir, "apk_b_sha256", "grok").exists());
        assert!(history::chat_file_path(&chats_dir, "apk_a_sha256", "grok").exists());

        let _ = std::fs::remove_dir_all(&chats_dir);
    }
}
