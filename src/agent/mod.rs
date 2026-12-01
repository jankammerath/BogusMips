//! Built-in AI agent for querying disassembled source code, resource files,
//! and captured network traffic across configurable LLM providers (Grok,
//! Gemini, Claude, OpenAI, and custom OpenAI-compatible endpoints).

pub mod client;
pub mod config;
pub mod json;
pub mod tools;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};

use eframe::egui;

pub use client::{
    HistoryTurn, HttpTransport, Role, TlsHttpTransport, fetch_models, models_url, run_agent_turn,
};
pub use config::{AgentConfig, Provider, ProviderSettings};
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
    provider: Provider,
    provider_name: String,
    model: String,
    status: String,
    traces: Vec<ToolTrace>,
    rx: Receiver<WorkerEvent>,
    cancel: Arc<AtomicBool>,
}

/// Manages the AI agent configuration, conversation history, API model lists,
/// and background request execution.
pub struct AgentController {
    pub config: AgentConfig,
    pub messages: Vec<ChatMessage>,
    transport: Arc<dyn HttpTransport>,
    job: Option<RunningJob>,
    model_lists: HashMap<String, ModelListState>,
    model_jobs: Vec<ModelFetchJob>,
}

impl Default for AgentController {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentController {
    pub fn new() -> Self {
        Self {
            config: AgentConfig::load(),
            messages: Vec::new(),
            transport: Arc::new(TlsHttpTransport::new()),
            job: None,
            model_lists: HashMap::new(),
            model_jobs: Vec::new(),
        }
    }

    pub fn with_transport(config: AgentConfig, transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            config,
            messages: Vec::new(),
            transport,
            job: None,
            model_lists: HashMap::new(),
            model_jobs: Vec::new(),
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
        self.cancel();
        self.messages.clear();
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
            provider,
            provider_name: provider_name.clone(),
            model,
            status: format!("Asking {provider_name}…"),
            traces: Vec::new(),
            rx,
            cancel,
        });
    }

    /// Polls running background requests (chat turns and model list fetches).
    pub fn poll(&mut self) {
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
                    match result {
                        Ok(answer) => {
                            self.messages.push(ChatMessage {
                                role: Role::Assistant,
                                text: answer,
                                provider: Some(finished.provider),
                                provider_name: Some(finished.provider_name),
                                model: Some(finished.model),
                                traces: finished.traces,
                                is_error: false,
                            });
                        }
                        Err(err) => {
                            self.messages.push(ChatMessage {
                                role: Role::Assistant,
                                text: err,
                                provider: Some(finished.provider),
                                provider_name: Some(finished.provider_name),
                                model: Some(finished.model),
                                traces: finished.traces,
                                is_error: true,
                            });
                        }
                    }
                    return;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    let finished = self.job.take().unwrap();
                    self.messages.push(ChatMessage {
                        role: Role::Assistant,
                        text: "Agent worker disconnected unexpectedly.".to_owned(),
                        provider: Some(finished.provider),
                        provider_name: Some(finished.provider_name),
                        model: Some(finished.model),
                        traces: finished.traces,
                        is_error: true,
                    });
                    return;
                }
            }
        }
    }
}
