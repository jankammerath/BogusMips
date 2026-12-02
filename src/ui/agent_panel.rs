//! Right-sidebar AI Agent panel: multi-provider configuration list (Grok,
//! Gemini, Claude, OpenAI, Custom — including multiple entries of the same
//! type), live API model loading, conversation history, tool traces, and
//! prompt box.

use eframe::egui::{
    self, Color32, CornerRadius, Key, Margin, RichText, ScrollArea, Sense, Stroke, vec2,
};

use super::certificates::{self, CertificateAction, CertificatesState};
use super::icons::{self, Icon};
use super::markdown;
use super::theme;
use crate::agent::{
    AgentController, ChatMessage, Provider, ProviderSettings, Role, ToolTarget, ToolTrace,
};
use crate::net::identity::IdentityView;
use crate::package::NodeId;

pub const PROMPT_INPUT_ID: &str = "agent_prompt_input";

/// Active section tab inside the unified Settings modal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    #[default]
    AiModels,
    Certificates,
}

/// UI state for the AI Agent panel.
pub struct AgentPanelState {
    pub prompt: String,
    pub show_settings: bool,
    pub settings_tab: SettingsTab,
    pub show_api_key: bool,
    pub new_provider_kind: Provider,
}

impl Default for AgentPanelState {
    fn default() -> Self {
        Self {
            prompt: String::new(),
            show_settings: false,
            settings_tab: SettingsTab::AiModels,
            show_api_key: false,
            new_provider_kind: Provider::Custom,
        }
    }
}

/// Actions emitted by the AI Agent panel back to the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentPanelAction {
    /// Submit a prompt to the configured AI agent.
    SendPrompt(String),
    /// Jump to a package tree node in the editor.
    SelectNode(NodeId),
    /// Jump to a captured network flow in the editor.
    SelectFlow(u64),
}

/// Summary of the currently open document/selection shown in the context bar.
pub struct ContextSummary<'a> {
    pub has_package: bool,
    pub selected_label: Option<&'a str>,
    pub flow_count: usize,
    pub selected_flow: Option<u64>,
}

pub fn show(
    ui: &mut egui::Ui,
    agent: &mut AgentController,
    state: &mut AgentPanelState,
    ctx_summary: &ContextSummary<'_>,
) -> Option<AgentPanelAction> {
    let mut action = None;
    let panel_rect = ui.max_rect();
    ui.set_max_width(panel_rect.width());

    // Top provider & model bar.
    provider_bar(ui, agent, state);

    // Hint banner when the active provider needs an API key.
    if !agent.config.active().has_api_key() {
        ui.add_space(4.0);
        let active = agent.config.active().clone();
        missing_key_banner(ui, &active, state);
    }

    // Active workspace context indicator.
    ui.add_space(4.0);
    context_bar(ui, agent, ctx_summary);
    ui.add_space(4.0);
    ui.separator();

    // Reserve space at the bottom for the prompt input box (~86px), using the
    // remaining height for the scrollable message history.
    let mut available = ui.available_rect_before_wrap();
    available.max.x = available.max.x.min(panel_rect.right());
    let input_height = 84.0_f32.min((available.height() * 0.35).max(64.0));
    let history_height = (available.height() - input_height - 6.0).max(40.0);

    let history_rect = egui::Rect::from_min_size(
        available.min,
        vec2(available.width(), history_height),
    );
    let input_rect = egui::Rect::from_min_max(
        egui::pos2(available.left(), history_rect.bottom() + 6.0),
        available.max,
    );
    ui.allocate_rect(available, Sense::hover());

    let mut history_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(history_rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    if let Some(a) = message_history(&mut history_ui, agent, ctx_summary.has_package) {
        action = Some(a);
    }

    let mut input_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(input_rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    if let Some(a) = prompt_box(&mut input_ui, agent, state) {
        action = Some(a);
    }

    action
}

fn provider_dropdown_label(entry: &ProviderSettings) -> String {
    let name = entry.display_name();
    if name.eq_ignore_ascii_case(entry.provider.short_label()) {
        entry.provider.label().to_owned()
    } else {
        format!("{name} ({})", entry.provider.short_label())
    }
}

fn provider_bar(
    ui: &mut egui::Ui,
    agent: &mut AgentController,
    state: &mut AgentPanelState,
) {
    let mut changed = false;
    let mut refresh_models = false;
    let mut ensure_models = false;
    let egui_ctx = ui.ctx().clone();

    egui::Frame::NONE
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            let total_w = ui.available_width();
            let gap = 6.0_f32;
            let combo_w = ((total_w - gap) * 0.40).clamp(64.0, 140.0);
            let model_w = (total_w - combo_w - gap).max(60.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                let active_label = agent.config.active().display_name().to_owned();
                let entries: Vec<(String, String)> = agent
                    .config
                    .providers
                    .iter()
                    .map(|p| (p.id.clone(), provider_dropdown_label(p)))
                    .collect();

                egui::ComboBox::from_id_salt("agent_provider")
                    .selected_text(&active_label)
                    .width(combo_w)
                    .truncate()
                    .show_ui(ui, |ui| {
                        for (id, label) in &entries {
                            if ui
                                .selectable_value(&mut agent.config.active_id, id.clone(), label)
                                .changed()
                            {
                                changed = true;
                            }
                        }
                        ui.separator();
                        if ui
                            .selectable_label(state.show_settings, "+ Add / manage providers…")
                            .clicked()
                        {
                            state.show_settings = true;
                        }
                    });

                let active_id = agent.config.active().id.clone();
                let provider_kind = agent.config.active().provider;
                let current_model = agent.config.active().effective_model().to_owned();

                let fetched_state = agent.models_for(&active_id).cloned();
                let presets = provider_kind.preset_models();

                egui::ComboBox::from_id_salt(("agent_model_preset", &active_id))
                    .selected_text(&current_model)
                    .width(model_w)
                    .truncate()
                    .show_ui(ui, |ui| {
                        ensure_models = true;

                        let is_loading = fetched_state.as_ref().is_some_and(|s| s.loading);
                        if is_loading {
                            ui.horizontal(|ui| {
                                ui.add(egui::Spinner::new().size(12.0));
                                ui.label(
                                    RichText::new("Loading models from API...")
                                        .size(11.5)
                                        .color(theme::TEXT_DIM),
                                );
                            });
                        } else if ui
                            .selectable_label(false, "Refresh models from API")
                            .clicked()
                        {
                            refresh_models = true;
                        }

                        if let Some(err) = fetched_state.as_ref().and_then(|s| s.error.as_deref()) {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(err)
                                        .size(10.5)
                                        .color(Color32::from_rgb(0xe8, 0xc5, 0x6b)),
                                )
                                .wrap(),
                            );
                        }
                        ui.separator();

                        let api_models = fetched_state
                            .as_ref()
                            .map(|s| s.models.as_slice())
                            .unwrap_or(&[]);
                        if !api_models.is_empty() {
                            for model in api_models {
                                if ui
                                    .selectable_value(
                                        &mut agent.config.active_mut().model,
                                        model.clone(),
                                        model,
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                            }
                        } else {
                            for &preset in presets {
                                if ui
                                    .selectable_value(
                                        &mut agent.config.active_mut().model,
                                        preset.to_owned(),
                                        preset,
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                            }
                        }

                        ui.separator();
                        if ui
                            .selectable_label(state.show_settings, "Custom model / API key…")
                            .clicked()
                        {
                            state.show_settings = true;
                        }
                    });
            });
        });

    let active_id = agent.config.active().id.clone();
    if refresh_models {
        agent.fetch_models_for(&active_id, &egui_ctx);
    } else if ensure_models {
        agent.ensure_models_loaded(&active_id, &egui_ctx);
    }
    if changed {
        agent.sync_active_chat();
        let _ = agent.config.save();
    }
}

fn missing_key_banner(
    ui: &mut egui::Ui,
    active: &ProviderSettings,
    state: &mut AgentPanelState,
) {
    egui::Frame::NONE
        .fill(Color32::from_rgb(0x33, 0x2b, 0x1a))
        .stroke(Stroke::new(1.0, Color32::from_rgb(0x66, 0x52, 0x22)))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(8, 6))
        .outer_margin(Margin::symmetric(8, 0))
        .show(ui, |ui| {
            ui.set_max_width(ui.available_width());
            let env_vars = active.provider.env_vars().join(" / ");
            let resp = ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "⚙ Click to configure {} API key (or set {env_vars})",
                        active.display_name()
                    ))
                    .size(11.5)
                    .color(Color32::from_rgb(0xe8, 0xc5, 0x6b)),
                )
                .wrap()
                .sense(Sense::click()),
            );
            if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                state.show_settings = true;
            }
        });
}

fn settings_tab_pill(ui: &mut egui::Ui, active: bool, label: &str) -> bool {
    let font = egui::FontId::proportional(12.0);
    let text_color = if active {
        theme::TEXT_BRIGHT
    } else {
        theme::TEXT_DIM
    };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font, text_color);
    let (pill, response) =
        ui.allocate_exact_size(galley.size() + vec2(16.0, 8.0), Sense::click());
    if active {
        ui.painter()
            .rect_filled(pill, CornerRadius::same(5), theme::PILL);
    } else if response.hovered() {
        ui.painter()
            .rect_filled(pill, CornerRadius::same(5), theme::LIST_HOVER);
    }
    ui.painter()
        .galley(pill.center() - galley.size() / 2.0, galley, text_color);
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

/// Renders the unified Settings modal sheet (AI Models & Client Certificates)
/// when `state.show_settings` or `certs_state.open` is true.
pub fn show_settings_modal(
    ctx: &egui::Context,
    agent: &mut AgentController,
    state: &mut AgentPanelState,
    certs_state: &mut CertificatesState,
    cert_views: &[IdentityView],
) -> Option<CertificateAction> {
    if !state.show_settings && !certs_state.open {
        return None;
    }
    if certs_state.open && !state.show_settings {
        state.show_settings = true;
        state.settings_tab = SettingsTab::Certificates;
    }

    let mut changed = false;
    let mut fetch_now = false;
    let mut remove_id: Option<String> = None;
    let mut add_kind: Option<Provider> = None;
    let mut cert_action: Option<CertificateAction> = None;
    let mut close_clicked = false;

    let screen = ctx.screen_rect();
    let modal_w = (screen.width() - 80.0).clamp(520.0, 720.0);
    let body_h = (screen.height() - 210.0).clamp(320.0, 440.0);
    let left_w = 215.0_f32;
    let right_w = (modal_w - left_w - 36.0).max(260.0);

    let frame = egui::Frame::NONE
        .fill(theme::SIDEBAR)
        .stroke(Stroke::new(1.0_f32, theme::CARD_BORDER))
        .corner_radius(CornerRadius::same(10))
        .shadow(egui::Shadow {
            offset: [0, 8],
            blur: 28,
            spread: 0,
            color: Color32::from_black_alpha(150),
        });

    let modal = egui::Modal::new(egui::Id::new("agent_settings_modal"))
        .backdrop_color(Color32::from_black_alpha(140))
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(modal_w);
            ui.spacing_mut().item_spacing = vec2(8.0, 6.0);

            // Modal header + section tabs.
            egui::Frame::NONE
                .inner_margin(Margin {
                    left: 18,
                    right: 12,
                    top: 14,
                    bottom: 10,
                })
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            let title = match state.settings_tab {
                                SettingsTab::AiModels => "AI Agent Settings",
                                SettingsTab::Certificates => "Client Certificates",
                            };
                            let subtitle = match state.settings_tab {
                                SettingsTab::AiModels => {
                                    "Manage AI providers, API keys, endpoints, and available models"
                                }
                                SettingsTab::Certificates => {
                                    "Client certificates the proxy presents to origins that require mutual TLS"
                                }
                            };
                            ui.label(
                                RichText::new(title)
                                    .size(15.0)
                                    .family(theme::bold_family())
                                    .color(theme::TEXT_BRIGHT),
                            );
                            ui.label(
                                RichText::new(subtitle)
                                    .size(11.5)
                                    .color(theme::TEXT_DIM),
                            );
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if icons::button(ui, Icon::Close, 22.0, "Close (Esc)").clicked() {
                                close_clicked = true;
                            }
                        });
                    });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if settings_tab_pill(
                            ui,
                            state.settings_tab == SettingsTab::AiModels,
                            "AI Models",
                        ) {
                            state.settings_tab = SettingsTab::AiModels;
                        }
                        let cert_label = if cert_views.is_empty() {
                            "Client Certificates".to_owned()
                        } else {
                            format!("Client Certificates ({})", cert_views.len())
                        };
                        if settings_tab_pill(
                            ui,
                            state.settings_tab == SettingsTab::Certificates,
                            &cert_label,
                        ) {
                            state.settings_tab = SettingsTab::Certificates;
                        }
                    });
                });

            ui.painter().hline(
                ui.max_rect().x_range(),
                ui.cursor().top(),
                Stroke::new(1.0_f32, theme::SEPARATOR),
            );

            match state.settings_tab {
                SettingsTab::Certificates => {
                    cert_action =
                        certificates::show_certificates_tab(ui, certs_state, cert_views, body_h);
                }
                SettingsTab::AiModels => {
            // Two-column main content.
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;

                // Left column: provider list + add provider bar.
                let (left_rect, _) =
                    ui.allocate_exact_size(vec2(left_w, body_h), Sense::hover());
                ui.painter().rect_filled(left_rect, 0.0, theme::EDITOR);
                ui.painter().vline(
                    left_rect.right(),
                    left_rect.y_range(),
                    Stroke::new(1.0_f32, theme::SEPARATOR),
                );

                let mut left_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(left_rect.shrink2(vec2(10.0, 10.0)))
                        .layout(egui::Layout::top_down(egui::Align::Min)),
                );
                left_ui.label(
                    RichText::new("PROVIDERS")
                        .size(10.5)
                        .family(theme::bold_family())
                        .color(theme::TEXT_DIM),
                );
                left_ui.add_space(4.0);

                let add_footer_h = 56.0_f32;
                let list_h = (left_ui.available_height() - add_footer_h).max(80.0);

                let can_delete = agent.config.providers.len() > 1;
                let active_id = agent.config.active().id.clone();
                let list_items: Vec<(String, String, String)> = agent
                    .config
                    .providers
                    .iter()
                    .map(|p| {
                        (
                            p.id.clone(),
                            p.display_name().to_owned(),
                            format!("{} · {}", p.provider.short_label(), p.effective_model()),
                        )
                    })
                    .collect();

                ScrollArea::vertical()
                    .id_salt("agent_modal_providers_scroll")
                    .max_height(list_h)
                    .min_scrolled_height(list_h)
                    .auto_shrink([false, false])
                    .show(&mut left_ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 3.0;
                        let item_w = ui.available_width();
                        for (id, name, subtitle) in &list_items {
                            let selected = *id == active_id;
                            let (row_rect, row_resp) =
                                ui.allocate_exact_size(vec2(item_w, 38.0), Sense::click());
                            let fill = if selected {
                                theme::PILL
                            } else if row_resp.hovered() {
                                theme::LIST_HOVER
                            } else {
                                Color32::TRANSPARENT
                            };
                            ui.painter()
                                .rect_filled(row_rect, CornerRadius::same(5), fill);
                            if selected {
                                ui.painter().rect_filled(
                                    egui::Rect::from_min_size(
                                        row_rect.min + vec2(0.0, 6.0),
                                        vec2(3.0, row_rect.height() - 12.0),
                                    ),
                                    CornerRadius::same(2),
                                    theme::ACCENT,
                                );
                            }

                            let text_right = if can_delete {
                                row_rect.right() - 24.0
                            } else {
                                row_rect.right() - 8.0
                            };
                            let text_clip = egui::Rect::from_min_max(
                                row_rect.min + vec2(10.0, 4.0),
                                egui::pos2(text_right.max(row_rect.left() + 20.0), row_rect.bottom() - 4.0),
                            );
                            let clip_painter = ui.painter_at(text_clip);
                            clip_painter.text(
                                egui::pos2(text_clip.left(), row_rect.top() + 12.0),
                                egui::Align2::LEFT_CENTER,
                                name,
                                egui::FontId::proportional(12.5),
                                if selected {
                                    theme::TEXT_BRIGHT
                                } else {
                                    theme::TEXT
                                },
                            );
                            clip_painter.text(
                                egui::pos2(text_clip.left(), row_rect.top() + 27.0),
                                egui::Align2::LEFT_CENTER,
                                subtitle,
                                egui::FontId::proportional(10.5),
                                theme::TEXT_DIM,
                            );

                            let mut delete_clicked = false;
                            if can_delete {
                                let del_rect = egui::Rect::from_center_size(
                                    egui::pos2(row_rect.right() - 13.0, row_rect.center().y),
                                    vec2(18.0, 18.0),
                                );
                                let mut del_ui =
                                    ui.new_child(egui::UiBuilder::new().max_rect(del_rect));
                                if icons::button(&mut del_ui, Icon::Close, 16.0, "Remove provider")
                                    .clicked()
                                {
                                    delete_clicked = true;
                                    remove_id = Some(id.clone());
                                }
                            }

                            if row_resp
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                                && !delete_clicked
                                && !selected
                            {
                                agent.config.active_id = id.clone();
                                changed = true;
                            }
                        }
                    });

                left_ui.add_space(6.0);
                left_ui.separator();
                left_ui.add_space(4.0);
                left_ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let combo_w = (ui.available_width() - 66.0).max(70.0);
                    egui::ComboBox::from_id_salt("agent_new_provider_kind")
                        .selected_text(state.new_provider_kind.short_label())
                        .width(combo_w)
                        .truncate()
                        .show_ui(ui, |ui| {
                            for p in Provider::ALL {
                                ui.selectable_value(&mut state.new_provider_kind, p, p.label());
                            }
                        });
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("+ Add")
                                    .size(11.5)
                                    .color(theme::TEXT_BRIGHT),
                            )
                            .fill(theme::BUTTON),
                        )
                        .clicked()
                    {
                        add_kind = Some(state.new_provider_kind);
                    }
                });

                // Right column: selected provider form + context toggles.
                let (right_rect, _) =
                    ui.allocate_exact_size(vec2(modal_w - left_w, body_h), Sense::hover());
                let mut right_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(right_rect.shrink2(vec2(18.0, 14.0)))
                        .layout(egui::Layout::top_down(egui::Align::Min)),
                );

                ScrollArea::vertical()
                    .id_salt("agent_modal_detail_scroll")
                    .auto_shrink([false, false])
                    .show(&mut right_ui, |ui| {
                        ui.set_width(right_w);
                        ui.spacing_mut().item_spacing.y = 6.0;

                        let active_id = agent.config.active().id.clone();
                        let current_kind = agent.config.active().provider;

                        // Row 1: Name + Provider Type side by side.
                        let half_gap = 10.0_f32;
                        let name_w = ((right_w - half_gap) * 0.52).max(110.0);
                        let type_w = (right_w - name_w - half_gap).max(110.0);
                        let mut chosen_kind = current_kind;

                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = half_gap;
                            ui.vertical(|ui| {
                                ui.set_width(name_w);
                                ui.label(RichText::new("Name").size(11.5).color(theme::TEXT_DIM));
                                changed |= ui
                                    .add_sized(
                                        vec2(name_w, 24.0),
                                        egui::TextEdit::singleline(
                                            &mut agent.config.active_mut().name,
                                        )
                                        .hint_text(current_kind.short_label()),
                                    )
                                    .changed();
                            });
                            ui.vertical(|ui| {
                                ui.set_width(type_w);
                                ui.label(
                                    RichText::new("Provider Type")
                                        .size(11.5)
                                        .color(theme::TEXT_DIM),
                                );
                                egui::ComboBox::from_id_salt((
                                    "agent_edit_provider_kind",
                                    &active_id,
                                ))
                                .selected_text(current_kind.label())
                                .width(type_w)
                                .truncate()
                                .show_ui(ui, |ui| {
                                    for p in Provider::ALL {
                                        ui.selectable_value(&mut chosen_kind, p, p.label());
                                    }
                                });
                            });
                        });

                        if chosen_kind != current_kind {
                            let slot = agent.config.active_mut();
                            if slot.endpoint.trim().is_empty()
                                || slot.endpoint.trim() == current_kind.default_endpoint()
                            {
                                slot.endpoint = chosen_kind.default_endpoint().to_owned();
                            }
                            if slot.model.trim().is_empty()
                                || slot.model.trim() == current_kind.default_model()
                            {
                                slot.model = chosen_kind.default_model().to_owned();
                            }
                            slot.provider = chosen_kind;
                            agent.invalidate_models(&active_id);
                            changed = true;
                        }

                        let provider = agent.config.active().provider;
                        ui.add_space(2.0);

                        // API Key row.
                        let env_detected = provider.env_api_key();
                        let key_label = match &env_detected {
                            Some((var, _)) if agent.config.active().api_key.trim().is_empty() => {
                                format!("API Key (using ${var})")
                            }
                            _ => "API Key".to_owned(),
                        };
                        ui.label(RichText::new(key_label).size(11.5).color(theme::TEXT_DIM));
                        ui.horizontal(|ui| {
                            let btn_w = 50.0_f32;
                            let edit_w = (right_w - btn_w - 8.0).max(120.0);
                            let hint = provider.env_vars().first().copied().unwrap_or("API key");
                            changed |= ui
                                .add_sized(
                                    vec2(edit_w, 24.0),
                                    egui::TextEdit::singleline(
                                        &mut agent.config.active_mut().api_key,
                                    )
                                    .password(!state.show_api_key)
                                    .hint_text(hint),
                                )
                                .changed();
                            let toggle_label = if state.show_api_key { "Hide" } else { "Show" };
                            if ui
                                .add_sized(
                                    vec2(btn_w, 24.0),
                                    egui::Button::new(RichText::new(toggle_label).size(11.5)),
                                )
                                .clicked()
                            {
                                state.show_api_key = !state.show_api_key;
                            }
                        });
                        ui.add_space(2.0);

                        // Endpoint URL row.
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Endpoint URL")
                                    .size(11.5)
                                    .color(theme::TEXT_DIM),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if agent.config.active().endpoint != provider.default_endpoint()
                                        && ui
                                            .add(egui::Button::new(
                                                RichText::new("Reset default").size(10.5),
                                            ))
                                            .clicked()
                                    {
                                        agent.config.active_mut().endpoint =
                                            provider.default_endpoint().to_owned();
                                        agent.invalidate_models(&active_id);
                                        changed = true;
                                    }
                                },
                            );
                        });
                        changed |= ui
                            .add_sized(
                                vec2(right_w, 24.0),
                                egui::TextEdit::singleline(&mut agent.config.active_mut().endpoint)
                                    .hint_text(provider.default_endpoint()),
                            )
                            .changed();
                        ui.add_space(2.0);

                        // Model input + Load models button + available models picker.
                        let model_state = agent.models_for(&active_id).cloned();
                        let is_loading = model_state.as_ref().is_some_and(|s| s.loading);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Model").size(11.5).color(theme::TEXT_DIM));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if is_loading {
                                        ui.horizontal(|ui| {
                                            ui.add(egui::Spinner::new().size(12.0));
                                            ui.label(
                                                RichText::new("Loading...")
                                                    .size(11.0)
                                                    .color(theme::TEXT_DIM),
                                            );
                                        });
                                    } else if ui
                                        .add(egui::Button::new(
                                            RichText::new("Load models").size(11.0),
                                        ))
                                        .on_hover_text(
                                            "Fetch available models from the provider API",
                                        )
                                        .clicked()
                                    {
                                        fetch_now = true;
                                    }
                                },
                            );
                        });

                        changed |= ui
                            .add_sized(
                                vec2(right_w, 24.0),
                                egui::TextEdit::singleline(&mut agent.config.active_mut().model)
                                    .hint_text(provider.default_model()),
                            )
                            .changed();

                        if let Some(ms) = &model_state {
                            if let Some(err) = &ms.error {
                                egui::Frame::NONE
                                    .fill(Color32::from_rgb(0x33, 0x2b, 0x1a))
                                    .stroke(Stroke::new(
                                        1.0_f32,
                                        Color32::from_rgb(0x66, 0x52, 0x22),
                                    ))
                                    .corner_radius(CornerRadius::same(4))
                                    .inner_margin(Margin::symmetric(8, 5))
                                    .show(ui, |ui| {
                                        ui.set_max_width(right_w - 16.0);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(err)
                                                    .size(11.0)
                                                    .color(Color32::from_rgb(0xe8, 0xc5, 0x6b)),
                                            )
                                            .wrap(),
                                        );
                                    });
                            } else if !ms.models.is_empty() {
                                let current_model =
                                    agent.config.active().effective_model().to_owned();
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("API models ({}):", ms.models.len()))
                                            .size(11.0)
                                            .color(theme::TEXT_DIM),
                                    );
                                    let picker_w = (ui.available_width() - 4.0).max(120.0);
                                    egui::ComboBox::from_id_salt((
                                        "agent_modal_api_models",
                                        &active_id,
                                    ))
                                    .selected_text(&current_model)
                                    .width(picker_w)
                                    .truncate()
                                    .show_ui(ui, |ui| {
                                        for m in &ms.models {
                                            if ui
                                                .selectable_value(
                                                    &mut agent.config.active_mut().model,
                                                    m.clone(),
                                                    m,
                                                )
                                                .changed()
                                            {
                                                changed = true;
                                            }
                                        }
                                    });
                                });
                            }
                        }

                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);

                        // Context & Tools toggles.
                        ui.label(
                            RichText::new("CONTEXT & TOOLS")
                                .size(10.5)
                                .family(theme::bold_family())
                                .color(theme::TEXT_DIM),
                        );
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 14.0;
                            changed |= ui
                                .checkbox(&mut agent.config.include_source, "Source code")
                                .changed();
                            changed |= ui
                                .checkbox(&mut agent.config.include_resources, "Resources")
                                .changed();
                            changed |= ui
                                .checkbox(&mut agent.config.include_network, "Network traffic")
                                .changed();
                        });
                    });
            });
                }
            }

            // Footer bar.
            ui.painter().hline(
                ui.max_rect().x_range(),
                ui.cursor().top(),
                Stroke::new(1.0_f32, theme::SEPARATOR),
            );
            egui::Frame::NONE
                .inner_margin(Margin {
                    left: 16,
                    right: 14,
                    top: 10,
                    bottom: 12,
                })
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Changes are saved automatically.")
                                .size(11.0)
                                .color(theme::TEXT_DIM),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add_sized(
                                    vec2(72.0, 26.0),
                                    egui::Button::new(
                                        RichText::new("Done")
                                            .size(12.0)
                                            .color(theme::TEXT_BRIGHT),
                                    )
                                    .fill(theme::BUTTON),
                                )
                                .clicked()
                            {
                                close_clicked = true;
                            }
                        });
                    });
                });
        });

    if let Some(id) = remove_id {
        if agent.config.remove_provider(&id) {
            agent.invalidate_models(&id);
            changed = true;
        }
    }
    if let Some(kind) = add_kind {
        agent.config.add_provider(kind, None);
        changed = true;
    }
    if fetch_now {
        let active_id = agent.config.active().id.clone();
        agent.fetch_models_for(&active_id, ctx);
    }
    if changed {
        agent.sync_active_chat();
        let _ = agent.config.save();
    }
    if close_clicked || modal.should_close() {
        state.show_settings = false;
        certs_state.open = false;
    }
    cert_action
}

fn context_bar(
    ui: &mut egui::Ui,
    agent: &AgentController,
    summary: &ContextSummary<'_>,
) {
    egui::Frame::NONE
        .inner_margin(Margin::symmetric(8, 0))
        .show(ui, |ui| {
            ui.set_max_width(ui.available_width());
            let mut parts = Vec::new();
            if summary.has_package {
                if let Some(sel) = summary.selected_label {
                    parts.push(format!("📄 {sel}"));
                } else {
                    parts.push("📦 Package open".to_owned());
                }
            } else {
                parts.push("No package open".to_owned());
            }
            if agent.config.include_network && summary.flow_count > 0 {
                if let Some(fid) = summary.selected_flow {
                    parts.push(format!("🌐 Flow #{fid} ({} total)", summary.flow_count));
                } else {
                    parts.push(format!("🌐 {} flows", summary.flow_count));
                }
            }
            let text = parts.join("  ·  ");
            ui.add(
                egui::Label::new(RichText::new(text).size(11.0).color(theme::TEXT_DIM)).truncate(),
            );
        });
}

fn message_history(
    ui: &mut egui::Ui,
    agent: &mut AgentController,
    has_package: bool,
) -> Option<AgentPanelAction> {
    let mut action = None;
    let mut cancel_clicked = false;
    ScrollArea::vertical()
        .id_salt("agent_chat_scroll")
        .auto_shrink(false)
        .stick_to_bottom(true)
        .show(ui, |ui| {
            ui.set_max_width(ui.available_width());
            egui::Frame::NONE
                .inner_margin(Margin {
                    left: 8,
                    right: 10,
                    top: 4,
                    bottom: 6,
                })
                .show(ui, |ui| {
                    ui.set_max_width(ui.available_width());
                    if agent.messages.is_empty() && !agent.is_busy() {
                        if let Some(prompt) = empty_welcome(ui, has_package) {
                            action = Some(AgentPanelAction::SendPrompt(prompt));
                        }
                        return;
                    }

                    for (i, msg) in agent.messages.iter().enumerate() {
                        if let Some(a) = render_message(ui, i, msg) {
                            action = Some(a);
                        }
                        ui.add_space(8.0);
                    }

                    if agent.is_busy() {
                        for trace in agent.pending_traces() {
                            if let Some(a) = render_trace_pill(ui, trace) {
                                action = Some(a);
                            }
                            ui.add_space(2.0);
                        }
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.add(egui::Spinner::new().size(13.0));
                            let status = agent.current_status().unwrap_or("Thinking…");
                            ui.add(
                                egui::Label::new(
                                    RichText::new(status).size(12.0).color(theme::TEXT_DIM),
                                )
                                .truncate(),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui
                                    .add(egui::Button::new(RichText::new("Stop").size(11.0)))
                                    .clicked()
                                {
                                    cancel_clicked = true;
                                }
                            });
                        });
                    }
                });
        });

    if cancel_clicked {
        agent.cancel();
    }
    action
}

fn empty_welcome(ui: &mut egui::Ui, has_package: bool) -> Option<String> {
    let mut chosen = None;
    ui.add_space(6.0);
    ui.add(
        egui::Label::new(
            RichText::new(
                "Ask the AI agent about disassembled smali classes, decoded resource XMLs, \
                 or captured HTTP/HTTPS network traffic.",
            )
            .size(12.0)
            .color(theme::TEXT_DIM),
        )
        .wrap(),
    );
    ui.add_space(10.0);
    ui.label(
        RichText::new("SUGGESTED PROMPTS")
            .size(10.5)
            .family(theme::bold_family())
            .color(theme::TEXT_DIM),
    );
    ui.add_space(4.0);

    let prompts: &[(&str, &str)] = if has_package {
        &[
            (
                "Summarize app & permissions",
                "Summarize this app's purpose, main components, and requested permissions based on its manifest and package structure.",
            ),
            (
                "Explain selected item",
                "Explain what the currently selected class, resource file, or network request does and highlight anything noteworthy.",
            ),
            (
                "Find API keys, URLs & secrets",
                "Search the disassembled source code and resource files for hardcoded API keys, tokens, endpoints, or secrets.",
            ),
            (
                "Analyze network traffic",
                "Analyze the captured HTTP/HTTPS network traffic, authentication headers, and endpoints, and correlate them with the source code.",
            ),
        ]
    } else {
        &[(
            "What can you analyze?",
            "What kinds of Android reverse-engineering, resource inspection, and network traffic analyses can you help me perform?",
        )]
    };

    for &(label, full_prompt) in prompts {
        let resp = ui.add_sized(
            vec2(ui.available_width(), 26.0),
            egui::Button::new(RichText::new(label).size(12.0).color(theme::TEXT)),
        );
        if resp.on_hover_text(full_prompt).clicked() {
            chosen = Some(full_prompt.to_owned());
        }
        ui.add_space(3.0);
    }
    chosen
}

fn render_message(
    ui: &mut egui::Ui,
    index: usize,
    msg: &ChatMessage,
) -> Option<AgentPanelAction> {
    let mut action = None;
    match msg.role {
        Role::User => {
            egui::Frame::NONE
                .fill(theme::PILL)
                .corner_radius(CornerRadius::same(5))
                .inner_margin(Margin::symmetric(8, 6))
                .show(ui, |ui| {
                    ui.set_max_width(ui.available_width());
                    ui.add(
                        egui::Label::new(RichText::new(&msg.text).color(theme::TEXT_BRIGHT))
                            .wrap()
                            .selectable(true),
                    );
                });
        }
        Role::Assistant => {
            ui.horizontal(|ui| {
                let provider_label = msg
                    .provider_name
                    .as_deref()
                    .or_else(|| msg.provider.map(Provider::short_label));
                let badge = match (provider_label, msg.model.as_deref()) {
                    (Some(p), Some(m)) => format!("{p} · {m}"),
                    (Some(p), None) => p.to_owned(),
                    _ => "Agent".to_owned(),
                };
                ui.label(
                    RichText::new(badge)
                        .size(11.0)
                        .family(theme::bold_family())
                        .color(theme::LINK),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icons::button(ui, Icon::Copy, 18.0, "Copy response").clicked() {
                        ui.ctx().copy_text(msg.text.clone());
                    }
                });
            });

            for trace in &msg.traces {
                if let Some(a) = render_trace_pill(ui, trace) {
                    action = Some(a);
                }
                ui.add_space(2.0);
            }

            if msg.is_error {
                egui::Frame::NONE
                    .fill(Color32::from_rgb(0x3a, 0x1d, 0x1d))
                    .stroke(Stroke::new(1.0, theme::ERROR))
                    .corner_radius(CornerRadius::same(4))
                    .inner_margin(Margin::symmetric(8, 6))
                    .show(ui, |ui| {
                        ui.set_max_width(ui.available_width());
                        ui.add(
                            egui::Label::new(RichText::new(&msg.text).color(theme::ERROR).size(12.0))
                                .wrap()
                                .selectable(true),
                        );
                    });
            } else {
                ui.add_space(2.0);
                markdown::show(ui, index, &msg.text);
            }
        }
    }
    action
}

fn render_trace_pill(ui: &mut egui::Ui, trace: &ToolTrace) -> Option<AgentPanelAction> {
    let clickable = trace.target.is_some();
    let sense = if clickable { Sense::click() } else { Sense::hover() };
    let label = format!("⚡ {}", trace.summary);
    let resp = ui.add(
        egui::Label::new(
            RichText::new(label)
                .size(11.0)
                .color(if clickable { theme::LINK } else { theme::TEXT_DIM }),
        )
        .truncate()
        .sense(sense),
    );
    if clickable {
        let resp = resp
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text("Click to open in editor");
        if resp.clicked() {
            return match trace.target {
                Some(ToolTarget::Node(n)) => Some(AgentPanelAction::SelectNode(n)),
                Some(ToolTarget::Flow(f)) => Some(AgentPanelAction::SelectFlow(f)),
                None => None,
            };
        }
    }
    None
}

fn prompt_box(
    ui: &mut egui::Ui,
    agent: &AgentController,
    state: &mut AgentPanelState,
) -> Option<AgentPanelAction> {
    let mut action = None;
    let busy = agent.is_busy();
    let focused = ui.memory(|m| m.has_focus(egui::Id::new(PROMPT_INPUT_ID)));

    egui::Frame::NONE
        .fill(theme::INPUT)
        .stroke(Stroke::new(
            1.0,
            if focused { theme::FOCUS } else { theme::SEPARATOR },
        ))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin {
            left: 8,
            right: 6,
            top: 6,
            bottom: 4,
        })
        .outer_margin(Margin::symmetric(8, 0))
        .show(ui, |ui| {
            ui.set_max_width(ui.available_width());
            // Enter (without Shift) submits the prompt.
            let enter_pressed = focused
                && ui.input_mut(|i| {
                    if i.key_pressed(Key::Enter) && !i.modifiers.shift {
                        i.consume_key(egui::Modifiers::NONE, Key::Enter);
                        true
                    } else {
                        false
                    }
                });

            let edit = egui::TextEdit::multiline(&mut state.prompt)
                .id(egui::Id::new(PROMPT_INPUT_ID))
                .frame(false)
                .desired_rows(2)
                .desired_width((ui.available_width() - 4.0).max(40.0))
                .hint_text("Ask about source code, resources, or traffic…");
            ui.add(edit);

            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let can_send = !busy && !state.prompt.trim().is_empty();
                    let send_resp = ui.add_enabled(
                        can_send,
                        egui::Button::new(RichText::new("Ask").size(11.5).color(theme::TEXT_BRIGHT))
                            .fill(if can_send { theme::BUTTON } else { theme::PILL }),
                    );
                    if (send_resp.clicked() || enter_pressed) && can_send {
                        let text = std::mem::take(&mut state.prompt);
                        action = Some(AgentPanelAction::SendPrompt(text));
                    }
                    let active = agent.config.active();
                    let model = active.effective_model();
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("{} · {model}", active.display_name()))
                                    .size(10.5)
                                    .color(theme::TEXT_DIM),
                            )
                            .truncate(),
                        );
                    });
                });
            });
        });

    action
}
