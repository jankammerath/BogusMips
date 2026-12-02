//! Client certificates in the UI: importing one from a keystore bundled in the
//! package, and managing the configured identities in the settings window.

use eframe::egui::{self, Color32, CornerRadius, RichText, Sense, Stroke, vec2};

use super::icons::{self, Icon};
use super::theme;
use crate::formats::keystore::{KeystoreEntry, KeystoreKind};
use crate::net::identity::{ClientCertInfo, IdentityView};

/// State of the certificate UI, owned by the app.
#[derive(Default)]
pub struct CertificatesState {
    /// The settings window is open.
    pub open: bool,
    /// The import dialog, when one is open.
    pub import: Option<ImportDialog>,
    /// Last problem reported by the app (saving the configuration, deleting
    /// files), shown in the settings window.
    pub error: Option<String>,
}

/// An open "use as client certificate" dialog for one keystore file.
pub struct ImportDialog {
    /// File name inside the package.
    pub file: String,
    pub kind: KeystoreKind,
    /// The keystore bytes, kept so the dialog can unlock them itself.
    data: Vec<u8>,
    pub password: String,
    pub show_password: bool,
    pub host: String,
    /// Entries of the unlocked keystore, with the certificate they belong to.
    pub unlocked: Option<Vec<(KeystoreEntry, ClientCertInfo)>>,
    pub selected: usize,
    pub error: Option<String>,
    /// Set when the dialog should be dropped (Cancel, Esc, backdrop).
    pub close_requested: bool,
}

impl ImportDialog {
    pub fn new(file: String, kind: KeystoreKind, data: Vec<u8>) -> Self {
        Self {
            file,
            kind,
            data,
            password: String::new(),
            show_password: false,
            host: String::new(),
            unlocked: None,
            selected: 0,
            error: None,
            close_requested: false,
        }
    }

    /// Reads the keystore with the entered password.
    fn unlock(&mut self) {
        self.error = None;
        match crate::formats::keystore::read(self.kind, &self.data, &self.password) {
            Ok(entries) if entries.is_empty() => {
                self.error = Some(format!(
                    "{} contains no private key with a certificate",
                    self.kind.label()
                ));
                self.unlocked = None;
            }
            Ok(entries) => {
                let described = entries
                    .into_iter()
                    .filter_map(|entry| {
                        let info = entry
                            .chain
                            .first()
                            .and_then(|der| ClientCertInfo::from_chain(&[der.clone().into()]))?;
                        Some((entry, info))
                    })
                    .collect::<Vec<_>>();
                if described.is_empty() {
                    self.error = Some("no readable certificate found".to_owned());
                } else {
                    self.unlocked = Some(described);
                    self.selected = 0;
                }
            }
            Err(e) => {
                self.error = Some(e);
                self.unlocked = None;
            }
        }
    }
}

/// What the app should do after a frame of certificate UI.
pub enum CertificateAction {
    /// Import the selected entry of the dialog's keystore for `host`.
    Import {
        entry: KeystoreEntry,
        host: String,
        file: String,
    },
    /// Remove the configured identity at `index`.
    Remove(usize),
    /// Export the configured identity's public certificate chain as a PEM file to a folder.
    ExportPublicCert(usize),
    /// Export the configured identity's private key as a PEM file to a folder.
    ExportPrivateCert(usize),
}

/// Shared modal frame (dark card, shadow, rounded corners).
fn modal_frame() -> egui::Frame {
    egui::Frame::NONE
        .fill(theme::SIDEBAR)
        .stroke(Stroke::new(1.0_f32, theme::CARD_BORDER))
        .corner_radius(CornerRadius::same(10))
        .shadow(egui::Shadow {
            offset: [0, 8],
            blur: 28,
            spread: 0,
            color: Color32::from_black_alpha(150),
        })
}

fn dialog_title(ui: &mut egui::Ui, title: &str, subtitle: &str) -> bool {
    let mut close = false;
    egui::Frame::NONE
        .inner_margin(egui::Margin {
            left: 18,
            right: 12,
            top: 14,
            bottom: 10,
        })
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(
                        RichText::new(title)
                            .size(15.0)
                            .family(theme::bold_family())
                            .color(theme::TEXT_BRIGHT),
                    );
                    ui.add(
                        egui::Label::new(RichText::new(subtitle).size(11.5).color(theme::TEXT_DIM))
                            .wrap(),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icons::button(ui, Icon::Close, 22.0, "Close (Esc)").clicked() {
                        close = true;
                    }
                });
            });
        });
    ui.painter().hline(
        ui.max_rect().x_range(),
        ui.cursor().top(),
        Stroke::new(1.0_f32, theme::SEPARATOR),
    );
    close
}

fn labelled_input<'a>(
    ui: &mut egui::Ui,
    label: &str,
    value: &'a mut String,
    hint: &str,
) -> egui::Response {
    ui.label(RichText::new(label).size(11.0).color(theme::TEXT_DIM));
    egui::Frame::NONE
        .fill(theme::INPUT)
        .stroke(Stroke::new(1.0_f32, theme::INPUT))
        .corner_radius(2)
        .inner_margin(egui::Margin {
            left: 6,
            right: 6,
            top: 3,
            bottom: 3,
        })
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::singleline(value)
                    .frame(false)
                    .hint_text(hint)
                    .desired_width(f32::INFINITY),
            )
        })
        .inner
}

fn error_label(ui: &mut egui::Ui, error: &Option<String>) {
    if let Some(error) = error {
        egui::Frame::NONE
            .fill(Color32::from_rgb(0x3a, 0x1d, 0x1d))
            .stroke(Stroke::new(1.0_f32, theme::ERROR))
            .corner_radius(CornerRadius::same(4))
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(
                    egui::Label::new(
                        RichText::new(error)
                            .size(11.5)
                            .color(Color32::from_rgb(0xf4, 0x8c, 0x8c)),
                    )
                    .wrap(),
                );
            });
    }
}

fn certificate_rows(ui: &mut egui::Ui, info: &ClientCertInfo) {
    ui.label(
        RichText::new(&info.subject)
            .size(12.0)
            .family(theme::bold_family()),
    );
    ui.label(
        RichText::new(format!("issued by {}", info.issuer))
            .size(11.0)
            .color(theme::TEXT_DIM),
    );
    ui.label(
        RichText::new(format!("valid until {}", info.not_after))
            .size(11.0)
            .color(theme::TEXT_DIM),
    );
}

/// The "use as client certificate" dialog for one keystore file.
pub fn show_import(ctx: &egui::Context, dialog: &mut ImportDialog) -> Option<CertificateAction> {
    let screen = ctx.screen_rect();
    let width = (screen.width() - 80.0).clamp(440.0, 520.0);
    let inner_w = width - 36.0;
    let mut action = None;
    let mut close_clicked = false;
    let mut unlock = false;
    let mut import = false;

    let modal = egui::Modal::new(egui::Id::new("certificate_import_modal"))
        .backdrop_color(Color32::from_black_alpha(140))
        .frame(modal_frame())
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.set_max_width(width);
            ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
            let title = format!("Use {} as a client certificate", dialog.file);
            if dialog_title(
                ui,
                &title,
                "For mutual TLS: the proxy presents this identity to the origin server.",
            ) {
                close_clicked = true;
            }

            egui::Frame::NONE
                .inner_margin(egui::Margin {
                    left: 18,
                    right: 18,
                    top: 14,
                    bottom: 14,
                })
                .show(ui, |ui| {
                    ui.set_width(inner_w);
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.label(
                        RichText::new(format!(
                            "{} keystore found in this package",
                            dialog.kind.label()
                        ))
                        .size(11.5)
                        .color(theme::TEXT_DIM),
                    );
                    ui.add_space(2.0);

                    // Password row with Show / Hide toggle.
                    ui.label(RichText::new("Password").size(11.0).color(theme::TEXT_DIM));
                    let mut submit_on_enter = false;
                    ui.horizontal(|ui| {
                        let btn_w = 50.0_f32;
                        let edit_w = (inner_w - btn_w - 8.0).max(120.0);
                        let resp = ui.add_sized(
                            vec2(edit_w, 24.0),
                            egui::TextEdit::singleline(&mut dialog.password)
                                .password(!dialog.show_password)
                                .hint_text("keystore password"),
                        );
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            submit_on_enter = true;
                        }
                        let toggle_label = if dialog.show_password { "Hide" } else { "Show" };
                        if ui
                            .add_sized(
                                vec2(btn_w, 24.0),
                                egui::Button::new(RichText::new(toggle_label).size(11.5)),
                            )
                            .clicked()
                        {
                            dialog.show_password = !dialog.show_password;
                        }
                    });
                    ui.add_space(2.0);

                    // Host row.
                    let host_resp = labelled_input(ui, "Host", &mut dialog.host, "example.com");
                    if host_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit_on_enter = true;
                    }

                    if submit_on_enter {
                        if dialog.unlocked.is_none() {
                            unlock = true;
                        } else if !dialog.host.trim().is_empty() {
                            import = true;
                        }
                    }

                    if dialog.error.is_some() {
                        ui.add_space(4.0);
                        error_label(ui, &dialog.error);
                    }

                    if let Some(entries) = &dialog.unlocked {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("CERTIFICATES IN THIS KEYSTORE")
                                .size(10.5)
                                .family(theme::bold_family())
                                .color(theme::TEXT_DIM),
                        );
                        for (index, (entry, info)) in entries.iter().enumerate() {
                            let selected = index == dialog.selected;
                            let (rect, response) =
                                ui.allocate_exact_size(vec2(inner_w, 54.0), Sense::click());
                            let fill = if selected {
                                theme::PILL
                            } else if response.hovered() {
                                theme::LIST_HOVER
                            } else {
                                theme::EDITOR
                            };
                            ui.painter().rect_filled(rect, CornerRadius::same(5), fill);
                            if selected {
                                ui.painter().rect_filled(
                                    egui::Rect::from_min_size(
                                        rect.min + vec2(0.0, 6.0),
                                        vec2(3.0, rect.height() - 12.0),
                                    ),
                                    CornerRadius::same(2),
                                    theme::ACCENT,
                                );
                            }
                            let mut row = ui.new_child(
                                egui::UiBuilder::new()
                                    .max_rect(rect.shrink2(vec2(12.0, 6.0)))
                                    .layout(egui::Layout::top_down(egui::Align::Min)),
                            );
                            row.label(
                                RichText::new(format!(
                                    "{} · {} certificate(s)",
                                    entry.alias,
                                    entry.chain.len()
                                ))
                                .size(11.5)
                                .family(theme::bold_family())
                                .color(theme::TEXT_BRIGHT),
                            );
                            row.add(
                                egui::Label::new(
                                    RichText::new(info.subject.clone())
                                        .size(11.0)
                                        .color(theme::TEXT_DIM),
                                )
                                .truncate(),
                            );
                            if response
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                dialog.selected = index;
                            }
                        }
                    }
                });

            // Footer bar with full-width separator and right-aligned action buttons.
            ui.painter().hline(
                ui.max_rect().x_range(),
                ui.cursor().top(),
                Stroke::new(1.0_f32, theme::SEPARATOR),
            );
            egui::Frame::NONE
                .inner_margin(egui::Margin {
                    left: 18,
                    right: 18,
                    top: 10,
                    bottom: 12,
                })
                .show(ui, |ui| {
                    ui.set_width(inner_w);
                    ui.horizontal(|ui| {
                        let host = dialog.host.trim();
                        let unlocked = dialog.unlocked.is_some();
                        if unlocked && host.is_empty() {
                            ui.label(
                                RichText::new("Enter the host this identity is for")
                                    .size(11.0)
                                    .color(theme::TEXT_DIM),
                            );
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            if !unlocked {
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("Unlock keystore")
                                                .size(12.0)
                                                .color(theme::TEXT_BRIGHT),
                                        )
                                        .fill(theme::BUTTON)
                                        .min_size(vec2(120.0, 26.0)),
                                    )
                                    .clicked()
                                {
                                    unlock = true;
                                }
                            } else {
                                let enabled = !host.is_empty();
                                let label = if enabled {
                                    format!("Use for {host}")
                                } else {
                                    "Use for this host".to_owned()
                                };
                                if ui
                                    .add_enabled(
                                        enabled,
                                        egui::Button::new(
                                            RichText::new(label)
                                                .size(12.0)
                                                .color(theme::TEXT_BRIGHT),
                                        )
                                        .fill(if enabled { theme::BUTTON } else { theme::PILL })
                                        .min_size(vec2(120.0, 26.0)),
                                    )
                                    .clicked()
                                {
                                    import = true;
                                }
                            }
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("Cancel").size(12.0))
                                        .min_size(vec2(68.0, 26.0)),
                                )
                                .clicked()
                            {
                                close_clicked = true;
                            }
                        });
                    });
                });
        });

    if unlock {
        dialog.unlock();
    }
    if import {
        if let Some(entries) = &dialog.unlocked {
            if let Some((entry, _)) = entries.get(dialog.selected) {
                action = Some(CertificateAction::Import {
                    entry: entry.clone(),
                    host: dialog.host.trim().to_owned(),
                    file: dialog.file.clone(),
                });
            }
        }
    }
    if close_clicked || modal.should_close() {
        dialog.close_requested = true;
    }
    action
}

/// Renders the imported client certificates list, error banner, and storage path
/// inside the unified Settings modal.
pub fn show_certificates_tab(
    ui: &mut egui::Ui,
    state: &mut CertificatesState,
    views: &[IdentityView],
    body_h: f32,
) -> Option<CertificateAction> {
    let mut action = None;
    egui::Frame::NONE
        .inner_margin(egui::Margin {
            left: 18,
            right: 18,
            top: 14,
            bottom: 12,
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height((body_h - 26.0).max(160.0));
            action = certificate_list(ui, views, (body_h - 46.0).max(120.0));
            if state.error.is_some() {
                ui.add_space(6.0);
                error_label(ui, &state.error);
            }
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(format!(
                        "Stored in {}",
                        crate::net::identity::IdentityStore::config_path().display()
                    ))
                    .size(10.5)
                    .color(theme::TEXT_DIM),
                )
                .wrap(),
            );
        });
    action
}

/// The settings window with the "Client certificates" section.
pub fn show_settings(
    ctx: &egui::Context,
    state: &mut CertificatesState,
    views: &[IdentityView],
) -> Option<CertificateAction> {
    if !state.open {
        return None;
    }
    let screen = ctx.screen_rect();
    let width = (screen.width() - 80.0).clamp(540.0, 720.0);
    let body_h = (screen.height() - 220.0).clamp(260.0, 420.0);
    let left_w = 190.0;
    let mut action = None;
    let mut close_clicked = false;

    let modal = egui::Modal::new(egui::Id::new("certificates_settings_modal"))
        .backdrop_color(Color32::from_black_alpha(140))
        .frame(modal_frame())
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
            if dialog_title(
                ui,
                "Settings",
                "Client certificates the proxy presents to origins that require mutual TLS",
            ) {
                close_clicked = true;
            }

            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;

                // Left column: settings sections.
                let (left_rect, _) = ui.allocate_exact_size(vec2(left_w, body_h), Sense::hover());
                ui.painter().rect_filled(left_rect, 0.0, theme::EDITOR);
                ui.painter().vline(
                    left_rect.right(),
                    left_rect.y_range(),
                    Stroke::new(1.0_f32, theme::SEPARATOR),
                );
                let mut left = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(left_rect.shrink2(vec2(10.0, 10.0)))
                        .layout(egui::Layout::top_down(egui::Align::Min)),
                );
                left.label(
                    RichText::new("SECTIONS")
                        .size(10.5)
                        .family(theme::bold_family())
                        .color(theme::TEXT_DIM),
                );
                left.add_space(4.0);
                let (row_rect, _) =
                    left.allocate_exact_size(vec2(left.available_width(), 34.0), Sense::hover());
                left.painter()
                    .rect_filled(row_rect, CornerRadius::same(5), theme::PILL);
                let mut row = left.new_child(
                    egui::UiBuilder::new()
                        .max_rect(row_rect.shrink2(vec2(8.0, 0.0)))
                        .layout(egui::Layout::left_to_right(egui::Align::Center)),
                );
                row.label(
                    RichText::new(format!("Client certificates ({})", views.len()))
                        .size(12.0)
                        .color(theme::TEXT_BRIGHT),
                );

                // Right column: the configured identities.
                let mut right = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(egui::Rect::from_min_size(
                            egui::pos2(left_rect.right() + 1.0, left_rect.top()),
                            vec2(ui.available_width(), body_h),
                        ))
                        .layout(egui::Layout::top_down(egui::Align::Min)),
                );
                egui::Frame::NONE
                    .inner_margin(egui::Margin {
                        left: 14,
                        right: 14,
                        top: 10,
                        bottom: 10,
                    })
                    .show(&mut right, |ui| {
                        ui.set_width(ui.available_width());
                        if action.is_none() {
                            action = certificate_list(ui, views, body_h);
                        }
                        error_label(ui, &state.error);
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "Stored in {}",
                                    crate::net::identity::IdentityStore::config_path().display()
                                ))
                                .size(10.5)
                                .color(theme::TEXT_DIM),
                            )
                            .wrap(),
                        );
                    });
            });
        });

    if close_clicked || modal.should_close() {
        state.open = false;
    }
    action
}

/// The list of configured identities, or a hint when there are none.
fn certificate_list(
    ui: &mut egui::Ui,
    views: &[IdentityView],
    body_h: f32,
) -> Option<CertificateAction> {
    let mut action = None;
    if views.is_empty() {
        ui.label(
            RichText::new("No client certificates configured.")
                .size(12.0)
                .color(theme::TEXT_DIM),
        );
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Right-click a .p12, .pfx or .bks file in the Explorer and choose \
                     \"Use as client certificate\" to add one.",
                )
                .size(11.0)
                .color(theme::TEXT_DIM),
            )
            .wrap(),
        );
        return None;
    }
    egui::ScrollArea::vertical()
        .id_salt("certificates_settings_scroll")
        .auto_shrink([false, false])
        .max_height(body_h - 28.0)
        .show(ui, |ui| {
            for (index, view) in views.iter().enumerate() {
                let card = egui::Frame::NONE
                    .fill(theme::EDITOR)
                    .stroke(Stroke::new(1.0_f32, theme::CARD_BORDER))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(egui::Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let mut trash_rect = egui::Rect::NOTHING;
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(&view.hosts)
                                        .size(12.0)
                                        .family(theme::bold_family()),
                                );
                                certificate_rows(ui, &view.info);
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                                let (rect, _) =
                                    ui.allocate_exact_size(vec2(22.0, 22.0), Sense::hover());
                                trash_rect = rect;
                            });
                        });
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new(&view.cert_path)
                                .size(10.5)
                                .color(theme::TEXT_DIM),
                        );
                        trash_rect
                    });
                let trash_rect = card.inner;
                let card_resp = ui.interact(
                    card.response.rect,
                    ui.id().with(("cert_card", index)),
                    Sense::click(),
                );
                card_resp.context_menu(|ui| {
                    if ui.button("Export public cert").clicked() {
                        action = Some(CertificateAction::ExportPublicCert(index));
                        ui.close();
                    }
                    if ui.button("Export private cert").clicked() {
                        action = Some(CertificateAction::ExportPrivateCert(index));
                        ui.close();
                    }
                });
                let mut trash_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(trash_rect)
                        .layout(egui::Layout::centered_and_justified(
                            egui::Direction::LeftToRight,
                        )),
                );
                if icons::button(&mut trash_ui, Icon::Trash, 22.0, "Remove this identity").clicked()
                {
                    action = Some(CertificateAction::Remove(index));
                }
                ui.add_space(6.0);
            }
        });
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "bogusmips";

    fn dialog(file: &str, bytes: &[u8], kind: KeystoreKind) -> ImportDialog {
        ImportDialog::new(file.to_owned(), kind, bytes.to_vec())
    }

    #[test]
    fn unlocking_lists_the_certificates_of_a_keystore() {
        let mut dialog = dialog(
            "assets/client.p12",
            include_bytes!("../../media/test/p12-modern.p12"),
            KeystoreKind::Pkcs12,
        );
        dialog.password = PASSWORD.to_owned();
        dialog.unlock();
        assert!(dialog.error.is_none(), "{:?}", dialog.error);
        let unlocked = dialog.unlocked.as_ref().expect("unlocked");
        assert_eq!(unlocked.len(), 1);
        assert_eq!(unlocked[0].0.alias, "client");
        assert!(unlocked[0].1.subject.contains("CN=bogusmips-client"));
    }

    #[test]
    fn a_wrong_password_is_reported_and_clears_previous_entries() {
        let mut dialog = dialog(
            "assets/client.bks",
            include_bytes!("../../media/test/client.bks"),
            KeystoreKind::Bks,
        );
        dialog.password = PASSWORD.to_owned();
        dialog.unlock();
        assert!(dialog.unlocked.is_some());

        dialog.password = "wrong".to_owned();
        dialog.unlock();
        assert!(dialog.unlocked.is_none());
        assert!(dialog.error.is_some(), "a wrong password must be reported");
    }

    #[test]
    fn renders_the_list_of_configured_identities() {
        let ctx = egui::Context::default();
        let views = vec![IdentityView {
            hosts: "ekap-app.vrs.de".to_owned(),
            cert_path: "/tmp/client.pem".to_owned(),
            key_path: "/tmp/client.key".to_owned(),
            info: ClientCertInfo {
                subject: "CN=bogusmips-client".to_owned(),
                issuer: "CN=VRS Client CA".to_owned(),
                not_after: "2027-01-01 00:00:00Z".to_owned(),
                fingerprint: "AA:BB".to_owned(),
                chain_len: 1,
            },
        }];
        let texts = drawn_texts(&ctx, |ui| {
            let _ = certificate_list(ui, &views, 400.0);
        });
        assert!(
            texts.iter().any(|text| text.contains("ekap-app.vrs.de")),
            "{texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|text| text.contains("CN=bogusmips-client")),
            "{texts:?}"
        );
        assert!(
            texts.iter().any(|text| text.contains("/tmp/client.pem")),
            "{texts:?}"
        );
    }

    #[test]
    fn renders_a_hint_when_no_identities_are_configured() {
        let ctx = egui::Context::default();
        let texts = drawn_texts(&ctx, |ui| {
            let _ = certificate_list(ui, &[], 400.0);
        });
        assert!(
            texts
                .iter()
                .any(|text| text.contains("No client certificates configured")),
            "{texts:?}"
        );
        assert!(texts.iter().any(|text| text.contains(".p12")), "{texts:?}");
    }

    /// Runs `ui` inside a panel and returns the text it drew.
    fn drawn_texts(ctx: &egui::Context, draw: impl FnOnce(&mut egui::Ui)) -> Vec<String> {
        theme::install_fonts(ctx);
        let mut draw = Some(draw);
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                if let Some(draw) = draw.take() {
                    draw(ui);
                }
            });
        });
        output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn reports_keystores_without_usable_entries() {
        let mut dialog = dialog("assets/empty.p12", b"not a keystore", KeystoreKind::Pkcs12);
        dialog.password = PASSWORD.to_owned();
        dialog.unlock();
        assert!(dialog.unlocked.is_none());
        assert!(dialog.error.is_some());
    }
}
