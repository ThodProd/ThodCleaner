use super::theme::*;
use super::{App, Pending, PendingAction};
use crate::model::ActionKind;
use crate::util;
use eframe::egui::{
    self, Align2, Color32, Context, Frame, Id, Margin, RichText, Stroke,
};
use std::time::Duration;

fn small(ui: &mut egui::Ui, p: Palette, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).size(11.5).color(p.muted));
}

impl App {
    pub(super) fn dialogs(&mut self, ctx: &Context, p: Palette) {
        if let Some(pending) = self.pending.take() {
            let mut close = false;
            let mut run = false;
            let response = egui::Modal::new(Id::new("thodcleaner-confirm")).show(ctx, |ui| {
                ui.set_width(430.0);
                ui.add_space(4.0);
                ui.label(
                    RichText::new(&pending.title)
                        .size(15.0)
                        .strong()
                        .color(p.text),
                );
                ui.add_space(6.0);
                ui.label(RichText::new(&pending.body).size(11.5).color(p.muted));
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_sized(
                            [170.0, 34.0],
                            if pending.danger {
                                danger(&pending.confirm, p)
                            } else {
                                primary(&pending.confirm, p.accent)
                            },
                        )
                        .clicked()
                    {
                        run = true;
                    }
                    if ui.add(ghost("Отмена", p)).clicked() {
                        close = true;
                    }
                    ui.with_layout(
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            small(ui, p, "Esc — отмена");
                        },
                    );
                });
            });
            if response.should_close() {
                close = true;
            }
            if run {
                self.run_pending(ctx, pending.action);
            } else if !close {
                self.pending = Some(pending);
            }
        }

        if let Some(finding) = self.detail.clone() {
            let mut close = false;
            let mut act = false;
            let response = egui::Modal::new(Id::new("thodcleaner-detail")).show(ctx, |ui| {
                ui.set_width(540.0);
                ui.horizontal(|ui| {
                    severity_chip(ui, p, finding.severity);
                    ui.label(
                        RichText::new(&finding.title)
                            .size(15.0)
                            .strong()
                            .color(p.text),
                    );
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "{} · {}",
                        finding.category,
                        if finding.safe {
                            "безопасно для автоматического исправления"
                        } else {
                            "требует ручной проверки"
                        }
                    ))
                    .size(10.5)
                    .color(p.muted),
                );
                ui.add_space(10.0);
                if !finding.reason.is_empty() {
                    ui.label(
                        RichText::new(&finding.reason)
                            .size(11.5)
                            .color(p.text),
                    );
                    ui.add_space(6.0);
                }
                if !finding.recommendation.is_empty() {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Рекомендация:")
                                .size(11.0)
                                .color(p.muted),
                        );
                        ui.label(
                            RichText::new(&finding.recommendation)
                                .size(11.0)
                                .color(p.accent),
                        );
                    });
                    ui.add_space(6.0);
                }
                egui::Grid::new("finding-details")
                    .num_columns(2)
                    .spacing([10.0, 5.0])
                    .show(ui, |ui| {
                        for (key, value) in [
                            ("Объект", finding.object.clone()),
                            ("Источник", finding.source.clone()),
                            ("Действие", finding.action.label().to_string()),
                            (
                                "Размер",
                                if finding.size > 0 {
                                    util::format_bytes(finding.size)
                                } else {
                                    "—".into()
                                },
                            ),
                            ("Уверенность", format!("{}%", finding.confidence)),
                        ] {
                            if value.is_empty() || value == "—" {
                                continue;
                            }
                            ui.label(
                                RichText::new(key)
                                    .size(10.5)
                                    .color(p.muted),
                            );
                            ui.label(
                                RichText::new(truncate(&value, 120))
                                    .size(10.5)
                                    .color(p.text),
                            );
                            ui.end_row();
                        }
                        for (key, value) in &finding.details {
                            ui.label(
                                RichText::new(key)
                                    .size(10.5)
                                    .color(p.muted),
                            );
                            ui.label(
                                RichText::new(truncate(value, 140))
                                    .size(10.5)
                                    .color(p.text),
                            );
                            ui.end_row();
                        }
                    });
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if finding.action != ActionKind::None {
                        if ui
                            .add(primary(finding.action.label(), p.accent))
                            .clicked()
                        {
                            act = true;
                        }
                    }
                    if ui.add(ghost("Закрыть", p)).clicked() {
                        close = true;
                    }
                    ui.with_layout(
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            small(ui, p, &finding.id[..8.min(finding.id.len())]);
                        },
                    );
                });
            });
            if response.should_close() {
                close = true;
            }
            if act {
                self.detail = None;
                let destructive = finding.action.destructive();
                self.confirm(Pending {
                    title: finding.title.clone(),
                    body: format!(
                        "Действие: {}.\n{}",
                        finding.action.label(),
                        if destructive {
                            "Перед изменением создаётся резервная копия, файл перемещается в карантин."
                        } else {
                            "Действие будет выполнено сразу."
                        }
                    ),
                    confirm: finding.action.label().into(),
                    danger: destructive,
                    action: PendingAction::Findings(vec![finding]),
                });
            } else if close {
                self.detail = None;
            }
        }
    }

    pub(super) fn draw_toasts(&mut self, ctx: &Context, p: Palette) {
        self.toasts
            .retain(|toast| toast.at.elapsed() < Duration::from_secs(7));
        if self.toasts.is_empty() {
            return;
        }
        egui::Area::new(Id::new("thodcleaner-toasts"))
            .anchor(Align2::RIGHT_BOTTOM, egui::vec2(-18.0, -18.0))
            .order(egui::Order::Foreground)
            .interactable(true)
            .show(ctx, |ui| {
                ui.set_width(340.0);
                for toast in self.toasts.iter().rev() {
                    Frame::new()
                        .fill(p.panel)
                        .stroke(Stroke::new(1.0_f32, p.line))
                        .corner_radius(12)
                        .inner_margin(Margin::same(12))
                        .shadow(egui::Shadow {
                            offset: [0, 6],
                            blur: 22,
                            spread: 0,
                            color: Color32::from_black_alpha(70),
                        })
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                dot(ui, if toast.error { p.red } else { p.green }, 8.0);
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new(&toast.title)
                                            .size(12.0)
                                            .strong()
                                            .color(p.text),
                                    );
                                    if !toast.detail.is_empty() {
                                        ui.label(
                                            RichText::new(&toast.detail)
                                                .size(10.5)
                                                .color(p.muted),
                                        );
                                    }
                                });
                            });
                        });
                    ui.add_space(6.0);
                }
            });
    }
}

fn truncate(text: &str, limit: usize) -> String {
    let mut out: String = text.chars().take(limit).collect();
    if text.chars().count() > limit {
        out.push('…');
    }
    out
}
