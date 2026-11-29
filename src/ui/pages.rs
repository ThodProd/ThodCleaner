use super::theme::*;
use super::{App, Page, Pending, PendingAction, SIDEBAR, TITLE};
use crate::model::{
    ActionKind, Finding, Module, Policy, Severity, Theme,
};
use crate::util;
use eframe::egui::{
    self, Align, Align2, Button, Color32, Context, FontFamily, FontId, Frame, Id, Layout, Margin,
    Rect, RichText, ScrollArea, Sense, Stroke, Vec2, pos2, vec2,
};
use std::path::PathBuf;

fn icon_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("windows-icons".into()))
}

fn small(ui: &mut egui::Ui, p: Palette, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).size(11.5).color(p.muted));
}

fn metric(ui: &mut egui::Ui, p: Palette, label: &str, value: String, hint: &str, color: Color32) {
    Frame::new()
        .fill(p.panel2)
        .stroke(Stroke::new(1.0_f32, p.line))
        .corner_radius(12)
        .inner_margin(Margin::same(13))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                dot(ui, color, 7.0);
                ui.label(RichText::new(label).size(11.5).color(p.muted));
            });
            ui.add_space(4.0);
            ui.label(RichText::new(value).size(20.0).strong().color(p.text));
            if !hint.is_empty() {
                ui.label(RichText::new(hint).size(10.5).color(p.muted));
            }
        });
}

fn scan_button(ui: &mut egui::Ui, p: Palette, label: &str, module: Option<Module>) -> Option<Vec<Module>> {
    let text = RichText::new(label).size(12.5).color(Color32::WHITE);
    let mut button = Button::new(text)
        .fill(p.accent)
        .stroke(Stroke::NONE)
        .corner_radius(8)
        .min_size(vec2(0.0, 32.0));
    if module.is_none() {
        button = button.fill(p.green);
    }
    if ui.add(button).clicked() {
        Some(module.map(|m| vec![m]).unwrap_or_default())
    } else {
        None
    }
}

fn check_row(ui: &mut egui::Ui, p: Palette, label: &str, hint: &str, value: &mut bool) {
    ui.horizontal(|ui| {
        if checkbox(ui, p, value).clicked() {
            // состояние уже переключено внутри checkbox
        }
        ui.vertical(|ui| {
            ui.label(RichText::new(label).size(12.5).color(p.text));
            if !hint.is_empty() {
                small(ui, p, hint);
            }
        });
    });
}

impl App {
    pub(super) fn title_bar(&mut self, ctx: &Context, p: Palette) {
        egui::TopBottomPanel::top("thodcleaner-title")
            .exact_height(TITLE)
            .frame(Frame::NONE.fill(p.sidebar))
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                ui.painter().rect_filled(rect, 0, p.sidebar);
                ui.painter().hline(
                    rect.x_range(),
                    rect.bottom() - 0.5,
                    Stroke::new(1.0_f32, p.line),
                );
                // Логотип
                let logo = Rect::from_min_size(pos2(rect.left() + 14.0, rect.top() + 9.0), Vec2::splat(22.0));
                ui.painter().rect_filled(logo, 6, p.accent);
                ui.painter().text(
                    logo.center(),
                    Align2::CENTER_CENTER,
                    "\u{e72e}",
                    icon_font(13.0),
                    Color32::WHITE,
                );
                ui.painter().text(
                    pos2(rect.left() + 44.0, rect.center().y),
                    Align2::LEFT_CENTER,
                    "ThodCleaner",
                    FontId::new(12.5, FontFamily::Proportional),
                    p.text,
                );
                ui.painter().text(
                    pos2(rect.left() + 118.0, rect.center().y),
                    Align2::LEFT_CENTER,
                    format!("v{}", crate::model::APP_VERSION),
                    FontId::new(10.5, FontFamily::Proportional),
                    p.muted,
                );
                if self.admin {
                    ui.painter().text(
                        pos2(rect.left() + 168.0, rect.center().y),
                        Align2::LEFT_CENTER,
                        "Администратор",
                        FontId::new(10.5, FontFamily::Proportional),
                        p.green,
                    );
                }
                let drag = Rect::from_min_max(
                    rect.min + vec2(240.0, 4.0),
                    rect.right_bottom() - vec2(148.0, 0.0),
                );
                let response = ui.interact(drag, Id::new("thodcleaner-drag"), Sense::click_and_drag());
                if response.double_clicked() {
                    toggle_maximize(ctx);
                } else if response.drag_started() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }
                let max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                for (index, glyph, tip) in [
                    (0, '\u{e921}', "Свернуть"),
                    (1, if max { '\u{e923}' } else { '\u{e922}' }, "Развернуть"),
                    (2, '\u{e8bb}', "Закрыть"),
                ] {
                    let r = Rect::from_min_size(
                        pos2(rect.right() - 144.0 + index as f32 * 46.0, rect.top() + 5.0),
                        vec2(46.0, 30.0),
                    );
                    if ui
                        .put(r, Button::new(icon(glyph, 10.0)).frame(false))
                        .on_hover_text(tip)
                        .clicked()
                    {
                        match index {
                            0 => ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true)),
                            1 => toggle_maximize(ctx),
                            _ => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                        }
                    }
                }
            });
    }

    pub(super) fn sidebar(&mut self, ctx: &Context, p: Palette) {
        egui::SidePanel::left("thodcleaner-nav")
            .exact_width(SIDEBAR)
            .resizable(false)
            .frame(Frame::NONE.fill(p.sidebar))
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                ui.painter().rect_filled(rect, 0, p.sidebar);
                ui.painter().vline(
                    rect.right() - 0.5,
                    rect.y_range(),
                    Stroke::new(1.0_f32, p.line),
                );
                let mut child = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(rect.shrink2(vec2(10.0, 12.0)))
                        .layout(Layout::top_down(Align::Min)),
                );
                let mut navigate = None;
                for page in Page::ALL {
                    let count = self.page_count(page);
                    if nav_item(&mut child, p, page, self.page == page, count) {
                        navigate = Some(page);
                    }
                }
                if let Some(page) = navigate {
                    if page != self.page {
                        self.page = page;
                        self.page_fade = 0.0;
                        self.last_page = Some(page);
                    }
                }
                let bottom = child.available_height();
                child.add_space((bottom - 108.0).max(8.0));
                divider(&mut child, p);
                child.add_space(6.0);
                child.horizontal(|ui| {
                    let label = if self.theme_light { "Тёмная тема" } else { "Светлая тема" };
                    let glyph = if self.theme_light { '\u{e708}' } else { '\u{e706}' };
                    if ui
                        .add(Button::new(icon(glyph, 13.0)).frame(false))
                        .on_hover_text(label)
                        .clicked()
                    {
                        self.settings.theme = if self.theme_light { Theme::Dark } else { Theme::Light };
                        self.theme_light = !self.theme_light;
                        set_style(ui.ctx(), Palette::new(!self.theme_light));
                        self.save_settings();
                    }
                    ui.label(
                        RichText::new(if self.theme_light { "Светлая" } else { "Тёмная" })
                            .size(11.0)
                            .color(p.muted),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !self.admin
                            && ui
                                .add(Button::new(icon('\u{e7ef}', 12.0)).frame(false))
                                .on_hover_text("Запустить с правами администратора")
                                .clicked()
                        {
                            match util::elevate_self(&self.paths.data) {
                                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                                Err(e) => self.toast("Права администратора", e, true),
                            }
                        }
                    });
                });
                child.add_space(2.0);
                child.label(
                    RichText::new(format!("ThodHUB · {}", crate::model::APP_VERSION))
                        .size(10.0)
                        .color(p.muted),
                );
            });
    }

    pub(super) fn header(&mut self, ui: &mut egui::Ui, p: Palette) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(self.page.label())
                        .size(21.0)
                        .strong()
                        .color(p.text),
                );
                ui.label(
                    RichText::new(self.page.subtitle())
                        .size(11.5)
                        .color(p.muted),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.scanning() {
                    if ui.add(danger("Остановить", p)).clicked() {
                        self.cancel_jobs();
                    }
                    if let Some(progress) = self.progress.clone() {
                        ui.add(
                            egui::ProgressBar::new(progress.fraction)
                                .desired_width(180.0)
                                .text(
                                    RichText::new(format!(
                                        "{} · {}%",
                                        progress.label,
                                        (progress.fraction * 100.0) as u32
                                    ))
                                    .size(10.5),
                                ),
                        );
                    }
                } else if let Some(modules) = scan_button(
                    ui,
                    p,
                    if self.page.module().is_some() {
                        "Проверить раздел"
                    } else {
                        "Полное сканирование"
                    },
                    self.page.module(),
                ) {
                    self.start_scan(ui.ctx(), modules);
                }
                if ui
                    .add(Button::new(icon('\u{e896}', 14.0)).frame(false))
                    .on_hover_text("Обновить базы")
                    .clicked()
                {
                    self.loading.insert("updates");
                    self.jobs.push(worker_update(ui.ctx(), self));
                }
                if ui
                    .add(Button::new(icon('\u{e713}', 14.0)).frame(false))
                    .on_hover_text("Настройки")
                    .clicked()
                {
                    self.page = Page::Settings;
                    self.page_fade = 0.0;
                }
            });
        });
    }

    pub(super) fn page_body(&mut self, ui: &mut egui::Ui, p: Palette) {
        match self.page {
            Page::Home => self.page_home(ui, p),
            Page::Junk => self.page_junk(ui, p),
            Page::Apps => self.page_apps(ui, p),
            Page::Pup => self.page_pup(ui, p),
            Page::Malware => self.page_malware(ui, p),
            Page::Autostart => self.page_autostart(ui, p),
            Page::Registry => self.page_registry(ui, p),
            Page::Browsers => self.page_browsers(ui, p),
            Page::Tools => self.page_tools(ui, p),
            Page::Quarantine => self.page_quarantine(ui, p),
            Page::History => self.page_history(ui, p),
            Page::Settings => self.page_settings(ui, p),
        }
    }

    fn page_home(&mut self, ui: &mut egui::Ui, p: Palette) {
        let total = self.findings.len();
        let high = self
            .findings
            .iter()
            .filter(|f| f.severity >= Severity::High)
            .count();
        let junk_size: u64 = self
            .findings
            .iter()
            .filter(|f| f.module == Module::Junk)
            .map(|f| f.size)
            .sum();
        let startup = self
            .findings
            .iter()
            .filter(|f| f.module == Module::Autostart)
            .count();
        let (status, color, hint) = if self.scanning() {
            ("Идёт проверка…", p.accent, "Не закрывайте программу до завершения проверки.")
        } else if high > 0 {
            (
                "Требуется внимание",
                p.red,
                "Найдены объекты высокого риска. Проверьте список и исправьте безопасные.",
            )
        } else if total > 0 {
            (
                "Есть замечания",
                p.yellow,
                "Найдены объекты, которые можно очистить или проверить вручную.",
            )
        } else if !self.outcome.finished.is_empty() {
            ("Компьютер в порядке", p.green, "Последняя проверка не нашла угроз и мусора.")
        } else {
            (
                "Проверка ещё не выполнялась",
                p.accent,
                "Запустите полное сканирование, чтобы оценить состояние компьютера.",
            )
        };
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.set_width((ui.available_width() - 190.0).max(320.0));
                    ui.horizontal(|ui| {
                        icon_tile(ui, color, '\u{e72e}', 44.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(status).size(21.0).strong().color(p.text));
                            ui.label(RichText::new(hint).size(12.0).color(p.muted));
                        });
                    });
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        if self.scanning() {
                            let label = self
                                .progress
                                .as_ref()
                                .map(|x| x.label.clone())
                                .unwrap_or_else(|| "Проверка".into());
                            ui.label(RichText::new(label).size(12.5).color(p.text));
                            if ui.add(danger("Остановить", p)).clicked() {
                                self.cancel_jobs();
                            }
                        } else if ui
                            .add_sized(
                                vec2(280.0, 46.0),
                                Button::new(
                                    RichText::new("ПОЛНОЕ СКАНИРОВАНИЕ")
                                        .size(13.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(p.green)
                                .stroke(Stroke::NONE)
                                .corner_radius(10),
                            )
                            .clicked()
                        {
                            self.start_scan(ui.ctx(), Vec::new());
                        }
                        if ui
                            .add(ghost("Исправить безопасное", p))
                            .on_hover_text("Выбрать и исправить только безопасные объекты")
                            .clicked()
                        {
                            self.select_safe(None);
                            let selected = self.selected_findings();
                            if selected.is_empty() {
                                self.toast(
                                    "Исправление",
                                    "Безопасных объектов для автоматического исправления нет.",
                                    false,
                                );
                            } else {
                                self.confirm(Pending {
                                    title: "Исправить безопасные объекты".into(),
                                    body: format!(
                                        "Будет исправлено {} объектов. Для файлов и реестра создаются резервные копии, файлы перемещаются в карантин.",
                                        selected.len()
                                    ),
                                    confirm: "Исправить".into(),
                                    danger: false,
                                    action: PendingAction::Findings(selected),
                                });
                            }
                        }
                    });
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let size = 116.0;
                    let fraction = self
                        .progress
                        .as_ref()
                        .map(|x| x.fraction)
                        .unwrap_or_else(|| {
                            if total == 0 {
                                if self.outcome.finished.is_empty() { 0.0 } else { 1.0 }
                            } else {
                                1.0 - (high as f32 / total as f32) * 0.8
                            }
                        });
                    ring(ui, size, fraction, color, p.line);
                });
            });
        });
        ui.add_space(10.0);
        ui.columns(4, |columns| {
            let risk_hint = if high > 0 {
                format!("Высокий риск: {high}")
            } else {
                "Угроз не обнаружено".to_string()
            };
            metric(
                &mut columns[0],
                p,
                "Найдено объектов",
                util::format_count(total as u64),
                &risk_hint,
                if high > 0 { p.red } else { p.green },
            );
            metric(
                &mut columns[1],
                p,
                "Можно освободить",
                util::format_bytes(junk_size),
                "Мусор и временные файлы",
                p.accent,
            );
            metric(
                &mut columns[2],
                p,
                "Автозагрузка",
                util::format_count(startup as u64),
                "Объектов требуют внимания",
                if startup > 0 { p.yellow } else { p.green },
            );
            metric(
                &mut columns[3],
                p,
                "База программ",
                self.update_status.pup_version.clone(),
                &format!(
                    "{} записей · {} доменов",
                    util::format_count(self.update_status.pup_count as u64),
                    util::format_count(self.update_status.domains as u64)
                ),
                p.purple,
            );
        });
        ui.add_space(14.0);
        section(ui, p, "Разделы", Some("Проверьте отдельные категории или откройте нужный инструмент"));
        let counts = self.counts();
        let width = ((ui.available_width() - 36.0) / 4.0).max(150.0);
        let mut navigate = None;
        egui::Grid::new("home-modules")
            .num_columns(4)
            .spacing(vec2(10.0, 10.0))
            .show(ui, |ui| {
                for (index, module) in Module::ALL
                    .iter()
                    .copied()
                    .filter(|m| *m != Module::System)
                    .enumerate()
                {
                    let count = counts.get(&module).copied().unwrap_or(0);
                    if module_tile(ui, p, module, count, width) {
                        navigate = Some(match module {
                            Module::Junk => Page::Junk,
                            Module::Uninstall => Page::Apps,
                            Module::Pup => Page::Pup,
                            Module::Malware => Page::Malware,
                            Module::Autostart => Page::Autostart,
                            Module::Registry => Page::Registry,
                            Module::Browser => Page::Browsers,
                            Module::Hosts => Page::Tools,
                            Module::System => Page::Home,
                        });
                    }
                    if index % 4 == 3 {
                        ui.end_row();
                    }
                }
            });
        if let Some(page) = navigate {
            self.page = page;
            self.page_fade = 0.0;
        }
        ui.add_space(14.0);
        ui.columns(2, |columns| {
            card(p).show(&mut columns[0], |ui| {
                ui.horizontal(|ui| {
                    icon_tile(ui, p.accent, '\u{e7ba}', 34.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Microsoft Defender").size(13.5).strong().color(p.text));
                        match &self.defender {
                            Some(status) if status.available => {
                                let enabled = status.antivirus_enabled && status.realtime_enabled;
                                ui.label(
                                    RichText::new(if enabled {
                                        "Защита включена"
                                    } else {
                                        "Защита требует внимания"
                                    })
                                    .size(11.5)
                                    .color(if enabled { p.green } else { p.red }),
                                );
                            }
                            Some(status) => {
                                ui.label(RichText::new(&status.error).size(11.0).color(p.red));
                            }
                            None => {
                                ui.label(RichText::new("Получение состояния…").size(11.0).color(p.muted));
                            }
                        }
                    });
                });
                ui.add_space(8.0);
                if let Some(status) = &self.defender {
                    kv(ui, p, "Подписи", &status.signature_version);
                    kv(ui, p, "Обновлены", &status.signature_updated);
                    kv(ui, p, "Быстрая проверка", &status.quick_scan);
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.add(link("Открыть раздел", p)).clicked() {
                        self.page = Page::Malware;
                        self.page_fade = 0.0;
                    }
                    if ui.add(link("Быстрая проверка", p)).clicked() {
                        self.confirm(Pending {
                            title: "Быстрая проверка Defender".into(),
                            body: "Запускается штатная проверка Microsoft Defender. Это может занять несколько минут.".into(),
                            confirm: "Запустить".into(),
                            danger: false,
                            action: PendingAction::Tool(crate::tools::Tool::DefenderQuickScan),
                        });
                    }
                });
            });
            card(p).show(&mut columns[1], |ui| {
                ui.horizontal(|ui| {
                    icon_tile(ui, p.purple, '\u{e896}', 34.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Базы и блок-листы").size(13.5).strong().color(p.text));
                        ui.label(
                            RichText::new(format!(
                                "Проверено: {}",
                                if self.update_status.last_check.is_empty() {
                                    "ещё не обновлялось"
                                } else {
                                    &self.update_status.last_check
                                }
                            ))
                            .size(11.5)
                            .color(p.muted),
                        );
                    });
                });
                ui.add_space(8.0);
                kv(ui, p, "Версия базы", &self.update_status.pup_version);
                kv(
                    ui,
                    p,
                    "Доменов",
                    &util::format_count(self.update_status.domains as u64),
                );
                if !self.update_status.error.is_empty() {
                    ui.label(
                        RichText::new(&self.update_status.error)
                            .size(10.5)
                            .color(p.yellow),
                    );
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.add(link("Обновить сейчас", p)).clicked() {
                        self.loading.insert("updates");
                        self.jobs.push(worker_update(ui.ctx(), self));
                    }
                    if ui.add(link("Настроить списки", p)).clicked() {
                        self.page = Page::Settings;
                        self.page_fade = 0.0;
                    }
                });
            });
        });
        ui.add_space(14.0);
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(if self.settings.last_scan.is_empty() {
                            "Проверок ещё не было".to_string()
                        } else {
                            format!("Последняя проверка: {}", self.settings.last_scan)
                        })
                        .size(12.0)
                        .color(p.text),
                    );
                    small(
                        ui,
                        p,
                        format!(
                            "Режим обнаружения: {}. Отчёты сохраняются в папку данных.",
                            self.settings.policy.label()
                        ),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(ghost("Экспорт отчёта", p)).clicked() {
                        self.export(crate::reports::Format::Html);
                    }
                    if ui.add(ghost("Журнал", p)).clicked() {
                        self.show_log = !self.show_log;
                    }
                    if ui.add(ghost("История", p)).clicked() {
                        self.page = Page::History;
                        self.page_fade = 0.0;
                    }
                });
            });
        });
        if self.show_log {
            ui.add_space(10.0);
            self.log_panel(ui, p);
        }
    }

    fn page_junk(&mut self, ui: &mut egui::Ui, p: Palette) {
        let size: u64 = self
            .findings
            .iter()
            .filter(|f| f.module == Module::Junk)
            .map(|f| f.size)
            .sum();
        let count = self
            .findings
            .iter()
            .filter(|f| f.module == Module::Junk)
            .count();
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(format!("Найдено мусора: {}", util::format_bytes(size)))
                            .size(15.0)
                            .strong()
                            .color(p.text),
                    );
                    small(
                        ui,
                        p,
                        format!(
                            "{count} категорий. Удаляются только временные файлы и кэши, пользовательские документы не затрагиваются."
                        ),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(ghost("Выбрать безопасное", p)).clicked() {
                        self.select_safe(Some(Module::Junk));
                    }
                    if ui.add(primary("Очистить выбранное", p.green)).clicked() {
                        let selected: Vec<Finding> = self
                            .findings
                            .iter()
                            .filter(|f| f.module == Module::Junk && self.selected.contains(&f.id))
                            .cloned()
                            .collect();
                        if selected.is_empty() {
                            self.toast("Очистка", "Сначала выберите категории мусора.", false);
                        } else {
                            self.confirm(Pending {
                                title: "Очистка мусора".into(),
                                body: format!(
                                    "Будет очищено {} категорий. Временные файлы удаляются безвозвратно, корзина очищается полностью.",
                                    selected.len()
                                ),
                                confirm: "Очистить".into(),
                                danger: true,
                                action: PendingAction::Findings(selected),
                            });
                        }
                    }
                });
            });
        });
        ui.add_space(10.0);
        self.findings_panel(ui, p, Some(Module::Junk));
    }

    fn page_apps(&mut self, ui: &mut egui::Ui, p: Palette) {
        let leftover = self
            .findings
            .iter()
            .filter(|f| f.module == Module::Uninstall)
            .count();
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Установлено программ: {}",
                            util::format_count(self.apps.len() as u64)
                        ))
                        .size(15.0)
                        .strong()
                        .color(p.text),
                    );
                    small(
                        ui,
                        p,
                        if leftover > 0 {
                            format!("Обнаружено возможных остатков удалённых программ: {leftover}.")
                        } else {
                            "Удаление выполняется штатным деинсталлятором программы.".into()
                        },
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(ghost("Обновить список", p)).clicked() {
                        self.loading.insert("apps");
                        self.jobs.push(super::worker::load_apps(ui.ctx()));
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.app_search)
                            .hint_text("Поиск программы")
                            .desired_width(220.0),
                    );
                });
            });
        });
        ui.add_space(10.0);
        let needle = self.app_search.trim().to_lowercase();
        let mut apps: Vec<_> = self
            .apps
            .iter()
            .filter(|a| {
                needle.is_empty()
                    || a.name.to_lowercase().contains(&needle)
                    || a.publisher.to_lowercase().contains(&needle)
            })
            .cloned()
            .collect();
        apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        if apps.is_empty() {
            empty_state(
                ui,
                p,
                '\u{e71d}',
                if self.apps.is_empty() {
                    "Список программ загружается"
                } else {
                    "Ничего не найдено"
                },
                "Измените запрос или обновите список.",
            );
        }
        let mut uninstall = None;
        for app in apps.iter().take(400) {
            Frame::new()
                .fill(p.panel)
                .stroke(Stroke::new(1.0_f32, p.line))
                .corner_radius(10)
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        icon_tile(ui, p.accent, '\u{e71d}', 32.0);
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - 180.0).max(220.0));
                            ui.label(RichText::new(&app.name).size(12.5).strong().color(p.text));
                            let meta = [
                                app.publisher.clone(),
                                app.version.clone(),
                                app.install_date.clone(),
                            ]
                            .into_iter()
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                            .join(" · ");
                            small(ui, p, meta);
                            if app.system_component || app.update {
                                ui.label(
                                    RichText::new(if app.update {
                                        "Обновление компонента"
                                    } else {
                                        "Системный компонент"
                                    })
                                    .size(10.0)
                                    .color(p.muted),
                                );
                            }
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if app.uninstall.is_empty() && !app.is_msix {
                                ui.label(RichText::new("Нет деинсталлятора").size(10.5).color(p.muted));
                            } else if ui.add(ghost("Удалить", p)).clicked() {
                                uninstall = Some(app.clone());
                            }
                            if app.size_kb > 0 {
                                ui.label(
                                    RichText::new(util::format_bytes(app.size_kb * 1024))
                                        .size(11.0)
                                        .color(p.muted),
                                );
                            }
                        });
                    });
                });
            ui.add_space(4.0);
        }
        if let Some(app) = uninstall {
            self.confirm(Pending {
                title: format!("Удалить «{}»?", app.name),
                body: "Будет запущен штатный деинсталлятор программы. После завершения ThodCleaner проверит возможные остатки.".into(),
                confirm: "Удалить".into(),
                danger: true,
                action: PendingAction::App(app),
            });
        }
        if leftover > 0 {
            ui.add_space(12.0);
            section(ui, p, "Остатки удалённых программ", Some("Проверьте папки и записи перед удалением"));
            self.findings_panel(ui, p, Some(Module::Uninstall));
        }
    }

    fn page_pup(&mut self, ui: &mut egui::Ui, p: Palette) {
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                icon_tile(ui, p.yellow, '\u{e72e}', 38.0);
                ui.vertical(|ui| {
                    ui.set_width((ui.available_width() - 220.0).max(260.0));
                    ui.label(
                        RichText::new("Нежелательные и рекламные программы")
                            .size(15.0)
                            .strong()
                            .color(p.text),
                    );
                    small(
                        ui,
                        p,
                        format!(
                            "База: {} · {} записей. Режим «{}»: {}",
                            if self.update_status.pup_version.is_empty() {
                                "встроенная"
                            } else {
                                &self.update_status.pup_version
                            },
                            util::format_count(self.update_status.pup_count as u64),
                            self.settings.policy.label(),
                            self.settings.policy.description()
                        ),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(ghost("Обновить базу", p)).clicked() {
                        self.loading.insert("updates");
                        self.jobs.push(worker_update(ui.ctx(), self));
                    }
                });
            });
        });
        ui.add_space(10.0);
        self.findings_panel(ui, p, Some(Module::Pup));
    }

    fn page_malware(&mut self, ui: &mut egui::Ui, p: Palette) {
        ui.columns(2, |columns| {
            card(p).show(&mut columns[0], |ui| {
                ui.horizontal(|ui| {
                    icon_tile(ui, p.accent, '\u{e7ba}', 36.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Microsoft Defender").size(14.0).strong().color(p.text));
                        match &self.defender {
                            Some(status) if status.available => {
                                let ok = status.antivirus_enabled && status.realtime_enabled;
                                ui.label(
                                    RichText::new(if ok {
                                        "Активен, защита в реальном времени включена"
                                    } else {
                                        "Защита отключена или ограничена"
                                    })
                                    .size(11.5)
                                    .color(if ok { p.green } else { p.red }),
                                );
                            }
                            Some(status) => {
                                ui.label(RichText::new(&status.error).size(11.0).color(p.red));
                            }
                            None => {
                                ui.label(RichText::new("Получение состояния…").size(11.0).color(p.muted));
                            }
                        }
                    });
                });
                ui.add_space(8.0);
                if let Some(status) = &self.defender {
                    kv(ui, p, "Подписи", &status.signature_version);
                    kv(ui, p, "Обновлены", &status.signature_updated);
                    kv(ui, p, "Последняя быстрая", &status.quick_scan);
                    kv(ui, p, "Последняя полная", &status.full_scan);
                }
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.add(primary("Быстрая проверка", p.accent)).clicked() {
                        self.confirm(Pending {
                            title: "Быстрая проверка Defender".into(),
                            body: "Запускается штатная проверка Microsoft Defender. Не отключайте защиту и не закрывайте окно проверки.".into(),
                            confirm: "Запустить".into(),
                            danger: false,
                            action: PendingAction::Tool(crate::tools::Tool::DefenderQuickScan),
                        });
                    }
                    if ui.add(ghost("Обновить подписи", p)).clicked() {
                        self.confirm(Pending {
                            title: "Обновить подписи Defender".into(),
                            body: "Подписи загружаются через Windows Update.".into(),
                            confirm: "Обновить".into(),
                            danger: false,
                            action: PendingAction::Tool(crate::tools::Tool::DefenderUpdate),
                        });
                    }
                });
            });
            card(p).show(&mut columns[1], |ui| {
                ui.horizontal(|ui| {
                    icon_tile(ui, p.purple, '\u{e8a5}', 36.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Локальная база хешей").size(14.0).strong().color(p.text));
                        ui.label(
                            RichText::new(format!(
                                "Доменов в блок-листах: {}",
                                util::format_count(self.update_status.domains as u64)
                            ))
                            .size(11.5)
                            .color(p.muted),
                        );
                    });
                });
                ui.add_space(8.0);
                small(
                    ui,
                    p,
                    "Проверка файлов идёт по SHA-256. Выбранный файл можно сверить с локальной базой, VirusTotal и MalwareBazaar при наличии ключей.",
                );
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.add(primary("Проверить файл", p.accent)).clicked() {
                        self.check_file(ui.ctx());
                    }
                    if ui.add(ghost("Проверка EICAR", p)).clicked() {
                        self.confirm(Pending {
                            title: "Проверить обнаружение".into(),
                            body: "Создаётся безопасный тестовый файл EICAR. Он не является вирусом и удаляется сразу после проверки.".into(),
                            confirm: "Проверить".into(),
                            danger: false,
                            action: PendingAction::Tool(crate::tools::Tool::EicarTest),
                        });
                    }
                    if ui.add(ghost("Настройки ключей", p)).clicked() {
                        self.page = Page::Settings;
                        self.page_fade = 0.0;
                    }
                });
            });
        });
        ui.add_space(12.0);
        self.findings_panel(ui, p, Some(Module::Malware));
    }

    fn page_autostart(&mut self, ui: &mut egui::Ui, p: Palette) {
        let flagged = self.autostart.iter().filter(|e| e.flagged).count();
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Элементов автозагрузки: {}",
                            util::format_count(self.autostart.len() as u64)
                        ))
                        .size(15.0)
                        .strong()
                        .color(p.text),
                    );
                    small(
                        ui,
                        p,
                        format!("Требуют внимания: {flagged}. Системные компоненты Windows не изменяются."),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(ghost("Обновить", p)).clicked() {
                        self.loading.insert("autostart");
                        self.jobs.push(super::worker::load_autostart(ui.ctx()));
                    }
                });
            });
        });
        ui.add_space(10.0);
        self.findings_panel(ui, p, Some(Module::Autostart));
        ui.add_space(12.0);
        section(
            ui,
            p,
            "Все элементы автозагрузки",
            Some("Показаны записи запуска, службы, задания и точки перехвата"),
        );
        if self.autostart.is_empty() {
            small(ui, p, "Список пуст или ещё загружается.");
            return;
        }
        let mut entries = self.autostart.clone();
        entries.sort_by(|a, b| b.flagged.cmp(&a.flagged).then(a.name.cmp(&b.name)));
        for entry in entries.iter().take(300) {
            Frame::new()
                .fill(p.panel)
                .stroke(Stroke::new(1.0_f32, p.line))
                .corner_radius(10)
                .inner_margin(Margin::symmetric(12, 7))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        badge(ui, p, &entry.kind, p.muted);
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - 160.0).max(220.0));
                            ui.label(RichText::new(&entry.name).size(12.0).strong().color(p.text));
                            ui.label(
                                RichText::new(truncate(&entry.command, 150))
                                    .size(10.5)
                                    .color(p.muted),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if entry.flagged {
                                badge(ui, p, entry.risk.short(), p.severity(entry.risk));
                            } else {
                                badge(ui, p, "Обычный", p.green);
                            }
                            if !entry.signature.is_empty() {
                                small(ui, p, &entry.signature);
                            }
                        });
                    });
                });
            ui.add_space(3.0);
        }
    }

    fn page_registry(&mut self, ui: &mut egui::Ui, p: Palette) {
        card(p).show(ui, |ui| {
            small(
                ui,
                p,
                "Проверяются расширения оболочки, контекстное меню, ассоциации файлов, политики и записи запуска. Перед удалением ветка экспортируется в резервную копию.",
            );
        });
        ui.add_space(10.0);
        self.findings_panel(ui, p, Some(Module::Registry));
    }

    fn page_browsers(&mut self, ui: &mut egui::Ui, p: Palette) {
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Браузеры и расширения")
                            .size(15.0)
                            .strong()
                            .color(p.text),
                    );
                    small(
                        ui,
                        p,
                        "Проверяются профили Chrome, Edge, Brave, Opera, Яндекс.Браузера, Vivaldi и Firefox. Обычные браузеры не считаются угрозой.",
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(ghost("Обновить", p)).clicked() {
                        self.loading.insert("browsers");
                        self.jobs.push(super::worker::load_browsers(ui.ctx(), self.settings.clone()));
                    }
                });
            });
        });
        ui.add_space(10.0);
        if let Some(report) = self.browsers.clone() {
            if report.browsers.is_empty() {
                empty_state(
                    ui,
                    p,
                    '\u{e774}',
                    "Браузеры не найдены",
                    "Установленные браузеры не обнаружены или профили недоступны.",
                );
            }
            for browser in &report.browsers {
                card(p).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        icon_tile(ui, p.accent, '\u{e774}', 32.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&browser.name).size(13.0).strong().color(p.text));
                            small(
                                ui,
                                p,
                                format!(
                                    "Профилей: {} · расширений: {} · политик: {}",
                                    browser.profile_count,
                                    browser.extensions.len(),
                                    browser.policies.len()
                                ),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if !browser.exe.is_empty()
                                && ui.add(link("Открыть папку", p)).clicked()
                            {
                                if let Some(parent) = PathBuf::from(&browser.exe).parent() {
                                    let _ = util::open_folder(parent);
                                }
                            }
                        });
                    });
                    if !browser.homepage.is_empty() {
                        kv(ui, p, "Домашняя страница", &truncate(&browser.homepage, 90));
                    }
                    if !browser.search.is_empty() {
                        kv(ui, p, "Поиск", &browser.search);
                    }
                    if !browser.extensions.is_empty() {
                        ui.add_space(6.0);
                        divider(ui, p);
                        for ext in browser.extensions.iter().take(60) {
                            ui.horizontal(|ui| {
                                badge(ui, p, ext.risk.short(), p.severity(ext.risk));
                                ui.label(
                                    RichText::new(&ext.name)
                                        .size(11.5)
                                        .color(if ext.enabled { p.text } else { p.muted }),
                                );
                                if !ext.from_store {
                                    badge(ui, p, "вне магазина", p.yellow);
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    small(ui, p, &ext.version);
                                });
                            });
                        }
                    }
                    if !browser.policies.is_empty() {
                        ui.add_space(6.0);
                        for (name, value) in browser.policies.iter().take(20) {
                            kv(ui, p, name, &truncate(value, 70));
                        }
                    }
                });
                ui.add_space(8.0);
            }
        } else {
            small(ui, p, "Чтение профилей браузеров…");
        }
        ui.add_space(8.0);
        self.findings_panel(ui, p, Some(Module::Browser));
    }

    fn page_tools(&mut self, ui: &mut egui::Ui, p: Palette) {
        section(ui, p, "Обслуживание системы", Some("Штатные средства Windows, без отключения защиты и обновлений"));
        let width = ((ui.available_width() - 24.0) / 3.0).max(220.0);
        egui::Grid::new("tools-grid")
            .num_columns(3)
            .spacing(vec2(10.0, 10.0))
            .show(ui, |ui| {
                for (index, tool) in crate::tools::Tool::ALL.iter().copied().enumerate() {
                    Frame::new()
                        .fill(p.panel)
                        .stroke(Stroke::new(1.0_f32, p.line))
                        .corner_radius(12)
                        .inner_margin(Margin::same(12))
                        .show(ui, |ui| {
                            ui.set_width(width - 24.0);
                            ui.label(RichText::new(tool.title()).size(12.0).strong().color(p.text));
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(tool.description())
                                    .size(10.5)
                                    .color(p.muted),
                            );
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                let label = if tool.dangerous() {
                                    "Выполнить"
                                } else {
                                    "Запустить"
                                };
                                if ui
                                    .add(if tool.dangerous() {
                                        ghost(label, p)
                                    } else {
                                        ghost(label, p)
                                    })
                                    .clicked()
                                {
                                    let tool = tool;
                                    self.confirm(Pending {
                                        title: tool.title().into(),
                                        body: format!(
                                            "{}\n\n{}",
                                            tool.description(),
                                            if tool.needs_admin() && !self.admin {
                                                "Для этой операции нужны права администратора."
                                            } else {
                                                "Операция будет выполнена сразу."
                                            }
                                        ),
                                        confirm: "Выполнить".into(),
                                        danger: tool.dangerous(),
                                        action: PendingAction::Tool(tool),
                                    });
                                }
                                if tool.needs_admin() && !self.admin {
                                    badge(ui, p, "admin", p.yellow);
                                }
                            });
                        });
                    if index % 3 == 2 {
                        ui.end_row();
                    }
                }
            });
        if !self.tools_text.is_empty() {
            ui.add_space(12.0);
            card(p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(&self.tools_title)
                            .size(13.0)
                            .strong()
                            .color(p.text),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(link("Скрыть", p)).clicked() {
                            self.tools_text.clear();
                        }
                    });
                });
                ui.add_space(6.0);
                ScrollArea::vertical()
                    .max_height(220.0)
                    .id_salt("tool-output")
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&self.tools_text)
                                    .size(11.0)
                                    .monospace()
                                    .color(p.text),
                            )
                            .wrap(),
                        );
                    });
            });
        }
        ui.add_space(16.0);
        section(ui, p, "HOSTS и блок-листы", Some("Системный файл изменяется только с резервной копией"));
        ui.columns(2, |columns| {
            card(p).show(&mut columns[0], |ui| {
                ui.horizontal(|ui| {
                    icon_tile(ui, p.green, '\u{e72e}', 32.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Файл HOSTS").size(13.0).strong().color(p.text));
                        if let Some(state) = &self.hosts {
                            ui.label(
                                RichText::new(format!(
                                    "Записей: {} · управляемых: {}",
                                    state.entries.len(),
                                    state.managed
                                ))
                                .size(11.0)
                                .color(p.muted),
                            );
                        } else {
                            small(ui, p, "Чтение файла…");
                        }
                    });
                });
                ui.add_space(8.0);
                if let Some(state) = &self.hosts {
                    if !state.error.is_empty() {
                        ui.label(RichText::new(&state.error).size(10.5).color(p.red));
                    }
                    kv(ui, p, "Последняя копия", &state.last_backup);
                    kv(ui, p, "Всего копий", &state.backups.len().to_string());
                }
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.add(primary("Применить блок-лист", p.green)).clicked() {
                        self.confirm(Pending {
                            title: "Применить блок-лист в HOSTS".into(),
                            body: "Домены из выбранных списков будут добавлены в HOSTS между служебными маркерами. Текущий файл сохраняется в резервную копию. Критические домены Windows, браузеров и антивирусов исключаются.".into(),
                            confirm: "Применить".into(),
                            danger: true,
                            action: PendingAction::ApplyHosts,
                        });
                    }
                    if ui.add(ghost("Удалить записи", p)).clicked() {
                        self.confirm(Pending {
                            title: "Удалить записи ThodCleaner".into(),
                            body: "Из HOSTS будут удалены только строки между маркерами ThodCleaner. Резервная копия создаётся автоматически.".into(),
                            confirm: "Удалить".into(),
                            danger: true,
                            action: PendingAction::RemoveHosts,
                        });
                    }
                    if ui.add(ghost("Восстановить копию", p)).clicked() {
                        self.confirm(Pending {
                            title: "Восстановить HOSTS из копии".into(),
                            body: "Текущий файл будет заменён последней резервной копией ThodCleaner.".into(),
                            confirm: "Восстановить".into(),
                            danger: true,
                            action: PendingAction::RestoreHosts,
                        });
                    }
                });
            });
            card(p).show(&mut columns[1], |ui| {
                ui.horizontal(|ui| {
                    icon_tile(ui, p.purple, '\u{e896}', 32.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Блок-листы").size(13.0).strong().color(p.text));
                        small(ui, p, "Обновляются из проверенных открытых источников");
                    });
                });
                ui.add_space(8.0);
                if self.blocklists.is_empty() {
                    small(ui, p, "Списки ещё не загружены.");
                }
                for list in self.blocklists.iter().take(8) {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&list.title).size(11.0).color(p.text));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            small(ui, p, util::format_count(list.count.max(0) as u64));
                        });
                    });
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.add(ghost("Обновить списки", p)).clicked() {
                        self.loading.insert("updates");
                        self.jobs.push(worker_update(ui.ctx(), self));
                    }
                    if ui.add(link("Настроить", p)).clicked() {
                        self.page = Page::Settings;
                        self.page_fade = 0.0;
                    }
                });
            });
        });
        ui.add_space(12.0);
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("Отчёты и данные").size(13.0).strong().color(p.text));
                    small(
                        ui,
                        p,
                        format!(
                            "Папка данных: {} · занято {}",
                            self.paths.data.display(),
                            util::format_bytes(self.data_size)
                        ),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(ghost("Открыть папку", p)).clicked() {
                        let _ = util::open_folder(&self.paths.data);
                    }
                    if ui.add(ghost("Экспорт HTML", p)).clicked() {
                        self.export(crate::reports::Format::Html);
                    }
                    if ui.add(ghost("Экспорт JSON", p)).clicked() {
                        self.export(crate::reports::Format::Json);
                    }
                    if ui.add(ghost("Экспорт TXT", p)).clicked() {
                        self.export(crate::reports::Format::Text);
                    }
                });
            });
        });
        ui.add_space(10.0);
        self.findings_panel(ui, p, Some(Module::Hosts));
    }

    fn page_quarantine(&mut self, ui: &mut egui::Ui, p: Palette) {
        let active = self.quarantine.iter().filter(|q| !q.restored).count();
        let size: u64 = self
            .quarantine
            .iter()
            .filter(|q| !q.restored)
            .map(|q| q.size)
            .sum();
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                icon_tile(ui, p.green, '\u{e785}', 36.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(format!("В карантине: {active}"))
                            .size(15.0)
                            .strong()
                            .color(p.text),
                    );
                    small(
                        ui,
                        p,
                        format!(
                            "Занято {} · файлы изолированы и могут быть восстановлены",
                            util::format_bytes(size)
                        ),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(ghost("Открыть папку", p)).clicked() {
                        let _ = util::open_folder(&self.paths.quarantine);
                    }
                    if ui.add(ghost("Обновить", p)).clicked() {
                        self.loading.insert("quarantine");
                        self.jobs.push(super::worker::load_quarantine(ui.ctx(), self.paths.clone()));
                    }
                });
            });
        });
        ui.add_space(10.0);
        if self.quarantine.is_empty() {
            empty_state(
                ui,
                p,
                '\u{e785}',
                "Карантин пуст",
                "Файлы, перемещённые в карантин, появятся здесь.",
            );
            return;
        }
        let mut restore = None;
        let mut delete = None;
        for item in self.quarantine.clone() {
            Frame::new()
                .fill(p.panel)
                .stroke(Stroke::new(1.0_f32, p.line))
                .corner_radius(10)
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        icon_tile(
                            ui,
                            if item.restored { p.muted } else { p.green },
                            if item.restored { '\u{e73e}' } else { '\u{e785}' },
                            30.0,
                        );
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - 240.0).max(200.0));
                            ui.label(
                                RichText::new(
                                    PathBuf::from(&item.original)
                                        .file_name()
                                        .and_then(|s| s.to_str())
                                        .unwrap_or(&item.original),
                                )
                                .size(12.0)
                                .strong()
                                .color(p.text),
                            );
                            small(
                                ui,
                                p,
                                format!(
                                    "{} · {} · {}",
                                    item.created,
                                    util::format_bytes(item.size),
                                    item.kind
                                ),
                            );
                            ui.label(
                                RichText::new(&item.original)
                                    .size(10.0)
                                    .color(p.muted),
                            );
                            if !item.sha256.is_empty() {
                                ui.label(
                                    RichText::new(format!("SHA-256: {}", truncate(&item.sha256, 40)))
                                        .size(9.5)
                                        .monospace()
                                        .color(p.muted),
                                );
                            }
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if item.restored {
                                badge(ui, p, "Восстановлен", p.muted);
                            } else {
                                if ui.add(ghost("Удалить", p)).clicked() {
                                    delete = Some(item.id.clone());
                                }
                                if ui.add(primary("Восстановить", p.green)).clicked() {
                                    restore = Some(item.id.clone());
                                }
                            }
                        });
                    });
                });
            ui.add_space(4.0);
        }
        if let Some(id) = restore {
            self.confirm(Pending {
                title: "Восстановить файл из карантина".into(),
                body: "Файл будет возвращён в исходное расположение. Если он всё ещё опасен, антивирус может снова его заблокировать.".into(),
                confirm: "Восстановить".into(),
                danger: false,
                action: PendingAction::RestoreQuarantine(id),
            });
        }
        if let Some(id) = delete {
            self.confirm(Pending {
                title: "Удалить файл из карантина".into(),
                body: "Файл будет удалён безвозвратно. Восстановить его после этого нельзя.".into(),
                confirm: "Удалить".into(),
                danger: true,
                action: PendingAction::DeleteQuarantine(id),
            });
        }
    }

    fn page_history(&mut self, ui: &mut egui::Ui, p: Palette) {
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                icon_tile(ui, p.accent, '\u{e81c}', 34.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("История действий").size(14.0).strong().color(p.text));
                    small(
                        ui,
                        p,
                        "Все проверки, исправления, обновления и удаления записываются локально.",
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(ghost("Экспорт TXT", p)).clicked() {
                        self.export(crate::reports::Format::Text);
                    }
                    if ui.add(ghost("Экспорт HTML", p)).clicked() {
                        self.export(crate::reports::Format::Html);
                    }
                    if ui.add(ghost("Обновить", p)).clicked() {
                        self.loading.insert("history");
                        self.jobs.push(super::worker::load_history(ui.ctx(), self.paths.clone()));
                    }
                });
            });
        });
        ui.add_space(10.0);
        if self.history.is_empty() {
            empty_state(
                ui,
                p,
                '\u{e81c}',
                "Записей пока нет",
                "Выполните проверку или исправление, чтобы здесь появилась история.",
            );
            return;
        }
        for item in self.history.iter().take(400) {
            Frame::new()
                .fill(p.panel)
                .stroke(Stroke::new(1.0_f32, p.line))
                .corner_radius(9)
                .inner_margin(Margin::symmetric(12, 7))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        dot(ui, if item.ok { p.green } else { p.red }, 7.0);
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - 150.0).max(200.0));
                            ui.label(RichText::new(&item.title).size(12.0).color(p.text));
                            if !item.detail.is_empty() {
                                ui.label(
                                    RichText::new(truncate(&item.detail, 220))
                                        .size(10.5)
                                        .color(p.muted),
                                );
                            }
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            small(ui, p, &item.time);
                        });
                    });
                });
            ui.add_space(3.0);
        }
    }

    fn page_settings(&mut self, ui: &mut egui::Ui, p: Palette) {
        section(ui, p, "Оформление", None);
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                for theme in [Theme::Dark, Theme::Light, Theme::System] {
                    if pill_button(ui, p, theme.label(), self.settings.theme == theme).clicked() {
                        self.settings.theme = theme;
                        self.theme_light = match theme {
                            Theme::Dark => false,
                            Theme::Light => true,
                            Theme::System => super::system_is_light(),
                        };
                        set_style(ui.ctx(), Palette::new(!self.theme_light));
                        self.save_settings();
                    }
                }
            });
        });
        ui.add_space(10.0);
        section(
            ui,
            p,
            "Режим обнаружения",
            Some("Определяет, насколько охотно база помечает программы нежелательными"),
        );
        for policy in [Policy::Strict, Policy::Balanced, Policy::Cautious] {
            let active = self.settings.policy == policy;
            Frame::new()
                .fill(if active { p.accent_soft } else { p.panel })
                .stroke(Stroke::new(
                    1.0_f32,
                    if active { p.accent } else { p.line },
                ))
                .corner_radius(11)
                .inner_margin(Margin::symmetric(13, 9))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let mut value = active;
                        if checkbox(ui, p, &mut value).clicked() {
                            self.settings.policy = policy;
                            self.save_settings();
                        }
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(policy.label())
                                    .size(12.5)
                                    .strong()
                                    .color(p.text),
                            );
                            small(ui, p, policy.description());
                        });
                    });
                });
            ui.add_space(4.0);
        }
        ui.add_space(10.0);
        section(ui, p, "Блок-листы HOSTS", Some("Выберите категории для скачивания и применения"));
        card(p).show(ui, |ui| {
            let mut blocklists = self.settings.blocklists;
            check_row(
                ui,
                p,
                "Реклама",
                "Домены рекламных сетей и баннеров",
                &mut blocklists.ads,
            );
            check_row(
                ui,
                p,
                "Трекеры",
                "Аналитика и слежение",
                &mut blocklists.trackers,
            );
            check_row(
                ui,
                p,
                "Фишинг",
                "Поддельные страницы входа",
                &mut blocklists.phishing,
            );
            check_row(
                ui,
                p,
                "Вредоносные домены",
                "Источники заражения и доставки",
                &mut blocklists.malware,
            );
            check_row(
                ui,
                p,
                "Нежелательное ПО",
                "Источники рекламных программ",
                &mut blocklists.pup,
            );
            if blocklists != self.settings.blocklists {
                self.settings.blocklists = blocklists;
                self.save_settings();
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.add(ghost("Обновить списки", p)).clicked() {
                    self.loading.insert("updates");
                    self.jobs.push(worker_update(ui.ctx(), self));
                }
                if ui.add(link("Открыть инструменты", p)).clicked() {
                    self.page = Page::Tools;
                    self.page_fade = 0.0;
                }
            });
        });
        ui.add_space(10.0);
        section(ui, p, "Исключения", Some("По одному пути или домену в строке"));
        card(p).show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut self.exclusions_text)
                    .hint_text("%USERPROFILE%\\Downloads\\важное\nexample.com")
                    .desired_rows(3)
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(6.0);
            if ui.add(primary("Сохранить исключения", p.accent)).clicked() {
                self.save_settings();
                self.toast("Настройки", "Исключения сохранены.", false);
            }
        });
        ui.add_space(10.0);
        section(
            ui,
            p,
            "Ключи проверки хешей",
            Some("Необязательно. Ключи хранятся локально с защитой DPAPI."),
        );
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add_sized(
                    [160.0, 26.0],
                    egui::Label::new(RichText::new("VirusTotal API").size(11.5).color(p.muted)),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.key_vt)
                        .password(true)
                        .hint_text("Ключ VirusTotal")
                        .desired_width(320.0),
                );
            });
            ui.horizontal(|ui| {
                ui.add_sized(
                    [160.0, 26.0],
                    egui::Label::new(RichText::new("abuse.ch Auth-Key").size(11.5).color(p.muted)),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.key_ab)
                        .password(true)
                        .hint_text("Ключ MalwareBazaar")
                        .desired_width(320.0),
                );
            });
            ui.add_space(6.0);
            if ui.add(ghost("Сохранить ключи", p)).clicked() {
                self.save_settings();
                self.toast("Настройки", "Ключи сохранены с защитой DPAPI.", false);
            }
        });
        ui.add_space(10.0);
        section(ui, p, "Поведение", None);
        card(p).show(ui, |ui| {
            let mut auto_update = self.settings.auto_update;
            check_row(
                ui,
                p,
                "Автоматически обновлять базы",
                "При наличии сети и запуске программы",
                &mut auto_update,
            );
            let mut restore = self.settings.create_restore_point;
            check_row(
                ui,
                p,
                "Предлагать точку восстановления",
                "Перед первым исправлением за сеанс",
                &mut restore,
            );
            let mut confirm = self.settings.confirm_destructive;
            check_row(
                ui,
                p,
                "Подтверждать опасные действия",
                "Рекомендуется оставить включённым",
                &mut confirm,
            );
            if auto_update != self.settings.auto_update
                || restore != self.settings.create_restore_point
                || confirm != self.settings.confirm_destructive
            {
                self.settings.auto_update = auto_update;
                self.settings.create_restore_point = restore;
                self.settings.confirm_destructive = confirm;
                self.save_settings();
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Максимум файлов при проверке").size(11.5).color(p.muted));
                let mut value = self.settings.scan_max_files;
                if ui
                    .add(
                        egui::DragValue::new(&mut value)
                            .range(5_000..=500_000)
                            .speed(1_000),
                    )
                    .changed()
                {
                    self.settings.scan_max_files = value;
                    self.save_settings();
                }
            });
        });
        ui.add_space(10.0);
        section(ui, p, "Программа", None);
        card(p).show(ui, |ui| {
            kv(ui, p, "Версия", crate::model::APP_VERSION);
            kv(ui, p, "Папка данных", &self.paths.data.display().to_string());
            kv(
                ui,
                p,
                "Права",
                if self.admin {
                    "Администратор"
                } else {
                    "Обычный пользователь"
                },
            );
            kv(
                ui,
                p,
                "База программ",
                &format!(
                    "{} · {} записей",
                    self.update_status.pup_version,
                    util::format_count(self.update_status.pup_count as u64)
                ),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if !self.admin && ui.add(primary("Перезапустить как администратор", p.accent)).clicked() {
                    match util::elevate_self(&self.paths.data) {
                        Ok(()) => ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close),
                        Err(e) => self.toast("Права администратора", e, true),
                    }
                }
                if ui.add(ghost("Открыть папку данных", p)).clicked() {
                    let _ = util::open_folder(&self.paths.data);
                }
                if ui.add(ghost("Открыть журнал", p)).clicked() {
                    let _ = util::open_path(&self.paths.log_file);
                }
                if ui.add(ghost("Проверить обновления", p)).clicked() {
                    self.loading.insert("updates");
                    self.jobs.push(worker_update(ui.ctx(), self));
                }
            });
        });
        if let Some(error) = &self.error {
            ui.add_space(8.0);
            ui.label(RichText::new(error).size(11.0).color(p.red));
        }
    }

    fn log_panel(&mut self, ui: &mut egui::Ui, p: Palette) {
        card(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Журнал").size(12.5).strong().color(p.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(link("Очистить", p)).clicked() {
                        self.log.clear();
                    }
                });
            });
            ScrollArea::vertical()
                .max_height(200.0)
                .id_salt("scan-log")
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for line in &self.log {
                        ui.label(
                            RichText::new(line)
                                .size(10.5)
                                .monospace()
                                .color(p.muted),
                        );
                    }
                });
        });
    }

    fn findings_panel(&mut self, ui: &mut egui::Ui, p: Palette, module: Option<Module>) {
        let list = self.filtered(module);
        let size: u64 = list.iter().map(|f| f.size).sum();
        let selected_count = list
            .iter()
            .filter(|f| self.selected.contains(&f.id))
            .count();
        let mut fix_selected = false;
        let mut select_all = false;
        let mut clear_all = false;
        Frame::new()
            .fill(p.panel)
            .stroke(Stroke::new(1.0_f32, p.line))
            .corner_radius(11)
            .inner_margin(Margin::symmetric(12, 9))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("Объектов: {}", list.len()))
                            .size(12.0)
                            .strong()
                            .color(p.text),
                    );
                    if size > 0 {
                        badge(ui, p, &util::format_bytes(size), p.accent);
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.filter)
                            .hint_text("Фильтр")
                            .desired_width(180.0),
                    );
                    egui::ComboBox::from_id_salt("severity-filter")
                        .selected_text(
                            self.severity_filter
                                .map(|s| s.label())
                                .unwrap_or("Все уровни"),
                        )
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(self.severity_filter.is_none(), "Все уровни")
                                .clicked()
                            {
                                self.severity_filter = None;
                            }
                            for severity in [
                                Severity::Critical,
                                Severity::High,
                                Severity::Medium,
                                Severity::Low,
                                Severity::Info,
                            ] {
                                if ui
                                    .selectable_label(
                                        self.severity_filter == Some(severity),
                                        severity.label(),
                                    )
                                    .clicked()
                                {
                                    self.severity_filter = Some(severity);
                                }
                            }
                        });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                selected_count > 0,
                                primary(
                                    format!("Исправить выбранное ({selected_count})"),
                                    p.accent,
                                ),
                            )
                            .clicked()
                        {
                            fix_selected = true;
                        }
                        if ui.add(ghost("Снять выбор", p)).clicked() {
                            clear_all = true;
                        }
                        if ui.add(ghost("Безопасное", p)).clicked() {
                            select_all = true;
                        }
                    });
                });
            });
        if fix_selected {
            let selected: Vec<Finding> = list
                .iter()
                .filter(|f| self.selected.contains(&f.id))
                .cloned()
                .collect();
            if selected.is_empty() {
                self.toast("Исправление", "Ничего не выбрано.", false);
            } else {
                let destructive = selected.iter().any(|f| f.action.destructive());
                self.confirm(Pending {
                    title: format!("Исправить объектов: {}", selected.len()),
                    body: format!(
                        "Будут выполнены действия: {}. {}{}",
                        selected
                            .iter()
                            .map(|f| f.action.label())
                            .collect::<std::collections::BTreeSet<_>>()
                            .into_iter()
                            .collect::<Vec<_>>()
                            .join(", "),
                        if destructive {
                            "Перед удалением создаются резервные копии, файлы перемещаются в карантин. "
                        } else {
                            ""
                        },
                        "Продолжить?"
                    ),
                    confirm: "Исправить".into(),
                    danger: destructive,
                    action: PendingAction::Findings(selected),
                });
            }
        }
        if select_all {
            for finding in &list {
                if finding.action != ActionKind::None && finding.safe {
                    self.selected.insert(finding.id.clone());
                }
            }
        }
        if clear_all {
            for finding in &list {
                self.selected.remove(&finding.id);
            }
        }
        ui.add_space(8.0);
        if list.is_empty() {
            empty_state(
                ui,
                p,
                '\u{e73e}',
                "Ничего не найдено",
                "Запустите проверку раздела или измените фильтр.",
            );
            return;
        }
        let mut toggle: Option<String> = None;
        let mut detail: Option<Finding> = None;
        let mut fix: Option<Finding> = None;
        for finding in &list {
            let mut checked = self.selected.contains(&finding.id);
            Frame::new()
                .fill(p.panel)
                .stroke(Stroke::new(1.0_f32, p.line))
                .corner_radius(10)
                .inner_margin(Margin::symmetric(11, 8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        if checkbox(ui, p, &mut checked).clicked() {
                            toggle = Some(finding.id.clone());
                        }
                        severity_chip(ui, p, finding.severity);
                        ui.vertical(|ui| {
                            ui.set_width((ui.available_width() - 230.0).max(200.0));
                            ui.label(
                                RichText::new(&finding.title)
                                    .size(12.0)
                                    .strong()
                                    .color(p.text),
                            );
                            if !finding.reason.is_empty() {
                                ui.label(
                                    RichText::new(truncate(&finding.reason, 220))
                                        .size(10.5)
                                        .color(p.muted),
                                );
                            }
                            if !finding.object.is_empty() {
                                ui.label(
                                    RichText::new(truncate(&finding.object, 120))
                                        .size(9.5)
                                        .color(p.muted),
                                );
                            }
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if finding.action != ActionKind::None
                                && ui.add(ghost(finding.action.label(), p)).clicked()
                            {
                                fix = Some(finding.clone());
                            }
                            if ui.add(link("Подробнее", p)).clicked() {
                                detail = Some(finding.clone());
                            }
                            if finding.size > 0 {
                                small(ui, p, util::format_bytes(finding.size));
                            }
                        });
                    });
                });
            ui.add_space(3.0);
        }
        if let Some(id) = toggle {
            if !self.selected.remove(&id) {
                self.selected.insert(id);
            }
        }
        if let Some(finding) = detail {
            self.detail = Some(finding);
        }
        if let Some(finding) = fix {
            let destructive = finding.action.destructive();
            self.confirm(Pending {
                title: finding.title.clone(),
                body: format!(
                    "{}\n\nДействие: {}.\n{}",
                    if finding.recommendation.is_empty() {
                        finding.reason.clone()
                    } else {
                        finding.recommendation.clone()
                    },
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
        }
    }
}

fn worker_update(ctx: &Context, app: &App) -> super::Job {
    super::worker::update_job(ctx, app.settings.clone(), app.paths.clone())
}

fn nav_item(ui: &mut egui::Ui, p: Palette, page: Page, active: bool, count: usize) -> bool {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(vec2(width, 34.0), Sense::click());
    if active {
        ui.painter().rect_filled(rect, 8, p.accent_soft);
        ui.painter().rect_filled(
            Rect::from_min_size(pos2(rect.left(), rect.top() + 8.0), vec2(3.0, 18.0)),
            2,
            p.accent,
        );
    } else if response.hovered() {
        ui.painter().rect_filled(rect, 8, p.hover);
    }
    let color = if active { p.accent } else { p.muted };
    ui.painter().text(
        pos2(rect.left() + 26.0, rect.center().y),
        Align2::CENTER_CENTER,
        page.icon().to_string(),
        icon_font(14.0),
        color,
    );
    ui.painter().text(
        pos2(rect.left() + 44.0, rect.center().y),
        Align2::LEFT_CENTER,
        page.label(),
        FontId::new(12.0, FontFamily::Proportional),
        if active { p.text } else { p.text },
    );
    if count > 0 {
        let text = count.to_string();
        let galley = ui.painter().layout_no_wrap(
            text,
            FontId::new(10.0, FontFamily::Proportional),
            p.text,
        );
        let badge_rect = Rect::from_center_size(
            pos2(rect.right() - 20.0, rect.center().y),
            vec2(galley.size().x + 12.0, 17.0),
        );
        ui.painter()
            .rect_filled(badge_rect, 8, p.accent.gamma_multiply(0.2));
        ui.painter().galley(
            badge_rect.center() - galley.size() / 2.0,
            galley,
            p.accent,
        );
    }
    response.clicked()
}

fn module_tile(ui: &mut egui::Ui, p: Palette, module: Module, count: usize, width: f32) -> bool {
    let (rect, response) = ui.allocate_exact_size(vec2(width, 82.0), Sense::click());
    let hovered = response.hovered();
    ui.painter().rect_filled(rect, 12, if hovered { p.hover } else { p.panel });
    ui.painter().rect_stroke(
        rect,
        12,
        Stroke::new(1.0_f32, if hovered { p.accent } else { p.line }),
        egui::StrokeKind::Inside,
    );
    let glyph = match module {
        Module::Junk => '\u{e74d}',
        Module::Uninstall => '\u{e71d}',
        Module::Pup => '\u{e72e}',
        Module::Malware => '\u{e7ba}',
        Module::Autostart => '\u{e945}',
        Module::Registry => '\u{e8a5}',
        Module::Browser => '\u{e774}',
        Module::Hosts => '\u{e90f}',
        Module::System => '\u{e80f}',
    };
    let color = match module {
        Module::Pup | Module::Autostart => p.yellow,
        Module::Malware => p.red,
        Module::Junk => p.accent,
        Module::Browser => p.purple,
        _ => p.green,
    };
    ui.painter().text(
        pos2(rect.left() + 20.0, rect.top() + 22.0),
        Align2::CENTER_CENTER,
        glyph.to_string(),
        icon_font(17.0),
        color,
    );
    ui.painter().text(
        pos2(rect.left() + 38.0, rect.top() + 22.0),
        Align2::LEFT_CENTER,
        module.label(),
        FontId::new(12.0, FontFamily::Proportional),
        p.text,
    );
    let hint = if count > 0 {
        format!("{count} объектов")
    } else {
        "Нет замечаний".to_string()
    };
    ui.painter().text(
        pos2(rect.left() + 20.0, rect.bottom() - 20.0),
        Align2::LEFT_CENTER,
        hint,
        FontId::new(10.5, FontFamily::Proportional),
        if count > 0 { color } else { p.muted },
    );
    response.clicked()
}

fn truncate(text: &str, limit: usize) -> String {
    let mut out: String = text.chars().take(limit).collect();
    if text.chars().count() > limit {
        out.push('…');
    }
    out
}

fn toggle_maximize(ctx: &Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(
        !ctx.input(|i| i.viewport().maximized.unwrap_or(false)),
    ));
}
