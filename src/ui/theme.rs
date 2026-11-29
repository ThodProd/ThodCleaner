use crate::model::Severity;
use eframe::egui::{
    self, Align2, Button, Color32, Context, FontData, FontDefinitions, FontFamily, FontId, Frame,
    Margin, Pos2, Rect, Response, RichText, Sense, Stroke, StrokeKind, Ui, Vec2, pos2, vec2,
};

#[derive(Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub canvas: Color32,
    pub sidebar: Color32,
    pub panel: Color32,
    pub panel2: Color32,
    pub line: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub green: Color32,
    pub yellow: Color32,
    pub red: Color32,
    pub purple: Color32,
    pub hover: Color32,
}

impl Palette {
    pub fn new(dark: bool) -> Self {
        let c = |rgb: u32| Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8);
        if dark {
            Self {
                dark,
                canvas: c(0x0b0e13),
                sidebar: c(0x0f131a),
                panel: c(0x141a23),
                panel2: c(0x18202b),
                line: c(0x232c3a),
                text: c(0xe8edf5),
                muted: c(0x8a97ab),
                accent: c(0x4c8dff),
                accent_soft: c(0x1a2a45),
                green: c(0x34d399),
                yellow: c(0xf5b544),
                red: c(0xf87171),
                purple: c(0xa78bfa),
                hover: c(0x1b2431),
            }
        } else {
            Self {
                dark,
                canvas: c(0xeef2f8),
                sidebar: c(0xffffff),
                panel: c(0xffffff),
                panel2: c(0xf6f8fc),
                line: c(0xdde4ef),
                text: c(0x101722),
                muted: c(0x5c6a7e),
                accent: c(0x2563eb),
                accent_soft: c(0xe4edff),
                green: c(0x059669),
                yellow: c(0xb45309),
                red: c(0xdc2626),
                purple: c(0x7c3aed),
                hover: c(0xf0f4fa),
            }
        }
    }

    pub fn severity(self, severity: Severity) -> Color32 {
        match severity {
            Severity::Critical => self.red,
            Severity::High => Color32::from_rgb(0xf9, 0x73, 0x16),
            Severity::Medium => self.yellow,
            Severity::Low => self.accent,
            Severity::Info => self.muted,
        }
    }
}

pub fn set_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    if let Some(root) = std::env::var_os("WINDIR") {
        let folder = std::path::Path::new(&root).join("Fonts");
        if let Ok(font) = std::fs::read(folder.join("segoeui.ttf")) {
            fonts
                .font_data
                .insert("segoe".into(), FontData::from_owned(font).into());
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "segoe".into());
        }
        if let Ok(font) = std::fs::read(folder.join("segmdl2.ttf")) {
            fonts
                .font_data
                .insert("mdl".into(), FontData::from_owned(font).into());
            fonts
                .families
                .insert(FontFamily::Name("windows-icons".into()), vec!["mdl".into()]);
        }
        if let Ok(font) = std::fs::read(folder.join("seguisym.ttf")) {
            fonts.font_data.insert(
                "segoe-symbol".into(),
                FontData::from_owned(font).into(),
            );
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .push("segoe-symbol".into());
        }
    }
    if !fonts
        .families
        .contains_key(&FontFamily::Name("windows-icons".into()))
    {
        fonts.families.insert(
            FontFamily::Name("windows-icons".into()),
            fonts.families[&FontFamily::Proportional].clone(),
        );
    }
    ctx.set_fonts(fonts);
}

pub fn set_style(ctx: &Context, p: Palette) {
    let theme = if p.dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };
    ctx.set_theme(theme);
    ctx.style_mut_of(theme, |style| {
        style.visuals.override_text_color = Some(p.text);
        style.visuals.panel_fill = p.canvas;
        style.visuals.window_fill = p.panel;
        style.visuals.window_stroke = Stroke::new(1.0_f32, p.line);
        style.visuals.extreme_bg_color = p.panel2;
        style.visuals.faint_bg_color = p.panel2;
        style.visuals.widgets.noninteractive.bg_fill = p.panel;
        style.visuals.widgets.inactive.bg_fill = p.panel2;
        style.visuals.widgets.inactive.weak_bg_fill = p.panel2;
        style.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.line);
        style.visuals.widgets.hovered.bg_fill = p.hover;
        style.visuals.widgets.hovered.weak_bg_fill = p.hover;
        style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent);
        style.visuals.widgets.active.bg_fill = p.accent_soft;
        style.visuals.widgets.active.weak_bg_fill = p.accent_soft;
        style.visuals.selection.bg_fill = p.accent.gamma_multiply(0.35);
        style.visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
        style.spacing.item_spacing = vec2(8.0, 8.0);
        style.spacing.button_padding = vec2(12.0, 7.0);
        style.spacing.interact_size.y = 30.0;
        style.text_styles = [
            (
                egui::TextStyle::Heading,
                FontId::new(19.0, FontFamily::Proportional),
            ),
            (
                egui::TextStyle::Body,
                FontId::new(13.0, FontFamily::Proportional),
            ),
            (
                egui::TextStyle::Monospace,
                FontId::new(12.0, FontFamily::Monospace),
            ),
            (
                egui::TextStyle::Button,
                FontId::new(13.0, FontFamily::Proportional),
            ),
            (
                egui::TextStyle::Small,
                FontId::new(11.0, FontFamily::Proportional),
            ),
        ]
        .into();
    });
}

pub fn icon(ch: char, size: f32) -> RichText {
    RichText::new(ch.to_string()).font(FontId::new(size, FontFamily::Name("windows-icons".into())))
}

pub fn card(p: Palette) -> Frame {
    Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0_f32, p.line))
        .corner_radius(14)
        .inner_margin(Margin::same(16))
}

pub fn card_soft(p: Palette) -> Frame {
    Frame::new()
        .fill(p.panel2)
        .stroke(Stroke::new(1.0_f32, p.line))
        .corner_radius(12)
        .inner_margin(Margin::same(14))
}

pub fn primary(text: impl Into<String>, color: Color32) -> Button<'static> {
    Button::new(
        RichText::new(text.into())
            .color(Color32::WHITE)
            .font(FontId::new(13.0, FontFamily::Proportional)),
    )
    .fill(color)
    .stroke(Stroke::NONE)
    .corner_radius(9)
    .min_size(vec2(0.0, 36.0))
}

pub fn ghost(text: impl Into<String>, p: Palette) -> Button<'static> {
    Button::new(
        RichText::new(text.into())
            .color(p.text)
            .font(FontId::new(13.0, FontFamily::Proportional)),
    )
    .fill(p.panel2)
    .stroke(Stroke::new(1.0_f32, p.line))
    .corner_radius(9)
    .min_size(vec2(0.0, 34.0))
}

pub fn danger(text: impl Into<String>, p: Palette) -> Button<'static> {
    Button::new(
        RichText::new(text.into())
            .color(Color32::WHITE)
            .font(FontId::new(13.0, FontFamily::Proportional)),
    )
    .fill(p.red)
    .stroke(Stroke::NONE)
    .corner_radius(9)
    .min_size(vec2(0.0, 34.0))
}

pub fn link(text: impl Into<String>, p: Palette) -> Button<'static> {
    Button::new(
        RichText::new(text.into())
            .color(p.accent)
            .font(FontId::new(12.5, FontFamily::Proportional)),
    )
    .frame(false)
}

pub fn badge(ui: &mut Ui, p: Palette, text: &str, color: Color32) {
    let galley = ui.painter().layout_no_wrap(
        text.to_string(),
        FontId::new(11.0, FontFamily::Proportional),
        color,
    );
    let size = vec2(galley.size().x + 14.0, 20.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, 10, color.gamma_multiply(0.16));
    let pos = rect.center() - galley.size() / 2.0;
    ui.painter().galley(pos, galley, color);
    let _ = p;
}

pub fn dot(ui: &mut Ui, color: Color32, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter().circle_filled(rect.center(), size / 2.0, color);
}

pub fn divider(ui: &mut Ui, p: Palette) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(width, 1.0), Sense::hover());
    ui.painter().rect_filled(rect, 0, p.line);
}

pub fn section(ui: &mut Ui, p: Palette, title: &str, subtitle: Option<&str>) {
    ui.add_space(4.0);
    ui.label(
        RichText::new(title)
            .size(15.0)
            .strong()
            .color(p.text),
    );
    if let Some(subtitle) = subtitle {
        ui.label(RichText::new(subtitle).size(12.0).color(p.muted));
    }
    ui.add_space(2.0);
}

pub fn kv(ui: &mut Ui, p: Palette, key: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [150.0, 18.0],
            egui::Label::new(RichText::new(key).size(12.0).color(p.muted)).halign(egui::Align::LEFT),
        );
        ui.label(RichText::new(value).size(12.0).color(p.text));
    });
}

pub fn ring(ui: &mut Ui, size: f32, fraction: f32, color: Color32, track: Color32) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let center = rect.center();
    let radius = size / 2.0 - 5.0;
    let thickness = 5.0_f32;
    let painter = ui.painter();
    painter.circle_stroke(center, radius, Stroke::new(thickness, track));
    let fraction = fraction.clamp(0.0, 1.0);
    if fraction > 0.001 {
        let steps = ((fraction * 96.0).ceil() as usize).max(3);
        let start = -std::f32::consts::FRAC_PI_2;
        let sweep = fraction * std::f32::consts::TAU;
        let mut previous = center + vec2(radius, 0.0);
        for step in 1..=steps {
            let angle = start + sweep * (step as f32 / steps as f32);
            let point = center + vec2(angle.cos(), angle.sin()) * radius;
            painter.line_segment([previous, point], Stroke::new(thickness, color));
            previous = point;
        }
    }
    painter.text(
        center,
        Align2::CENTER_CENTER,
        format!("{:.0}%", fraction * 100.0),
        FontId::new(12.0, FontFamily::Proportional),
        color,
    );
    response
}

pub fn icon_tile(ui: &mut Ui, color: Color32, glyph: char, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter()
        .rect_filled(rect, (size * 0.28) as u8, color.gamma_multiply(0.16));
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        glyph.to_string(),
        FontId::new(size * 0.42, FontFamily::Name("windows-icons".into())),
        color,
    );
}

pub fn empty_state(ui: &mut Ui, p: Palette, glyph: char, title: &str, hint: &str) {
    ui.add_space(28.0);
    ui.vertical_centered(|ui| {
        ui.painter().text(
            ui.cursor().min + vec2(ui.available_width() / 2.0, 0.0),
            Align2::CENTER_TOP,
            glyph.to_string(),
            FontId::new(30.0, FontFamily::Name("windows-icons".into())),
            p.muted,
        );
        ui.add_space(40.0);
        ui.label(RichText::new(title).size(14.0).strong().color(p.text));
        ui.label(RichText::new(hint).size(12.0).color(p.muted));
    });
    ui.add_space(28.0);
}

pub fn severity_chip(ui: &mut Ui, p: Palette, severity: Severity) {
    badge(ui, p, severity.label(), p.severity(severity));
}

pub fn checkbox(ui: &mut Ui, p: Palette, checked: &mut bool) -> Response {
    let size = 18.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let color = if *checked { p.accent } else { p.line };
    ui.painter().rect_stroke(
        rect.shrink(1.0),
        5,
        Stroke::new(1.5_f32, color),
        StrokeKind::Inside,
    );
    if *checked {
        ui.painter().rect_filled(rect.shrink(1.0), 5, p.accent);
        let c = rect.center();
        ui.painter().line_segment(
            [c + vec2(-4.0, 0.0), c + vec2(-1.0, 3.0)],
            Stroke::new(1.8_f32, Color32::WHITE),
        );
        ui.painter().line_segment(
            [c + vec2(-1.0, 3.0), c + vec2(4.5, -3.0)],
            Stroke::new(1.8_f32, Color32::WHITE),
        );
    }
    if response.clicked() {
        *checked = !*checked;
    }
    response
}

pub fn pill_button(ui: &mut Ui, p: Palette, text: &str, active: bool) -> Response {
    let color = if active { Color32::WHITE } else { p.muted };
    let button = Button::new(RichText::new(text).size(12.0).color(color))
        .fill(if active { p.accent } else { p.panel2 })
        .stroke(Stroke::new(1.0_f32, if active { p.accent } else { p.line }))
        .corner_radius(14)
        .min_size(vec2(0.0, 26.0));
    ui.add(button)
}

pub fn centered(ui: &mut Ui, width: f32, add: impl FnOnce(&mut Ui)) {
    let available = ui.available_width();
    let pad = ((available - width) / 2.0).max(0.0);
    ui.horizontal(|ui| {
        ui.add_space(pad);
        ui.allocate_ui(vec2(width, ui.available_height()), add);
    });
}

pub fn wrap_text(ui: &mut Ui, p: Palette, text: &str, size: f32) {
    ui.label(RichText::new(text).size(size).color(p.muted));
}

pub fn pos_rect(rect: Rect, offset: Vec2) -> Pos2 {
    pos2(rect.min.x + offset.x, rect.min.y + offset.y)
}
