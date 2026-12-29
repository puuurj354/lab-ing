use egui::{Color32, CornerRadius, Margin, Shadow, Stroke, Visuals};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ThemeMode {
    Day,
    Night,
}

#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub bg: Color32,
    pub bg_elev: Color32,
    pub bg_elev_2: Color32,
    pub bg_hover: Color32,
    pub surface: Color32,
    pub surface_2: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub fg: Color32,
    pub fg_muted: Color32,
    pub fg_dim: Color32,
    pub primary: Color32,
    pub primary_hov: Color32,
    pub primary_fg: Color32,
    pub accent: Color32,
    pub warn: Color32,
    pub danger: Color32,
    pub info: Color32,
    pub violet: Color32,
    pub grid_line: Color32,
    pub canvas_bg: Color32,
    pub term_bg: Color32,
    pub term_fg: Color32,
    pub term_prompt: Color32,
}

impl ThemePalette {
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Day => Self {
                bg: Color32::from_rgb(0xE2, 0xE8, 0xF1),
                bg_elev: Color32::from_rgb(0xFF, 0xFF, 0xFF),
                bg_elev_2: Color32::from_rgb(0xDD, 0xE5, 0xF1),
                bg_hover: Color32::from_rgb(0xD6, 0xE0, 0xF0),
                surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),
                surface_2: Color32::from_rgb(0xE6, 0xEC, 0xF4),
                border: Color32::from_rgb(0xB9, 0xC7, 0xDE),
                border_strong: Color32::from_rgb(0x93, 0xA6, 0xC6),
                fg: Color32::from_rgb(0x05, 0x08, 0x0F),
                fg_muted: Color32::from_rgb(0x1E, 0x29, 0x3B),
                fg_dim: Color32::from_rgb(0x33, 0x41, 0x55),
                primary: Color32::from_rgb(0x25, 0x63, 0xEB),
                primary_hov: Color32::from_rgb(0x1D, 0x4E, 0xD8),
                primary_fg: Color32::WHITE,
                accent: Color32::from_rgb(0x05, 0x96, 0x69),
                warn: Color32::from_rgb(0xD9, 0x77, 0x06),
                danger: Color32::from_rgb(0xDC, 0x26, 0x26),
                info: Color32::from_rgb(0x08, 0x91, 0xB2),
                violet: Color32::from_rgb(0x7C, 0x3A, 0xED),
                grid_line: Color32::from_rgba_unmultiplied(15, 23, 42, 22),
                canvas_bg: Color32::from_rgb(0xF8, 0xFA, 0xFC),
                term_bg: Color32::from_rgb(0x0F, 0x17, 0x2A),
                term_fg: Color32::from_rgb(0xE2, 0xE8, 0xF0),
                term_prompt: Color32::from_rgb(0x38, 0xBD, 0xF8),
            },
            ThemeMode::Night => Self {
                bg: Color32::from_rgb(0x0B, 0x0F, 0x1A),
                bg_elev: Color32::from_rgb(0x11, 0x18, 0x27),
                bg_elev_2: Color32::from_rgb(0x18, 0x22, 0x35),
                bg_hover: Color32::from_rgb(0x1F, 0x2B, 0x42),
                surface: Color32::from_rgb(0x14, 0x1C, 0x2E),
                surface_2: Color32::from_rgb(0x1B, 0x25, 0x3A),
                border: Color32::from_rgb(0x28, 0x33, 0x48),
                border_strong: Color32::from_rgb(0x38, 0x46, 0x62),
                fg: Color32::from_rgb(0xEC, 0xF0, 0xF7),
                fg_muted: Color32::from_rgb(0xB3, 0xBD, 0xD0),
                fg_dim: Color32::from_rgb(0x88, 0x96, 0xAE),
                primary: Color32::from_rgb(0x3B, 0x82, 0xF6),
                primary_hov: Color32::from_rgb(0x25, 0x63, 0xEB),
                primary_fg: Color32::WHITE,
                accent: Color32::from_rgb(0x10, 0xB9, 0x81),
                warn: Color32::from_rgb(0xF5, 0x9E, 0x0B),
                danger: Color32::from_rgb(0xEF, 0x44, 0x44),
                info: Color32::from_rgb(0x06, 0xB6, 0xD4),
                violet: Color32::from_rgb(0xA7, 0x8B, 0xFA),
                grid_line: Color32::from_rgba_unmultiplied(255, 255, 255, 14),
                canvas_bg: Color32::from_rgb(0x0D, 0x13, 0x21),
                term_bg: Color32::from_rgb(0x08, 0x0C, 0x14),
                term_fg: Color32::from_rgb(0xE6, 0xEA, 0xF2),
                term_prompt: Color32::from_rgb(0x60, 0xA5, 0xFA),
            },
        }
    }

    pub fn is_dark(&self) -> bool {
        self.bg.r() < 128
    }

    /// Returns a high-contrast readable foreground shade of `color` on tinted dark/light surfaces.
    pub fn readable_accent(&self, color: Color32) -> Color32 {
        if self.is_dark() {
            self.blend(color, Color32::WHITE, 0.42)
        } else {
            self.blend(color, Color32::BLACK, 0.12)
        }
    }

    pub fn tint(&self, color: Color32, alpha: u8) -> Color32 {
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
    }

    pub fn blend(&self, base: Color32, over: Color32, factor: f32) -> Color32 {
        mix_color(base, over, factor)
    }
}

/// Linear RGB blend of `base` toward `over` by `factor` (0.0..=1.0).
pub fn mix_color(base: Color32, over: Color32, factor: f32) -> Color32 {
    let f = factor.clamp(0.0, 1.0);
    let r = (base.r() as f32 * (1.0 - f) + over.r() as f32 * f).round() as u8;
    let g = (base.g() as f32 * (1.0 - f) + over.g() as f32 * f).round() as u8;
    let b = (base.b() as f32 * (1.0 - f) + over.b() as f32 * f).round() as u8;
    Color32::from_rgb(r, g, b)
}

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let p = ThemePalette::for_mode(mode);
    let mut visuals = match mode {
        ThemeMode::Day => Visuals::light(),
        ThemeMode::Night => Visuals::dark(),
    };

    visuals.panel_fill = p.bg;
    visuals.window_fill = p.bg_elev;
    visuals.extreme_bg_color = p.surface_2;
    visuals.faint_bg_color = p.bg_elev_2;
    visuals.override_text_color = Some(p.fg);
    visuals.hyperlink_color = p.primary;
    visuals.warn_fg_color = p.warn;
    visuals.error_fg_color = p.danger;

    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.window_stroke = Stroke::new(1.0_f32, p.border_strong);
    visuals.window_shadow = Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: Color32::from_rgba_unmultiplied(0, 0, 0, if mode == ThemeMode::Day { 38 } else { 95 }),
    };

    visuals.widgets.noninteractive.bg_fill = p.surface;
    visuals.widgets.noninteractive.weak_bg_fill = p.bg_elev;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.fg);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(7);

    visuals.widgets.inactive.bg_fill = p.bg_elev;
    visuals.widgets.inactive.weak_bg_fill = p.bg_elev_2;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.fg_muted);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(7);

    visuals.widgets.hovered.bg_fill = p.bg_hover;
    visuals.widgets.hovered.weak_bg_fill = p.bg_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.primary);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.2_f32, p.fg);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(7);

    visuals.widgets.active.bg_fill = p.primary;
    visuals.widgets.active.weak_bg_fill = p.primary;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.primary_hov);
    visuals.widgets.active.fg_stroke = Stroke::new(1.2_f32, p.primary_fg);
    visuals.widgets.active.corner_radius = CornerRadius::same(7);

    visuals.selection.bg_fill = p.tint(p.primary, 48);
    visuals.selection.stroke = Stroke::new(1.0_f32, p.primary);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    // Typography scale: calmer, more readable hierarchy (Heading < Body < Mono)
    style.text_styles.insert(egui::TextStyle::Heading, egui::FontId::new(16.0, egui::FontFamily::Proportional));
    style.text_styles.insert(egui::TextStyle::Body, egui::FontId::new(13.5, egui::FontFamily::Proportional));
    style.text_styles.insert(egui::TextStyle::Button, egui::FontId::new(13.0, egui::FontFamily::Proportional));
    style.text_styles.insert(egui::TextStyle::Small, egui::FontId::new(11.5, egui::FontFamily::Proportional));
    style.text_styles.insert(egui::TextStyle::Monospace, egui::FontId::new(12.5, egui::FontFamily::Monospace));
    // Spacing scale: 4 / 8 / 12 — more breathing room between controls
    style.spacing.item_spacing = egui::vec2(8.0, 7.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.interact_size.y = 28.0;
    style.spacing.window_margin = Margin::same(14);
    style.spacing.indent = 16.0;
    style.spacing.menu_margin = Margin::same(8);
    ctx.set_style(style);
}

pub fn card_frame(p: &ThemePalette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
}

/// Theme-aware pill badge. Foreground is automatically lifted (dark mode) or deepened (day mode)
/// so text stays readable on tinted backgrounds without every call site worrying about contrast.
pub fn badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    let dark = ui.visuals().dark_mode;
    let readable = if dark {
        mix_color(fg, Color32::WHITE, 0.42)
    } else {
        mix_color(fg, Color32::BLACK, 0.12)
    };
    let pill = egui::Button::new(egui::RichText::new(text).size(11.0).strong().color(readable))
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 90)))
        .corner_radius(CornerRadius::same(99))
        .wrap_mode(egui::TextWrapMode::Extend)
        .sense(egui::Sense::hover());
    ui.add(pill);
}

/// High-contrast semantic pill badge that automatically adapts foreground luminance for Day & Night themes.
/// Uses an atomic non-wrapping widget so `horizontal_wrapped` wraps the entire badge cleanly.
pub fn soft_badge(ui: &mut egui::Ui, p: &ThemePalette, text: &str, color: Color32) {
    let fg = p.readable_accent(color);
    let bg = p.tint(color, if p.is_dark() { 38 } else { 26 });
    let border = p.tint(color, if p.is_dark() { 110 } else { 85 });
    let pill = egui::Button::new(egui::RichText::new(text).size(11.0).strong().color(fg))
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(99))
        .wrap_mode(egui::TextWrapMode::Extend)
        .sense(egui::Sense::hover());
    ui.add(pill);
}

pub fn primary_button(ui: &mut egui::Ui, p: &ThemePalette, label: &str) -> egui::Response {
    let btn = egui::Button::new(egui::RichText::new(label).color(p.primary_fg).strong().size(12.5))
        .fill(p.primary)
        .stroke(Stroke::new(1.0_f32, p.primary_hov))
        .corner_radius(CornerRadius::same(7))
        .min_size(egui::vec2(0.0, 28.0));
    ui.add(btn)
}

pub fn danger_button(ui: &mut egui::Ui, p: &ThemePalette, label: &str) -> egui::Response {
    let btn = egui::Button::new(egui::RichText::new(label).color(Color32::WHITE).strong().size(12.5))
        .fill(p.danger)
        .stroke(Stroke::new(1.0_f32, p.danger))
        .corner_radius(CornerRadius::same(7))
        .min_size(egui::vec2(0.0, 28.0));
    ui.add(btn)
}

pub fn subtle_button(ui: &mut egui::Ui, p: &ThemePalette, label: &str, active: bool) -> egui::Response {
    let (fill, stroke, text_col) = if active {
        (
            p.tint(p.primary, if p.is_dark() { 54 } else { 30 }),
            Stroke::new(1.0_f32, p.primary),
            p.readable_accent(p.primary),
        )
    } else {
        (p.bg_elev, Stroke::new(1.0_f32, p.border_strong), p.fg_muted)
    };
    let btn = egui::Button::new(egui::RichText::new(label).color(text_col).strong().size(12.0))
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(7))
        .min_size(egui::vec2(0.0, 28.0));
    ui.add(btn)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luma(c: Color32) -> f32 {
        0.2126 * (c.r() as f32) + 0.7152 * (c.g() as f32) + 0.0722 * (c.b() as f32)
    }

    #[test]
    fn readable_accent_boosts_contrast_in_night_and_day_modes() {
        let night = ThemePalette::for_mode(ThemeMode::Night);
        let day = ThemePalette::for_mode(ThemeMode::Day);

        for accent in [night.primary, night.accent, night.warn, night.danger, night.violet, night.info] {
            let lifted = night.readable_accent(accent);
            assert!(
                luma(lifted) > luma(night.surface) + 95.0,
                "Night readable_accent {:?} should be clearly brighter than surface {:?}",
                lifted,
                night.surface
            );
        }

        for accent in [day.primary, day.accent, day.warn, day.danger, day.violet, day.info] {
            let deepened = day.readable_accent(accent);
            assert!(
                luma(day.surface) > luma(deepened) + 75.0,
                "Day readable_accent {:?} should be clearly darker than surface {:?}",
                deepened,
                day.surface
            );
        }
    }
}
