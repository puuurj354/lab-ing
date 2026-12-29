//! Lab-ing Design System: one shared set of building blocks (spacing scale, cards, key/value rows,
//! action buttons, copy chips, empty states) so every panel, modal and page feels like one product.
//!
//! Rules of thumb:
//! - Spacing only uses the 4 / 8 / 12 / 16 scale (`SP_XS` .. `SP_L`).
//! - One primary action per surface; everything else is `Neutral` / `Ghost`; destructive = `Danger`.
//! - Section labels are small, dim, upper-case; values are readable and monospace for technical data.

use crate::theme::{soft_badge, ThemePalette};
use egui::{Color32, CornerRadius, Margin, RichText, Sense, Stroke, Vec2};

pub const SP_XS: f32 = 4.0;
pub const SP_S: f32 = 8.0;
pub const SP_M: f32 = 12.0;
pub const SP_L: f32 = 16.0;
pub const PAGE_MAX_WIDTH: f32 = 1120.0;

/// Centered, scrollable page container with a calm maximum reading width so pages don't stretch
/// awkwardly across ultrawide monitors while staying fluid on compact windows.
pub fn page_scroll_container(
    ui: &mut egui::Ui,
    id: &str,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    egui::ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let avail_w = (ui.available_width() - 8.0).max(320.0);
            let target_w = avail_w.min(PAGE_MAX_WIDTH);
            let side_pad = ((avail_w - target_w) * 0.5).max(0.0);
            ui.horizontal(|ui| {
                if side_pad > 0.5 {
                    ui.add_space(side_pad);
                }
                ui.vertical(|ui| {
                    ui.set_width(target_w);
                    add_contents(ui);
                    ui.add_space(SP_L);
                });
            });
        });
}

/// Consistent page-level header with title, dim subtitle, and right-aligned actions.
pub fn page_header(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    title: &str,
    subtitle: &str,
    right_actions: impl FnOnce(&mut egui::Ui),
) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(title).size(20.0).strong().color(p.fg));
            if !subtitle.is_empty() {
                ui.label(RichText::new(subtitle).size(12.5).color(p.fg_dim));
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = SP_S;
            right_actions(ui);
        });
    });
    ui.add_space(SP_M);
}

/// Compact KPI summary card used in 3- or 4-column strips at the top of management pages.
pub fn stat_tile(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    label: &str,
    value: &str,
    sub: Option<&str>,
    accent: Color32,
) {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 11))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let (dr, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                ui.painter().circle_filled(dr.center(), 3.2, accent);
                ui.label(RichText::new(label).size(10.0).strong().color(p.fg_dim));
            });
            ui.add_space(SP_XS);
            ui.label(
                RichText::new(value)
                    .size(17.0)
                    .strong()
                    .color(p.readable_accent(accent)),
            );
            if let Some(s) = sub {
                ui.label(RichText::new(s).size(11.0).color(p.fg_dim));
            }
        });
}

/// Segmented pill tab bar matching the topbar mode switch aesthetic.
pub fn segmented_tabs<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    current: &mut T,
    items: &[(T, &str)],
) {
    egui::Frame::new()
        .fill(p.bg_elev_2)
        .stroke(Stroke::new(1.0_f32, p.border_strong))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                for &(val, label) in items {
                    let active = *current == val;
                    let fill = if active { p.primary } else { Color32::TRANSPARENT };
                    let text_col = if active { p.primary_fg } else { p.fg_muted };
                    let btn = egui::Button::new(RichText::new(label).size(12.0).strong().color(text_col))
                        .fill(fill)
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(6))
                        .min_size(Vec2::new(0.0, 26.0));
                    if ui.add(btn).clicked() {
                        *current = val;
                    }
                }
            });
        });
}

/// Tinted high-contrast callout banner for feedback, warnings, or helpful notes.
pub fn notice_banner(ui: &mut egui::Ui, p: &ThemePalette, text: &str, accent: Color32) {
    let bg = p.tint(accent, if p.is_dark() { 30 } else { 20 });
    let border = p.tint(accent, if p.is_dark() { 105 } else { 85 });
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new(text)
                    .size(12.0)
                    .strong()
                    .color(p.readable_accent(accent)),
            );
        });
}

/// Consistent uppercase column header row for data grids across all pages.
pub fn table_header_row(ui: &mut egui::Ui, p: &ThemePalette, headers: &[&str]) {
    for h in headers {
        ui.label(RichText::new(h.to_uppercase()).size(10.0).strong().color(p.fg_dim));
    }
    ui.end_row();
}

/// Rounded card with a clean title, optional subtitle, and custom right-side header widgets.
pub fn page_section_card(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    title: &str,
    subtitle: Option<&str>,
    right_header: impl FnOnce(&mut egui::Ui),
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new(title).size(14.5).strong().color(p.fg));
                    if let Some(sub) = subtitle {
                        ui.label(RichText::new(sub).size(12.0).color(p.fg_dim));
                    }
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = SP_S;
                    right_header(ui);
                });
            });
            ui.add_space(SP_S);
            let (sep_r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
            ui.painter().rect_filled(sep_r, 0.0, p.border);
            ui.add_space(SP_M);
            add_contents(ui);
        });
}

/// Rounded section container with an upper-case title and an optional status badge on the right.
pub fn section_card(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    title: &str,
    right_hint: Option<(&str, Color32)>,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(title).size(10.5).strong().color(p.fg_dim));
                if let Some((hint_txt, col)) = right_hint {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        soft_badge(ui, p, hint_txt, col);
                    });
                }
            });
            ui.add_space(SP_S - 2.0);
            add_contents(ui);
        });
}

/// Small upper-case divider heading used inside flat panels (e.g. the right Inspector).
pub fn section_heading(ui: &mut egui::Ui, p: &ThemePalette, text: &str) {
    ui.add_space(SP_M);
    ui.label(RichText::new(text).size(10.5).strong().color(p.fg_dim));
    ui.add_space(2.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, p.border);
    ui.add_space(SP_S - 2.0);
}

/// Painted LED status pill (e.g. ONLINE / POWERED OFF) with high-contrast text.
pub fn status_dot_pill(ui: &mut egui::Ui, p: &ThemePalette, label: &str, color: Color32, lit: bool) {
    let fg = if lit { p.readable_accent(color) } else { p.fg_muted };
    let bg = if lit {
        p.tint(color, if p.is_dark() { 38 } else { 26 })
    } else {
        p.bg_elev_2
    };
    let border = if lit {
        p.tint(color, if p.is_dark() { 115 } else { 85 })
    } else {
        p.border_strong
    };
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(99))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                ui.painter()
                    .circle_filled(dot_rect.center(), 3.2, if lit { color } else { p.fg_dim });
                ui.add(
                    egui::Label::new(RichText::new(label).size(11.0).strong().color(fg))
                        .wrap_mode(egui::TextWrapMode::Extend),
                );
            });
        });
}

/// Two-column key/value grid with consistent spacing. Use with [`kv_row`].
pub fn kv_grid(ui: &mut egui::Ui, id: &str, add_rows: impl FnOnce(&mut egui::Ui)) {
    egui::Grid::new(id)
        .num_columns(2)
        .spacing([14.0, 6.0])
        .show(ui, add_rows);
}

/// One row of a [`kv_grid`]: dim key on the left, readable value on the right.
pub fn kv_row(ui: &mut egui::Ui, p: &ThemePalette, key: &str, value: RichText) {
    ui.label(RichText::new(key).size(12.0).color(p.fg_dim));
    ui.label(value);
    ui.end_row();
}

/// Monospace technical value with a trailing Copy button. Returns `true` when copied.
pub fn copy_chip(ui: &mut egui::Ui, p: &ThemePalette, text: &str, accent: Color32) -> bool {
    let mut copied = false;
    ui.horizontal(|ui| {
        egui::Frame::new()
            .fill(p.term_bg)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(8, 4))
            .show(ui, |ui| {
                ui.label(RichText::new(text).monospace().size(11.5).color(p.readable_accent(accent)));
            });
        if ui.small_button("Copy").clicked() {
            ui.ctx().copy_text(text.to_string());
            copied = true;
        }
    });
    copied
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtnKind {
    /// Single most important action on a surface.
    Primary,
    /// Regular secondary action.
    Neutral,
    /// Low-emphasis action (links, tools).
    Ghost,
    /// Destructive action.
    Danger,
}

/// Unified action button. `full_width` stretches it across the available row (used in side panels).
pub fn action_button(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    label: &str,
    kind: BtnKind,
    full_width: bool,
) -> egui::Response {
    let (fill, stroke, text_col) = match kind {
        BtnKind::Primary => (p.primary, Stroke::new(1.0_f32, p.primary_hov), p.primary_fg),
        BtnKind::Neutral => (p.bg_elev_2, Stroke::new(1.0_f32, p.border_strong), p.fg),
        BtnKind::Ghost => (Color32::TRANSPARENT, Stroke::new(1.0_f32, p.border), p.fg_muted),
        BtnKind::Danger => (
            p.tint(p.danger, if p.is_dark() { 30 } else { 18 }),
            Stroke::new(1.0_f32, p.tint(p.danger, 120)),
            p.readable_accent(p.danger),
        ),
    };
    let width = if full_width { ui.available_width() } else { 0.0 };
    let btn = egui::Button::new(RichText::new(label).size(12.5).strong().color(text_col))
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(7))
        .min_size(Vec2::new(width, 28.0));
    ui.add(btn)
}

/// Centered, friendly empty-state block with a title and explanatory line.
pub fn empty_hint(ui: &mut egui::Ui, p: &ThemePalette, title: &str, body: &str) {
    ui.add_space(SP_L);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(title).size(14.0).strong().color(p.fg_muted));
        ui.add_space(SP_XS);
        ui.label(RichText::new(body).size(12.0).color(p.fg_dim));
    });
    ui.add_space(SP_L);
}

/// Shorthand: small dim caption line.
pub fn caption(ui: &mut egui::Ui, p: &ThemePalette, text: &str) {
    ui.label(RichText::new(text).size(11.0).color(p.fg_dim));
}
