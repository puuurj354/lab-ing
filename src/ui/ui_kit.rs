//! Lab-ing Design System: one shared set of building blocks (spacing scale, cards, key/value rows,
//! action buttons, copy chips, empty states) so every panel, modal and page feels like one product.
//!
//! Rules of thumb:
//! - Spacing only uses the 4 / 8 / 12 / 16 scale (`SP_XS` .. `SP_L`).
//! - One primary action per surface; everything else is `Neutral` / `Ghost`; destructive = `Danger`.
//! - Section labels are small, dim, upper-case; values are readable and monospace for technical data.

use crate::ui::theme::{soft_badge, ThemePalette};
use egui::{Align2, Color32, CornerRadius, FontId, Margin, Pos2, Rect, RichText, Sense, Shape, Stroke, StrokeKind, Vec2};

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

/// Guest readiness of a running VM: booting (amber), ready (green) or unverified (grey).
pub fn guest_readiness_pill(ui: &mut egui::Ui, p: &ThemePalette, s: &crate::infra::qemu_engine::GuestStatus) {
    use crate::infra::qemu_engine::GuestReadiness::*;
    match s.state {
        Booting => status_dot_pill(ui, p, &format!("Guest booting · {}s", s.uptime.as_secs()), p.warn, true),
        Ready => status_dot_pill(ui, p, "Guest ready", p.accent, true),
        Unverified => status_dot_pill(ui, p, "Guest unverified", p.fg_dim, false),
    }
}

/// Section header that folds its body. The open/closed state is remembered per section title
/// (shared across devices), and `summary` stays visible on the right while folded.
pub fn collapsible_section(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    title: &str,
    summary: &str,
    default_open: bool,
    add_body: impl FnOnce(&mut egui::Ui),
) {
    let id = ui.make_persistent_id(("labing_section", title));
    let mut open = ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(default_open);
    ui.add_space(SP_M);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 24.0), Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    if resp.clicked() {
        open = !open;
        ui.ctx().data_mut(|d| d.insert_temp(id, open));
    }
    let col = if resp.hovered() { p.fg } else { p.fg_dim };
    let c = rect.left_center() + Vec2::new(7.0, 0.0);
    let tri = if open {
        vec![c + Vec2::new(-4.0, -2.0), c + Vec2::new(4.0, -2.0), c + Vec2::new(0.0, 3.0)]
    } else {
        vec![c + Vec2::new(-2.0, -4.0), c + Vec2::new(-2.0, 4.0), c + Vec2::new(3.0, 0.0)]
    };
    ui.painter().add(egui::Shape::convex_polygon(tri, col, Stroke::NONE));
    ui.painter().text(
        rect.left_center() + Vec2::new(18.0, 0.0),
        egui::Align2::LEFT_CENTER,
        title,
        egui::FontId::proportional(10.5),
        col,
    );
    if !summary.is_empty() {
        ui.painter().text(
            rect.right_center() - Vec2::new(2.0, 0.0),
            egui::Align2::RIGHT_CENTER,
            summary,
            egui::FontId::proportional(10.5),
            p.fg_dim,
        );
    }
    ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0_f32, p.border));
    if open {
        ui.add_space(SP_S - 2.0);
        add_body(ui);
    }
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

// =============================================================================
// Shared crisp vector icon system (no font-emoji fallback quirks on Linux)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiIcon {
    Monitor,
    Terminal,
    Ssh,
    Key,
    Info,
    Sliders,
    Edit,
    Play,
    Power,
    Refresh,
    Wipe,
    Trash,
    Cable,
    Capture,
    Cpu,
    Save,
    Layers,
    Route,
    Shield,
    Server,
    Globe,
    Gauge,
    Download,
    Radar,
    Wifi,
    Zap,
    Grid,
    Cube,
    Plus,
    FileText,
    Fiber,
    AlignRow,
    AlignCol,
}

/// Maps a human-readable tool label (e.g. from Tickets or Catalog packs) to a consistent icon & accent.
pub fn icon_for_tool_name(name: &str, p: &ThemePalette) -> (UiIcon, Color32) {
    let low = name.to_ascii_lowercase();
    if low.contains("wireshark") || low.contains("capture") || low.contains("pcap") {
        (UiIcon::Capture, p.info)
    } else if low.contains("vlsm") || low.contains("ipam") || low.contains("subnet") || low.contains("address") {
        (UiIcon::Grid, p.info)
    } else if low.contains("firewall") || low.contains("acl") {
        (UiIcon::Shield, p.danger)
    } else if low.contains("packet flow") || low.contains("traceroute") || low.contains("trace") || low.contains("route") {
        (UiIcon::Route, p.primary)
    } else if low.contains("ping") {
        (UiIcon::Capture, p.accent)
    } else if low.contains("dhcp") || low.contains("dns") {
        (UiIcon::Server, p.info)
    } else if low.contains("bgp") || low.contains("ospf") || low.contains("nat") {
        (UiIcon::Globe, p.violet)
    } else if low.contains("chaos") || low.contains("failover") {
        (UiIcon::Zap, p.warn)
    } else if low.contains("iperf") || low.contains("traffic") || low.contains("throughput") || low.contains("benchmark") {
        (UiIcon::Gauge, p.accent)
    } else if low.contains("download") {
        (UiIcon::Download, p.info)
    } else if low.contains("nmap") || low.contains("scan") {
        (UiIcon::Radar, p.warn)
    } else if low.contains("wifi") || low.contains("wi-fi") || low.contains("rf") || low.contains("heatmap") || low.contains("antenna") {
        (UiIcon::Wifi, p.violet)
    } else if low.contains("otdr") || low.contains("pon") || low.contains("ftth") || low.contains("fiber") || low.contains("optical") {
        (UiIcon::Fiber, Color32::from_rgb(0xEA, 0xB3, 0x08))
    } else if low.contains("3d") || low.contains("building") {
        (UiIcon::Cube, p.violet)
    } else if low.contains("floor") || low.contains("vlan") || low.contains("zone") {
        (UiIcon::Layers, p.violet)
    } else if low.contains("console") || low.contains("cli") || low.contains("terminal") || low.contains("shell") {
        (UiIcon::Terminal, p.accent)
    } else if low.contains("ssh") {
        (UiIcon::Ssh, p.info)
    } else if low.contains("proxmox") || low.contains("panel") || low.contains("desktop") {
        (UiIcon::Monitor, p.violet)
    } else if low.contains("snapshot") || low.contains("save") {
        (UiIcon::Save, p.primary)
    } else if low.contains("quick config") || low.contains("config") {
        (UiIcon::Sliders, p.primary)
    } else {
        (UiIcon::Info, p.info)
    }
}

/// Renders a crisp vector icon centered at `c` (`scale = 1.0` ≈ 13×13 logical px).
pub fn draw_ui_icon(painter: &egui::Painter, icon: UiIcon, c: Pos2, col: Color32) {
    draw_ui_icon_scaled(painter, icon, c, 1.0, col);
}

pub fn draw_ui_icon_scaled(
    painter: &egui::Painter,
    icon: UiIcon,
    c: Pos2,
    scale: f32,
    col: Color32,
) {
    let sc = scale.clamp(0.6, 1.8);
    let sw = (1.45 * sc).max(1.1);
    let s = Stroke::new(sw, col);
    let pt = |x: f32, y: f32| c + Vec2::new(x * sc, y * sc);
    let seg = |a: (f32, f32), b: (f32, f32)| {
        painter.line_segment([pt(a.0, a.1), pt(b.0, b.1)], s);
    };
    let box_at = |dx: f32, dy: f32, w: f32, h: f32, r: u8| {
        Rect::from_center_size(pt(dx, dy), Vec2::new(w * sc, h * sc))
            .pipe(|rect| painter.rect_stroke(rect, CornerRadius::same(r), s, StrokeKind::Middle))
    };

    match icon {
        UiIcon::Monitor => {
            box_at(0.0, -1.5, 12.5, 8.6, 2);
            seg((0.0, 2.8), (0.0, 5.2));
            seg((-3.6, 5.2), (3.6, 5.2));
        }
        UiIcon::Terminal => {
            box_at(0.0, 0.0, 12.5, 10.0, 2);
            seg((-3.4, -2.0), (-1.0, 0.0));
            seg((-3.4, 2.0), (-1.0, 0.0));
            seg((0.5, 2.0), (3.6, 2.0));
        }
        UiIcon::Ssh => {
            box_at(0.0, 2.0, 9.2, 6.8, 2);
            seg((-2.4, -1.4), (-2.4, -4.0));
            seg((2.4, -1.4), (2.4, -4.0));
            seg((-2.4, -4.0), (2.4, -4.0));
        }
        UiIcon::Key => {
            painter.circle_stroke(pt(-2.8, 0.0), 2.8 * sc, s);
            seg((0.0, 0.0), (5.8, 0.0));
            seg((3.6, 0.0), (3.6, 2.6));
            seg((5.6, 0.0), (5.6, 2.2));
        }
        UiIcon::Info => {
            painter.circle_stroke(c, 5.5 * sc, s);
            painter.circle_filled(pt(0.0, -2.3), 1.0 * sc, col);
            seg((0.0, -0.2), (0.0, 3.0));
        }
        UiIcon::Sliders => {
            seg((-5.4, -2.4), (5.4, -2.4));
            seg((-5.4, 2.4), (5.4, 2.4));
            painter.circle_filled(pt(-1.8, -2.4), 1.9 * sc, col);
            painter.circle_filled(pt(2.0, 2.4), 1.9 * sc, col);
        }
        UiIcon::Edit => {
            seg((-4.4, 4.4), (3.6, -3.6));
            seg((-4.4, 4.4), (-1.4, 4.4));
            seg((1.8, -4.4), (4.6, -1.6));
        }
        UiIcon::Play => {
            let pts = vec![pt(-3.2, -4.6), pt(4.8, 0.0), pt(-3.2, 4.6)];
            painter.add(Shape::convex_polygon(pts, col, Stroke::NONE));
        }
        UiIcon::Power => {
            painter.circle_stroke(pt(0.0, 0.8), 4.5 * sc, s);
            painter.line_segment([pt(0.0, -5.2), pt(0.0, 0.4)], Stroke::new(sw + 0.3, col));
        }
        UiIcon::Refresh => {
            painter.circle_stroke(c, 4.6 * sc, s);
            seg((2.2, -4.6), (5.2, -4.6));
            seg((5.2, -4.6), (5.2, -1.6));
        }
        UiIcon::Wipe => {
            box_at(0.0, 0.8, 9.8, 7.6, 2);
            seg((-2.8, -2.8), (2.8, 2.8));
            seg((2.8, -2.8), (-2.8, 2.8));
        }
        UiIcon::Trash => {
            seg((-5.2, -3.4), (5.2, -3.4));
            seg((-1.9, -5.2), (1.9, -5.2));
            let bin = Rect::from_min_max(pt(-3.8, -3.4), pt(3.8, 5.0));
            painter.rect_stroke(bin, CornerRadius::same(1), s, StrokeKind::Middle);
            seg((-1.3, -1.2), (-1.3, 3.0));
            seg((1.3, -1.2), (1.3, 3.0));
        }
        UiIcon::Cable => {
            seg((-5.5, 0.0), (-1.5, 0.0));
            seg((1.5, 0.0), (5.5, 0.0));
            painter.circle_filled(pt(-1.6, 0.0), 1.9 * sc, col);
            painter.circle_filled(pt(1.6, 0.0), 1.9 * sc, col);
        }
        UiIcon::Capture => {
            let pts = vec![
                pt(-5.8, 0.0),
                pt(-2.8, 0.0),
                pt(-1.1, -4.3),
                pt(1.1, 4.3),
                pt(2.8, 0.0),
                pt(5.8, 0.0),
            ];
            painter.add(Shape::line(pts, s));
        }
        UiIcon::Cpu => {
            box_at(0.0, 0.0, 7.4, 7.4, 1);
            for off in [-2.0_f32, 2.0_f32] {
                seg((off, -3.7), (off, -5.6));
                seg((off, 3.7), (off, 5.6));
                seg((-3.7, off), (-5.6, off));
                seg((3.7, off), (5.6, off));
            }
            painter.rect_filled(Rect::from_center_size(c, Vec2::splat(3.0 * sc)), CornerRadius::same(1), col);
        }
        UiIcon::Save => {
            let body = vec![
                pt(-4.8, -5.0),
                pt(2.6, -5.0),
                pt(4.8, -2.8),
                pt(4.8, 5.0),
                pt(-4.8, 5.0),
                pt(-4.8, -5.0),
            ];
            painter.add(Shape::line(body, s));
            box_at(-0.6, -2.8, 4.4, 3.4, 0);
            box_at(0.0, 2.7, 5.6, 3.8, 0);
        }
        UiIcon::Layers => {
            let top = vec![pt(0.0, -5.0), pt(5.4, -2.2), pt(0.0, 0.4), pt(-5.4, -2.2), pt(0.0, -5.0)];
            painter.add(Shape::line(top, s));
            let mid = vec![pt(-5.2, 0.5), pt(0.0, 3.0), pt(5.2, 0.5)];
            painter.add(Shape::line(mid, s));
            let bot = vec![pt(-5.2, 3.2), pt(0.0, 5.6), pt(5.2, 3.2)];
            painter.add(Shape::line(bot, s));
        }
        UiIcon::Route => {
            painter.circle_stroke(pt(-4.0, 3.5), 1.9 * sc, s);
            painter.circle_filled(pt(4.0, -3.5), 2.1 * sc, col);
            let pts = vec![pt(-2.1, 3.5), pt(0.0, 3.5), pt(0.0, -3.5), pt(2.0, -3.5)];
            painter.add(Shape::line(pts, s));
        }
        UiIcon::Shield => {
            let pts = vec![
                pt(0.0, -5.4),
                pt(4.8, -3.5),
                pt(4.5, 0.8),
                pt(2.4, 3.8),
                pt(0.0, 5.4),
                pt(-2.4, 3.8),
                pt(-4.5, 0.8),
                pt(-4.8, -3.5),
                pt(0.0, -5.4),
            ];
            painter.add(Shape::line(pts, s));
        }
        UiIcon::Server => {
            box_at(0.0, -2.6, 10.6, 4.2, 1);
            box_at(0.0, 2.6, 10.6, 4.2, 1);
            painter.circle_filled(pt(2.8, -2.6), 1.0 * sc, col);
            painter.circle_filled(pt(2.8, 2.6), 1.0 * sc, col);
            seg((-3.2, -2.6), (-0.4, -2.6));
            seg((-3.2, 2.6), (-0.4, 2.6));
        }
        UiIcon::Globe => {
            painter.circle_stroke(c, 5.2 * sc, s);
            seg((-5.2, 0.0), (5.2, 0.0));
            let left_arc = vec![pt(0.0, -5.2), pt(-2.4, -2.6), pt(-2.8, 0.0), pt(-2.4, 2.6), pt(0.0, 5.2)];
            let right_arc = vec![pt(0.0, -5.2), pt(2.4, -2.6), pt(2.8, 0.0), pt(2.4, 2.6), pt(0.0, 5.2)];
            painter.add(Shape::line(left_arc, s));
            painter.add(Shape::line(right_arc, s));
        }
        UiIcon::Gauge => {
            let mut arc = Vec::with_capacity(11);
            for i in 0..=10 {
                let a = std::f32::consts::PI + (i as f32 / 10.0) * std::f32::consts::PI;
                arc.push(pt(a.cos() * 5.2, a.sin() * 5.2 + 2.4));
            }
            painter.add(Shape::line(arc, s));
            seg((0.0, 2.4), (3.1, -1.8));
            painter.circle_filled(pt(0.0, 2.4), 1.4 * sc, col);
        }
        UiIcon::Download => {
            seg((0.0, -5.0), (0.0, 1.8));
            seg((-2.9, -0.9), (0.0, 2.0));
            seg((2.9, -0.9), (0.0, 2.0));
            let tray = vec![pt(-5.0, 2.2), pt(-5.0, 4.8), pt(5.0, 4.8), pt(5.0, 2.2)];
            painter.add(Shape::line(tray, s));
        }
        UiIcon::Radar => {
            painter.circle_stroke(c, 5.2 * sc, s);
            painter.circle_stroke(c, 2.6 * sc, Stroke::new((sw - 0.3).max(0.9), col));
            seg((0.0, 0.0), (3.6, -3.6));
            painter.circle_filled(pt(-2.0, -1.8), 1.1 * sc, col);
        }
        UiIcon::Wifi => {
            painter.circle_filled(pt(0.0, 3.6), 1.4 * sc, col);
            for rad in [3.6_f32, 6.4_f32] {
                let mut pts = Vec::with_capacity(9);
                for i in 0..=8 {
                    let a = -std::f32::consts::FRAC_PI_4 * 3.0 + (i as f32 / 8.0) * std::f32::consts::FRAC_PI_2;
                    pts.push(pt(a.cos() * rad, a.sin() * rad + 3.6));
                }
                painter.add(Shape::line(pts, s));
            }
        }
        UiIcon::Zap => {
            let pts = vec![
                pt(1.2, -5.6),
                pt(-3.6, 0.6),
                pt(0.3, 0.6),
                pt(-1.2, 5.6),
                pt(3.8, -0.8),
                pt(-0.1, -0.8),
                pt(1.2, -5.6),
            ];
            painter.add(Shape::line(pts, s));
        }
        UiIcon::Grid => {
            for (gx, gy) in [(-2.8, -2.8), (2.8, -2.8), (-2.8, 2.8), (2.8, 2.8)] {
                box_at(gx, gy, 4.2, 4.2, 1);
            }
        }
        UiIcon::Cube => {
            let outer = vec![
                pt(0.0, -5.4),
                pt(4.8, -2.6),
                pt(4.8, 2.6),
                pt(0.0, 5.4),
                pt(-4.8, 2.6),
                pt(-4.8, -2.6),
                pt(0.0, -5.4),
            ];
            painter.add(Shape::line(outer, s));
            seg((0.0, 0.0), (0.0, 5.4));
            seg((0.0, 0.0), (-4.8, -2.6));
            seg((0.0, 0.0), (4.8, -2.6));
        }
        UiIcon::Plus => {
            seg((-4.6, 0.0), (4.6, 0.0));
            seg((0.0, -4.6), (0.0, 4.6));
        }
        UiIcon::FileText => {
            box_at(0.0, 0.0, 9.2, 11.0, 1);
            seg((-2.6, -2.6), (2.6, -2.6));
            seg((-2.6, 0.2), (2.6, 0.2));
            seg((-2.6, 3.0), (1.0, 3.0));
        }
        UiIcon::Fiber => {
            painter.circle_filled(c, 1.6 * sc, col);
            for ang in [0.0_f32, 60.0, 120.0, 180.0, 240.0, 300.0] {
                let rad = ang.to_radians();
                seg((rad.cos() * 2.4, rad.sin() * 2.4), (rad.cos() * 5.2, rad.sin() * 5.2));
            }
        }
        UiIcon::AlignRow => {
            seg((-5.6, 0.0), (5.6, 0.0));
            box_at(-2.5, 0.0, 3.4, 8.2, 1);
            box_at(2.6, 0.0, 3.4, 5.2, 1);
        }
        UiIcon::AlignCol => {
            seg((0.0, -5.6), (0.0, 5.6));
            box_at(0.0, -2.5, 8.2, 3.4, 1);
            box_at(0.0, 2.6, 5.2, 3.4, 1);
        }
    }
}

trait PipeExt: Sized {
    fn pipe<R>(self, f: impl FnOnce(Self) -> R) -> R {
        f(self)
    }
}
impl<T> PipeExt for T {}

/// Unified action button with a crisp leading vector icon.
/// In `full_width` mode, icons & labels line up cleanly on the left for easy scanning in grids/panels.
pub fn icon_action_button(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    icon: UiIcon,
    label: &str,
    icon_color: Option<Color32>,
    kind: BtnKind,
    full_width: bool,
) -> egui::Response {
    let font_id = FontId::proportional(if full_width { 11.8 } else { 12.2 });
    let galley = ui.painter().layout_no_wrap(label.to_string(), font_id, Color32::WHITE);
    let desired_w = if full_width {
        ui.available_width().max(72.0)
    } else {
        (galley.size().x + 38.0).max(60.0)
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(desired_w, 28.0), Sense::click());
    let enabled = ui.is_enabled();
    let hovered = enabled && resp.hovered();

    let (base_fill, base_stroke, base_text) = match kind {
        BtnKind::Primary => (p.primary, Stroke::new(1.0_f32, p.primary_hov), p.primary_fg),
        BtnKind::Neutral => (p.bg_elev_2, Stroke::new(1.0_f32, p.border_strong), p.fg),
        BtnKind::Ghost => (Color32::TRANSPARENT, Stroke::new(1.0_f32, p.border), p.fg_muted),
        BtnKind::Danger => (
            p.tint(p.danger, if p.is_dark() { 30 } else { 18 }),
            Stroke::new(1.0_f32, p.tint(p.danger, 120)),
            p.readable_accent(p.danger),
        ),
    };
    let fill = if !enabled {
        p.tint(p.bg_elev_2, 90)
    } else if hovered {
        match kind {
            BtnKind::Primary => p.primary_hov,
            BtnKind::Danger => p.tint(p.danger, if p.is_dark() { 52 } else { 32 }),
            BtnKind::Ghost | BtnKind::Neutral => p.bg_hover,
        }
    } else {
        base_fill
    };
    let stroke = if hovered && !matches!(kind, BtnKind::Danger | BtnKind::Primary) {
        Stroke::new(1.0_f32, p.primary)
    } else {
        base_stroke
    };
    let text_col = if !enabled {
        p.fg_dim
    } else if hovered && matches!(kind, BtnKind::Ghost | BtnKind::Neutral) {
        p.fg
    } else {
        base_text
    };
    let ic_col = if !enabled {
        p.fg_dim
    } else if matches!(kind, BtnKind::Primary) {
        p.primary_fg
    } else if matches!(kind, BtnKind::Danger) {
        p.readable_accent(p.danger)
    } else if let Some(c) = icon_color {
        p.readable_accent(c)
    } else {
        text_col
    };

    let painter = ui.painter();
    painter.rect(rect, CornerRadius::same(7), fill, stroke, StrokeKind::Inside);

    let icon_x = if full_width {
        rect.min.x + 14.0
    } else {
        rect.center().x - (galley.size().x + 18.0) * 0.5 + 7.0
    };
    let text_x = icon_x + 13.0;
    draw_ui_icon_scaled(painter, icon, Pos2::new(icon_x, rect.center().y), 0.88, ic_col);

    let text_clip = Rect::from_min_max(
        Pos2::new(text_x - 1.0, rect.min.y),
        Pos2::new(rect.max.x - 5.0, rect.max.y),
    );
    let clipped = painter.with_clip_rect(text_clip);
    clipped.text(
        Pos2::new(text_x, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(if full_width { 11.8 } else { 12.2 }),
        text_col,
    );

    if galley.size().x > text_clip.width() {
        resp.on_hover_text(label)
    } else {
        resp
    }
}

/// Crisp menu row with a colored vector icon on the left (used in context menus and toolbar dropdowns).
pub fn icon_menu_item(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    icon: UiIcon,
    icon_color: Color32,
    label: &str,
    is_danger: bool,
) -> bool {
    let min_w = ui.available_width().max(215.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(min_w, 27.0), Sense::click());
    if resp.hovered() {
        let hfill = if is_danger {
            p.tint(p.danger, if p.is_dark() { 38 } else { 24 })
        } else {
            p.bg_hover
        };
        ui.painter().rect_filled(rect, CornerRadius::same(6), hfill);
    }
    let ic = if is_danger {
        p.readable_accent(p.danger)
    } else {
        p.readable_accent(icon_color)
    };
    let tc = if is_danger {
        p.readable_accent(p.danger)
    } else {
        p.fg
    };
    draw_ui_icon(ui.painter(), icon, Pos2::new(rect.min.x + 14.0, rect.center().y), ic);
    ui.painter().text(
        Pos2::new(rect.min.x + 28.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(12.3),
        tc,
    );
    resp.clicked()
}

/// Atomic pill badge with a crisp leading mini vector icon. Never wraps mid-label inside `horizontal_wrapped`.
pub fn icon_pill_badge(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    icon: UiIcon,
    text: &str,
    color: Color32,
) {
    let fg = p.readable_accent(color);
    let bg = p.tint(color, if p.is_dark() { 34 } else { 24 });
    let border = p.tint(color, if p.is_dark() { 108 } else { 82 });
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), FontId::proportional(11.0), fg);
    let size = Vec2::new(galley.size().x + 28.0, 21.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(99),
        bg,
        Stroke::new(1.0_f32, border),
        StrokeKind::Inside,
    );
    draw_ui_icon_scaled(
        painter,
        icon,
        Pos2::new(rect.min.x + 11.0, rect.center().y),
        0.74,
        fg,
    );
    painter.text(
        Pos2::new(rect.min.x + 20.5, rect.center().y),
        Align2::LEFT_CENTER,
        text,
        FontId::proportional(11.0),
        fg,
    );
}
