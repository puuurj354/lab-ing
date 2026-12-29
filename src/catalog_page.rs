//! Labs Catalog & IT/NOC Ticket Desk page.
//! Combines clean reference Blueprint Templates and realistic department Incident Tickets
//! filterable by mode, difficulty, problem domain, device type, and search query.

use crate::catalog_data::{
    catalog_items, CatalogItem, CatalogKind, DifficultyLevel, ProblemDomain,
};
use crate::model::{NodeKind, TicketPriority};
use crate::theme::{soft_badge, subtle_button, ThemePalette};
use crate::ui_kit::{
    action_button, empty_hint, page_header, page_scroll_container, segmented_tabs, stat_tile,
    status_dot_pill, BtnKind, SP_L, SP_M, SP_S, SP_XS,
};
use egui::{Color32, CornerRadius, Margin, RichText, Stroke};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogModeFilter {
    All,
    Tickets,
    Blueprints,
}

#[derive(Debug, Clone)]
pub struct CatalogPageState {
    pub mode: CatalogModeFilter,
    pub search: String,
    pub difficulty: Option<DifficultyLevel>,
    pub domain: Option<ProblemDomain>,
    pub device_filter: Option<NodeKind>,
    pub hide_resolved: bool,
}

impl Default for CatalogPageState {
    fn default() -> Self {
        Self {
            mode: CatalogModeFilter::All,
            search: String::new(),
            difficulty: None,
            domain: None,
            device_filter: None,
            hide_resolved: false,
        }
    }
}

impl CatalogPageState {
    fn has_active_filters(&self) -> bool {
        !self.search.trim().is_empty()
            || self.difficulty.is_some()
            || self.domain.is_some()
            || self.device_filter.is_some()
            || self.hide_resolved
    }

    fn reset_filters(&mut self) {
        self.search.clear();
        self.difficulty = None;
        self.domain = None;
        self.device_filter = None;
        self.hide_resolved = false;
    }
}

#[derive(Debug, Clone)]
pub enum CatalogPageAction {
    LaunchItem {
        catalog_id: String,
        prefers_3d: bool,
        is_ticket: bool,
    },
}

pub fn render_catalog_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    state: &mut CatalogPageState,
    completed_tickets: &[String],
) -> Option<CatalogPageAction> {
    let mut action: Option<CatalogPageAction> = None;
    let all_items = catalog_items();

    let total_tickets = all_items
        .iter()
        .filter(|i| i.kind == CatalogKind::Ticket)
        .count();
    let total_blueprints = all_items
        .iter()
        .filter(|i| i.kind == CatalogKind::Blueprint)
        .count();
    let resolved_count = all_items
        .iter()
        .filter(|i| {
            i.kind == CatalogKind::Ticket
                && completed_tickets.iter().any(|c| c == i.id)
        })
        .count();
    let completion_pct = (resolved_count * 100)
        .checked_div(total_tickets)
        .unwrap_or(0);

    page_scroll_container(ui, "catalog_ticket_desk_scroll", |ui| {
        page_header(
            ui,
            p,
            "Labs Catalog & IT/NOC Ticket Desk",
            "Launch clean architecture blueprints or accept real-world incident tickets from other departments.",
            |ui| {
                if state.has_active_filters()
                    && action_button(ui, p, "Reset Filters", BtnKind::Ghost, false).clicked()
                {
                    state.reset_filters();
                }
            },
        );

        // ---- KPI Strip ----
        ui.columns(4, |cols| {
            stat_tile(
                &mut cols[0],
                p,
                "INCIDENT TICKETS",
                &total_tickets.to_string(),
                Some("Real department cases"),
                p.danger,
            );
            stat_tile(
                &mut cols[1],
                p,
                "BLUEPRINT TEMPLATES",
                &total_blueprints.to_string(),
                Some("Clean reference labs"),
                p.primary,
            );
            stat_tile(
                &mut cols[2],
                p,
                "RESOLVED TICKETS",
                &format!("{resolved_count} / {total_tickets}"),
                Some("Saved to your account"),
                p.accent,
            );
            stat_tile(
                &mut cols[3],
                p,
                "COMPLETION RATE",
                &format!("{completion_pct}%"),
                Some(if resolved_count == total_tickets && total_tickets > 0 {
                    "All tickets cleared!"
                } else {
                    "Verify & close tickets"
                }),
                p.violet,
            );
        });

        ui.add_space(SP_M);

        // ---- Mode Tabs & Search Bar ----
        let all_lbl = format!("All ({})", all_items.len());
        let tkt_lbl = format!("Incident Tickets ({total_tickets})");
        let tpl_lbl = format!("Blueprint Templates ({total_blueprints})");

        ui.horizontal_wrapped(|ui| {
            segmented_tabs(
                ui,
                p,
                &mut state.mode,
                &[
                    (CatalogModeFilter::All, all_lbl.as_str()),
                    (CatalogModeFilter::Tickets, tkt_lbl.as_str()),
                    (CatalogModeFilter::Blueprints, tpl_lbl.as_str()),
                ],
            );
            ui.add_space(SP_S);
            ui.add(
                egui::TextEdit::singleline(&mut state.search)
                    .hint_text("Search code, department, symptom, tool...")
                    .desired_width(260.0),
            );
            ui.checkbox(&mut state.hide_resolved, "Hide resolved");
        });

        ui.add_space(SP_S);

        // ---- Filter Strip (Difficulty, Problem Domain, Devices) ----
        egui::Frame::new()
            .fill(p.surface)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                // Difficulty row
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("DIFFICULTY").size(10.0).strong().color(p.fg_dim));
                    if subtle_button(ui, p, "All", state.difficulty.is_none()).clicked() {
                        state.difficulty = None;
                    }
                    for diff in [
                        DifficultyLevel::Easy,
                        DifficultyLevel::Medium,
                        DifficultyLevel::Hard,
                    ] {
                        let active = state.difficulty == Some(diff);
                        if subtle_button(ui, p, diff.label(), active).clicked() {
                            state.difficulty = if active { None } else { Some(diff) };
                        }
                    }
                });

                ui.add_space(SP_XS);

                // Problem Domain row
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("PROBLEM").size(10.0).strong().color(p.fg_dim));
                    if subtle_button(ui, p, "All", state.domain.is_none()).clicked() {
                        state.domain = None;
                    }
                    for dom in ProblemDomain::all() {
                        let active = state.domain == Some(*dom);
                        if subtle_button(ui, p, dom.label(), active).clicked() {
                            state.domain = if active { None } else { Some(*dom) };
                        }
                    }
                });

                ui.add_space(SP_XS);

                // Device filter row
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("DEVICE").size(10.0).strong().color(p.fg_dim));
                    if subtle_button(ui, p, "All", state.device_filter.is_none()).clicked() {
                        state.device_filter = None;
                    }
                    for dev in [
                        NodeKind::Router,
                        NodeKind::Switch,
                        NodeKind::Firewall,
                        NodeKind::WifiAp,
                        NodeKind::Printer,
                        NodeKind::Nas,
                        NodeKind::Fingerprint,
                        NodeKind::Olt,
                        NodeKind::Server,
                        NodeKind::Pc,
                    ] {
                        let active = state.device_filter == Some(dev);
                        if subtle_button(ui, p, dev.label(), active).clicked() {
                            state.device_filter = if active { None } else { Some(dev) };
                        }
                    }
                });
            });

        ui.add_space(SP_M);

        // ---- Filtered Cards ----
        let query = state.search.trim().to_lowercase();
        let filtered: Vec<&CatalogItem> = all_items
            .iter()
            .filter(|item| matches_filters(item, state, &query, completed_tickets))
            .collect();

        if filtered.is_empty() {
            empty_hint(
                ui,
                p,
                "No matching labs or tickets",
                "Try clearing one of the difficulty, problem, or device filters above.",
            );
            return;
        }

        // Responsive 2-column grid with explicit column gap so cards never touch or overlap
        let avail_w = ui.available_width();
        let use_two_cols = avail_w >= 780.0;
        if use_two_cols {
            let col_gap = SP_M;
            let col_w = ((avail_w - col_gap) * 0.5).floor();
            for pair in filtered.chunks(2) {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = col_gap;
                    if let Some(left) = pair.first() {
                        let is_done = completed_tickets.iter().any(|c| c == left.id);
                        ui.allocate_ui_with_layout(
                            egui::vec2(col_w, 0.0),
                            egui::Layout::top_down(egui::Align::LEFT),
                            |ui| {
                                ui.set_width(col_w);
                                ui.set_max_width(col_w);
                                if let Some(act) = render_catalog_card(ui, p, left, is_done) {
                                    action = Some(act);
                                }
                            },
                        );
                    }
                    if let Some(right) = pair.get(1) {
                        let is_done = completed_tickets.iter().any(|c| c == right.id);
                        ui.allocate_ui_with_layout(
                            egui::vec2(col_w, 0.0),
                            egui::Layout::top_down(egui::Align::LEFT),
                            |ui| {
                                ui.set_width(col_w);
                                ui.set_max_width(col_w);
                                if let Some(act) = render_catalog_card(ui, p, right, is_done) {
                                    action = Some(act);
                                }
                            },
                        );
                    }
                });
                ui.add_space(SP_M);
            }
        } else {
            for item in filtered {
                let is_done = completed_tickets.iter().any(|c| c == item.id);
                if let Some(act) = render_catalog_card(ui, p, item, is_done) {
                    action = Some(act);
                }
                ui.add_space(SP_M);
            }
        }
        ui.add_space(SP_L);
    });

    action
}

fn matches_filters(
    item: &CatalogItem,
    state: &CatalogPageState,
    query: &str,
    completed_tickets: &[String],
) -> bool {
    match state.mode {
        CatalogModeFilter::All => {}
        CatalogModeFilter::Tickets => {
            if item.kind != CatalogKind::Ticket {
                return false;
            }
        }
        CatalogModeFilter::Blueprints => {
            if item.kind != CatalogKind::Blueprint {
                return false;
            }
        }
    }

    if let Some(diff) = state.difficulty {
        if item.difficulty != diff {
            return false;
        }
    }
    if let Some(dom) = state.domain {
        if item.domain != dom {
            return false;
        }
    }
    if let Some(dev) = state.device_filter {
        if !item.devices.contains(&dev) {
            return false;
        }
    }
    if state.hide_resolved && completed_tickets.iter().any(|c| c == item.id) {
        return false;
    }
    if !query.is_empty() {
        let hay = format!(
            "{} {} {} {} {} {} {} {}",
            item.code,
            item.title,
            item.department,
            item.requester,
            item.symptom,
            item.domain.label(),
            item.summary,
            item.recommended_tools.join(" ")
        )
        .to_lowercase();
        if !hay.contains(query) {
            return false;
        }
    }
    true
}

fn difficulty_color(p: &ThemePalette, d: DifficultyLevel) -> Color32 {
    match d {
        DifficultyLevel::Easy => p.accent,
        DifficultyLevel::Medium => p.warn,
        DifficultyLevel::Hard => p.danger,
    }
}

fn priority_color(p: &ThemePalette, pr: TicketPriority) -> Color32 {
    match pr {
        TicketPriority::P1Critical => p.danger,
        TicketPriority::P2High => p.warn,
        TicketPriority::P3Normal => p.info,
    }
}

fn render_catalog_card(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    item: &CatalogItem,
    is_resolved: bool,
) -> Option<CatalogPageAction> {
    let mut act = None;
    let is_ticket = item.kind == CatalogKind::Ticket;

    let border_col = if is_resolved {
        p.tint(p.accent, if p.is_dark() { 115 } else { 95 })
    } else if matches!(item.priority, Some(TicketPriority::P1Critical)) {
        p.tint(p.danger, if p.is_dark() { 110 } else { 80 })
    } else {
        p.border
    };

    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, border_col))
        .corner_radius(CornerRadius::same(11))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            // Top badges row
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                soft_badge(
                    ui,
                    p,
                    item.code,
                    if is_ticket { p.danger } else { p.primary },
                );
                if let Some(pr) = item.priority {
                    soft_badge(ui, p, pr.label(), priority_color(p, pr));
                } else {
                    soft_badge(ui, p, item.kind.label(), p.info);
                }
                soft_badge(ui, p, item.difficulty.label(), difficulty_color(p, item.difficulty));
                if is_resolved {
                    status_dot_pill(ui, p, "RESOLVED", p.accent, true);
                }
            });

            ui.add_space(SP_S);

            // Title & Department / Requester
            ui.label(RichText::new(item.title).size(14.5).strong().color(p.fg));
            ui.add_space(2.0);
            ui.label(
                RichText::new(format!("{}  |  {}", item.department, item.requester))
                    .size(11.5)
                    .color(p.fg_dim),
            );

            ui.add_space(SP_S);

            // Complaint quote (Tickets) or Summary (Blueprints)
            if let Some(complaint) = item.complaint_preview {
                let quote_bg = p.tint(p.bg_elev_2, if p.is_dark() { 180 } else { 220 });
                egui::Frame::new()
                    .fill(quote_bg)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 8))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(
                            RichText::new(format!("\"{complaint}\""))
                                .size(12.0)
                                .italics()
                                .color(p.fg),
                        );
                    });
            } else {
                ui.label(RichText::new(item.summary).size(12.0).color(p.fg_muted));
            }

            ui.add_space(SP_S);

            // Symptom, Scale, Domain & SLA row
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                soft_badge(ui, p, item.symptom, if is_ticket { p.warn } else { p.accent });
                soft_badge(ui, p, item.scale.label(), p.violet);
                soft_badge(ui, p, &format!("SLA {}m", item.sla_minutes), p.fg_dim);
            });

            ui.add_space(SP_S);

            // Devices involved pills (atomic non-wrapping chips so horizontal_wrapped moves whole chips cleanly!)
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(5.0, 5.0);
                ui.label(RichText::new("Devices:").size(11.5).strong().color(p.fg_dim));
                for dev in &item.devices {
                    let chip = egui::Button::new(RichText::new(dev.label()).size(11.0).color(p.fg_muted))
                        .fill(p.bg_elev_2)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .corner_radius(CornerRadius::same(5))
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .sense(egui::Sense::hover());
                    ui.add(chip);
                }
            });

            ui.add_space(SP_XS);

            // Recommended tools line
            if !item.recommended_tools.is_empty() {
                ui.label(
                    RichText::new(format!("Tools: {}", item.recommended_tools.join("  ·  ")))
                        .size(11.0)
                        .color(p.fg_dim),
                );
            }

            ui.add_space(SP_M);

            // Action CTA row
            ui.horizontal(|ui| {
                let (cta_lbl, cta_kind) = if is_ticket {
                    if is_resolved {
                        ("Re-open Ticket", BtnKind::Neutral)
                    } else {
                        ("Accept Ticket", BtnKind::Primary)
                    }
                } else {
                    ("Launch Blueprint", BtnKind::Primary)
                };
                if action_button(ui, p, cta_lbl, cta_kind, false).clicked() {
                    act = Some(CatalogPageAction::LaunchItem {
                        catalog_id: item.id.to_string(),
                        prefers_3d: item.prefers_3d,
                        is_ticket,
                    });
                }
                if item.prefers_3d {
                    ui.add_space(4.0);
                    soft_badge(ui, p, "3D Ready", p.violet);
                }
            });
        });

    act
}
