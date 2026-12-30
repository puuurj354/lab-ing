//! Labs Catalog & IT/NOC Ticket Desk page.
//! Unifies built-in scenarios and external YAML custom packs (`<data_dir>/catalog/*.yaml`),
//! with filtering by mode, difficulty, problem domain, device type, search query, and a
//! dedicated Helpdesk Resolution History & Scorecard tab.

use crate::domain::catalog_data::{
    catalog_items, CatalogKind, DifficultyLevel, ProblemDomain, TopologyScale,
};
use crate::ui::catalog_pack::ExternalCatalogStore;
use crate::domain::model::{
    format_duration_mmss, ticket_score_grade, NodeKind, TicketPriority, TicketResolutionRecord,
};
use crate::ui::theme::{danger_button, soft_badge, subtle_button, ThemePalette};
use crate::ui::ui_kit::{
    action_button, empty_hint, icon_for_tool_name, icon_pill_badge, notice_banner, page_header,
    page_scroll_container, page_section_card, segmented_tabs, stat_tile, status_dot_pill,
    table_header_row, BtnKind, SP_L, SP_M, SP_S, SP_XS,
};
use egui::{Color32, CornerRadius, Margin, RichText, Stroke};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogModeFilter {
    All,
    Tickets,
    Blueprints,
    Custom,
    History,
}

#[derive(Debug, Clone)]
pub struct CatalogPageState {
    pub mode: CatalogModeFilter,
    pub search: String,
    pub difficulty: Option<DifficultyLevel>,
    pub domain: Option<ProblemDomain>,
    pub device_filter: Option<NodeKind>,
    pub hide_resolved: bool,
    pub confirm_reset_progress: bool,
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
            confirm_reset_progress: false,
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
        is_custom: bool,
    },
    OpenTicketBuilder,
    OpenImportYaml,
    ExportCustomPack,
    ExportCustomEntry(String),
    DeleteCustomEntry(String),
    ReloadExternalCatalog,
    ResetTicketProgress,
}

/// Unified owned view item merging built-in catalog items and external YAML packs.
struct UnifiedCatalogCard {
    id: String,
    code: String,
    title: String,
    kind: CatalogKind,
    difficulty: DifficultyLevel,
    priority: Option<TicketPriority>,
    domain: ProblemDomain,
    department: String,
    requester: String,
    symptom: String,
    scale: TopologyScale,
    devices: Vec<NodeKind>,
    recommended_tools: Vec<String>,
    sla_minutes: u16,
    summary: String,
    complaint_preview: Option<String>,
    prefers_3d: bool,
    is_custom: bool,
}

fn collect_unified_items(ext_store: &ExternalCatalogStore) -> Vec<UnifiedCatalogCard> {
    let mut out: Vec<UnifiedCatalogCard> = catalog_items()
        .into_iter()
        .map(|i| UnifiedCatalogCard {
            id: i.id.to_string(),
            code: i.code.to_string(),
            title: i.title.to_string(),
            kind: i.kind,
            difficulty: i.difficulty,
            priority: i.priority,
            domain: i.domain,
            department: i.department.to_string(),
            requester: i.requester.to_string(),
            symptom: i.symptom.to_string(),
            scale: i.scale,
            devices: i.devices,
            recommended_tools: i.recommended_tools.into_iter().map(String::from).collect(),
            sla_minutes: i.sla_minutes,
            summary: i.summary.to_string(),
            complaint_preview: i.complaint_preview.map(String::from),
            prefers_3d: i.prefers_3d,
            is_custom: false,
        })
        .collect();

    for e in &ext_store.entries {
        out.push(UnifiedCatalogCard {
            id: e.id.clone(),
            code: e.code.clone(),
            title: e.title.clone(),
            kind: e.kind,
            difficulty: e.difficulty,
            priority: e.priority(),
            domain: e.domain,
            department: e.department.clone(),
            requester: e.requester.clone(),
            symptom: e.symptom.clone(),
            scale: e.scale,
            devices: e.device_kinds(),
            recommended_tools: e.recommended_tools.clone(),
            sla_minutes: e.sla_minutes,
            summary: e.summary.clone(),
            complaint_preview: e.complaint_preview().map(String::from),
            prefers_3d: e.prefers_3d,
            is_custom: true,
        });
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn render_catalog_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    state: &mut CatalogPageState,
    completed_tickets: &[String],
    ticket_history: &[TicketResolutionRecord],
    ext_store: &ExternalCatalogStore,
    has_active_lab: bool,
) -> Option<CatalogPageAction> {
    let mut action: Option<CatalogPageAction> = None;
    let all_items = collect_unified_items(ext_store);

    let total_tickets = all_items
        .iter()
        .filter(|i| i.kind == CatalogKind::Ticket)
        .count();
    let total_blueprints = all_items
        .iter()
        .filter(|i| i.kind == CatalogKind::Blueprint)
        .count();
    let custom_count = ext_store.entries.len();
    let resolved_count = all_items
        .iter()
        .filter(|i| {
            i.kind == CatalogKind::Ticket
                && completed_tickets.iter().any(|c| c == &i.id)
        })
        .count();
    let avg_score: Option<u8> = if ticket_history.is_empty() {
        None
    } else {
        let sum: u32 = ticket_history.iter().map(|r| r.score as u32).sum();
        Some((sum / ticket_history.len() as u32) as u8)
    };

    page_scroll_container(ui, "catalog_ticket_desk_scroll", |ui| {
        page_header(
            ui,
            p,
            "Labs Catalog & IT/NOC Ticket Desk",
            "Built-in blueprints, department incident tickets, and external YAML packs.",
            |ui| {
                if action_button(ui, p, "Reload", BtnKind::Ghost, false)
                    .on_hover_text("Reload external YAML files from the catalog/ folder")
                    .clicked()
                {
                    action = Some(CatalogPageAction::ReloadExternalCatalog);
                }
                if custom_count > 0
                    && action_button(ui, p, "Export Pack", BtnKind::Ghost, false)
                        .on_hover_text("Export all custom YAML entries as a single shareable pack")
                        .clicked()
                {
                    action = Some(CatalogPageAction::ExportCustomPack);
                }
                if action_button(ui, p, "Import YAML", BtnKind::Neutral, false)
                    .on_hover_text("Import a Ticket Pack, Catalog Entry, or Lab YAML file")
                    .clicked()
                {
                    action = Some(CatalogPageAction::OpenImportYaml);
                }
                ui.add_enabled_ui(has_active_lab, |ui| {
                    if action_button(ui, p, "+ Ticket Builder", BtnKind::Primary, false)
                        .on_hover_text(if has_active_lab {
                            "Package your currently open lab into a custom YAML Ticket or Blueprint"
                        } else {
                            "Open or create a lab first to package it as a custom Ticket or Blueprint"
                        })
                        .clicked()
                    {
                        action = Some(CatalogPageAction::OpenTicketBuilder);
                    }
                });
            },
        );

        if !ext_store.load_warnings.is_empty() {
            notice_banner(
                ui,
                p,
                &format!("YAML Catalog warning: {}", ext_store.load_warnings.join(" | ")),
                p.warn,
            );
            ui.add_space(SP_S);
        }

        // ---- KPI Strip ----
        ui.columns(4, |cols| {
            stat_tile(
                &mut cols[0],
                p,
                "INCIDENT TICKETS",
                &total_tickets.to_string(),
                Some("Built-in + custom YAML"),
                p.danger,
            );
            stat_tile(
                &mut cols[1],
                p,
                "BLUEPRINT TEMPLATES",
                &total_blueprints.to_string(),
                Some(&format!("{custom_count} custom YAML pack(s)")),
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
            let score_val = avg_score
                .map(|s| format!("{s} ({})", ticket_score_grade(s)))
                .unwrap_or_else(|| "—".to_string());
            stat_tile(
                &mut cols[3],
                p,
                "AVG TICKET SCORE",
                &score_val,
                Some(&format!("{} closed run(s)", ticket_history.len())),
                p.violet,
            );
        });

        ui.add_space(SP_M);

        // ---- Mode Tabs & Search Bar ----
        let all_lbl = format!("All ({})", all_items.len());
        let tkt_lbl = format!("Tickets ({total_tickets})");
        let tpl_lbl = format!("Blueprints ({total_blueprints})");
        let cus_lbl = format!("Custom YAML ({custom_count})");
        let hist_lbl = format!("History ({})", ticket_history.len());

        ui.horizontal_wrapped(|ui| {
            segmented_tabs(
                ui,
                p,
                &mut state.mode,
                &[
                    (CatalogModeFilter::All, all_lbl.as_str()),
                    (CatalogModeFilter::Tickets, tkt_lbl.as_str()),
                    (CatalogModeFilter::Blueprints, tpl_lbl.as_str()),
                    (CatalogModeFilter::Custom, cus_lbl.as_str()),
                    (CatalogModeFilter::History, hist_lbl.as_str()),
                ],
            );
            if state.mode != CatalogModeFilter::History {
                ui.add_space(SP_S);
                ui.add(
                    egui::TextEdit::singleline(&mut state.search)
                        .hint_text("Search code, department, symptom, tool...")
                        .desired_width(235.0),
                );
                ui.checkbox(&mut state.hide_resolved, "Hide resolved");
                if state.has_active_filters()
                    && action_button(ui, p, "Reset", BtnKind::Ghost, false).clicked()
                {
                    state.reset_filters();
                }
            }
        });

        ui.add_space(SP_S);

        // ---- Dedicated Resolution History & Scorecard Tab ----
        if state.mode == CatalogModeFilter::History {
            if let Some(act) = render_history_tab(ui, p, state, completed_tickets, ticket_history) {
                action = Some(act);
            }
            ui.add_space(SP_L);
            return;
        }

        // ---- Filter Strip (Difficulty, Problem Domain, Devices) ----
        egui::Frame::new()
            .fill(p.surface)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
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
                        NodeKind::Proxmox,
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
        let filtered: Vec<&UnifiedCatalogCard> = all_items
            .iter()
            .filter(|item| matches_filters(item, state, &query, completed_tickets))
            .collect();

        if filtered.is_empty() {
            if state.mode == CatalogModeFilter::Custom {
                empty_hint(
                    ui,
                    p,
                    "No custom YAML packs yet",
                    &format!(
                        "Click '+ Ticket Builder' to save your current lab as a ticket, or 'Import YAML' / drop .yaml files into {}",
                        ext_store.catalog_dir.display()
                    ),
                );
            } else {
                empty_hint(
                    ui,
                    p,
                    "No matching labs or tickets",
                    "Try clearing one of the difficulty, problem, or device filters above.",
                );
            }
            return;
        }

        let best_score_for = |cid: &str| -> Option<u8> {
            ticket_history
                .iter()
                .filter(|r| r.catalog_id == cid)
                .map(|r| r.score)
                .max()
        };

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
                        let is_done = completed_tickets.iter().any(|c| c == &left.id);
                        let best = best_score_for(&left.id);
                        ui.allocate_ui_with_layout(
                            egui::vec2(col_w, 0.0),
                            egui::Layout::top_down(egui::Align::LEFT),
                            |ui| {
                                ui.set_width(col_w);
                                ui.set_max_width(col_w);
                                if let Some(act) = render_catalog_card(ui, p, left, is_done, best) {
                                    action = Some(act);
                                }
                            },
                        );
                    }
                    if let Some(right) = pair.get(1) {
                        let is_done = completed_tickets.iter().any(|c| c == &right.id);
                        let best = best_score_for(&right.id);
                        ui.allocate_ui_with_layout(
                            egui::vec2(col_w, 0.0),
                            egui::Layout::top_down(egui::Align::LEFT),
                            |ui| {
                                ui.set_width(col_w);
                                ui.set_max_width(col_w);
                                if let Some(act) = render_catalog_card(ui, p, right, is_done, best) {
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
                let is_done = completed_tickets.iter().any(|c| c == &item.id);
                let best = best_score_for(&item.id);
                if let Some(act) = render_catalog_card(ui, p, item, is_done, best) {
                    action = Some(act);
                }
                ui.add_space(SP_M);
            }
        }
        ui.add_space(SP_L);
    });

    action
}

fn render_history_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    state: &mut CatalogPageState,
    completed_tickets: &[String],
    history: &[TicketResolutionRecord],
) -> Option<CatalogPageAction> {
    let mut act = None;
    let has_progress = !completed_tickets.is_empty() || !history.is_empty();

    let mut req_reset = false;
    let mut start_confirm = false;
    let confirming_now = state.confirm_reset_progress;
    page_section_card(
        ui,
        p,
        "Helpdesk Resolution History & Scorecards",
        Some("Every closed ticket is graded on SLA adherence, hints used, verification accuracy, and root-cause diagnosis."),
        |ui| {
            if has_progress
                && !confirming_now
                && action_button(ui, p, "Reset Progress", BtnKind::Danger, false).clicked()
            {
                start_confirm = true;
            }
        },
        |ui| {
            if state.confirm_reset_progress {
                notice_banner(
                    ui,
                    p,
                    "Clear all resolved ticket badges and scorecards for this account? Your saved labs will not be deleted.",
                    p.danger,
                );
                ui.add_space(SP_S);
                ui.horizontal(|ui| {
                    if danger_button(ui, p, "Confirm Reset Progress").clicked() {
                        req_reset = true;
                        state.confirm_reset_progress = false;
                    }
                    if ui.button("Cancel").clicked() {
                        state.confirm_reset_progress = false;
                    }
                });
                ui.add_space(SP_M);
            }

            if history.is_empty() {
                empty_hint(
                    ui,
                    p,
                    "No closed tickets recorded yet",
                    "Accept an Incident Ticket, fix the network fault, pass Verify Fix, and close the ticket to earn your scorecard.",
                );
                return;
            }

            egui::Grid::new("ticket_history_tbl")
                .striped(true)
                .spacing([14.0, 8.0])
                .show(ui, |ui| {
                    table_header_row(
                        ui,
                        p,
                        &["Ticket", "Department", "Time / SLA", "Hints", "Verify", "Score", "Resolved At"],
                    );
                    for rec in history {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(&rec.ticket_id)
                                    .monospace()
                                    .strong()
                                    .color(p.readable_accent(p.primary)),
                            );
                            ui.label(RichText::new(&rec.title).size(11.0).color(p.fg_dim));
                        });
                        ui.label(RichText::new(&rec.department).size(12.0).color(p.fg_muted));
                        let sla_col = if rec.within_sla { p.accent } else { p.danger };
                        ui.label(
                            RichText::new(format!(
                                "{} / {}m ({})",
                                format_duration_mmss(rec.elapsed_secs),
                                rec.sla_minutes,
                                if rec.within_sla { "OK" } else { "BREACH" }
                            ))
                            .monospace()
                            .size(11.5)
                            .color(p.readable_accent(sla_col)),
                        );
                        ui.label(RichText::new(rec.hints_used.to_string()).monospace().color(p.fg));
                        ui.label(
                            RichText::new(format!("{} (RC err: {})", rec.verify_attempts, rec.wrong_root_causes))
                                .monospace()
                                .size(11.5)
                                .color(p.fg_muted),
                        );
                        let sc_col = if rec.score >= 85 {
                            p.accent
                        } else if rec.score >= 70 {
                            p.warn
                        } else {
                            p.danger
                        };
                        soft_badge(
                            ui,
                            p,
                            &format!("{} ({})", rec.score, ticket_score_grade(rec.score)),
                            sc_col,
                        );
                        ui.label(RichText::new(&rec.resolved_at).monospace().size(11.0).color(p.fg_dim));
                        ui.end_row();
                    }
                });
        },
    );
    if start_confirm {
        state.confirm_reset_progress = true;
    }
    if req_reset {
        act = Some(CatalogPageAction::ResetTicketProgress);
    }
    act
}

fn matches_filters(
    item: &UnifiedCatalogCard,
    state: &CatalogPageState,
    query: &str,
    completed_tickets: &[String],
) -> bool {
    match state.mode {
        CatalogModeFilter::All | CatalogModeFilter::History => {}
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
        CatalogModeFilter::Custom => {
            if !item.is_custom {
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
    if state.hide_resolved && completed_tickets.iter().any(|c| c == &item.id) {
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
    item: &UnifiedCatalogCard,
    is_resolved: bool,
    best_score: Option<u8>,
) -> Option<CatalogPageAction> {
    let mut act = None;
    let is_ticket = item.kind == CatalogKind::Ticket;

    let border_col = if is_resolved {
        p.tint(p.accent, if p.is_dark() { 115 } else { 95 })
    } else if item.is_custom {
        p.tint(p.violet, if p.is_dark() { 115 } else { 90 })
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
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                soft_badge(
                    ui,
                    p,
                    &item.code,
                    if is_ticket { p.danger } else { p.primary },
                );
                if let Some(pr) = item.priority {
                    soft_badge(ui, p, pr.label(), priority_color(p, pr));
                } else {
                    soft_badge(ui, p, item.kind.label(), p.info);
                }
                soft_badge(ui, p, item.difficulty.label(), difficulty_color(p, item.difficulty));
                if item.is_custom {
                    soft_badge(ui, p, "CUSTOM YAML", p.violet);
                }
                if is_resolved {
                    let badge_txt = match best_score {
                        Some(sc) => format!("RESOLVED · {sc} ({})", ticket_score_grade(sc)),
                        None => "RESOLVED".to_string(),
                    };
                    status_dot_pill(ui, p, &badge_txt, p.accent, true);
                }
            });

            ui.add_space(SP_S);

            // Title & Department / Requester
            ui.label(RichText::new(&item.title).size(14.5).strong().color(p.fg));
            ui.add_space(2.0);
            ui.label(
                RichText::new(format!("{}  |  {}", item.department, item.requester))
                    .size(11.5)
                    .color(p.fg_dim),
            );

            ui.add_space(SP_S);

            // Complaint quote (Tickets) or Summary (Blueprints)
            if let Some(complaint) = &item.complaint_preview {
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
                ui.label(RichText::new(&item.summary).size(12.0).color(p.fg_muted));
            }

            ui.add_space(SP_S);

            // Symptom, Scale & SLA row
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                soft_badge(ui, p, &item.symptom, if is_ticket { p.warn } else { p.accent });
                soft_badge(ui, p, item.scale.label(), p.violet);
                soft_badge(ui, p, &format!("SLA {}m", item.sla_minutes), p.fg_dim);
            });

            ui.add_space(SP_S);

            // Devices involved pills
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

            if !item.recommended_tools.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::Vec2::new(5.0, 4.0);
                    ui.label(RichText::new("Tools:").size(11.0).color(p.fg_dim));
                    for tool in &item.recommended_tools {
                        let (ic, col) = icon_for_tool_name(tool, p);
                        icon_pill_badge(ui, p, ic, tool, col);
                    }
                });
            }

            ui.add_space(SP_M);

            // Action CTA row
            ui.horizontal_wrapped(|ui| {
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
                        catalog_id: item.id.clone(),
                        prefers_3d: item.prefers_3d,
                        is_ticket,
                        is_custom: item.is_custom,
                    });
                }
                if item.prefers_3d {
                    soft_badge(ui, p, "3D Ready", p.violet);
                }
                if item.is_custom {
                    if action_button(ui, p, "Export YAML", BtnKind::Ghost, false).clicked() {
                        act = Some(CatalogPageAction::ExportCustomEntry(item.id.clone()));
                    }
                    if action_button(ui, p, "Delete", BtnKind::Danger, false).clicked() {
                        act = Some(CatalogPageAction::DeleteCustomEntry(item.id.clone()));
                    }
                }
            });
        });

    act
}
