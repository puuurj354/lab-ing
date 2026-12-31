//! Floating IT/NOC Ticket & Blueprint Mission Window.
//!
//! Designed as a spacious, movable, resizable, maximizable reading window with its own
//! independent font scale (`A-` / `A+`) so engineers can comfortably read long department
//! complaints, constraints, progressive hints, and verification diagnostics without shrinking
//! the topology canvas or altering canvas/sidebar fonts.

use crate::ui::canvas::CanvasAction;
use crate::domain::model::{
    format_duration_mmss, ticket_score_grade, CheckResult, CourseMetadata, Lab, TicketMetadata,
    TicketPriority,
};
use crate::ui::theme::{soft_badge, subtle_button, ThemePalette};
use crate::ui::ui_kit::{
    action_button, icon_for_tool_name, icon_pill_badge, notice_banner, segmented_tabs,
    status_dot_pill, BtnKind, SP_L, SP_M, SP_S, SP_XS,
};
use egui::{Color32, CornerRadius, Margin, RichText, Stroke, Vec2};

pub const TICKET_FONT_MIN: f32 = 0.90;
pub const TICKET_FONT_MAX: f32 = 1.65;
pub const TICKET_FONT_DEFAULT: f32 = 1.15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketWindowTab {
    Brief,
    Hints,
    Verify,
}

#[derive(Debug, Clone)]
pub struct TicketWindowState {
    pub open: bool,
    pub maximized: bool,
    pub font_scale: f32,
    pub tab: TicketWindowTab,
}

impl Default for TicketWindowState {
    fn default() -> Self {
        Self {
            open: false,
            maximized: false,
            font_scale: TICKET_FONT_DEFAULT,
            tab: TicketWindowTab::Brief,
        }
    }
}

impl TicketWindowState {
    pub fn clamp_font(&mut self) {
        self.font_scale = (self.font_scale.clamp(TICKET_FONT_MIN, TICKET_FONT_MAX) * 20.0).round() / 20.0;
    }

    pub fn step_font(&mut self, delta: f32) {
        self.font_scale += delta;
        self.clamp_font();
    }
}

fn priority_color(p: &ThemePalette, pr: TicketPriority) -> Color32 {
    match pr {
        TicketPriority::P1Critical => p.danger,
        TicketPriority::P2High => p.warn,
        TicketPriority::P3Normal => p.info,
    }
}

#[inline]
fn scaled(base: f32, scale: f32) -> f32 {
    (base * scale).clamp(10.5, 28.0)
}

/// Renders the Floating Ticket / Blueprint Guide Window if open.
/// Returns `true` when `state.font_scale` was modified by the user (so caller can persist it).
pub fn render_ticket_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &Lab,
    ticket_checks: &[CheckResult],
    state: &mut TicketWindowState,
    actions: &mut Vec<CanvasAction>,
) -> bool {
    if !state.open {
        return false;
    }
    if lab.ticket.is_none() && lab.course.is_none() {
        state.open = false;
        return false;
    }

    let prev_scale = state.font_scale;
    let title = if let Some(tkt) = &lab.ticket {
        format!("IT/NOC Ticket Desk — {} ({})", tkt.ticket_id, tkt.department)
    } else if let Some(course) = &lab.course {
        format!("Blueprint Guide — {} · {}", course.code, course.title)
    } else {
        "Ticket Desk".to_string()
    };

    // Allow Escape to restore from maximized (or close floating window if not typing)
    if !ctx.wants_keyboard_input() && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        if state.maximized {
            state.maximized = false;
        } else {
            state.open = false;
            return false;
        }
    }

    let mut is_open = state.open;
    let screen = ctx.screen_rect();
    let max_pad = 22.0;

    let mut win = egui::Window::new(title)
        .id(egui::Id::new("labing_floating_ticket_window"))
        .open(&mut is_open)
        .collapsible(false)
        .frame(
            egui::Frame::window(&ctx.style())
                .fill(p.bg_elev)
                .stroke(Stroke::new(1.2_f32, p.border_strong))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(16)),
        );

    if state.maximized {
        let pos = screen.min + Vec2::splat(max_pad);
        let size = (screen.size() - Vec2::splat(max_pad * 2.0)).max(Vec2::new(480.0, 360.0));
        win = win
            .fixed_pos(pos)
            .fixed_size(size)
            .resizable(false)
            .movable(false);
    } else {
        win = win
            .default_size(Vec2::new(660.0, 500.0))
            .min_width(420.0)
            .min_height(320.0)
            .resizable(true)
            .movable(true);
    }

    win.show(ctx, |ui| {
        ui.spacing_mut().item_spacing.y = 7.0;

        // ---- Top Control Header: Status Badges + Independent Font Scale + Maximize/Restore ----
        render_window_controls(ui, p, lab, ticket_checks, state);
        ui.add_space(SP_XS);
        ui.separator();
        ui.add_space(SP_S);

        let scale = state.font_scale.clamp(TICKET_FONT_MIN, TICKET_FONT_MAX);

        if let Some(tkt) = &lab.ticket {
            let course = lab.course.as_ref();
            let wide_layout = ui.available_width() >= 760.0;

            if wide_layout {
                // Spacious 2-column reading layout when window is wide or Maximized
                let col_gap = 18.0;
                let avail_w = (ui.available_width() - 6.0).max(520.0);
                let left_w = (avail_w * 0.52).floor();
                let right_w = (avail_w - left_w - col_gap).max(240.0);
                let avail_h = ui.available_height().max(220.0);

                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = col_gap;
                    // Left column: Brief, Complaint, Constraints, Hints
                    ui.allocate_ui_with_layout(
                        Vec2::new(left_w, avail_h),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.set_width(left_w);
                            egui::ScrollArea::vertical()
                                .id_salt("ticket_win_left_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    ui.set_max_width(left_w - 10.0);
                                    render_ticket_brief_section(ui, p, tkt, scale);
                                    ui.add_space(SP_M);
                                    render_ticket_hints_section(ui, p, tkt, course, scale, actions);
                                    ui.add_space(SP_M);
                                });
                        },
                    );
                    // Right column: Automated Verification & Root-Cause Closure
                    ui.allocate_ui_with_layout(
                        Vec2::new(right_w, avail_h),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            ui.set_width(right_w);
                            egui::ScrollArea::vertical()
                                .id_salt("ticket_win_right_scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    ui.set_max_width(right_w - 10.0);
                                    render_ticket_verify_section(ui, p, tkt, ticket_checks, scale, actions);
                                    ui.add_space(SP_M);
                                });
                        },
                    );
                });
            } else {
                // Compact floating mode: clean segmented tabs so text is NEVER a cramped wall!
                let total_hints = course.map(|c| c.hints.len()).unwrap_or(0);
                let shown_hints = tkt.revealed_hints.min(total_hints);
                let passed_cnt = ticket_checks.iter().filter(|r| r.passed).count();
                let total_cnt = ticket_checks.len();

                let hints_lbl = format!("Hints ({shown_hints}/{total_hints})");
                let verify_lbl = if total_cnt > 0 {
                    format!("Verify ({passed_cnt}/{total_cnt})")
                } else {
                    "Verify & Close".to_string()
                };

                ui.horizontal_wrapped(|ui| {
                    segmented_tabs(
                        ui,
                        p,
                        &mut state.tab,
                        &[
                            (TicketWindowTab::Brief, "Brief & Keluhan"),
                            (TicketWindowTab::Hints, hints_lbl.as_str()),
                            (TicketWindowTab::Verify, verify_lbl.as_str()),
                        ],
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if action_button(ui, p, "Verify Now", BtnKind::Primary, false).clicked() {
                            actions.push(CanvasAction::VerifyActiveTicket);
                            state.tab = TicketWindowTab::Verify;
                        }
                    });
                });
                ui.add_space(SP_S);

                egui::ScrollArea::vertical()
                    .id_salt("ticket_win_tab_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_max_width(ui.available_width() - 10.0);
                        match state.tab {
                            TicketWindowTab::Brief => {
                                render_ticket_brief_section(ui, p, tkt, scale);
                            }
                            TicketWindowTab::Hints => {
                                render_ticket_hints_section(ui, p, tkt, course, scale, actions);
                            }
                            TicketWindowTab::Verify => {
                                render_ticket_verify_section(ui, p, tkt, ticket_checks, scale, actions);
                            }
                        }
                        ui.add_space(SP_M);
                    });
            }
        } else if let Some(course) = &lab.course {
            egui::ScrollArea::vertical()
                .id_salt("blueprint_win_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_max_width(ui.available_width() - 10.0);
                    render_blueprint_guide_section(ui, p, course, ticket_checks, scale, actions);
                    ui.add_space(SP_M);
                });
        }
    });

    state.open = is_open;
    if !state.open {
        state.maximized = false;
    }

    (state.font_scale - prev_scale).abs() > 1e-4
}

fn render_window_controls(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &Lab,
    ticket_checks: &[CheckResult],
    state: &mut TicketWindowState,
) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;

        if let Some(tkt) = &lab.ticket {
            let accent = if tkt.resolved {
                p.accent
            } else {
                priority_color(p, tkt.priority)
            };
            soft_badge(ui, p, &tkt.ticket_id, accent);
            soft_badge(ui, p, tkt.priority.label(), priority_color(p, tkt.priority));
            if tkt.resolved {
                let score_txt = if let Some(sc) = tkt.final_score {
                    format!("RESOLVED · {} ({}) · {}", sc, ticket_score_grade(sc), format_duration_mmss(tkt.elapsed_secs as u32))
                } else {
                    "RESOLVED".to_string()
                };
                status_dot_pill(ui, p, &score_txt, p.accent, true);
            } else {
                let sla_secs = (tkt.sla_minutes.max(1) as u32) * 60;
                let elapsed = tkt.elapsed_secs.max(0.0) as u32;
                let (sla_lbl, sla_col) = if elapsed <= sla_secs {
                    let rem = sla_secs - elapsed;
                    let col = if rem * 4 <= sla_secs { p.warn } else { p.accent };
                    (format!("SLA {} left", format_duration_mmss(rem)), col)
                } else {
                    let over = elapsed - sla_secs;
                    (format!("SLA BREACHED (+{})", format_duration_mmss(over)), p.danger)
                };
                status_dot_pill(ui, p, &sla_lbl, sla_col, true);
            }
            if !ticket_checks.is_empty() {
                let passed = ticket_checks.iter().filter(|r| r.passed).count();
                let all_ok = passed == ticket_checks.len();
                soft_badge(
                    ui,
                    p,
                    &format!("{passed}/{} PASS", ticket_checks.len()),
                    if all_ok { p.accent } else { p.danger },
                );
            }
        } else if let Some(course) = &lab.course {
            soft_badge(ui, p, &course.code, p.primary);
            soft_badge(ui, p, &course.level, p.info);
        }
        if lab.mode == crate::domain::model::LabMode::RealQemu {
            soft_badge(ui, p, "REAL-MODE LIVE PROBE", p.violet);
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;

            let max_lbl = if state.maximized { "Restore" } else { "Maximize" };
            if subtle_button(ui, p, max_lbl, state.maximized)
                .on_hover_text("Toggle full reading mode for this Ticket window (Esc restores)")
                .clicked()
            {
                state.maximized = !state.maximized;
            }

            // Independent Ticket Window Font Size (does NOT affect canvas or sidebar!)
            egui::Frame::new()
                .fill(p.bg_elev_2)
                .stroke(Stroke::new(1.0_f32, p.border_strong))
                .corner_radius(CornerRadius::same(7))
                .inner_margin(Margin::symmetric(4, 2))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;
                        if ui
                            .add(
                                egui::Button::new(RichText::new("A+").size(11.5).strong().color(p.fg))
                                    .fill(Color32::TRANSPARENT)
                                    .stroke(Stroke::NONE)
                                    .min_size(Vec2::new(24.0, 22.0)),
                            )
                            .on_hover_text("Enlarge font inside this Ticket window only")
                            .clicked()
                        {
                            state.step_font(0.10);
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(format!("{:.0}%", state.font_scale * 100.0))
                                        .monospace()
                                        .size(11.0)
                                        .color(p.fg_muted),
                                )
                                .fill(Color32::TRANSPARENT)
                                .stroke(Stroke::NONE)
                                .min_size(Vec2::new(38.0, 22.0)),
                            )
                            .on_hover_text("Reset Ticket window font size to 115%")
                            .clicked()
                        {
                            state.font_scale = TICKET_FONT_DEFAULT;
                        }
                        if ui
                            .add(
                                egui::Button::new(RichText::new("A-").size(11.5).strong().color(p.fg))
                                    .fill(Color32::TRANSPARENT)
                                    .stroke(Stroke::NONE)
                                    .min_size(Vec2::new(24.0, 22.0)),
                            )
                            .on_hover_text("Shrink font inside this Ticket window only")
                            .clicked()
                        {
                            state.step_font(-0.10);
                        }
                    });
                });
        });
    });
}

fn render_ticket_brief_section(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    tkt: &TicketMetadata,
    scale: f32,
) {
    // Requester header
    ui.label(
        RichText::new(format!("{} — {}", tkt.requester_name, tkt.requester_role))
            .size(scaled(14.5, scale))
            .strong()
            .color(p.fg),
    );
    ui.label(
        RichText::new(format!("Department: {}   |   Symptom: {}", tkt.department, tkt.symptom_tag))
            .size(scaled(12.0, scale))
            .color(p.fg_dim),
    );

    ui.add_space(SP_S);

    // Spacious complaint quote box
    ui.label(
        RichText::new("USER COMPLAINT")
            .size(scaled(10.5, scale))
            .strong()
            .color(p.fg_dim),
    );
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.border_strong))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new(format!("\"{}\"", tkt.user_complaint))
                    .size(scaled(14.0, scale))
                    .color(p.fg),
            );
        });

    // Constraints
    if !tkt.constraints.is_empty() {
        ui.add_space(SP_M);
        ui.label(
            RichText::new("RULES / CONSTRAINTS")
                .size(scaled(10.5, scale))
                .strong()
                .color(p.fg_dim),
        );
        egui::Frame::new()
            .fill(p.tint(p.warn, if p.is_dark() { 20 } else { 14 }))
            .stroke(Stroke::new(1.0_f32, p.tint(p.warn, 80)))
            .corner_radius(CornerRadius::same(9))
            .inner_margin(Margin::symmetric(13, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                for rule in &tkt.constraints {
                    ui.label(
                        RichText::new(format!("-  {rule}"))
                            .size(scaled(13.0, scale))
                            .color(p.fg),
                    );
                }
            });
    }

    // Recommended tools
    if !tkt.recommended_tools.is_empty() {
        ui.add_space(SP_M);
        ui.label(
            RichText::new("RECOMMENDED TOOLS")
                .size(scaled(10.5, scale))
                .strong()
                .color(p.fg_dim),
        );
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
            for tool in &tkt.recommended_tools {
                let (ic, col) = icon_for_tool_name(tool, p);
                icon_pill_badge(ui, p, ic, tool, col);
            }
        });
    }
}

fn render_ticket_hints_section(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    tkt: &TicketMetadata,
    course: Option<&CourseMetadata>,
    scale: f32,
    actions: &mut Vec<CanvasAction>,
) {
    let Some(course) = course else {
        return;
    };
    if course.hints.is_empty() {
        return;
    }

    let total = course.hints.len();
    let shown = tkt.revealed_hints.min(total);

    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!("PROGRESSIVE HINTS ({shown}/{total})"))
                .size(scaled(10.5, scale))
                .strong()
                .color(p.fg_dim),
        );
        if shown < total {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if action_button(
                    ui,
                    p,
                    &format!("Reveal Hint {}", shown + 1),
                    BtnKind::Neutral,
                    false,
                )
                .clicked()
                {
                    actions.push(CanvasAction::RevealTicketHint);
                }
            });
        }
    });

    if shown == 0 {
        egui::Frame::new()
            .fill(p.surface)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(9))
            .inner_margin(Margin::symmetric(13, 11))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new("No hints revealed yet — try diagnosing with Ping, Quick Config, VLSM/IPAM, RF Heatmap, or OTDR first. Click 'Reveal Hint 1' whenever you need a nudge.")
                        .size(scaled(12.5, scale))
                        .color(p.fg_dim),
                );
            });
        return;
    }

    for (idx, hint) in course.hints.iter().take(shown).enumerate() {
        ui.add_space(SP_XS);
        egui::Frame::new()
            .fill(p.tint(p.info, if p.is_dark() { 26 } else { 16 }))
            .stroke(Stroke::new(1.0_f32, p.tint(p.info, 85)))
            .corner_radius(CornerRadius::same(9))
            .inner_margin(Margin::symmetric(13, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(format!("Hint {}", idx + 1))
                        .size(scaled(11.0, scale))
                        .strong()
                        .color(p.readable_accent(p.info)),
                );
                ui.label(
                    RichText::new(hint)
                        .size(scaled(13.2, scale))
                        .color(p.fg),
                );
            });
    }
}

fn render_ticket_verify_section(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    tkt: &TicketMetadata,
    ticket_checks: &[CheckResult],
    scale: f32,
    actions: &mut Vec<CanvasAction>,
) {
    // Primary Verification & Reset controls
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        if action_button(ui, p, "Verify Fix Now", BtnKind::Primary, false).clicked() {
            actions.push(CanvasAction::VerifyActiveTicket);
        }
        if action_button(ui, p, "Reset Ticket", BtnKind::Ghost, false)
            .on_hover_text("Restore this ticket topology back to its initial broken state")
            .clicked()
        {
            actions.push(CanvasAction::ResetActiveTicket);
        }
    });

    ui.add_space(SP_S);
    ui.label(
        RichText::new("AUTOMATED VERIFICATION CHECKS")
            .size(scaled(10.5, scale))
            .strong()
            .color(p.fg_dim),
    );

    if ticket_checks.is_empty() {
        egui::Frame::new()
            .fill(p.surface)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(9))
            .inner_margin(Margin::symmetric(13, 11))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new("Click 'Verify Fix Now' to run live automated checks against your topology.")
                        .size(scaled(12.8, scale))
                        .color(p.fg_dim),
                );
            });
        return;
    }

    let passed_cnt = ticket_checks.iter().filter(|r| r.passed).count();
    let all_passed = passed_cnt == ticket_checks.len();

    for res in ticket_checks {
        let col = if res.passed { p.accent } else { p.danger };
        let tag = if res.passed { "PASS" } else { "FAIL" };
        egui::Frame::new()
            .fill(p.tint(col, if p.is_dark() { 22 } else { 14 }))
            .stroke(Stroke::new(1.0_f32, p.tint(col, 85)))
            .corner_radius(CornerRadius::same(9))
            .inner_margin(Margin::symmetric(12, 9))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("[{tag}]"))
                            .monospace()
                            .size(scaled(12.2, scale))
                            .strong()
                            .color(p.readable_accent(col)),
                    );
                    ui.label(
                        RichText::new(&res.title)
                            .size(scaled(13.2, scale))
                            .strong()
                            .color(p.fg),
                    );
                });
                ui.add_space(2.0);
                ui.label(
                    RichText::new(&res.detail)
                        .size(scaled(12.2, scale))
                        .color(p.fg_muted),
                );
            });
        ui.add_space(4.0);
    }

    // Root-Cause Selection & Ticket Closure once 100% checks pass
    if all_passed {
        ui.add_space(SP_S);
        if tkt.resolved {
            notice_banner(
                ui,
                p,
                "Ticket Closed & Resolved! Completion scorecard has been saved to your account.",
                p.accent,
            );
            ui.add_space(SP_XS);
            let elapsed = tkt.elapsed_secs.max(0.0) as u32;
            let sla_secs = (tkt.sla_minutes.max(1) as u32) * 60;
            let within_sla = elapsed <= sla_secs;
            let score = tkt.final_score.unwrap_or(100);
            let grade = ticket_score_grade(score);
            egui::Frame::new()
                .fill(p.surface)
                .stroke(Stroke::new(1.0_f32, p.tint(p.accent, 110)))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("RESOLUTION SCORECARD")
                                .size(scaled(10.8, scale))
                                .strong()
                                .color(p.fg_dim),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            soft_badge(ui, p, &format!("Score {score}/100 (Grade {grade})"), p.accent);
                        });
                    });
                    ui.add_space(SP_XS);
                    ui.label(
                        RichText::new(format!(
                            "Time: {} / {:02}:00 ({})   |   Hints: {}   |   Verify Runs: {}   |   Wrong RC: {}",
                            format_duration_mmss(elapsed),
                            tkt.sla_minutes,
                            if within_sla { "Within SLA" } else { "SLA Breached" },
                            tkt.revealed_hints,
                            tkt.verify_attempts.max(1),
                            tkt.wrong_root_causes
                        ))
                        .size(scaled(12.0, scale))
                        .color(p.fg_muted),
                    );
                });
        } else if !tkt.root_cause_options.is_empty() {
            egui::Frame::new()
                .fill(p.tint(p.accent, if p.is_dark() { 26 } else { 16 }))
                .stroke(Stroke::new(1.2_f32, p.tint(p.accent, 115)))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("ROOT CAUSE REPORT & CLOSURE")
                            .size(scaled(11.5, scale))
                            .strong()
                            .color(p.readable_accent(p.accent)),
                    );
                    ui.label(
                        RichText::new("All checks passed! Select the root cause to close this ticket:")
                            .size(scaled(13.0, scale))
                            .color(p.fg),
                    );
                    ui.add_space(SP_XS);
                    for (idx, opt) in tkt.root_cause_options.iter().enumerate() {
                        let selected = tkt.selected_root_cause_idx == Some(idx);
                        if ui
                            .radio(
                                selected,
                                RichText::new(opt).size(scaled(13.0, scale)).color(p.fg),
                            )
                            .clicked()
                        {
                            actions.push(CanvasAction::SelectTicketRootCause(idx));
                        }
                        ui.add_space(3.0);
                    }
                    ui.add_space(SP_S);
                    let can_close = tkt.selected_root_cause_idx.is_some();
                    ui.add_enabled_ui(can_close, |ui| {
                        if action_button(ui, p, "Close Ticket (Resolved)", BtnKind::Primary, false).clicked() {
                            actions.push(CanvasAction::CloseActiveTicket);
                        }
                    });
                });
        }
    }
}

fn render_blueprint_guide_section(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    course: &CourseMetadata,
    ticket_checks: &[CheckResult],
    scale: f32,
    actions: &mut Vec<CanvasAction>,
) {
    ui.label(
        RichText::new(&course.title)
            .size(scaled(16.0, scale))
            .strong()
            .color(p.fg),
    );
    ui.add_space(SP_XS);
    ui.label(
        RichText::new(&course.summary)
            .size(scaled(13.5, scale))
            .color(p.fg_muted),
    );

    if !course.guide_steps.is_empty() {
        ui.add_space(SP_M);
        ui.label(
            RichText::new("EXPLORATION STEPS")
                .size(scaled(10.5, scale))
                .strong()
                .color(p.fg_dim),
        );
        egui::Frame::new()
            .fill(p.surface)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 12))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                for step in &course.guide_steps {
                    ui.label(RichText::new(step).size(scaled(13.2, scale)).color(p.fg));
                    ui.add_space(3.0);
                }
            });
    }

    if !course.checks.is_empty() {
        ui.add_space(SP_M);
        if action_button(ui, p, "Run Health Check", BtnKind::Primary, false).clicked() {
            actions.push(CanvasAction::VerifyActiveTicket);
        }
        if !ticket_checks.is_empty() {
            ui.add_space(SP_S);
            for res in ticket_checks {
                let col = if res.passed { p.accent } else { p.danger };
                let tag = if res.passed { "PASS" } else { "FAIL" };
                ui.label(
                    RichText::new(format!("[{tag}] {} — {}", res.title, res.detail))
                        .size(scaled(12.8, scale))
                        .color(p.readable_accent(col)),
                );
            }
        }
    }
    ui.add_space(SP_L);
}
