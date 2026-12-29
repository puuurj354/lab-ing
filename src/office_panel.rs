//! Interactive Device Control & Web Admin Panels for deep Office IT Devices.
//!
//! Renders realistic hardware/web-admin panels for:
//! - Network Printer (LCD, Toner/Paper, Jam sim, Queue, Printed Output Preview, TCP 9100)
//! - NAS Storage (RAID-5 Disk Bays, Shared Folders, File Viewer/Uploader, HTTP API)
//! - CCTV / IP Camera (Live Animated Security Viewport, Motion Detection, IR, PTZ, RTSP)
//! - IP Phone VoIP (LCD, Dialpad, Real Phone-to-Phone SIP Calling, Hold/Mute/History)
//! - Biometric Attendance & Access Control (Terminal Clock, Door Relay, Scan/RFID, Logs)

use crate::model::{AttendanceEmployee, Lab, LabMode, NasFile, NodeKind, NodeState};
use crate::office_engine::{
    format_ipv4_opt, format_mac_bytes, wall_clock_date_hms, wall_clock_hms, ActivityTone,
    NicCommand, OfficeDeviceManager, OfficeDeviceState, VoipCallState,
};
use crate::sim::{parse_ipv4, simulate_ping, Ipv4Cidr};
use crate::theme::{danger_button, primary_button, soft_badge, subtle_button, ThemePalette};
use egui::{Align2, Color32, CornerRadius, FontId, Margin, Pos2, Rect, RichText, Sense, Stroke, Vec2};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub struct OfficePanelResult {
    pub workspace_dirty: bool,
    pub power_toggle_ids: Vec<u32>,
}

/// Reusable rounded section container for structured, uncluttered device panel layouts.
fn section_card(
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
            ui.add_space(6.0);
            add_contents(ui);
        });
}

/// Painted LED status pill (e.g. ONLINE / POWERED OFF) with high-contrast text.
fn status_dot_pill(ui: &mut egui::Ui, p: &ThemePalette, label: &str, color: Color32, lit: bool) {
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
                ui.painter().circle_filled(
                    dot_rect.center(),
                    3.2,
                    if lit { color } else { p.fg_dim },
                );
                ui.label(RichText::new(label).size(11.0).strong().color(fg));
            });
        });
}

/// Sleek, consistent horizontal level bar with semantic color fill.
fn supply_bar(ui: &mut egui::Ui, p: &ThemePalette, fraction: f32, fill_color: Color32) {
    let frac = fraction.clamp(0.0, 1.0);
    let width = ui.available_width().max(80.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 8.0), Sense::hover());
    let painter = ui.painter();
    let track = if p.is_dark() {
        Color32::from_rgb(0x1E, 0x29, 0x3B)
    } else {
        Color32::from_rgb(0xCB, 0xD5, 0xE1)
    };
    painter.rect_filled(rect, CornerRadius::same(4), track);
    if frac > 0.005 {
        let filled = Rect::from_min_size(rect.min, Vec2::new((rect.width() * frac).max(6.0), rect.height()));
        painter.rect_filled(filled, CornerRadius::same(4), fill_color);
    }
}

/// Segmented pill tab bar with high-contrast active tab state.
fn segmented_tab_bar(ui: &mut egui::Ui, p: &ThemePalette, current: &mut OfficePanelTab, log_count: usize) {
    let tabs = [
        (OfficePanelTab::Device, "Control Panel".to_string()),
        (OfficePanelTab::Network, "Network & Ping".to_string()),
        (OfficePanelTab::Logs, format!("Logs ({log_count})")),
    ];
    egui::Frame::new()
        .fill(p.bg_elev_2)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (tab, label) in tabs {
                    let active = *current == tab;
                    let (fill, stroke, text_col) = if active {
                        (p.primary, Stroke::new(1.0_f32, p.primary_hov), p.primary_fg)
                    } else {
                        (Color32::TRANSPARENT, Stroke::NONE, p.fg_muted)
                    };
                    let btn = egui::Button::new(RichText::new(label).size(12.0).strong().color(text_col))
                        .fill(fill)
                        .stroke(stroke)
                        .corner_radius(CornerRadius::same(6));
                    if ui.add(btn).clicked() {
                        *current = tab;
                    }
                }
            });
        });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfficePanelTab {
    Device,
    Network,
    Logs,
}

#[derive(Debug, Clone)]
pub struct OfficePanelUiState {
    pub tab: OfficePanelTab,
    // Network tab inputs
    pub ip_input: String,
    pub gw_input: String,
    pub last_synced_ip: Option<String>,
    pub last_synced_gw: Option<String>,
    pub ping_target: String,
    // Printer inputs
    pub custom_job_title: String,
    pub custom_job_body: String,
    // NAS inputs
    pub new_file_name: String,
    pub new_file_body: String,
    pub selected_file_key: Option<(String, String)>,
    // Attendance inputs
    pub selected_emp_idx: usize,
    pub new_emp_name: String,
    pub new_emp_dept: String,
}

impl OfficePanelUiState {
    pub fn new(_node_id: u32, st: &OfficeDeviceState) -> Self {
        let cur_ip = st.cidr_string();
        let cur_gw = st.gateway_string();
        let first_key = st
            .nas_files
            .iter()
            .find(|f| f.folder == st.active_folder)
            .map(|f| (f.folder.clone(), f.name.clone()));
        Self {
            tab: OfficePanelTab::Device,
            ip_input: cur_ip.clone().unwrap_or_default(),
            gw_input: cur_gw.clone().unwrap_or_default(),
            last_synced_ip: cur_ip,
            last_synced_gw: cur_gw.clone(),
            ping_target: cur_gw.unwrap_or_else(|| "192.168.10.1".to_string()),
            custom_job_title: "Office Memo.pdf".to_string(),
            custom_job_body: "MEMO KANTOR\nKepada: Seluruh Tim IT\nPerihal: Uji coba cetak jaringan berhasil!".to_string(),
            new_file_name: "catatan-rapat.txt".to_string(),
            new_file_body: "Notulen rapat mingguan divisi IT.\nSemua layanan jaringan berjalan normal.".to_string(),
            selected_file_key: first_key,
            selected_emp_idx: 0,
            new_emp_name: String::new(),
            new_emp_dept: "IT".to_string(),
        }
    }
}

pub fn render_office_device_panels(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    office_mgr: &mut OfficeDeviceManager,
    open_panels: &mut HashMap<u32, OfficePanelUiState>,
    now_secs: f64,
    toast: &mut Option<String>,
) -> OfficePanelResult {
    let is_real_vm = lab.mode == LabMode::RealQemu;
    let panel_ids: Vec<u32> = open_panels.keys().copied().collect();
    let mut to_close = Vec::new();
    let mut result = OfficePanelResult::default();
    let mut voip_call_actions: Vec<(u32, String)> = Vec::new();
    let mut voip_answer_actions: Vec<u32> = Vec::new();
    let mut voip_hangup_actions: Vec<u32> = Vec::new();
    let mut cctv_archive_actions: Vec<(u32, Option<u32>, String)> = Vec::new();

    // Collect NAS options in this lab for CCTV auto-archive selector
    let nas_options: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Nas)
        .map(|n| {
            let ip = n.first_ip().unwrap_or_else(|| "no IP".to_string());
            (n.id, format!("{} ({ip})", n.name))
        })
        .collect();

    for nid in panel_ids {
        let Some(node_snap) = lab.node(nid).cloned() else {
            to_close.push(nid);
            continue;
        };
        let state_arc = office_mgr.ensure_state(&node_snap);
        let Some(ui_st) = open_panels.get_mut(&nid) else {
            continue;
        };

        let mut is_open = true;
        let title = format!("{} — {}", node_snap.name, node_snap.kind.label());

        egui::Window::new(title)
            .id(egui::Id::new(("office_device_panel", nid)))
            .open(&mut is_open)
            .collapsible(false)
            .default_size([600.0, 620.0])
            .min_size([520.0, 440.0])
            .resizable(true)
            .show(ctx, |ui| {
                let Ok(mut st) = state_arc.lock() else {
                    ui.label("Device state unavailable.");
                    return;
                };
                st.running = node_snap.state == NodeState::Running;

                // Top status strip + 1-click Power toggle on the right
                ui.horizontal(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                        if st.running {
                            status_dot_pill(ui, p, "ONLINE", p.accent, true);
                        } else {
                            status_dot_pill(ui, p, "POWERED OFF", p.fg_dim, false);
                        }
                        if let Some(ip_lbl) = st.cidr_string() {
                            soft_badge(ui, p, &ip_lbl, p.primary);
                        } else {
                            soft_badge(ui, p, "No IP", p.fg_dim);
                        }
                        egui::Frame::new()
                            .fill(p.bg_elev_2)
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .corner_radius(CornerRadius::same(99))
                            .inner_margin(Margin::symmetric(9, 3))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(format_mac_bytes(&st.mac))
                                        .monospace()
                                        .size(10.5)
                                        .color(p.fg_muted),
                                );
                            });
                        if is_real_vm {
                            soft_badge(
                                ui,
                                p,
                                &format!("RX {} · TX {}", st.rx_frames, st.tx_frames),
                                p.info,
                            );
                        }
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if st.running {
                            let off_btn = egui::Button::new(
                                RichText::new("Power Off").size(11.5).strong().color(p.readable_accent(p.danger)),
                            )
                            .fill(p.tint(p.danger, if p.is_dark() { 34 } else { 20 }))
                            .stroke(Stroke::new(1.0_f32, p.tint(p.danger, 120)))
                            .corner_radius(CornerRadius::same(7));
                            if ui.add(off_btn).clicked() {
                                result.power_toggle_ids.push(nid);
                            }
                        } else {
                            let on_btn = egui::Button::new(
                                RichText::new("Power On").size(11.5).strong().color(Color32::WHITE),
                            )
                            .fill(p.accent)
                            .stroke(Stroke::new(1.0_f32, p.accent))
                            .corner_radius(CornerRadius::same(7));
                            if ui.add(on_btn).clicked() {
                                result.power_toggle_ids.push(nid);
                            }
                        }
                    });
                });

                ui.add_space(8.0);
                // Clean segmented tab bar
                segmented_tab_bar(ui, p, &mut ui_st.tab, st.logs.len());
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(6.0);

                if !st.running && ui_st.tab == OfficePanelTab::Device {
                    egui::Frame::new()
                        .fill(p.tint(p.warn, if p.is_dark() { 26 } else { 22 }))
                        .stroke(Stroke::new(1.0_f32, p.tint(p.warn, 140)))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Device is currently powered off. Turn it on to send traffic or run actions.")
                                        .size(11.5)
                                        .color(p.readable_accent(p.warn)),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("Power On").size(11.5).strong().color(Color32::WHITE),
                                            )
                                            .fill(p.warn)
                                            .corner_radius(CornerRadius::same(6)),
                                        )
                                        .clicked()
                                    {
                                        result.power_toggle_ids.push(nid);
                                    }
                                });
                            });
                        });
                    ui.add_space(8.0);
                }

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Reserve right padding so the vertical scrollbar never overlaps cards or bars
                        egui::Frame::new()
                            .inner_margin(Margin {
                                left: 0,
                                right: 10,
                                top: 0,
                                bottom: 6,
                            })
                            .show(ui, |ui| match ui_st.tab {
                                OfficePanelTab::Device => match st.kind {
                                    NodeKind::Printer => {
                                        render_printer_tab(ui, p, &mut st, ui_st, is_real_vm, toast)
                                    }
                                    NodeKind::Nas => render_nas_tab(ui, p, &mut st, ui_st, is_real_vm, toast),
                                    NodeKind::IpCamera => render_cctv_tab(
                                        ui,
                                        ctx,
                                        p,
                                        &mut st,
                                        &nas_options,
                                        now_secs,
                                        &mut cctv_archive_actions,
                                        toast,
                                    ),
                                    NodeKind::IpPhone => render_voip_tab(
                                        ui,
                                        p,
                                        &mut st,
                                        now_secs,
                                        &mut voip_call_actions,
                                        &mut voip_answer_actions,
                                        &mut voip_hangup_actions,
                                    ),
                                    NodeKind::Fingerprint => render_attendance_tab(
                                        ui, p, lab, &mut st, ui_st, now_secs, is_real_vm, toast,
                                    ),
                                    _ => {}
                                },
                                OfficePanelTab::Network => {
                                    if render_network_tab(
                                        ui, p, lab, office_mgr, nid, &mut st, ui_st, is_real_vm, toast,
                                    ) {
                                        result.workspace_dirty = true;
                                    }
                                }
                                OfficePanelTab::Logs => {
                                    render_logs_tab(ui, p, &mut st);
                                }
                            });
                    });
                if st.dirty {
                    result.workspace_dirty = true;
                }
            });

        if !is_open {
            to_close.push(nid);
        }
    }

    for nid in to_close {
        open_panels.remove(&nid);
    }

    // Handle cross-phone VoIP signaling (works in both Real VM UDP 5060 and Simulation!)
    for (caller_id, target_ext) in voip_call_actions {
        handle_voip_place_call(lab, office_mgr, caller_id, &target_ext, is_real_vm, toast);
    }
    for answerer_id in voip_answer_actions {
        handle_voip_answer(lab, office_mgr, answerer_id, now_secs, is_real_vm);
    }
    for hanger_id in voip_hangup_actions {
        handle_voip_hangup(lab, office_mgr, hanger_id, is_real_vm);
    }
    for (cam_id, target_nas_id, reason) in cctv_archive_actions {
        handle_cctv_archive_to_nas(lab, office_mgr, cam_id, target_nas_id, &reason, now_secs, is_real_vm, toast);
        result.workspace_dirty = true;
    }
    result
}

// =============================================================================
// 1. Network Printer Panel (JetDirect 9100 / IPP / Toner / Paper / Queue)
// =============================================================================
fn render_printer_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    st: &mut OfficeDeviceState,
    ui_st: &mut OfficePanelUiState,
    is_real_vm: bool,
    toast: &mut Option<String>,
) {
    // Hardware LCD Bezel
    let (lcd_text, lcd_col, lcd_lit) = if !st.running {
        ("OFFLINE — Power Standby", p.fg_dim, false)
    } else if st.paper_jam {
        ("ERROR: PAPER JAM IN TRAY 1 — Clear Jam to Resume", p.danger, true)
    } else if st.paper_sheets == 0 {
        ("WARNING: OUT OF PAPER — Load A4 Paper", p.warn, true)
    } else if st.toner_pct < 15 {
        ("LOW TONER — Replace Black Cartridge Soon", p.warn, true)
    } else {
        ("READY — Listening on TCP 9100 (RAW) & IPP 631", p.accent, true)
    };

    egui::Frame::new()
        .fill(Color32::from_rgb(0x09, 0x13, 0x22))
        .stroke(Stroke::new(1.2_f32, if lcd_lit { lcd_col } else { p.border_strong }))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(14, 11))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                ui.painter().circle_filled(
                    dot_r.center(),
                    3.6,
                    if lcd_lit { lcd_col } else { p.fg_dim },
                );
                ui.label(RichText::new("PRINTER LCD DISPLAY").size(10.0).strong().color(p.fg_dim));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new("RAW 9100 · IPP 631")
                            .monospace()
                            .size(10.0)
                            .color(p.fg_dim),
                    );
                });
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(lcd_text)
                    .monospace()
                    .strong()
                    .size(13.0)
                    .color(if lcd_lit { p.readable_accent(lcd_col) } else { p.fg_muted }),
            );
        });

    ui.add_space(10.0);

    // Supplies & Maintenance (2 symmetric cards)
    section_card(ui, p, "SUPPLIES & MAINTENANCE", None, |ui| {
        ui.columns(2, |cols| {
            // Left: Toner cartridge card
            let toner_col = if st.toner_pct >= 35 {
                p.primary
            } else if st.toner_pct >= 15 {
                p.warn
            } else {
                p.danger
            };
            egui::Frame::new()
                .fill(p.bg_elev_2)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(10))
                .show(&mut cols[0], |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Black Toner").size(12.0).strong().color(p.fg));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{}%", st.toner_pct))
                                    .monospace()
                                    .strong()
                                    .size(12.0)
                                    .color(p.readable_accent(toner_col)),
                            );
                        });
                    });
                    ui.add_space(6.0);
                    supply_bar(ui, p, st.toner_pct as f32 / 100.0, toner_col);
                    ui.add_space(8.0);
                    if subtle_button(ui, p, "Replace Toner (100%)", false).clicked() {
                        st.toner_pct = 100;
                        st.dirty = true;
                        st.push_log("Maintenance: Replaced black toner cartridge (100%)".to_string());
                        st.process_paused_print_jobs();
                    }
                });

            // Right: Paper tray card
            let paper_col = if st.paper_jam {
                p.danger
            } else if st.paper_sheets >= 50 {
                p.accent
            } else {
                p.warn
            };
            egui::Frame::new()
                .fill(p.bg_elev_2)
                .stroke(Stroke::new(1.0_f32, if st.paper_jam { p.danger } else { p.border }))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::same(10))
                .show(&mut cols[1], |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Paper Tray A4").size(12.0).strong().color(p.fg));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{} / 250", st.paper_sheets))
                                    .monospace()
                                    .strong()
                                    .size(12.0)
                                    .color(p.readable_accent(paper_col)),
                            );
                        });
                    });
                    ui.add_space(6.0);
                    supply_bar(ui, p, (st.paper_sheets as f32 / 250.0).min(1.0), paper_col);
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if subtle_button(ui, p, "Refill (250)", false).clicked() {
                            st.paper_sheets = 250;
                            st.dirty = true;
                            st.push_log("Maintenance: Refilled A4 paper tray (250 sheets)".to_string());
                            st.process_paused_print_jobs();
                        }
                        if st.paper_jam {
                            if primary_button(ui, p, "Clear Jam").clicked() {
                                st.paper_jam = false;
                                st.dirty = true;
                                st.push_log("Maintenance: Cleared Paper Jam in Tray 1".to_string());
                                st.process_paused_print_jobs();
                            }
                        } else if danger_button(ui, p, "Sim Jam").clicked() {
                            st.paper_jam = true;
                            st.dirty = true;
                            st.push_log("Hardware Fault: Paper Jam detected in Tray 1!".to_string());
                        }
                    });
                });
        });
    });

    ui.add_space(10.0);

    if is_real_vm {
        if let Some(ip) = st.ip_string() {
            section_card(ui, p, "REMOTE PRINT FROM REAL VM", Some(("TCP 9100", p.info)), |ui| {
                let cmd = format!("echo \"Test Print Office\" | nc {ip} 9100");
                ui.horizontal(|ui| {
                    egui::Frame::new()
                        .fill(p.term_bg)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(8, 5))
                        .show(ui, |ui| {
                            ui.label(RichText::new(&cmd).monospace().size(11.0).color(p.term_fg));
                        });
                    if subtle_button(ui, p, "Copy", false).clicked() {
                        ui.ctx().copy_text(cmd);
                        *toast = Some("Copied print test command".to_string());
                    }
                });
            });
            ui.add_space(10.0);
        }
    }

    // Send Print Job Card
    section_card(ui, p, "SEND PRINT JOB", None, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Title").size(12.0).color(p.fg_muted));
            ui.add(
                egui::TextEdit::singleline(&mut ui_st.custom_job_title)
                    .hint_text("Document.pdf")
                    .desired_width(220.0)
                    .margin(Margin::symmetric(8, 5)),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_enabled_ui(st.running, |ui| {
                    if subtle_button(ui, p, "Test Page", false)
                        .on_disabled_hover_text("Power on the printer first")
                        .clicked()
                    {
                        let content = format!(
                            "=== NETWORK PRINTER SELF-TEST ===\nPrinter: {}\nIP: {}\nMAC: {}\nToner: {}% | Paper: {} sheets",
                            st.name,
                            st.cidr_string().unwrap_or_else(|| "Unassigned".into()),
                            format_mac_bytes(&st.mac),
                            st.toner_pct,
                            st.paper_sheets
                        );
                        st.queue_print_job("Configuration Test Page".into(), "Local Panel".into(), content);
                    }
                    if primary_button(ui, p, "Print Document")
                        .on_disabled_hover_text("Power on the printer first")
                        .clicked()
                    {
                        let title = ui_st.custom_job_title.trim().to_string();
                        let body = ui_st.custom_job_body.clone();
                        st.queue_print_job(
                            if title.is_empty() { "Document.txt".into() } else { title },
                            "Admin Panel".to_string(),
                            body,
                        );
                    }
                });
            });
        });
        ui.add_space(6.0);
        ui.add(
            egui::TextEdit::multiline(&mut ui_st.custom_job_body)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(9, 7)),
        );
    });

    ui.add_space(10.0);

    // Printed Paper Output Preview Card (softer paper tone, comfortable on dark UI)
    section_card(ui, p, "LAST PRINTED PAPER OUTPUT", None, |ui| {
        let paper_bg = if p.is_dark() {
            Color32::from_rgb(0xE8, 0xEE, 0xF5)
        } else {
            Color32::from_rgb(0xF8, 0xFA, 0xFC)
        };
        egui::Frame::new()
            .fill(paper_bg)
            .stroke(Stroke::new(1.0_f32, p.border_strong))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(12, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new(&st.last_printed_preview)
                        .monospace()
                        .size(11.5)
                        .color(Color32::from_rgb(0x0F, 0x17, 0x2A)),
                );
            });
    });

    ui.add_space(10.0);

    // Print Queue History Card
    let q_badge = format!("{} job(s)", st.print_jobs.len());
    section_card(ui, p, "PRINT QUEUE", Some((&q_badge, p.primary)), |ui| {
        if st.print_jobs.is_empty() {
            ui.label(RichText::new("Queue is empty.").size(11.5).color(p.fg_dim));
        } else {
            egui::Grid::new("printer_queue_grid")
                .striped(true)
                .min_col_width(50.0)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("#").size(11.5).strong().color(p.fg_dim));
                    ui.label(RichText::new("Document").size(11.5).strong().color(p.fg_dim));
                    ui.label(RichText::new("Source").size(11.5).strong().color(p.fg_dim));
                    ui.label(RichText::new("Status").size(11.5).strong().color(p.fg_dim));
                    ui.end_row();
                    for job in st.print_jobs.iter().take(8) {
                        ui.label(RichText::new(format!("#{}", job.id)).monospace().color(p.fg_muted));
                        ui.label(RichText::new(&job.title).color(p.fg));
                        ui.label(RichText::new(&job.source).color(p.fg_muted));
                        let col = if job.status == "Completed" { p.accent } else { p.warn };
                        soft_badge(ui, p, &job.status, col);
                        ui.end_row();
                    }
                });
        }
    });
}

// =============================================================================
// 2. NAS Storage Panel (RAID-5 Bays, Shared Folders, Live HTTP File Server)
// =============================================================================
fn render_nas_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    st: &mut OfficeDeviceState,
    ui_st: &mut OfficePanelUiState,
    is_real_vm: bool,
    toast: &mut Option<String>,
) {
    // RAID-5 Disk Bays
    let total_drives = st.nas_drives.len();
    let healthy_cnt = st.nas_drives.iter().filter(|d| d.healthy).count();
    let min_cap_gb = st.nas_drives.iter().map(|d| d.capacity_gb).min().unwrap_or(0);
    let usable_tb = if total_drives >= 2 {
        ((total_drives - 1) as f32 * (min_cap_gb as f32)) / 1000.0
    } else {
        (min_cap_gb as f32) / 1000.0
    };
    let raid_col = if healthy_cnt == total_drives {
        p.accent
    } else if healthy_cnt + 1 == total_drives {
        p.warn
    } else {
        p.danger
    };
    let raid_label = if healthy_cnt == total_drives {
        format!("RAID-5 POOL HEALTHY ({usable_tb:.1} TB Usable)")
    } else if healthy_cnt + 1 == total_drives {
        format!("RAID-5 DEGRADED — 1 Disk Fault ({usable_tb:.1} TB Protected)")
    } else {
        "RAID-5 CRITICAL — Multiple Disks Failed!".to_string()
    };

    // RAID-5 Disk Bays Card
    section_card(ui, p, "RAID-5 STORAGE POOL", Some((&raid_label, raid_col)), |ui| {
        if healthy_cnt < total_drives {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("One or more drives failed. Rebuild array to restore full redundancy.")
                        .size(11.5)
                        .color(p.readable_accent(p.warn)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if primary_button(ui, p, "Rebuild RAID").clicked() {
                        for d in &mut st.nas_drives {
                            d.healthy = true;
                        }
                        st.raid_rebuilding = false;
                        st.dirty = true;
                        st.pulse_activity("REBUILT", ActivityTone::Success);
                        st.push_log("RAID-5: Replaced failed drive and completed array rebuild".to_string());
                    }
                });
            });
            ui.add_space(6.0);
        }

        let mut faulted_bay: Option<u8> = None;
        ui.columns(total_drives.max(1), |cols| {
            for (idx, drv) in st.nas_drives.iter_mut().enumerate() {
                let col = if drv.healthy { p.accent } else { p.danger };
                egui::Frame::new()
                    .fill(p.bg_elev_2)
                    .stroke(Stroke::new(1.0_f32, if drv.healthy { p.border_strong } else { col }))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(9))
                    .show(&mut cols[idx], |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let (dr, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                            ui.painter().circle_filled(dr.center(), 3.2, col);
                            ui.label(
                                RichText::new(format!("Bay {}", drv.bay))
                                    .strong()
                                    .size(12.0)
                                    .color(p.fg),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    RichText::new(if drv.healthy { "OK" } else { "FAULT" })
                                        .size(10.5)
                                        .strong()
                                        .color(p.readable_accent(col)),
                                );
                            });
                        });
                        ui.add_space(3.0);
                        ui.label(RichText::new(&drv.model).size(10.5).color(p.fg_muted));
                        ui.label(
                            RichText::new(format!("{} TB · {} C", drv.capacity_gb / 1000, drv.temp_c))
                                .monospace()
                                .size(10.5)
                                .color(p.fg_dim),
                        );
                        ui.add_space(5.0);
                        if drv.healthy && subtle_button(ui, p, "Sim Fault", false).clicked() {
                            drv.healthy = false;
                            faulted_bay = Some(drv.bay);
                        }
                    });
            }
        });
        if let Some(bay) = faulted_bay {
            st.dirty = true;
            st.pulse_activity("RAID WARN", ActivityTone::Warn);
            st.push_log(format!("RAID-5 Fault: Drive Bay {bay} reported SMART failure!"));
        }
    });

    ui.add_space(10.0);
    if is_real_vm {
        if let Some(ip) = st.ip_string() {
            section_card(ui, p, "REMOTE UPLOAD FROM REAL VM", Some(("HTTP / SMB", p.info)), |ui| {
                let cmd = format!("curl -X POST --data \"Backup Data\" http://{ip}/upload/backup.txt");
                ui.horizontal(|ui| {
                    egui::Frame::new()
                        .fill(p.term_bg)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(8, 5))
                        .show(ui, |ui| {
                            ui.label(RichText::new(&cmd).monospace().size(10.5).color(p.term_fg));
                        });
                    if subtle_button(ui, p, "Copy", false).clicked() {
                        ui.ctx().copy_text(cmd);
                        *toast = Some("Copied NAS upload command".to_string());
                    }
                });
            });
            ui.add_space(10.0);
        }
    }

    // Shared Folders & Files Card
    section_card(ui, p, "SHARED FOLDERS & FILES", Some((&st.active_folder.clone(), p.primary)), |ui| {
        ui.horizontal_wrapped(|ui| {
            for folder in ["/office-docs", "/backups", "/cctv-recordings"] {
                if subtle_button(ui, p, folder, st.active_folder == folder).clicked() {
                    st.active_folder = folder.to_string();
                    st.dirty = true;
                    ui_st.selected_file_key = None;
                }
            }
        });
        ui.add_space(8.0);

        let mut del_key: Option<(String, String)> = None;
        let folder_cur = st.active_folder.clone();
        let has_files = st.nas_files.iter().any(|f| f.folder == folder_cur);
        if !has_files {
            ui.label(RichText::new("No files in this folder yet.").size(11.5).color(p.fg_dim));
        } else {
            egui::Grid::new("nas_files_grid")
                .striped(true)
                .spacing([14.0, 5.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Filename").size(11.5).strong().color(p.fg_dim));
                    ui.label(RichText::new("Size").size(11.5).strong().color(p.fg_dim));
                    ui.label(RichText::new("Uploaded By").size(11.5).strong().color(p.fg_dim));
                    ui.label(RichText::new("Action").size(11.5).strong().color(p.fg_dim));
                    ui.end_row();
                    for f in &st.nas_files {
                        if f.folder != folder_cur {
                            continue;
                        }
                        let key = (f.folder.clone(), f.name.clone());
                        let selected = ui_st.selected_file_key.as_ref() == Some(&key);
                        if ui.selectable_label(selected, &f.name).clicked() {
                            ui_st.selected_file_key = Some(key.clone());
                        }
                        ui.label(RichText::new(format!("{} KB", f.size_kb)).monospace().color(p.fg_muted));
                        ui.label(RichText::new(&f.uploaded_by).color(p.fg_muted));
                        if ui.small_button("Delete").clicked() {
                            del_key = Some(key);
                        }
                        ui.end_row();
                    }
                });
        }
        if let Some((df, dn)) = del_key {
            st.nas_files.retain(|f| !(f.folder == df && f.name == dn));
            st.dirty = true;
            st.push_log(format!("Deleted {df}/{dn}"));
            if ui_st.selected_file_key.as_ref() == Some(&(df, dn)) {
                ui_st.selected_file_key = None;
            }
        }

        if let Some((sf, sn)) = ui_st.selected_file_key.as_ref() {
            if let Some(sel) = st.nas_files.iter().find(|f| &f.folder == sf && &f.name == sn) {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!("PREVIEW: {}/{}", sel.folder, sel.name))
                        .size(10.0)
                        .strong()
                        .color(p.fg_dim),
                );
                ui.add_space(3.0);
                egui::Frame::new()
                    .fill(p.bg_elev_2)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::same(9))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(RichText::new(&sel.content).monospace().size(11.0).color(p.fg));
                    });
            }
        }
    });

    ui.add_space(10.0);
    section_card(ui, p, "CREATE / UPLOAD FILE TO SHARE", None, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Filename").size(12.0).color(p.fg_muted));
            ui.add(
                egui::TextEdit::singleline(&mut ui_st.new_file_name)
                    .desired_width(200.0)
                    .margin(Margin::symmetric(8, 5)),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_enabled_ui(st.running, |ui| {
                    if primary_button(ui, p, "Save File")
                        .on_disabled_hover_text("Power on the NAS first")
                        .clicked()
                    {
                        let fname = ui_st.new_file_name.trim().to_string();
                        if !fname.is_empty() {
                            let content = ui_st.new_file_body.clone();
                            let sz = ((content.len() / 1024) as u32).max(1);
                            let folder = st.active_folder.clone();
                            st.nas_files.retain(|f| !(f.folder == folder && f.name == fname));
                            st.nas_files.insert(
                                0,
                                NasFile {
                                    folder: folder.clone(),
                                    name: fname.clone(),
                                    size_kb: sz,
                                    content,
                                    uploaded_by: "Web Admin".to_string(),
                                },
                            );
                            st.dirty = true;
                            st.pulse_activity("SYNC", ActivityTone::Success);
                            st.push_log(format!("Saved {folder}/{fname} ({sz} KB)"));
                            ui_st.selected_file_key = Some((folder, fname));
                        }
                    }
                });
            });
        });
        ui.add_space(6.0);
        ui.add(
            egui::TextEdit::multiline(&mut ui_st.new_file_body)
                .desired_rows(2)
                .desired_width(f32::INFINITY)
                .margin(Margin::symmetric(9, 7)),
        );
    });
}

// =============================================================================
// 3. CCTV / IP Camera Panel (Live Animated Viewport, PTZ, IR, Motion, RTSP)
// =============================================================================
#[allow(clippy::too_many_arguments)]
fn render_cctv_tab(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    p: &ThemePalette,
    st: &mut OfficeDeviceState,
    nas_options: &[(u32, String)],
    now_secs: f64,
    archive_actions: &mut Vec<(u32, Option<u32>, String)>,
    toast: &mut Option<String>,
) {
    if st.running {
        ctx.request_repaint_after(std::time::Duration::from_millis(60));
    }

    // Live animated CCTV security camera viewport!
    let vp_size = Vec2::new(ui.available_width().max(320.0), 210.0);
    let (rect, _) = ui.allocate_exact_size(vp_size, Sense::hover());
    let painter = ui.painter_at(rect);

    if !st.running {
        painter.rect_filled(rect, CornerRadius::same(8), Color32::from_rgb(0x09, 0x0D, 0x16));
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "NO VIDEO SIGNAL (CAMERA OFF)",
            FontId::monospace(14.0),
            p.fg_dim,
        );
    } else {
        let bg = if st.cctv_night_vision {
            Color32::from_rgb(0x07, 0x1E, 0x12)
        } else {
            Color32::from_rgb(0x11, 0x1A, 0x2B)
        };
        let line_col = if st.cctv_night_vision {
            Color32::from_rgba_unmultiplied(0x4A, 0xDE, 0x80, 55)
        } else {
            Color32::from_rgba_unmultiplied(0x94, 0xA3, 0xB8, 45)
        };
        painter.rect_filled(rect, CornerRadius::same(8), bg);

        // Simulated office corridor perspective shifted by PTZ Pan / Tilt / Zoom
        let z = st.cctv_zoom.clamp(1.0, 2.0);
        let vanish = Pos2::new(
            rect.center().x - st.cctv_pan * 1.4 * z,
            rect.min.y + rect.height() * 0.42 - st.cctv_tilt * 1.1 * z,
        );
        // Perspective hallway lines
        for corner in [rect.left_top(), rect.right_top(), rect.left_bottom(), rect.right_bottom()] {
            painter.line_segment([vanish, corner], Stroke::new(1.0_f32, line_col));
        }
        // Office back wall door + floor tiles
        let back_w = 96.0 * z;
        let back_h = 56.0 * z;
        let back_wall = Rect::from_center_size(vanish, Vec2::new(back_w, back_h));
        painter.rect_stroke(back_wall, CornerRadius::ZERO, Stroke::new(1.2_f32, line_col), egui::StrokeKind::Inside);
        // Doorway
        let door = Rect::from_min_max(
            Pos2::new(vanish.x - 16.0 * z, vanish.y - 14.0 * z),
            Pos2::new(vanish.x + 16.0 * z, back_wall.max.y),
        );
        painter.rect_stroke(door, CornerRadius::ZERO, Stroke::new(1.3_f32, line_col), egui::StrokeKind::Inside);

        // Animated walking person silhouette in hallway -> triggers live motion detection!
        let walk_t = (now_secs * 0.65).sin() as f32;
        let person_x = vanish.x + walk_t * 95.0 * z;
        let person_y = back_wall.max.y + 38.0 * z;
        let sil_col = if st.cctv_night_vision {
            Color32::from_rgb(0x86, 0xEF, 0xAC)
        } else {
            Color32::from_rgb(0xCB, 0xD5, 0xE1)
        };
        painter.circle_filled(Pos2::new(person_x, person_y - 22.0 * z), 7.0 * z, sil_col);
        painter.rect_filled(
            Rect::from_center_size(Pos2::new(person_x, person_y - 4.0 * z), Vec2::new(16.0 * z, 26.0 * z)),
            CornerRadius::same(4),
            sil_col,
        );

        let motion_active = st.cctv_motion_detect && walk_t.abs() < 0.72;
        if motion_active {
            let mbox = Rect::from_center_size(
                Pos2::new(person_x, person_y - 10.0 * z),
                Vec2::new(34.0 * z, 52.0 * z),
            );
            painter.rect_stroke(mbox, CornerRadius::same(3), Stroke::new(1.6_f32, p.warn), egui::StrokeKind::Outside);
            painter.text(
                Pos2::new(mbox.min.x, mbox.min.y - 4.0),
                Align2::LEFT_BOTTOM,
                "MOTION",
                FontId::monospace(9.5),
                p.warn,
            );
        }

        // Subtle scanlines
        let mut sy = rect.min.y + 4.0;
        while sy < rect.max.y {
            painter.line_segment(
                [Pos2::new(rect.min.x, sy), Pos2::new(rect.max.x, sy)],
                Stroke::new(0.6_f32, Color32::from_rgba_unmultiplied(0, 0, 0, 35)),
            );
            sy += 4.0;
        }

        // Camera HUD overlay (uses real wall-clock UTC timestamp)
        painter.text(
            rect.min + Vec2::new(10.0, 10.0),
            Align2::LEFT_TOP,
            format!("{} · {} · {}fps", st.name, st.cctv_resolution, st.cctv_fps),
            FontId::monospace(10.5),
            Color32::WHITE,
        );
        painter.text(
            Pos2::new(rect.min.x + 10.0, rect.max.y - 10.0),
            Align2::LEFT_BOTTOM,
            format!(
                "PTZ Pan:{:+.0}° Tilt:{:+.0}° Zoom:{:.1}x  {}",
                st.cctv_pan,
                st.cctv_tilt,
                st.cctv_zoom,
                if st.cctv_night_vision { "[IR NIGHT]" } else { "[DAY COLOR]" }
            ),
            FontId::monospace(10.0),
            Color32::from_rgb(0xE2, 0xE8, 0xF0),
        );
        painter.text(
            Pos2::new(rect.max.x - 10.0, rect.max.y - 10.0),
            Align2::RIGHT_BOTTOM,
            wall_clock_date_hms(),
            FontId::monospace(10.5),
            Color32::WHITE,
        );
        if st.cctv_recording {
            let blink = ((now_secs * 2.0) as u64) % 2 == 0;
            if blink {
                painter.circle_filled(Pos2::new(rect.max.x - 48.0, rect.min.y + 15.0), 4.5, p.danger);
            }
            painter.text(
                Pos2::new(rect.max.x - 10.0, rect.min.y + 10.0),
                Align2::RIGHT_TOP,
                "REC",
                FontId::monospace(10.5),
                p.danger,
            );
        }
        painter.rect_stroke(rect, CornerRadius::same(8), Stroke::new(1.2_f32, p.border_strong), egui::StrokeKind::Inside);
    }

    ui.add_space(10.0);
    section_card(ui, p, "CAMERA & PTZ CONTROLS", None, |ui| {
        ui.horizontal_wrapped(|ui| {
            if ui.checkbox(&mut st.cctv_recording, "Record Stream").changed()
                || ui.checkbox(&mut st.cctv_night_vision, "IR Night Vision").changed()
                || ui.checkbox(&mut st.cctv_motion_detect, "Motion Detection").changed()
            {
                st.dirty = true;
            }
            ui.add_enabled_ui(st.running, |ui| {
                if subtle_button(ui, p, "Trigger Motion Alert", false).clicked() {
                    st.cctv_motion_alerts += 1;
                    st.dirty = true;
                    st.pulse_activity("MOTION", ActivityTone::Warn);
                    st.push_log(format!("ONVIF Alert #{}: Motion detected in Corridor Zone 1", st.cctv_motion_alerts));
                    if st.cctv_auto_nas {
                        let target = st.cctv_target_nas_id.or_else(|| nas_options.first().map(|(id, _)| *id));
                        archive_actions.push((st.node_id, target, format!("motion-alert-{}", st.cctv_motion_alerts)));
                    }
                }
            });
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("PTZ:").size(12.0).strong().color(p.fg_muted));
            if subtle_button(ui, p, "< Left", false).clicked() {
                st.cctv_pan = (st.cctv_pan - 15.0).clamp(-60.0, 60.0);
            }
            if subtle_button(ui, p, "Right >", false).clicked() {
                st.cctv_pan = (st.cctv_pan + 15.0).clamp(-60.0, 60.0);
            }
            if subtle_button(ui, p, "^ Up", false).clicked() {
                st.cctv_tilt = (st.cctv_tilt + 10.0).clamp(-35.0, 35.0);
            }
            if subtle_button(ui, p, "v Down", false).clicked() {
                st.cctv_tilt = (st.cctv_tilt - 10.0).clamp(-35.0, 35.0);
            }
            if subtle_button(ui, p, "Zoom +", false).clicked() {
                st.cctv_zoom = (st.cctv_zoom + 0.25).clamp(1.0, 2.0);
            }
            if subtle_button(ui, p, "Reset", false).clicked() {
                st.cctv_pan = 0.0;
                st.cctv_tilt = 0.0;
                st.cctv_zoom = 1.0;
            }
        });
    });

    ui.add_space(10.0);
    // Automatic NAS Recording Storage & RTSP Stream Card
    section_card(ui, p, "NAS ARCHIVE & RTSP STREAM", Some(("RTSP 554", p.info)), |ui| {
        ui.horizontal_wrapped(|ui| {
            if nas_options.is_empty() {
                ui.label(RichText::new("Add a NAS Storage device to auto-save clips.").size(11.5).color(p.fg_dim));
            } else {
                if st.cctv_target_nas_id.is_none() {
                    st.cctv_target_nas_id = Some(nas_options[0].0);
                }
                let cur_nas_lbl = st
                    .cctv_target_nas_id
                    .and_then(|id| nas_options.iter().find(|(nid, _)| *nid == id).map(|(_, l)| l.clone()))
                    .unwrap_or_else(|| nas_options[0].1.clone());
                egui::ComboBox::from_id_salt(("cctv_nas_sel", st.node_id))
                    .selected_text(cur_nas_lbl)
                    .width(185.0)
                    .show_ui(ui, |ui| {
                        for (nid, lbl) in nas_options {
                            ui.selectable_value(&mut st.cctv_target_nas_id, Some(*nid), lbl);
                        }
                    });
                ui.checkbox(&mut st.cctv_auto_nas, "Auto-save motion");
                ui.add_enabled_ui(st.running, |ui| {
                    if subtle_button(ui, p, "Archive Clip Now", false).clicked() {
                        archive_actions.push((st.node_id, st.cctv_target_nas_id, "manual-clip".to_string()));
                    }
                });
            }
        });
        ui.add_space(8.0);
        let ip_str = st.ip_string().unwrap_or_else(|| "192.168.30.10".to_string());
        let rtsp_url = format!("rtsp://{ip_str}:554/stream1");
        ui.horizontal(|ui| {
            ui.label(RichText::new("RTSP URL:").size(12.0).color(p.fg_muted));
            ui.label(RichText::new(&rtsp_url).monospace().color(p.readable_accent(p.primary)));
            if subtle_button(ui, p, "Copy", false).clicked() {
                ui.ctx().copy_text(rtsp_url);
                *toast = Some("Copied RTSP stream URL".to_string());
            }
        });
    });
}

// =============================================================================
// 4. IP Phone (VoIP / SIP) Panel (LCD, Dialpad, Real Phone-to-Phone Calls)
// =============================================================================
fn render_voip_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    st: &mut OfficeDeviceState,
    now_secs: f64,
    call_actions: &mut Vec<(u32, String)>,
    answer_actions: &mut Vec<u32>,
    hangup_actions: &mut Vec<u32>,
) {
    // Desk Phone Backlit LCD
    egui::Frame::new()
        .fill(Color32::from_rgb(0x0B, 0x1E, 0x36))
        .stroke(Stroke::new(1.5_f32, p.info))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("EXT {}", st.voip_extension)).monospace().strong().size(14.0).color(p.info));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let reg = if st.running && st.voip_registered {
                        ("SIP REGISTERED", p.accent)
                    } else {
                        ("NO SERVICE", p.fg_dim)
                    };
                    ui.label(RichText::new(reg.0).monospace().size(11.0).color(reg.1));
                });
            });
            ui.add_space(6.0);
            match &st.voip_call_state {
                VoipCallState::Idle => {
                    let disp = if st.voip_dial_buffer.is_empty() {
                        "Enter extension (e.g. 102) or IP…".to_string()
                    } else {
                        st.voip_dial_buffer.clone()
                    };
                    ui.label(RichText::new(disp).monospace().size(18.0).strong().color(Color32::WHITE));
                }
                VoipCallState::Dialing { peer_ext, peer_ip } => {
                    ui.label(RichText::new(format!("Calling Ext {peer_ext} ({peer_ip})…")).monospace().size(15.0).color(p.warn));
                }
                VoipCallState::Ringing { from_ext, from_ip } => {
                    ui.label(RichText::new(format!("INCOMING CALL: Ext {from_ext} ({from_ip})")).monospace().strong().size(15.0).color(p.accent));
                }
                VoipCallState::Connected { peer_ext, on_hold, muted, .. } => {
                    let dur = st.call_duration_secs(now_secs);
                    let flags = format!(
                        "{}{}",
                        if *on_hold { " [HOLD]" } else { "" },
                        if *muted { " [MUTED]" } else { "" }
                    );
                    ui.label(
                        RichText::new(format!(
                            "CONNECTED: Ext {peer_ext} · {:02}:{:02}{flags}",
                            dur / 60,
                            dur % 60
                        ))
                        .monospace()
                        .strong()
                        .size(15.0)
                        .color(p.accent),
                    );
                }
            }
        });

    ui.add_space(10.0);

    section_card(ui, p, "DIALPAD & CALL CONTROLS", None, |ui| {
        ui.columns(2, |cols| {
            // Left: Clickable numeric dialpad
            cols[0].label(RichText::new("NUMERIC KEYPAD").size(10.0).strong().color(p.fg_dim));
            cols[0].add_space(4.0);
            let keys = [["1", "2", "3"], ["4", "5", "6"], ["7", "8", "9"], ["*", "0", "#"]];
            for row in keys {
                cols[0].horizontal(|ui| {
                    for k in row {
                        if ui
                            .add_sized(
                                Vec2::new(62.0, 34.0),
                                egui::Button::new(RichText::new(k).strong().size(14.0).color(p.fg))
                                    .fill(p.bg_elev_2)
                                    .stroke(Stroke::new(1.0_f32, p.border_strong))
                                    .corner_radius(CornerRadius::same(7)),
                            )
                            .clicked()
                        {
                            st.voip_dial_buffer.push_str(k);
                        }
                    }
                });
            }
            cols[0].add_space(6.0);
            cols[0].horizontal(|ui| {
                if subtle_button(ui, p, "Backspace", false).clicked() {
                    st.voip_dial_buffer.pop();
                }
                if subtle_button(ui, p, "Clear", false).clicked() {
                    st.voip_dial_buffer.clear();
                }
            });

            // Right: Call controls & SIP settings
            cols[1].label(RichText::new("CALL ACTIONS").size(10.0).strong().color(p.fg_dim));
            cols[1].add_space(4.0);
            match st.voip_call_state.clone() {
                VoipCallState::Idle => {
                    cols[1].add_enabled_ui(st.running, |ui| {
                        if primary_button(ui, p, "Call Extension")
                            .on_disabled_hover_text("Power on the IP Phone first")
                            .clicked()
                        {
                            let target = st.voip_dial_buffer.trim().to_string();
                            if !target.is_empty() {
                                call_actions.push((st.node_id, target));
                            }
                        }
                    });
                }
                VoipCallState::Ringing { .. } => {
                    cols[1].horizontal(|ui| {
                        if primary_button(ui, p, "Answer").clicked() {
                            answer_actions.push(st.node_id);
                        }
                        if danger_button(ui, p, "Reject").clicked() {
                            hangup_actions.push(st.node_id);
                        }
                    });
                }
                VoipCallState::Dialing { .. } => {
                    if danger_button(&mut cols[1], p, "Cancel Call").clicked() {
                        hangup_actions.push(st.node_id);
                    }
                }
                VoipCallState::Connected { .. } => {
                    cols[1].horizontal_wrapped(|ui| {
                        if let VoipCallState::Connected { ref mut on_hold, ref mut muted, .. } = st.voip_call_state {
                            if subtle_button(ui, p, if *on_hold { "Resume" } else { "Hold" }, *on_hold).clicked() {
                                *on_hold = !*on_hold;
                            }
                            if subtle_button(ui, p, if *muted { "Unmute" } else { "Mute" }, *muted).clicked() {
                                *muted = !*muted;
                            }
                        }
                        if danger_button(ui, p, "Hang Up").clicked() {
                            hangup_actions.push(st.node_id);
                        }
                    });
                }
            }

            cols[1].add_space(12.0);
            cols[1].label(RichText::new("SIP CONFIGURATION").size(10.0).strong().color(p.fg_dim));
            cols[1].add_space(4.0);
            egui::Grid::new("voip_sip_cfg_grid").spacing([8.0, 6.0]).show(&mut cols[1], |ui| {
                ui.label(RichText::new("Extension").size(12.0).color(p.fg_muted));
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut st.voip_extension)
                            .desired_width(110.0)
                            .margin(Margin::symmetric(7, 4)),
                    )
                    .changed()
                {
                    st.dirty = true;
                }
                ui.end_row();
                ui.label(RichText::new("PBX Host").size(12.0).color(p.fg_muted));
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut st.voip_sip_server)
                            .desired_width(135.0)
                            .margin(Margin::symmetric(7, 4)),
                    )
                    .changed()
                {
                    st.dirty = true;
                }
                ui.end_row();
            });
            cols[1].add_space(6.0);
            cols[1].label(
                RichText::new("Tip: Add 2 IP Phones on the lab and dial the other phone's Extension number to ring it live.")
                    .size(11.0)
                    .color(p.fg_dim),
            );
        });
    });

    if !st.voip_call_history.is_empty() {
        ui.add_space(10.0);
        section_card(ui, p, "RECENT CALLS", None, |ui| {
            for entry in st.voip_call_history.iter().rev().take(5) {
                ui.label(RichText::new(entry).monospace().size(11.5).color(p.fg_muted));
            }
        });
    }
}

// =============================================================================
// 5. Biometric Attendance & Access Control Panel (Mesin Absensi)
// =============================================================================
#[allow(clippy::too_many_arguments)]
fn render_attendance_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &Lab,
    st: &mut OfficeDeviceState,
    ui_st: &mut OfficePanelUiState,
    now_secs: f64,
    is_real_vm: bool,
    toast: &mut Option<String>,
) {
    let unlocked = st.is_door_unlocked(now_secs);
    let door_col = if unlocked { p.accent } else { p.info };
    let door_txt = if unlocked {
        format!("DOOR RELAY: UNLOCKED ({:.0}s)", st.door_unlock_remaining_secs(now_secs))
    } else {
        "DOOR RELAY: LOCKED (Magnetic Strike Active)".to_string()
    };

    egui::Frame::new()
        .fill(Color32::from_rgb(0x07, 0x1E, 0x1A))
        .stroke(Stroke::new(1.5_f32, door_col))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("BIOMETRIC TERMINAL").size(10.0).strong().color(p.fg_dim));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(format!("{} Enrolled", st.employees.len())).size(10.5).color(p.accent));
                });
            });
            ui.label(RichText::new(door_txt).monospace().strong().size(13.0).color(door_col));
        });

    ui.add_space(10.0);
    // Quick Scan Simulator & Enrollment Card
    let cur_emp_lbl = st
        .employees
        .get(ui_st.selected_emp_idx)
        .map(|e| format!("{} — {} ({})", e.emp_id, e.name, e.dept))
        .unwrap_or_else(|| "Select employee".to_string());

    section_card(ui, p, "PUNCH SIMULATOR & ENROLLMENT", None, |ui| {
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("att_emp_sel")
                .selected_text(cur_emp_lbl)
                .width(220.0)
                .show_ui(ui, |ui| {
                    for (idx, emp) in st.employees.iter().enumerate() {
                        ui.selectable_value(
                            &mut ui_st.selected_emp_idx,
                            idx,
                            format!("{} — {} ({})", emp.emp_id, emp.name, emp.dept),
                        );
                    }
                });
            ui.add_enabled_ui(st.running, |ui| {
                if primary_button(ui, p, "Scan Fingerprint").clicked() {
                    st.record_attendance(ui_st.selected_emp_idx, "Fingerprint", now_secs);
                }
                if subtle_button(ui, p, "Tap RFID", false).clicked() {
                    st.record_attendance(ui_st.selected_emp_idx, "RFID Card", now_secs);
                }
                if subtle_button(ui, p, "Unlock Door", false).clicked() {
                    st.door_unlocked_until_secs = now_secs + 5.0;
                    st.door_unlocked_until_at = Some(Instant::now() + Duration::from_secs(5));
                    st.push_log("Manual Door Unlock button pressed (5s)".to_string());
                }
            });
        });

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Enroll").size(12.0).color(p.fg_muted));
            ui.add(
                egui::TextEdit::singleline(&mut ui_st.new_emp_name)
                    .hint_text("Employee name")
                    .desired_width(175.0)
                    .margin(Margin::symmetric(8, 5)),
            );
            ui.add(
                egui::TextEdit::singleline(&mut ui_st.new_emp_dept)
                    .hint_text("Dept")
                    .desired_width(85.0)
                    .margin(Margin::symmetric(8, 5)),
            );
            if subtle_button(ui, p, "+ Add Employee", false).clicked() {
                let nm = ui_st.new_emp_name.trim().to_string();
                if !nm.is_empty() {
                    let id_num = st.employees.len() + 1;
                    st.employees.push(AttendanceEmployee {
                        emp_id: format!("EMP-{id_num:03}"),
                        name: nm.clone(),
                        dept: ui_st.new_emp_dept.trim().to_string(),
                        rfid_tag: format!("D{id_num:01X}:44:AA:{id_num:02X}"),
                    });
                    st.dirty = true;
                    st.push_log(format!("Enrolled employee EMP-{id_num:03} ({nm})"));
                    ui_st.new_emp_name.clear();
                }
            }
        });
    });

    ui.add_space(10.0);
    // Attendance Log Table Card
    let rec_badge = format!("{} record(s)", st.attendance_records.len());
    section_card(ui, p, "ATTENDANCE LOGS & HR SYNC", Some((&rec_badge, p.primary)), |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(st.running, |ui| {
                if subtle_button(ui, p, "Sync to HR Server", false).clicked() {
                    let cnt = st.attendance_records.len();
                    let host_part = st
                        .hr_server_url
                        .trim_start_matches("http://")
                        .trim_start_matches("https://")
                        .split('/')
                        .next()
                        .unwrap_or("")
                        .split(':')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let reachable = if !is_real_vm && !host_part.is_empty() {
                        simulate_ping(lab, st.node_id, &host_part, 1).success
                    } else {
                        st.ip.is_some()
                    };
                    if reachable {
                        let ts = wall_clock_hms();
                        st.last_hr_sync = format!("Synced {cnt} rec @ {ts}");
                        st.dirty = true;
                        st.pulse_activity("SYNC", ActivityTone::Success);
                        st.push_log(format!("ADMS Push: Sent {cnt} attendance records to {}", st.hr_server_url));
                        *toast = Some(format!("Synced {cnt} attendance records"));
                    } else {
                        st.last_hr_sync = "Sync failed (unreachable)".to_string();
                        st.push_log(format!("ADMS Push failed: cannot reach HR server {}", st.hr_server_url));
                        *toast = Some(format!("HR server '{}' is unreachable — check IP/routing", host_part));
                    }
                }
            });
            ui.label(RichText::new(&st.last_hr_sync).size(11.0).color(p.fg_muted));
        });
        ui.add_space(6.0);
        if st.attendance_records.is_empty() {
            ui.label(RichText::new("No punches recorded yet.").size(11.5).color(p.fg_dim));
        } else {
            egui::Grid::new("att_records_grid").striped(true).spacing([14.0, 5.0]).show(ui, |ui| {
                ui.label(RichText::new("Time").size(11.5).strong().color(p.fg_dim));
                ui.label(RichText::new("ID").size(11.5).strong().color(p.fg_dim));
                ui.label(RichText::new("Employee").size(11.5).strong().color(p.fg_dim));
                ui.label(RichText::new("Method").size(11.5).strong().color(p.fg_dim));
                ui.label(RichText::new("Status").size(11.5).strong().color(p.fg_dim));
                ui.end_row();
                for rec in st.attendance_records.iter().take(10) {
                    ui.label(RichText::new(&rec.time_label).monospace().color(p.fg_muted));
                    ui.label(&rec.emp_id);
                    ui.label(&rec.emp_name);
                    ui.label(RichText::new(&rec.method).color(p.fg_muted));
                    let col = if rec.direction == "Check-In" { p.accent } else { p.info };
                    soft_badge(ui, p, &rec.direction, col);
                    ui.end_row();
                }
            });
        }
    });
}

// =============================================================================
// Unified Network & Ping Tab (Real Ethernet ARP/ICMP/DHCP + Simulation)
// =============================================================================
#[allow(clippy::too_many_arguments)]
fn render_network_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    office_mgr: &OfficeDeviceManager,
    node_id: u32,
    st: &mut OfficeDeviceState,
    ui_st: &mut OfficePanelUiState,
    is_real_vm: bool,
    toast: &mut Option<String>,
) -> bool {
    let mut dirty = false;
    // Automatically refresh text inputs when a live async DHCP lease updates the device IP/GW
    let live_ip = st.cidr_string();
    if live_ip != ui_st.last_synced_ip {
        ui_st.last_synced_ip = live_ip.clone();
        if let Some(ip_s) = live_ip {
            ui_st.ip_input = ip_s;
        }
    }
    let live_gw = st.gateway_string();
    if live_gw != ui_st.last_synced_gw {
        ui_st.last_synced_gw = live_gw.clone();
        if let Some(gw_s) = live_gw {
            ui_st.gw_input = gw_s;
        }
    }

    section_card(ui, p, "IPv4 NETWORK INTERFACE (ETH1)", None, |ui| {
        egui::Grid::new("office_net_grid").spacing([14.0, 8.0]).show(ui, |ui| {
            ui.label(RichText::new("MAC Address").size(12.0).color(p.fg_muted));
            ui.label(RichText::new(format_mac_bytes(&st.mac)).monospace().strong().color(p.fg));
            ui.end_row();

            ui.label(RichText::new("Current IP").size(12.0).color(p.fg_muted));
            ui.label(
                RichText::new(st.cidr_string().unwrap_or_else(|| "Unassigned".to_string()))
                    .monospace()
                    .strong()
                    .color(p.readable_accent(p.primary)),
            );
            ui.end_row();

            ui.label(RichText::new("DHCP Mode").size(12.0).color(p.fg_muted));
            ui.horizontal(|ui| {
                if ui.checkbox(&mut st.dhcp_enabled, "Auto DHCP Client").changed() {
                    st.dirty = true;
                    dirty = true;
                }
                ui.add_enabled_ui(st.running, |ui| {
                    if subtle_button(ui, p, "Request DHCP", false).clicked() {
                        if is_real_vm {
                            if office_mgr.send_nic_command(node_id, NicCommand::SendDhcpDiscover) {
                                *toast = Some("Sent real DHCP Discover frame onto QEMU fabric".to_string());
                            }
                        } else {
                            let res = crate::sim::execute_console_command(lab, node_id, "ip dhcp");
                            let joined = res.join(" ");
                            st.push_log(format!("DHCP: {joined}"));
                            if let Some(n) = lab.node(node_id) {
                                if let Some(c) = n.interfaces.first().and_then(|i| i.ip_cidr.as_deref()).and_then(Ipv4Cidr::parse) {
                                    st.ip = Some(c.ip.to_be_bytes());
                                    st.prefix_len = c.prefix;
                                    ui_st.ip_input = format!("{}/{}", format_ipv4_opt(st.ip), st.prefix_len);
                                    ui_st.last_synced_ip = Some(ui_st.ip_input.clone());
                                    st.dirty = true;
                                    dirty = true;
                                }
                                if let Some(g) = n.default_gateway.as_deref().and_then(parse_ipv4) {
                                    st.gateway = Some(g.to_be_bytes());
                                    ui_st.gw_input = format_ipv4_opt(st.gateway);
                                    ui_st.last_synced_gw = Some(ui_st.gw_input.clone());
                                }
                            }
                            st.dhcp_status = joined;
                        }
                    }
                });
            });
            ui.end_row();

            ui.label(RichText::new("DHCP Status").size(12.0).color(p.fg_muted));
            ui.label(RichText::new(&st.dhcp_status).size(11.5).color(p.fg_muted));
            ui.end_row();

            ui.label(RichText::new("Static IP / CIDR").size(12.0).color(p.fg_muted));
            ui.add(
                egui::TextEdit::singleline(&mut ui_st.ip_input)
                    .hint_text("e.g. 192.168.10.50/24")
                    .desired_width(230.0)
                    .margin(Margin::symmetric(8, 5)),
            );
            ui.end_row();

            ui.label(RichText::new("Default Gateway").size(12.0).color(p.fg_muted));
            ui.add(
                egui::TextEdit::singleline(&mut ui_st.gw_input)
                    .hint_text("e.g. 192.168.10.1")
                    .desired_width(230.0)
                    .margin(Margin::symmetric(8, 5)),
            );
            ui.end_row();
        });

        ui.add_space(10.0);
        if primary_button(ui, p, "Apply Static IP").clicked() {
            let ip_trim = ui_st.ip_input.trim();
            let gw_trim = ui_st.gw_input.trim();
            if let Some(cidr) = Ipv4Cidr::parse(ip_trim) {
                if !gw_trim.is_empty() && parse_ipv4(gw_trim).is_none() {
                    *toast = Some("Invalid gateway IPv4 address (e.g. 192.168.10.1)".to_string());
                } else {
                    st.ip = Some(cidr.ip.to_be_bytes());
                    st.prefix_len = cidr.prefix;
                    st.dhcp_enabled = false;
                    st.dhcp_status = format!("Static IP: {ip_trim}");
                    st.gateway = if gw_trim.is_empty() {
                        None
                    } else {
                        parse_ipv4(gw_trim).map(|g| g.to_be_bytes())
                    };
                    ui_st.last_synced_ip = st.cidr_string();
                    ui_st.last_synced_gw = st.gateway_string();
                    if let Some(n) = lab.node_mut(node_id) {
                        if let Some(first) = n.interfaces.first_mut() {
                            first.ip_cidr = Some(ip_trim.to_string());
                        }
                        n.default_gateway = st.gateway_string();
                    }
                    st.dirty = true;
                    dirty = true;
                    st.push_log(format!("Applied static IP {ip_trim}"));
                    *toast = Some(format!("Assigned {ip_trim} to {}", st.name));
                }
            } else {
                *toast = Some("Invalid CIDR format (use e.g. 192.168.10.50/24)".to_string());
            }
        }
    });

    ui.add_space(10.0);
    section_card(ui, p, "CONNECTIVITY TEST (ICMP PING)", None, |ui| {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut ui_st.ping_target)
                    .hint_text("Target IP (e.g. 192.168.10.1)")
                    .desired_width(230.0)
                    .margin(Margin::symmetric(8, 5)),
            );
            ui.add_enabled_ui(st.running, |ui| {
                if subtle_button(ui, p, "Send Ping", false).clicked() {
                    let target = ui_st.ping_target.trim().to_string();
                    if is_real_vm {
                        if let Some(ip_u32) = parse_ipv4(&target) {
                            office_mgr.send_nic_command(node_id, NicCommand::SendPing(ip_u32.to_be_bytes()));
                        } else {
                            st.last_ping_result = "Enter a valid IPv4 address (e.g. 192.168.10.1)".to_string();
                        }
                    } else {
                        let res = simulate_ping(lab, node_id, &target, 3);
                        st.last_ping_result = if res.success {
                            format!("Reply from {} ({}): {}/{} ok, avg {:.1} ms", res.to_name, res.target_ip, res.received, res.sent, res.avg_rtt_ms)
                        } else {
                            format!("Ping to {target} failed (unreachable)")
                        };
                        st.push_log(st.last_ping_result.clone());
                    }
                }
            });
        });
        if !st.last_ping_result.is_empty() {
            ui.add_space(6.0);
            ui.label(
                RichText::new(&st.last_ping_result)
                    .monospace()
                    .size(11.5)
                    .color(p.readable_accent(p.info)),
            );
        }
    });

    if !st.arp_cache.is_empty() {
        ui.add_space(10.0);
        section_card(ui, p, "LIVE ARP NEIGHBOR TABLE", None, |ui| {
            egui::Grid::new("office_arp_grid").striped(true).spacing([16.0, 4.0]).show(ui, |ui| {
                ui.label(RichText::new("IPv4").size(11.5).strong().color(p.fg_dim));
                ui.label(RichText::new("MAC").size(11.5).strong().color(p.fg_dim));
                ui.end_row();
                for (ip, mac) in &st.arp_cache {
                    ui.label(RichText::new(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])).monospace());
                    ui.label(RichText::new(format_mac_bytes(mac)).monospace().color(p.fg_muted));
                    ui.end_row();
                }
            });
        });
    }
    dirty
}

fn render_logs_tab(ui: &mut egui::Ui, p: &ThemePalette, st: &mut OfficeDeviceState) {
    let cnt_lbl = format!("{} entries", st.logs.len());
    section_card(ui, p, "LIVE DEVICE & NETWORK EVENT LOG", Some((&cnt_lbl, p.info)), |ui| {
        ui.horizontal(|ui| {
            if subtle_button(ui, p, "Clear Logs", false).clicked() {
                st.logs.clear();
            }
        });
        ui.add_space(6.0);
        egui::Frame::new()
            .fill(p.term_bg)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(7))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if st.logs.is_empty() {
                    ui.label(RichText::new("(no events yet)").monospace().size(11.5).color(p.fg_dim));
                } else {
                    for line in st.logs.iter().rev() {
                        ui.label(RichText::new(line).monospace().size(11.5).color(p.term_fg));
                    }
                }
            });
    });
}

// =============================================================================
// Cross-Phone VoIP Call Signaling Helpers
// =============================================================================
fn handle_voip_place_call(
    lab: &Lab,
    office_mgr: &mut OfficeDeviceManager,
    caller_id: u32,
    target_ext: &str,
    is_real_vm: bool,
    toast: &mut Option<String>,
) {
    let caller_info = office_mgr.get_state(caller_id).and_then(|s| {
        s.lock()
            .ok()
            .map(|st| (st.voip_extension.clone(), st.ip, st.ip_string().unwrap_or_else(|| "0.0.0.0".into())))
    });
    let Some((caller_ext, _caller_ip_bytes, caller_ip_str)) = caller_info else {
        return;
    };

    // Find peer IP Phone matching target extension or IP
    let mut callee_match: Option<(u32, String, Option<[u8; 4]>, String)> = None;
    for n in &lab.nodes {
        if n.id == caller_id || n.kind != NodeKind::IpPhone || n.state != NodeState::Running {
            continue;
        }
        let st_arc = office_mgr.ensure_state(n);
        let matched = st_arc.lock().ok().and_then(|st| {
            let ip_s = st.ip_string().unwrap_or_default();
            if st.voip_extension == target_ext || ip_s == target_ext {
                Some((n.id, st.voip_extension.clone(), st.ip, ip_s))
            } else {
                None
            }
        });
        if let Some(m) = matched {
            callee_match = Some(m);
            break;
        }
    }

    if let Some((callee_id, callee_ext, callee_ip_bytes, callee_ip_str)) = callee_match {
        // In Simulation mode, verify L3 reachability if both have IPs
        if !is_real_vm && !callee_ip_str.is_empty() {
            let ping = simulate_ping(lab, caller_id, &callee_ip_str, 1);
            if !ping.success {
                if let Some(st_arc) = office_mgr.get_state(caller_id) {
                    if let Ok(mut st) = st_arc.lock() {
                        st.push_log(format!("SIP INVITE failed: Ext {callee_ext} ({callee_ip_str}) unreachable"));
                    }
                }
                *toast = Some(format!("Cannot reach Ext {callee_ext} — check IP/routing"));
                return;
            }
        }

        if let Some(st_arc) = office_mgr.get_state(caller_id) {
            if let Ok(mut st) = st_arc.lock() {
                st.voip_call_state = VoipCallState::Dialing {
                    peer_ext: callee_ext.clone(),
                    peer_ip: callee_ip_str.clone(),
                };
                st.push_log(format!("SIP: Calling Ext {callee_ext} ({callee_ip_str})…"));
            }
        }

        // Send real UDP 5060 SIP INVITE over QEMU Ethernet fabric if both have IPs in Real VM mode
        if is_real_vm {
            if let Some(dip) = callee_ip_bytes {
                let sip_msg = format!(
                    "INVITE sip:{callee_ext}@{callee_ip_str} SIP/2.0\r\nX-From-Ext: {caller_ext}\r\n\r\n"
                );
                office_mgr.send_nic_command(caller_id, NicCommand::SendSipPacket { dst_ip: dip, payload: sip_msg });
            }
        }

        // Also ring the target phone directly if on Simulation canvas or no IP yet
        if !is_real_vm || callee_ip_bytes.is_none() {
            if let Some(st_arc) = office_mgr.get_state(callee_id) {
                if let Ok(mut st) = st_arc.lock() {
                    st.voip_call_state = VoipCallState::Ringing {
                        from_ext: caller_ext.clone(),
                        from_ip: caller_ip_str,
                    };
                    st.push_log(format!("SIP: Incoming call from Ext {caller_ext}"));
                }
            }
        }
        *toast = Some(format!("Calling Ext {callee_ext}…"));
    } else {
        if let Some(st_arc) = office_mgr.get_state(caller_id) {
            if let Ok(mut st) = st_arc.lock() {
                st.push_log(format!("SIP 404 Not Found: No online IP Phone with extension '{target_ext}'"));
            }
        }
        *toast = Some(format!("Extension '{target_ext}' not found (make sure target IP Phone is online)"));
    }
}

fn handle_voip_answer(
    lab: &Lab,
    office_mgr: &mut OfficeDeviceManager,
    answerer_id: u32,
    now_secs: f64,
    is_real_vm: bool,
) {
    let incoming = office_mgr.get_state(answerer_id).and_then(|s| {
        s.lock().ok().and_then(|st| match &st.voip_call_state {
            VoipCallState::Ringing { from_ext, from_ip } => {
                Some((st.voip_extension.clone(), from_ext.clone(), from_ip.clone()))
            }
            _ => None,
        })
    });
    let Some((my_ext, from_ext, from_ip)) = incoming else {
        return;
    };

    if let Some(st_arc) = office_mgr.get_state(answerer_id) {
        if let Ok(mut st) = st_arc.lock() {
            st.voip_call_state = VoipCallState::Connected {
                peer_ext: from_ext.clone(),
                peer_ip: from_ip.clone(),
                on_hold: false,
                muted: false,
            };
            st.voip_call_started_secs = now_secs;
            st.voip_call_started_at = Some(Instant::now());
            st.voip_call_history.push(format!("Answered Ext {from_ext}"));
            st.dirty = true;
            st.push_log(format!("SIP 200 OK: Answered call from Ext {from_ext}"));
        }
    }

    let mut sent_over_fabric = false;
    if is_real_vm {
        if let Some(ip_u32) = parse_ipv4(&from_ip) {
            let ok_msg = format!("SIP/2.0 200 OK\r\nX-From-Ext: {my_ext}\r\n\r\n");
            sent_over_fabric = office_mgr.send_nic_command(
                answerer_id,
                NicCommand::SendSipPacket {
                    dst_ip: ip_u32.to_be_bytes(),
                    payload: ok_msg,
                },
            );
        }
    }

    // Only update caller directly in-process in Simulation mode or when Real VM phones lack IPs
    if !sent_over_fabric {
        for n in &lab.nodes {
            if n.id == answerer_id || n.kind != NodeKind::IpPhone {
                continue;
            }
            if let Some(st_arc) = office_mgr.get_state(n.id) {
                if let Ok(mut st) = st_arc.lock() {
                    let ip_matches = from_ip.is_empty()
                        || from_ip == "0.0.0.0"
                        || st.ip_string().as_deref() == Some(from_ip.as_str());
                    if st.voip_extension == from_ext && ip_matches {
                        st.voip_call_state = VoipCallState::Connected {
                            peer_ext: my_ext.clone(),
                            peer_ip: String::new(),
                            on_hold: false,
                            muted: false,
                        };
                        st.voip_call_started_secs = now_secs;
                        st.voip_call_started_at = Some(Instant::now());
                        st.voip_call_history.push(format!("Called Ext {my_ext}"));
                        st.dirty = true;
                        break;
                    }
                }
            }
        }
    }
}

fn handle_voip_hangup(
    lab: &Lab,
    office_mgr: &mut OfficeDeviceManager,
    hanger_id: u32,
    is_real_vm: bool,
) {
    let peer = office_mgr.get_state(hanger_id).and_then(|s| {
        s.lock().ok().and_then(|mut st| {
            let p = match &st.voip_call_state {
                VoipCallState::Dialing { peer_ext, peer_ip }
                | VoipCallState::Connected { peer_ext, peer_ip, .. } => Some((peer_ext.clone(), peer_ip.clone())),
                VoipCallState::Ringing { from_ext, from_ip } => Some((from_ext.clone(), from_ip.clone())),
                VoipCallState::Idle => None,
            };
            st.voip_call_state = VoipCallState::Idle;
            st.voip_call_started_at = None;
            st.push_log("SIP BYE: Call ended".to_string());
            p
        })
    });

    if let Some((peer_ext, peer_ip)) = peer {
        let mut sent_over_fabric = false;
        if is_real_vm {
            if let Some(ip_u32) = parse_ipv4(&peer_ip) {
                sent_over_fabric = office_mgr.send_nic_command(
                    hanger_id,
                    NicCommand::SendSipPacket {
                        dst_ip: ip_u32.to_be_bytes(),
                        payload: "BYE sip:peer SIP/2.0\r\n\r\n".to_string(),
                    },
                );
            }
        }
        if !sent_over_fabric {
            for n in &lab.nodes {
                if n.id == hanger_id || n.kind != NodeKind::IpPhone {
                    continue;
                }
                if let Some(st_arc) = office_mgr.get_state(n.id) {
                    if let Ok(mut st) = st_arc.lock() {
                        let ip_matches = peer_ip.is_empty()
                            || peer_ip == "0.0.0.0"
                            || st.ip_string().as_deref() == Some(peer_ip.as_str());
                        if st.voip_extension == peer_ext && ip_matches {
                            st.voip_call_state = VoipCallState::Idle;
                            st.voip_call_started_at = None;
                            st.push_log("SIP: Call ended by remote party".to_string());
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_cctv_archive_to_nas(
    lab: &Lab,
    office_mgr: &mut OfficeDeviceManager,
    cam_id: u32,
    target_nas_id: Option<u32>,
    reason: &str,
    _now_secs: f64,
    is_real_vm: bool,
    toast: &mut Option<String>,
) {
    let Some(nas_id) = target_nas_id else {
        return;
    };
    let Some(cam_node) = lab.node(cam_id) else {
        return;
    };
    let Some(nas_node) = lab.node(nas_id) else {
        *toast = Some("Target NAS no longer exists".to_string());
        return;
    };
    if nas_node.state != NodeState::Running {
        if let Some(cam_arc) = office_mgr.get_state(cam_id) {
            if let Ok(mut st) = cam_arc.lock() {
                st.push_log(format!("NAS Archive failed: {} is powered off", nas_node.name));
            }
        }
        *toast = Some(format!("Cannot archive to {}: NAS is powered off", nas_node.name));
        return;
    }

    // Verify L3 IP reachability in Simulation mode; in Real VM mode verify NAS & Camera both have active IPs & cabling
    if !is_real_vm {
        if let Some(nas_ip) = nas_node.first_ip() {
            let ping = simulate_ping(lab, cam_id, &nas_ip, 1);
            if !ping.success {
                if let Some(cam_arc) = office_mgr.get_state(cam_id) {
                    if let Ok(mut st) = cam_arc.lock() {
                        st.push_log(format!("NAS Archive failed: {} ({nas_ip}) unreachable", nas_node.name));
                    }
                }
                *toast = Some(format!("CCTV cannot reach {} ({nas_ip}) — check IP/routing", nas_node.name));
                return;
            }
        }
    } else if cam_node.first_ip().is_none() || nas_node.first_ip().is_none() {
        *toast = Some(format!(
            "Assign IPs to both {} and {} before archiving clips",
            cam_node.name, nas_node.name
        ));
        return;
    }

    let hms = wall_clock_hms();
    let hms_compact = hms.replace(':', "");
    let clip_name = format!("{}-{reason}-{hms_compact}.h265", cam_node.name.to_lowercase());

    let (res_str, fps, night) = office_mgr
        .get_state(cam_id)
        .and_then(|s| s.lock().ok().map(|st| (st.cctv_resolution.clone(), st.cctv_fps, st.cctv_night_vision)))
        .unwrap_or_else(|| ("1080p".into(), 25, false));

    let nas_arc = office_mgr.ensure_state(nas_node);
    if let Ok(mut nas_st) = nas_arc.lock() {
        nas_st.nas_files.insert(
            0,
            NasFile {
                folder: "/cctv-recordings".to_string(),
                name: clip_name.clone(),
                size_kb: 1840,
                content: format!(
                    "[CCTV Archive]\nCamera: {}\nResolution: {} @ {}fps\nMode: {}\nTrigger: {}\nTime: {hms}",
                    cam_node.name,
                    res_str,
                    fps,
                    if night { "IR Night Vision" } else { "Day Color" },
                    reason
                ),
                uploaded_by: cam_node.name.clone(),
            },
        );
        nas_st.dirty = true;
        nas_st.pulse_activity("SYNC", ActivityTone::Success);
        nas_st.push_log(format!(
            "Received CCTV recording /cctv-recordings/{clip_name} from {}",
            cam_node.name
        ));
    }

    if let Some(cam_arc) = office_mgr.get_state(cam_id) {
        if let Ok(mut cam_st) = cam_arc.lock() {
            cam_st.push_log(format!("Archived {clip_name} -> {} (/cctv-recordings)", nas_node.name));
        }
    }
    *toast = Some(format!("Saved CCTV clip to {} (/cctv-recordings)", nas_node.name));
}
