//! Simulated Virtual PC GUI Desktop viewport (Browser, Office Print/NAS, Network, Ping, Terminal).

#[allow(unused_imports)]
use crate::domain::model::*;
#[allow(unused_imports)]
use crate::domain::sim::{
    bulk_auto_address, bulk_deploy_default_route, bulk_deploy_loopbacks, bulk_deploy_ospf,
    compute_routing_summary, execute_console_command, parse_ipv4, simulate_ping, Ipv4Cidr,
};
#[allow(unused_imports)]
use crate::infra::accounts::{AccountRecord, AccountStore};
#[allow(unused_imports)]
use crate::infra::docker_engine::{
    default_docker_profile_for, default_docker_profiles, suggested_upstream_docker_images,
    validate_docker_image_ref, DockerRuntimeManager,
};
#[allow(unused_imports)]
use crate::infra::office_engine::{ActivityTone, OfficeDeviceManager};
#[allow(unused_imports)]
use crate::infra::qemu_engine::{
    compute_guest_port_mapping, AsyncFilePicker, FilePickerContext, QemuHardwarePreset,
    QemuRuntimeManager,
};
#[allow(unused_imports)]
use crate::ui::canvas::draw_device_symbol;
#[allow(unused_imports)]
use crate::ui::theme::{
    badge, card_frame, danger_button, primary_button, soft_badge, subtle_button, ThemeMode,
    ThemePalette,
};
#[allow(unused_imports)]
use crate::ui::ui_kit::{
    action_button, copy_chip, empty_hint, icon_action_button, kv_grid, kv_row, notice_banner,
    page_header, page_scroll_container, page_section_card, segmented_tabs, stat_tile,
    status_dot_pill, table_header_row, BtnKind, UiIcon, SP_L, SP_M, SP_S, SP_XS,
};
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use egui::{Align2, Color32, CornerRadius, Margin, RichText, Stroke};

pub struct SimDesktopState {
    pub node_id: u32,
    pub open: bool,
    pub active_app: SimDesktopApp,
    pub browser_url: String,
    pub browser_output: Vec<String>,
    pub ping_target: String,
    pub ping_output: Vec<String>,
    pub ip_draft: String,
    pub gw_draft: String,
    pub term_input: String,
    pub term_lines: Vec<String>,
    // Office Print & NAS client state
    pub selected_printer_id: Option<u32>,
    pub print_doc_title: String,
    pub print_doc_body: String,
    pub print_feedback: String,
    pub selected_nas_id: Option<u32>,
    pub nas_file_name: String,
    pub nas_file_body: String,
    pub nas_feedback: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimDesktopApp {
    Browser,
    OfficeApps,
    Network,
    Ping,
    Terminal,
}

impl SimDesktopState {
    pub fn new(node: &Node) -> Self {
        let cur_ip = node
            .interfaces
            .first()
            .and_then(|i| i.ip_cidr.clone())
            .unwrap_or_default();
        let cur_gw = node.default_gateway.clone().unwrap_or_default();
        Self {
            node_id: node.id,
            open: true,
            active_app: SimDesktopApp::Browser,
            browser_url: "8.8.8.8".to_string(),
            browser_output: vec![
                "Lab-ing Virtual PC Desktop Browser".to_string(),
                "Enter any lab IP, device name, or 8.8.8.8 and press Go to test connectivity.".to_string(),
            ],
            ping_target: "8.8.8.8".to_string(),
            ping_output: Vec::new(),
            ip_draft: cur_ip,
            gw_draft: cur_gw,
            term_input: String::new(),
            term_lines: vec![
                format!("{} — Lab-ing Virtual PC Desktop", node.name),
                "Type 'help', 'show ip', 'ip dhcp', 'ping <host>', or 'trace <host>'.".to_string(),
            ],
            selected_printer_id: None,
            print_doc_title: "Laporan-Harian.pdf".to_string(),
            print_doc_body: format!("Dokumen dicetak langsung dari Desktop {}.", node.name),
            print_feedback: String::new(),
            selected_nas_id: None,
            nas_file_name: format!("backup-{}.txt", node.name.to_lowercase()),
            nas_file_body: format!("File kerja kantor diunggah dari Desktop {}.", node.name),
            nas_feedback: String::new(),
        }
    }
}

/// Renders a true separate OS pop-up window for Simulated Virtual PC Desktop GUI mode.
pub fn render_sim_desktop_popup(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    office_mgr: &mut OfficeDeviceManager,
    desk: &mut Option<SimDesktopState>,
    workspace_dirty: &mut bool,
) {
    let Some(state) = desk.as_mut() else {
        return;
    };
    if !state.open {
        *desk = None;
        return;
    }
    let Some(node_snap) = lab.node(state.node_id).cloned() else {
        *desk = None;
        return;
    };

    let vp_id = egui::ViewportId::from_hash_of(("labing_pc_desktop", state.node_id));
    let vp_builder = egui::ViewportBuilder::default()
        .with_title(format!("Lab-ing Desktop — {} (Virtual PC GUI)", node_snap.name))
        .with_inner_size([860.0, 560.0])
        .with_min_inner_size([640.0, 420.0]);

    let mut close_now = false;
    ctx.show_viewport_immediate(vp_id, vp_builder, |vp_ctx, _class| {
        if vp_ctx.input(|i| i.viewport().close_requested()) {
            close_now = true;
            return;
        }

        let is_kali = node_snap.os_version.to_lowercase().contains("kali")
            || node_snap
                .vm_image_label
                .as_deref()
                .map(|s| s.to_lowercase().contains("kali"))
                .unwrap_or(false);
        let desk_badge = if is_kali {
            "Kali Desktop"
        } else if !node_snap.os_version.is_empty() {
            node_snap.os_version.as_str()
        } else {
            "Virtual PC"
        };
        let shell_user = if is_kali { "kali" } else { "user" };

        // Dark desktop taskbar
        egui::TopBottomPanel::top("sim_desk_bar")
            .exact_height(38.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(0x0D, 0x13, 0x22))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0x23, 0x2F, 0x47)))
                    .inner_margin(Margin::symmetric(12, 6)),
            )
            .show(vp_ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    badge(ui, desk_badge, p.primary, p.tint(p.primary, 36));
                    ui.label(RichText::new(&node_snap.name).strong().color(Color32::WHITE));
                    ui.separator();
                    for (app_kind, lbl) in [
                        (SimDesktopApp::Browser, "Web Browser"),
                        (SimDesktopApp::OfficeApps, "Office Print & NAS"),
                        (SimDesktopApp::Network, "Network Manager"),
                        (SimDesktopApp::Ping, "Ping & Trace"),
                        (SimDesktopApp::Terminal, "Terminal"),
                    ] {
                        let act = state.active_app == app_kind;
                        let btn = egui::Button::new(
                            RichText::new(lbl)
                                .size(12.0)
                                .strong()
                                .color(if act { Color32::WHITE } else { Color32::from_rgb(0x9A, 0xA8, 0xC2) }),
                        )
                        .fill(if act { p.primary } else { Color32::TRANSPARENT })
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(6));
                        if ui.add(btn).clicked() {
                            state.active_app = app_kind;
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let ip_lbl = node_snap
                            .interfaces
                            .first()
                            .and_then(|i| i.ip_cidr.as_deref())
                            .unwrap_or("No IP");
                        badge(ui, ip_lbl, p.accent, p.tint(p.accent, 30));
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(0x11, 0x18, 0x27))
                    .inner_margin(Margin::same(18)),
            )
            .show(vp_ctx, |ui| {
                let dark_p = ThemePalette::for_mode(ThemeMode::Night);
                match state.active_app {
                    SimDesktopApp::Browser => {
                        card_frame(&dark_p).show(ui, |ui| {
                            ui.label(RichText::new("Virtual PC Web Browser").size(15.0).strong().color(dark_p.fg));
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("URL / Host:").color(dark_p.fg_muted));
                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut state.browser_url)
                                        .desired_width(ui.available_width() - 90.0),
                                );
                                let enter = resp.lost_focus() && vp_ctx.input(|i| i.key_pressed(egui::Key::Enter));
                                if primary_button(ui, &dark_p, "Go").clicked() || enter {
                                    let cmd = format!("web {}", state.browser_url.trim());
                                    state.browser_output = execute_console_command(lab, state.node_id, &cmd);
                                }
                            });
                            ui.add_space(10.0);
                            egui::Frame::new()
                                .fill(dark_p.term_bg)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(12))
                                .show(ui, |ui| {
                                    ui.set_min_size(egui::vec2(ui.available_width(), 320.0));
                                    for line in &state.browser_output {
                                        ui.label(RichText::new(line).monospace().size(12.5).color(dark_p.term_fg));
                                    }
                                });
                        });
                    }
                    SimDesktopApp::OfficeApps => {
                        let printers: Vec<(u32, String, Option<String>, bool)> = lab
                            .nodes
                            .iter()
                            .filter(|n| n.kind == NodeKind::Printer)
                            .map(|n| (n.id, n.name.clone(), n.first_ip(), n.state == NodeState::Running))
                            .collect();
                        let nas_list: Vec<(u32, String, Option<String>, bool)> = lab
                            .nodes
                            .iter()
                            .filter(|n| n.kind == NodeKind::Nas)
                            .map(|n| (n.id, n.name.clone(), n.first_ip(), n.state == NodeState::Running))
                            .collect();

                        // Clear stale Printer/NAS selections if those devices were deleted from the lab
                        if let Some(pid) = state.selected_printer_id {
                            if !printers.iter().any(|(id, _, _, _)| *id == pid) {
                                state.selected_printer_id = printers.first().map(|(id, _, _, _)| *id);
                            }
                        }
                        if let Some(nid) = state.selected_nas_id {
                            if !nas_list.iter().any(|(id, _, _, _)| *id == nid) {
                                state.selected_nas_id = nas_list.first().map(|(id, _, _, _)| *id);
                            }
                        }

                        ui.columns(2, |cols| {
                            // Left: Print to Network Printer
                            card_frame(&dark_p).show(&mut cols[0], |ui| {
                                ui.label(RichText::new("Network Printer Client").size(15.0).strong().color(dark_p.fg));
                                ui.add_space(6.0);
                                if printers.is_empty() {
                                    ui.label(RichText::new("No Network Printer in this lab yet. Add one from '+ Device'.").color(dark_p.fg_dim));
                                } else {
                                    if state.selected_printer_id.is_none() {
                                        state.selected_printer_id = Some(printers[0].0);
                                    }
                                    let cur_prn = state
                                        .selected_printer_id
                                        .and_then(|id| printers.iter().find(|x| x.0 == id))
                                        .map(|(_, nm, ip, up)| format!("{nm} ({}, {})", ip.as_deref().unwrap_or("no IP"), if *up { "Online" } else { "Off" }))
                                        .unwrap_or_else(|| "Select printer".to_string());
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new("Printer:").color(dark_p.fg_muted));
                                        egui::ComboBox::from_id_salt("desk_prn_sel")
                                            .selected_text(cur_prn)
                                            .width(210.0)
                                            .show_ui(ui, |ui| {
                                                for (pid, nm, ip, up) in &printers {
                                                    ui.selectable_value(
                                                        &mut state.selected_printer_id,
                                                        Some(*pid),
                                                        format!("{nm} ({}, {})", ip.as_deref().unwrap_or("no IP"), if *up { "Online" } else { "Off" }),
                                                    );
                                                }
                                            });
                                    });
                                    ui.add_space(6.0);
                                    ui.label(RichText::new("Document Title:").size(11.5).color(dark_p.fg_muted));
                                    ui.add(egui::TextEdit::singleline(&mut state.print_doc_title).desired_width(f32::INFINITY));
                                    ui.add_space(4.0);
                                    ui.label(RichText::new("Document Content:").size(11.5).color(dark_p.fg_muted));
                                    ui.add(egui::TextEdit::multiline(&mut state.print_doc_body).desired_rows(5).desired_width(f32::INFINITY));
                                    ui.add_space(8.0);
                                    if primary_button(ui, &dark_p, "Print Over Network").clicked() {
                                        if let Some(pid) = state.selected_printer_id {
                                            if let Some(pnode) = lab.node(pid).cloned() {
                                                if pnode.state != NodeState::Running {
                                                    state.print_feedback = format!("Error: {} is powered off.", pnode.name);
                                                } else {
                                                    let reachable = match pnode.first_ip() {
                                                        Some(ip) => simulate_ping(lab, state.node_id, &ip, 1).success,
                                                        None => true,
                                                    };
                                                    if !reachable {
                                                        state.print_feedback = format!("Network error: {} is unreachable (check IP/routing).", pnode.name);
                                                    } else {
                                                        let prn_arc = office_mgr.ensure_state(&pnode);
                                                        if let Ok(mut pst) = prn_arc.lock() {
                                                            pst.running = true;
                                                            let src = node_snap
                                                                .first_ip()
                                                                .map(|ip| format!("{} ({ip})", node_snap.name))
                                                                .unwrap_or_else(|| node_snap.name.clone());
                                                            pst.queue_print_job(
                                                                state.print_doc_title.clone(),
                                                                src,
                                                                state.print_doc_body.clone(),
                                                            );
                                                            let st_txt = pst.print_jobs.first().map(|j| j.status.clone()).unwrap_or_default();
                                                            state.print_feedback = format!("Sent to {} — Status: {st_txt}", pnode.name);
                                                        }
                                                        *workspace_dirty = true;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if !state.print_feedback.is_empty() {
                                        ui.add_space(6.0);
                                        ui.label(RichText::new(&state.print_feedback).size(11.5).color(dark_p.info));
                                    }
                                }
                            });

                            // Right: Upload File to NAS Storage
                            card_frame(&dark_p).show(&mut cols[1], |ui| {
                                ui.label(RichText::new("NAS Shared Storage Client").size(15.0).strong().color(dark_p.fg));
                                ui.add_space(6.0);
                                if nas_list.is_empty() {
                                    ui.label(RichText::new("No NAS Storage in this lab yet. Add one from '+ Device'.").color(dark_p.fg_dim));
                                } else {
                                    if state.selected_nas_id.is_none() {
                                        state.selected_nas_id = Some(nas_list[0].0);
                                    }
                                    let cur_nas = state
                                        .selected_nas_id
                                        .and_then(|id| nas_list.iter().find(|x| x.0 == id))
                                        .map(|(_, nm, ip, up)| format!("{nm} ({}, {})", ip.as_deref().unwrap_or("no IP"), if *up { "Online" } else { "Off" }))
                                        .unwrap_or_else(|| "Select NAS".to_string());
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new("NAS Server:").color(dark_p.fg_muted));
                                        egui::ComboBox::from_id_salt("desk_nas_sel")
                                            .selected_text(cur_nas)
                                            .width(200.0)
                                            .show_ui(ui, |ui| {
                                                for (nid, nm, ip, up) in &nas_list {
                                                    ui.selectable_value(
                                                        &mut state.selected_nas_id,
                                                        Some(*nid),
                                                        format!("{nm} ({}, {})", ip.as_deref().unwrap_or("no IP"), if *up { "Online" } else { "Off" }),
                                                    );
                                                }
                                            });
                                    });
                                    ui.add_space(6.0);
                                    ui.label(RichText::new("Filename (saves to /office-docs):").size(11.5).color(dark_p.fg_muted));
                                    ui.add(egui::TextEdit::singleline(&mut state.nas_file_name).desired_width(f32::INFINITY));
                                    ui.add_space(4.0);
                                    ui.label(RichText::new("File Content:").size(11.5).color(dark_p.fg_muted));
                                    ui.add(egui::TextEdit::multiline(&mut state.nas_file_body).desired_rows(5).desired_width(f32::INFINITY));
                                    ui.add_space(8.0);
                                    if primary_button(ui, &dark_p, "Upload to NAS").clicked() {
                                        if let Some(nid) = state.selected_nas_id {
                                            if let Some(nnode) = lab.node(nid).cloned() {
                                                if nnode.state != NodeState::Running {
                                                    state.nas_feedback = format!("Error: {} is powered off.", nnode.name);
                                                } else {
                                                    let reachable = match nnode.first_ip() {
                                                        Some(ip) => simulate_ping(lab, state.node_id, &ip, 1).success,
                                                        None => true,
                                                    };
                                                    if !reachable {
                                                        state.nas_feedback = format!("Network error: {} is unreachable (check IP/routing).", nnode.name);
                                                    } else {
                                                        let fname = state.nas_file_name.trim().to_string();
                                                        if fname.is_empty() {
                                                            state.nas_feedback = "Please enter a filename.".to_string();
                                                        } else {
                                                            let nas_arc = office_mgr.ensure_state(&nnode);
                                                            if let Ok(mut nst) = nas_arc.lock() {
                                                                nst.running = true;
                                                                let sz = ((state.nas_file_body.len() / 1024) as u32).max(1);
                                                                nst.nas_files.retain(|f| !(f.folder == "/office-docs" && f.name == fname));
                                                                nst.nas_files.insert(
                                                                    0,
                                                                    NasFile {
                                                                        folder: "/office-docs".to_string(),
                                                                        name: fname.clone(),
                                                                        size_kb: sz,
                                                                        content: state.nas_file_body.clone(),
                                                                        uploaded_by: node_snap.name.clone(),
                                                                    },
                                                                );
                                                                nst.pulse_activity("SYNC", ActivityTone::Success);
                                                                nst.push_log(format!("SMB Upload: /office-docs/{fname} from {}", node_snap.name));
                                                                state.nas_feedback = format!("Uploaded /office-docs/{fname} to {}!", nnode.name);
                                                            }
                                                            *workspace_dirty = true;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if !state.nas_feedback.is_empty() {
                                        ui.add_space(6.0);
                                        ui.label(RichText::new(&state.nas_feedback).size(11.5).color(dark_p.accent));
                                    }
                                }
                            });
                        });
                    }
                    SimDesktopApp::Network => {
                        card_frame(&dark_p).show(ui, |ui| {
                            ui.label(RichText::new("Network Manager (eth1)").size(15.0).strong().color(dark_p.fg));
                            ui.add_space(8.0);
                            egui::Grid::new("sim_desk_net").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
                                ui.label(RichText::new("IPv4 / CIDR:").color(dark_p.fg_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.ip_draft)
                                        .hint_text("e.g. 192.168.10.10/24")
                                        .desired_width(240.0),
                                );
                                ui.end_row();
                                ui.label(RichText::new("Default Gateway:").color(dark_p.fg_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.gw_draft)
                                        .hint_text("e.g. 192.168.10.1")
                                        .desired_width(240.0),
                                );
                                ui.end_row();
                            });
                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                if primary_button(ui, &dark_p, "Apply Static IP").clicked() {
                                    let cmd = if state.gw_draft.trim().is_empty() {
                                        format!("ip {}", state.ip_draft.trim())
                                    } else {
                                        format!("ip {} {}", state.ip_draft.trim(), state.gw_draft.trim())
                                    };
                                    let out = execute_console_command(lab, state.node_id, &cmd);
                                    state.term_lines.extend(out);
                                    *workspace_dirty = true;
                                }
                                if subtle_button(ui, &dark_p, "Request DHCP", false).clicked() {
                                    let out = execute_console_command(lab, state.node_id, "ip dhcp");
                                    state.term_lines.extend(out);
                                    if let Some(n) = lab.node(state.node_id) {
                                        state.ip_draft = n
                                            .interfaces
                                            .first()
                                            .and_then(|i| i.ip_cidr.clone())
                                            .unwrap_or_default();
                                        state.gw_draft = n.default_gateway.clone().unwrap_or_default();
                                    }
                                    *workspace_dirty = true;
                                }
                            });
                        });
                    }
                    SimDesktopApp::Ping => {
                        card_frame(&dark_p).show(ui, |ui| {
                            ui.label(RichText::new("Network Diagnostics (Ping / Trace)").size(15.0).strong().color(dark_p.fg));
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Target:").color(dark_p.fg_muted));
                                ui.add(egui::TextEdit::singleline(&mut state.ping_target).desired_width(240.0));
                                if primary_button(ui, &dark_p, "Ping").clicked() {
                                    let cmd = format!("ping {}", state.ping_target.trim());
                                    state.ping_output = execute_console_command(lab, state.node_id, &cmd);
                                }
                                if subtle_button(ui, &dark_p, "Traceroute", false).clicked() {
                                    let cmd = format!("trace {}", state.ping_target.trim());
                                    state.ping_output = execute_console_command(lab, state.node_id, &cmd);
                                }
                            });
                            ui.add_space(10.0);
                            egui::Frame::new()
                                .fill(dark_p.term_bg)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(12))
                                .show(ui, |ui| {
                                    ui.set_min_size(egui::vec2(ui.available_width(), 320.0));
                                    for line in &state.ping_output {
                                        ui.label(RichText::new(line).monospace().size(12.0).color(dark_p.term_fg));
                                    }
                                });
                        });
                    }
                    SimDesktopApp::Terminal => {
                        card_frame(&dark_p).show(ui, |ui| {
                            egui::Frame::new()
                                .fill(dark_p.term_bg)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(10))
                                .show(ui, |ui| {
                                    egui::ScrollArea::vertical()
                                        .max_height(350.0)
                                        .stick_to_bottom(true)
                                        .show(ui, |ui| {
                                            ui.set_min_width(ui.available_width());
                                            for line in &state.term_lines {
                                                ui.label(RichText::new(line).monospace().size(12.0).color(dark_p.term_fg));
                                            }
                                        });
                                });
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("{shell_user}@{}$", node_snap.name)).monospace().strong().color(dark_p.accent));
                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut state.term_input)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(ui.available_width() - 70.0),
                                );
                                let enter = resp.lost_focus() && vp_ctx.input(|i| i.key_pressed(egui::Key::Enter));
                                if enter || primary_button(ui, &dark_p, "Run").clicked() {
                                    let cmd = std::mem::take(&mut state.term_input);
                                    if !cmd.trim().is_empty() {
                                        state.term_lines.push(format!("{shell_user}@{}$ {}", node_snap.name, cmd.trim()));
                                        let out = execute_console_command(lab, state.node_id, &cmd);
                                        state.term_lines.extend(out);
                                        if let Some(n) = lab.node(state.node_id) {
                                            state.ip_draft = n
                                                .interfaces
                                                .first()
                                                .and_then(|i| i.ip_cidr.clone())
                                                .unwrap_or_default();
                                            state.gw_draft = n.default_gateway.clone().unwrap_or_default();
                                        }
                                        *workspace_dirty = true;
                                    }
                                    resp.request_focus();
                                }
                            });
                        });
                    }
                }
            });
    });

    if close_now {
        *desk = None;
    }
}
