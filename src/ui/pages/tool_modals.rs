//! Floating CLI Console, Link Impairment, Quick Config, and Packet Capture windows.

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

/// Renders floating CLI console windows (Simulation devices + built-in GPON OLT/ONU consoles).
pub fn render_console_windows(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    consoles: &mut Vec<ConsoleWindowState>,
    workspace_dirty: &mut bool,
) {
    if lab.mode == LabMode::RealQemu {
        consoles.retain(|c| lab.node(c.node_id).map(|n| n.kind.is_fiber_device()).unwrap_or(false));
    }
    for cons in consoles.iter_mut() {
        if !cons.open {
            continue;
        }
        let Some(node_info) = lab.node(cons.node_id).map(|n| (n.name.clone(), n.kind)) else {
            cons.open = false;
            continue;
        };

        let title = format!(
            "Console — {} ({})",
            node_info.0,
            if node_info.1.is_fiber_device() {
                "GPON CLI"
            } else if node_info.1.is_endpoint() {
                "Virtual PC"
            } else {
                "CLI"
            }
        );
        let mut is_open = cons.open;
        egui::Window::new(title)
            .id(egui::Id::new(("console_win", cons.node_id)))
            .open(&mut is_open)
            .collapsible(false)
            .default_size([560.0, 340.0])
            .resizable(true)
            .show(ctx, |ui| {
                // Quick-command shortcut bar
                ui.horizontal_wrapped(|ui| {
                    let quick_cmds: &[&str] = if node_info.1.is_fiber_device() {
                        &["show onu", "show optical", "show pon", "show autofind", "help"]
                    } else if node_info.1.is_endpoint() {
                        &["show ip", "route", "arp", "ip dhcp", "help"]
                    } else {
                        &["ip address print", "ip route print", "interface print", "routing ospf neighbor print", "export"]
                    };
                    for &qc in quick_cmds {
                        if ui.small_button(qc).clicked()
                            && run_console_line(lab, cons, &node_info.0, node_info.1, qc) {
                                *workspace_dirty = true;
                            }
                    }
                });

                egui::Frame::new()
                    .fill(p.term_bg)
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        let scroll_h = (ui.available_height() - 34.0).max(120.0);
                        egui::ScrollArea::vertical()
                            .max_height(scroll_h)
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                for line in &cons.output_lines {
                                    let col = if line.starts_with('[')
                                        || line.contains("(pon)# ")
                                        || line.starts_with(&format!("{}> ", node_info.0))
                                    {
                                        p.term_prompt
                                    } else {
                                        p.term_fg
                                    };
                                    ui.label(RichText::new(line).monospace().size(12.0).color(col));
                                }
                            });
                    });

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let prompt = console_prompt_for(&node_info.0, node_info.1);
                    ui.label(RichText::new(&prompt).monospace().strong().color(p.readable_accent(p.primary)));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut cons.input)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(ui.available_width() - 64.0)
                            .hint_text("Type a command and press Enter (Up/Down for history)…"),
                    );
                    if resp.has_focus() && !cons.history.is_empty() {
                        if ui.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
                            let next_idx = match cons.history_idx {
                                None => cons.history.len() - 1,
                                Some(0) => 0,
                                Some(idx) => idx - 1,
                            };
                            cons.history_idx = Some(next_idx);
                            cons.input = cons.history[next_idx].clone();
                        } else if ui.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
                            match cons.history_idx {
                                Some(idx) if idx + 1 < cons.history.len() => {
                                    cons.history_idx = Some(idx + 1);
                                    cons.input = cons.history[idx + 1].clone();
                                }
                                Some(_) => {
                                    cons.history_idx = None;
                                    cons.input.clear();
                                }
                                None => {}
                            }
                        }
                    }
                    let enter_pressed = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let run_clicked = primary_button(ui, p, "Run").clicked();
                    if enter_pressed || run_clicked {
                        let cmd = std::mem::take(&mut cons.input);
                        if run_console_line(lab, cons, &node_info.0, node_info.1, &cmd) {
                            *workspace_dirty = true;
                        }
                        resp.request_focus();
                    }
                });
            });
        cons.open = is_open;
    }
    consoles.retain(|c| c.open);
}

fn console_prompt_for(node_name: &str, kind: NodeKind) -> String {
    if kind.is_fiber_device() {
        format!("{node_name}(pon)#")
    } else if kind.is_endpoint() {
        format!("{node_name}>")
    } else {
        format!("[admin@{node_name}] >")
    }
}

fn run_console_line(
    lab: &mut Lab,
    cons: &mut ConsoleWindowState,
    node_name: &str,
    node_kind: NodeKind,
    cmd: &str,
) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.eq_ignore_ascii_case("clear") {
        cons.output_lines.clear();
        cons.history_idx = None;
        return false;
    }
    let prompt = console_prompt_for(node_name, node_kind);
    cons.output_lines.push(format!("{prompt} {trimmed}"));
    if cons.history.last().map(|s| s.as_str()) != Some(trimmed) {
        cons.history.push(trimmed.to_string());
    }
    cons.history_idx = None;
    let out = execute_console_command(lab, cons.node_id, trimmed);
    cons.output_lines.extend(out);
    cons.output_lines.push(String::new());
    let low = trimmed.to_ascii_lowercase();
    !(low == "help"
        || low == "?"
        || low.starts_with("ping ")
        || low.starts_with("trace")
        || low.starts_with("show ")
        || low.ends_with(" print")
        || low == "route"
        || low == "arp"
        || low == "export"
        || low == "status"
        || low == "info")
}

/// Renders Link Quality (Impairment) modal.
pub fn render_impair_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    modal: &mut LinkImpairModalState,
    toast: &mut Option<String>,
) {
    if !modal.open {
        return;
    }
    let mut is_open = modal.open;
    egui::Window::new("Link Quality (Delay / Jitter / Loss / MTU)")
        .id(egui::Id::new("impair_modal"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(370.0);
            egui::Grid::new("impair_grid").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
                ui.label("Latency Delay (ms):");
                ui.add(egui::Slider::new(&mut modal.delay_ms, 0..=500));
                ui.end_row();
                ui.label("Jitter (ms):");
                ui.add(egui::Slider::new(&mut modal.jitter_ms, 0..=100));
                ui.end_row();
                ui.label("Packet Loss (%):");
                ui.add(egui::Slider::new(&mut modal.loss_pct, 0.0..=50.0));
                ui.end_row();
                ui.label("Bandwidth Cap (Mbps):");
                ui.add(egui::Slider::new(&mut modal.bandwidth_mbps, 1..=1000));
                ui.end_row();
                ui.label("Link MTU (bytes):");
                ui.add(egui::Slider::new(&mut modal.mtu, 576..=9000));
                ui.end_row();
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("MTU Presets:").size(11.0).color(p.fg_dim));
                for (lbl, val) in [("1400 VPN", 1400u16), ("1492 PPPoE", 1492), ("1500 Std", 1500), ("9000 Jumbo", 9000)] {
                    if subtle_button(ui, p, lbl, modal.mtu == val).clicked() {
                        modal.mtu = val;
                    }
                }
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if primary_button(ui, p, "Apply Impairment").clicked() {
                    if let Some(link) = lab.link_mut(modal.link_id) {
                        link.impairment = LinkImpairment {
                            delay_ms: modal.delay_ms,
                            jitter_ms: modal.jitter_ms,
                            loss_pct: modal.loss_pct,
                            bandwidth_mbps: modal.bandwidth_mbps,
                            mtu: modal.mtu.clamp(576, 9216),
                        };
                    }
                    *toast = Some("Link impairment updated".to_string());
                    modal.open = false;
                }
                if subtle_button(ui, p, "Clear All", false).clicked() {
                    if let Some(link) = lab.link_mut(modal.link_id) {
                        link.impairment = LinkImpairment::default();
                    }
                    *toast = Some("Link impairment removed".to_string());
                    modal.open = false;
                }
            });
        });
    if !is_open {
        modal.open = false;
    }
}

/// Renders Quick Node IP/OSPF Config Modal.
pub fn render_quick_config_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    modal: &mut QuickConfigModalState,
    toast: &mut Option<String>,
) {
    if !modal.open {
        return;
    }
    let node_name = lab.node(modal.node_id).map(|n| n.name.clone()).unwrap_or_else(|| "Device".into());
    let is_router = lab.node(modal.node_id).map(|n| n.kind.is_l3_router()).unwrap_or(false);
    let is_virtual_switch_real = lab.mode == LabMode::RealQemu
        && lab
            .node(modal.node_id)
            .is_some_and(|n| n.kind == NodeKind::Switch && n.vm_image_path.is_none());
    let mut is_open = modal.open;
    let win_title = if is_virtual_switch_real {
        format!("Configure {} — 802.1Q VLAN & Ports", node_name)
    } else {
        format!("Configure {} — IP & Routing", node_name)
    };

    egui::Window::new(win_title)
        .id(egui::Id::new("quick_cfg_modal"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(true)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(if is_virtual_switch_real { 360.0 } else { 540.0 });
            ui.label(RichText::new("INTERFACES").size(11.0).strong().color(p.fg_dim));
            ui.separator();
            let cols = if is_virtual_switch_real { 4 } else { 5 };
            egui::Grid::new("qcfg_ifs").num_columns(cols).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label(RichText::new("PORT").size(10.0).strong().color(p.fg_dim));
                if !is_virtual_switch_real {
                    ui.label(RichText::new("IP / CIDR").size(10.0).strong().color(p.fg_dim));
                }
                ui.label(RichText::new("VLAN").size(10.0).strong().color(p.fg_dim));
                ui.label(RichText::new("MODE").size(10.0).strong().color(p.fg_dim));
                ui.label(RichText::new("LINK").size(10.0).strong().color(p.fg_dim));
                ui.end_row();
                for row in &mut modal.port_ips {
                    ui.label(RichText::new(row.port.as_str()).monospace().strong());
                    if !is_virtual_switch_real {
                        ui.add(
                            egui::TextEdit::singleline(&mut row.ip)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("e.g. 10.10.0.1/30")
                                .desired_width(170.0),
                        );
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut row.vlan)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("1")
                            .desired_width(56.0),
                    );
                    ui.checkbox(&mut row.tagged, "Trunk")
                        .on_hover_text("Checked = 802.1Q Tagged/Trunk port (empty VLAN carries all VLANs). Unchecked = Access port.");
                    ui.checkbox(&mut row.enabled, "UP");
                    ui.end_row();
                }
            });

            if !is_virtual_switch_real {
                ui.add_space(8.0);
                ui.label(RichText::new("ROUTING").size(11.0).strong().color(p.fg_dim));
                ui.separator();
                egui::Grid::new("qcfg_rt").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                    ui.label("Default Gateway:");
                    ui.add(
                        egui::TextEdit::singleline(&mut modal.default_gw)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("e.g. 192.168.10.1")
                            .desired_width(190.0),
                    );
                    ui.end_row();
                    if is_router {
                        ui.label("Loopback (lo0):");
                        ui.add(
                            egui::TextEdit::singleline(&mut modal.loopback)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("e.g. 10.255.255.1/32")
                                .desired_width(190.0),
                        );
                        ui.end_row();
                        ui.label("OSPF Routing:");
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut modal.ospf_enabled, "Enable");
                            ui.label("Area:");
                            ui.add(egui::TextEdit::singleline(&mut modal.ospf_area).desired_width(90.0));
                        });
                        ui.end_row();
                        ui.label("NAT Masquerade:");
                        ui.checkbox(&mut modal.nat_masquerade, "Masquerade outbound traffic");
                        ui.end_row();
                    }
                });

                // Zero-Touch Provisioning (ZTP) for Real QEMU / Docker nodes
                if lab.mode == LabMode::RealQemu {
                    if let Some(node_ref) = lab.node(modal.node_id) {
                        let flavor = crate::infra::ztp::detect_ztp_flavor(node_ref);
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("ZERO-TOUCH PROVISIONING (ZTP)")
                                    .size(11.0)
                                    .strong()
                                    .color(p.fg_dim),
                            );
                            soft_badge(ui, p, flavor.label(), p.info);
                        });
                        ui.separator();
                        ui.checkbox(
                            &mut modal.ztp_enabled,
                            "Auto-inject IPs, gateway, routing & startup script on boot (cloud-init / Docker exec)",
                        );
                        ui.label(
                            RichText::new(
                                "Optional custom startup commands (shell for Linux/Docker/FRR or RouterOS .rsc):",
                            )
                            .size(11.0)
                            .color(p.fg_dim),
                        );
                        ui.add(
                            egui::TextEdit::multiline(&mut modal.startup_script)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .desired_rows(3)
                                .hint_text("e.g. ip route add 10.20.0.0/24 via 10.0.12.2"),
                        );
                        ui.horizontal(|ui| {
                            if subtle_button(
                                ui,
                                p,
                                if modal.show_ztp_preview {
                                    "Hide ZTP Script"
                                } else {
                                    "Preview ZTP Script"
                                },
                                modal.show_ztp_preview,
                            )
                            .clicked()
                            {
                                modal.show_ztp_preview = !modal.show_ztp_preview;
                            }
                        });
                        if modal.show_ztp_preview {
                            let mut draft = node_ref.clone();
                            for row in &modal.port_ips {
                                if let Some(iface) = draft.interface_mut(&row.port) {
                                    iface.ip_cidr = if row.ip.trim().is_empty() {
                                        None
                                    } else {
                                        Some(row.ip.trim().to_string())
                                    };
                                    iface.vlan_id = row
                                        .vlan
                                        .trim()
                                        .parse::<u16>()
                                        .ok()
                                        .filter(|v| (1..=4094).contains(v));
                                    iface.vlan_tagged = row.tagged;
                                    iface.enabled = row.enabled;
                                }
                            }
                            draft.default_gateway = if modal.default_gw.trim().is_empty() {
                                None
                            } else {
                                Some(modal.default_gw.trim().to_string())
                            };
                            draft.loopback_ip = if modal.loopback.trim().is_empty() {
                                None
                            } else {
                                Some(modal.loopback.trim().to_string())
                            };
                            draft.ospf_enabled = modal.ospf_enabled;
                            draft.ospf_area = modal.ospf_area.trim().to_string();
                            draft.nat_masquerade = modal.nat_masquerade;
                            draft.ztp_enabled = modal.ztp_enabled;
                            draft.startup_script = modal.startup_script.clone();
                            let mut preview = crate::infra::ztp::build_ztp_preview(&draft);
                            ui.horizontal(|ui| {
                                if subtle_button(ui, p, "Copy Script", false).clicked() {
                                    ctx.copy_text(preview.clone());
                                    *toast = Some("Copied ZTP provisioning script".to_string());
                                }
                            });
                            egui::ScrollArea::vertical()
                                .id_salt("ztp_preview_scroll")
                                .max_height(130.0)
                                .show(ui, |ui| {
                                    ui.add_enabled(
                                        false,
                                        egui::TextEdit::multiline(&mut preview)
                                            .font(egui::TextStyle::Monospace)
                                            .desired_width(f32::INFINITY)
                                            .desired_rows(6),
                                    );
                                });
                        }
                    }
                }
            }

            if let Some(err) = &modal.error {
                ui.add_space(6.0);
                notice_banner(ui, p, err, p.danger);
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if primary_button(ui, p, "Save Changes").clicked() {
                    let mut bad = None;
                    let mut parsed_vlans: Vec<Option<u16>> = Vec::with_capacity(modal.port_ips.len());
                    for row in &modal.port_ips {
                        if !row.ip.trim().is_empty() && Ipv4Cidr::parse(&row.ip).is_none() {
                            bad = Some(format!("Invalid IPv4/CIDR on {}: '{}'", row.port, row.ip));
                            break;
                        }
                        let v_trim = row.vlan.trim();
                        if v_trim.is_empty() {
                            parsed_vlans.push(None);
                        } else {
                            match v_trim.parse::<u16>() {
                                Ok(v) if (1..=4094).contains(&v) => parsed_vlans.push(Some(v)),
                                _ => {
                                    bad = Some(format!("Invalid VLAN ID on {}: '{}' (use 1-4094)", row.port, v_trim));
                                    break;
                                }
                            }
                        }
                    }
                    if bad.is_none() && !modal.default_gw.trim().is_empty() && parse_ipv4(&modal.default_gw).is_none() {
                        bad = Some(format!("Invalid default gateway IPv4: '{}'", modal.default_gw));
                    }
                    if bad.is_none() && !modal.loopback.trim().is_empty() && Ipv4Cidr::parse(&modal.loopback).is_none() {
                        bad = Some(format!("Invalid loopback CIDR: '{}'", modal.loopback));
                    }
                    if let Some(msg) = bad {
                        modal.error = Some(msg);
                    } else if let Some(n) = lab.node_mut(modal.node_id) {
                        for (row, vid) in modal.port_ips.iter().zip(parsed_vlans) {
                            if let Some(iface) = n.interface_mut(&row.port) {
                                iface.ip_cidr = if row.ip.trim().is_empty() {
                                    None
                                } else {
                                    Some(row.ip.trim().to_string())
                                };
                                iface.vlan_id = vid;
                                iface.vlan_tagged = row.tagged;
                                iface.enabled = row.enabled;
                            }
                        }
                        n.default_gateway = if modal.default_gw.trim().is_empty() {
                            None
                        } else {
                            Some(modal.default_gw.trim().to_string())
                        };
                        n.loopback_ip = if modal.loopback.trim().is_empty() {
                            None
                        } else {
                            Some(modal.loopback.trim().to_string())
                        };
                        n.ospf_enabled = modal.ospf_enabled;
                        n.ospf_area = modal.ospf_area.trim().to_string();
                        n.nat_masquerade = modal.nat_masquerade;
                        n.ztp_enabled = modal.ztp_enabled;
                        n.startup_script = modal.startup_script.clone();
                        *toast = Some(format!("Updated configuration on {}", n.name));
                        modal.open = false;
                    }
                }
                if ui.button("Cancel").clicked() {
                    modal.open = false;
                }
            });
        });
    if !is_open {
        modal.open = false;
    }
}

/// Actions emitted from the built-in Packet Capture sniffer window.
#[derive(Debug, Default)]
pub struct CaptureWindowActions {
    pub toggle_wireshark: Option<u32>,
    pub export_pcap: Option<u32>,
    pub clear_raw: bool,
}

/// Renders Live Packet Capture sniffer window (with direct Open in Wireshark & Export .pcap controls).
pub fn render_capture_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &Lab,
    cap: &mut CaptureWindowState,
    wireshark_active: bool,
) -> CaptureWindowActions {
    let mut out = CaptureWindowActions::default();
    if !cap.open {
        return out;
    }
    let link_title = lab
        .link(cap.link_id)
        .map(|l| {
            let a = lab.node(l.a_node).map(|n| n.name.as_str()).unwrap_or("?");
            let b = lab.node(l.b_node).map(|n| n.name.as_str()).unwrap_or("?");
            format!("Packet Capture — {}:{} <-> {}:{}", a, l.a_port, b, l.b_port)
        })
        .unwrap_or_else(|| "Packet Capture".to_string());

    let mut is_open = cap.open;
    egui::Window::new(link_title)
        .id(egui::Id::new("packet_capture_win"))
        .open(&mut is_open)
        .collapsible(false)
        .default_size([700.0, 360.0])
        .resizable(true)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                if subtle_button(ui, p, if cap.paused { "Resume" } else { "Pause" }, cap.paused).clicked() {
                    cap.paused = !cap.paused;
                }
                if subtle_button(ui, p, "Clear", false).clicked() {
                    cap.frames.clear();
                    out.clear_raw = true;
                }
                if wireshark_active {
                    if danger_button(ui, p, "Stop Wireshark").clicked() {
                        out.toggle_wireshark = Some(cap.link_id);
                    }
                } else if primary_button(ui, p, "Open in Wireshark").clicked() {
                    out.toggle_wireshark = Some(cap.link_id);
                }
                if subtle_button(ui, p, "Export .pcap", false).clicked() {
                    out.export_pcap = Some(cap.link_id);
                }
                ui.add(
                    egui::TextEdit::singleline(&mut cap.filter)
                        .hint_text("Filter (e.g. OSPF, ICMP, ARP)…")
                        .desired_width(185.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    soft_badge(ui, p, &format!("{} frames", cap.frames.len()), p.info);
                });
            });
            ui.separator();

            let q = cap.filter.to_lowercase();
            egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                egui::Grid::new("pcap_tbl").striped(true).spacing([12.0, 4.0]).show(ui, |ui| {
                    for h in ["No.", "Time", "Source", "Destination", "Proto", "Len", "Info"] {
                        ui.label(RichText::new(h).strong().size(11.5).color(p.fg_dim));
                    }
                    ui.end_row();
                    for f in &cap.frames {
                        if !q.is_empty()
                            && !f.proto.to_lowercase().contains(&q)
                            && !f.info.to_lowercase().contains(&q)
                            && !f.src.to_lowercase().contains(&q)
                            && !f.dst.to_lowercase().contains(&q)
                        {
                            continue;
                        }
                        ui.label(RichText::new(f.seq.to_string()).monospace().size(11.0));
                        ui.label(RichText::new(format!("{:.2}s", f.time_s)).monospace().size(11.0));
                        ui.label(RichText::new(&f.src).monospace().size(11.0));
                        ui.label(RichText::new(&f.dst).monospace().size(11.0));
                        let pcol = match f.proto.as_str() {
                            "OSPF" => p.violet,
                            "ICMP" => p.accent,
                            _ => p.info,
                        };
                        soft_badge(ui, p, &f.proto, pcol);
                        ui.label(RichText::new(f.length.to_string()).monospace().size(11.0));
                        ui.label(RichText::new(&f.info).monospace().size(11.0));
                        ui.end_row();
                    }
                });
            });
        });
    cap.open = is_open;
    out
}
