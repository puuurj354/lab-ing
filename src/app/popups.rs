//! Floating diagnostic popups, quick-inspect windows, and topology management modals.

#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::domain::catalog_data::try_build_catalog_lab;
#[allow(unused_imports)]
use crate::domain::model::*;
#[allow(unused_imports)]
use crate::domain::sim::{
    compute_routing_summary, evaluate_lab_checks, generate_capture_frames, simulate_ping,
    simulate_traceroute,
};
#[allow(unused_imports)]
use crate::infra::accounts::{AccountRecord, AccountStore, AccountWorkspace};
#[allow(unused_imports)]
use crate::infra::docker_engine::{default_docker_profile_for, DockerLogSlot, DockerRuntimeManager};
#[allow(unused_imports)]
use crate::infra::office_engine::{wall_clock_date_hms, OfficeDeviceManager};
#[allow(unused_imports)]
use crate::infra::pcap_capture::{CaptureEncapsulation, CaptureTarget, WiresharkManager};
#[allow(unused_imports)]
use crate::infra::qemu_engine::{
    build_office_vm_provision_script, compute_guest_port_mapping, infer_kind_from_filename,
    is_proxmox_node, node_has_host_port_forwards, AsyncFilePicker, FilePickResult,
    FilePickerContext, QemuRuntimeManager,
};
#[allow(unused_imports)]
use crate::ui::canvas::{
    render_topology_canvas, render_topology_toolbar, zone_accent_color, CanvasAction,
    CanvasViewState,
};
#[allow(unused_imports)]
use crate::ui::catalog_pack::{
    render_catalog_yaml_modal, render_ticket_builder_modal, CatalogYamlModalState,
    ExternalCatalogStore, TicketBuilderState,
};
#[allow(unused_imports)]
use crate::ui::catalog_page::{render_catalog_page, CatalogPageAction, CatalogPageState};
#[allow(unused_imports)]
use crate::ui::inspector::{render_inspector_panel, InspectorCtx};
#[allow(unused_imports)]
use crate::ui::net_tools::{
    render_chaos_failover_window, render_subnet_planner_window, ChaosFailoverState,
    SubnetPlannerState,
};
#[allow(unused_imports)]
use crate::ui::office_panel::{render_office_device_panels, OfficePanelUiState};
#[allow(unused_imports)]
use crate::ui::pages::*;
#[allow(unused_imports)]
use crate::ui::pro_tools::{render_pro_tool_windows, ProToolsUiState};
#[allow(unused_imports)]
use crate::ui::proxmox_panel::{render_proxmox_panels, ProxmoxPanelState};
#[allow(unused_imports)]
use crate::ui::sim_advanced_ui::{
    render_net_services_window, render_packet_flow_window, NetServicesTab, NetServicesWindowState,
    PacketFlowTab, PacketFlowWindowState,
};
#[allow(unused_imports)]
use crate::ui::theme::{apply_theme, badge, primary_button, subtle_button, ThemeMode, ThemePalette};
#[allow(unused_imports)]
use crate::ui::ticket_window::{render_ticket_window, TicketWindowState, TicketWindowTab};
#[allow(unused_imports)]
use crate::ui::traffic_gen::{render_traffic_gen_window, TrafficGenState, TrafficTab};
#[allow(unused_imports)]
use crate::ui::ui_kit::{notice_banner, segmented_tabs, status_dot_pill};
#[allow(unused_imports)]
use crate::ui::view_3d::{render_topology_3d_canvas, CanvasViewMode};
#[allow(unused_imports)]
use egui::{Align2, Color32, CornerRadius, Margin, Pos2, Rect, RichText, Stroke, Vec2};
#[allow(unused_imports)]
use std::collections::HashMap;
#[allow(unused_imports)]
use std::path::PathBuf;

impl LabingApp {
    pub(super) fn render_auxiliary_popups(&mut self, ctx: &egui::Context, p: &ThemePalette, now: f64) {
        // Ping result popup
        let mut close_ping = false;
        if let Some(ping) = &self.ping_popup {
            let mut open = true;
            egui::Window::new(format!("Ping: {} -> {}", ping.from_name, ping.to_name))
                .id(egui::Id::new("ping_result_win"))
                .open(&mut open)
                .collapsible(false)
                .default_size([480.0, 230.0])
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        let (lbl, col) = if ping.success {
                            (format!("OK · {}/{} replies · avg {:.1}ms", ping.received, ping.sent, ping.avg_rtt_ms), p.accent)
                        } else {
                            ("FAILED · Unreachable (100% loss)".to_string(), p.danger)
                        };
                        badge(ui, &lbl, col, p.tint(col, 28));
                        ui.label(RichText::new(&ping.target_ip).monospace().color(p.fg_dim));
                    });
                    ui.add_space(6.0);
                    egui::Frame::new()
                        .fill(p.term_bg)
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            for line in &ping.lines {
                                ui.label(RichText::new(line).monospace().size(11.5).color(p.term_fg));
                            }
                        });
                });
            if !open {
                close_ping = true;
            }
        }
        if close_ping {
            self.ping_popup = None;
        }

        // Traceroute result popup
        let mut close_trace = false;
        if let Some(tr) = &self.trace_popup {
            let mut open = true;
            egui::Window::new(format!("Traceroute: {} -> {}", tr.from_name, tr.to_name))
                .id(egui::Id::new("trace_result_win"))
                .open(&mut open)
                .collapsible(false)
                .default_size([460.0, 230.0])
                .show(ctx, |ui| {
                    let (lbl, col) = if tr.reached {
                        (format!("OK · Reached in {} hop(s)", tr.hops.len()), p.accent)
                    } else {
                        ("FAILED · Destination unreachable".to_string(), p.danger)
                    };
                    badge(ui, &lbl, col, p.tint(col, 28));
                    ui.add_space(6.0);
                    egui::Grid::new("trace_hops_grid").striped(true).spacing([16.0, 5.0]).show(ui, |ui| {
                        for h in ["Hop", "Device", "IP Address", "RTT"] {
                            ui.label(RichText::new(h).strong().size(11.5).color(p.fg_dim));
                        }
                        ui.end_row();
                        for (i, hop) in tr.hops.iter().enumerate() {
                            ui.label(RichText::new(format!("{}", i + 1)).monospace());
                            ui.label(RichText::new(&hop.node_name).strong());
                            ui.label(RichText::new(&hop.ip).monospace().color(p.readable_accent(p.primary)));
                            ui.label(RichText::new(format!("{:.1} ms", hop.rtt_ms)).monospace());
                            ui.end_row();
                        }
                    });
                });
            if !open {
                close_trace = true;
            }
        }
        if close_trace {
            self.trace_popup = None;
        }

        // Node Inspector (Show Routes & Addresses)
        if let Some(nid) = self.inspect_node_id {
            let mut open = true;
            if let Some(lab) = self.active_lab() {
                let summary = compute_routing_summary(lab);
                if let Some(node) = lab.node(nid).cloned() {
                    egui::Window::new(format!("Routes & Addresses — {} ({})", node.name, node.kind.label()))
                        .id(egui::Id::new(("inspect_node", nid)))
                        .open(&mut open)
                        .collapsible(false)
                        .default_size([490.0, 340.0])
                        .show(ctx, |ui| {
                            ui.horizontal(|ui| {
                                badge(ui, node.state.label(), p.accent, p.tint(p.accent, 26));
                                ui.label(RichText::new(format!("OS: {} · Mgmt :{}", node.os_version, node.management_port())).size(11.5).color(p.fg_dim));
                            });
                            ui.add_space(8.0);
                            ui.label(RichText::new("INTERFACES").size(11.0).strong().color(p.fg_dim));
                            ui.separator();
                            egui::Grid::new("insp_ifs").striped(true).spacing([14.0, 5.0]).show(ui, |ui| {
                                for iface in &node.interfaces {
                                    ui.label(RichText::new(&iface.name).monospace().strong());
                                    ui.label(
                                        RichText::new(iface.ip_cidr.as_deref().unwrap_or("—"))
                                            .monospace()
                                            .color(p.readable_accent(p.primary)),
                                    );
                                    ui.label(RichText::new(&iface.mac).monospace().size(11.0).color(p.fg_dim));
                                    ui.end_row();
                                }
                            });
                            ui.add_space(8.0);
                            ui.label(RichText::new("ROUTING TABLE").size(11.0).strong().color(p.fg_dim));
                            ui.separator();
                            if let Some(routes) = summary.routes_by_node.get(&nid) {
                                egui::Grid::new("insp_rt").striped(true).spacing([14.0, 5.0]).show(ui, |ui| {
                                    for r in routes {
                                        ui.label(RichText::new(r.protocol).strong().color(p.readable_accent(p.violet)));
                                        ui.label(RichText::new(&r.dst_cidr).monospace());
                                        ui.label(RichText::new(&r.gateway).monospace());
                                        ui.label(RichText::new(&r.interface).monospace().color(p.fg_dim));
                                        let asp = if r.as_path.is_empty() {
                                            String::new()
                                        } else {
                                            format!(
                                                "AS[{}]",
                                                r.as_path.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ")
                                            )
                                        };
                                        ui.label(RichText::new(asp).monospace().size(10.5).color(p.fg_muted));
                                        ui.end_row();
                                    }
                                });
                            }
                            let node_bgp: Vec<_> = summary
                                .bgp_sessions
                                .iter()
                                .filter(|s| s.local_node == nid)
                                .collect();
                            if !node_bgp.is_empty() {
                                ui.add_space(8.0);
                                ui.label(RichText::new("BGP SESSIONS").size(11.0).strong().color(p.fg_dim));
                                ui.separator();
                                egui::Grid::new("insp_bgp").striped(true).spacing([12.0, 4.0]).show(ui, |ui| {
                                    for s in node_bgp {
                                        ui.label(RichText::new(&s.peer_ip).monospace());
                                        ui.label(RichText::new(format!("AS {}", s.remote_as)).monospace());
                                        ui.label(RichText::new(if s.is_ebgp { "eBGP" } else { "iBGP" }).size(11.0));
                                        ui.label(
                                            RichText::new(&s.state)
                                                .size(11.0)
                                                .color(if s.established { p.readable_accent(p.accent) } else { p.readable_accent(p.danger) }),
                                        );
                                        ui.end_row();
                                    }
                                });
                            }
                        });
                } else {
                    open = false;
                }
            } else {
                open = false;
            }
            if !open {
                self.inspect_node_id = None;
            }
        }

        // Poll async Docker container log fetch
        if self.docker_logs_loading {
            if let Ok(mut g) = self.docker_logs_slot.lock() {
                if let Some((log_nid, res)) = g.take() {
                    self.docker_logs_loading = false;
                    self.docker_logs_node_id = Some(log_nid);
                    self.docker_logs_text = match res {
                        Ok(txt) => txt,
                        Err(e) => format!("(could not read logs: {e})"),
                    };
                }
            }
            if self.docker_logs_loading {
                ctx.request_repaint_after(std::time::Duration::from_millis(120));
            }
        }

        // Unified Login & Access Info Modal (Credentials + Host Ports + Live VM/Docker Runtime & Logs)
        if let Some(nid) = self.login_info_node_id {
            let mut open = true;
            let is_real_vm = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
            if let Some(node) = self.active_lab().and_then(|l| l.node(nid)).cloned() {
                let creds = DeviceLoginInfo::for_node(&node, is_real_vm);
                let vm_info = self.qemu.vm_info(nid).cloned();
                let docker_info = self.docker.container_info(nid).cloned();
                let mut copied_msg: Option<String> = None;
                let mut launch_term = false;
                let mut launch_desktop = false;
                let mut launch_office_panel = false;
                let mut launch_sim_console = false;
                let mut open_edit_engine = false;
                let mut refresh_docker_logs = false;
                let mut close_clicked = false;
                let is_desktop_pc = QemuRuntimeManager::is_desktop_node(&node);
                let is_docker = is_real_vm && node.is_docker_node();
                let is_vm = is_real_vm && QemuRuntimeManager::is_vm_node(&node);
                let has_host_ports = is_docker
                    || (is_vm
                        && self
                            .active_lab()
                            .is_some_and(|l| node_has_host_port_forwards(l, &node)));
                let vm_port_map = if is_vm {
                    self.active_lab()
                        .map(|l| {
                            let def_nic = node.qemu_nic_model.as_deref().unwrap_or("virtio-net-pci");
                            compute_guest_port_mapping(l, &node, def_nic)
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };

                // Auto-fetch live container logs the first time this modal opens for a running Docker node
                if is_docker
                    && docker_info.is_some()
                    && self.docker_logs_node_id != Some(nid)
                    && !self.docker_logs_loading
                {
                    refresh_docker_logs = true;
                }

                egui::Window::new(format!("Login & Access Info — {}", node.name))
                    .id(egui::Id::new(("login_info_modal", nid)))
                    .open(&mut open)
                    .collapsible(false)
                    .resizable(false)
                    .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        ui.set_min_width(490.0);
                        ui.horizontal_wrapped(|ui| {
                            badge(ui, &creds.os_family, p.primary, p.tint(p.primary, 26));
                            if let Some(info) = &vm_info {
                                badge(ui, &format!("Running · PID {} · {}", info.pid, info.accel), p.accent, p.tint(p.accent, 28));
                                badge(ui, &format!("RSS {} MB", info.rss_mb), p.info, p.tint(p.info, 24));
                            } else if let Some(dinfo) = &docker_info {
                                badge(ui, &format!("Running · {}", dinfo.container_name), p.accent, p.tint(p.accent, 28));
                                if !dinfo.mem_usage_label.is_empty() {
                                    badge(
                                        ui,
                                        &format!("CPU {:.1}% · {}", dinfo.cpu_pct, dinfo.mem_usage_label),
                                        p.info,
                                        p.tint(p.info, 24),
                                    );
                                }
                            } else if is_real_vm {
                                badge(ui, "Stopped", p.fg_dim, p.bg_elev_2);
                            } else {
                                badge(ui, "Simulation", p.info, p.tint(p.info, 24));
                            }
                        });
                        ui.add_space(10.0);

                        ui.label(RichText::new("DEFAULT LOGIN").size(10.5).strong().color(p.fg_dim));
                        ui.separator();
                        egui::Grid::new("creds_grid").striped(true).spacing([14.0, 6.0]).show(ui, |ui| {
                            ui.label(RichText::new("Username").strong());
                            ui.label(RichText::new(&creds.username).monospace().strong().color(p.readable_accent(p.primary)));
                            if !creds.username.starts_with('(') && ui.small_button("Copy").clicked() {
                                ctx.copy_text(creds.username.clone());
                                copied_msg = Some("Copied username".to_string());
                            }
                            ui.end_row();

                            ui.label(RichText::new("Password").strong());
                            ui.label(RichText::new(&creds.password).monospace().strong().color(p.readable_accent(p.accent)));
                            if !creds.password.starts_with('(') && ui.small_button("Copy").clicked() {
                                ctx.copy_text(creds.password.clone());
                                copied_msg = Some("Copied password".to_string());
                            }
                            ui.end_row();

                            if let Some(en) = &creds.enable_or_sudo {
                                ui.label(RichText::new("Admin / Root").strong());
                                ui.label(RichText::new(en).monospace().color(p.readable_accent(p.warn)));
                                ui.label("");
                                ui.end_row();
                            }
                        });

                        if has_host_ports {
                            let wb = node.management_port();
                            let ssh = wb + 1;
                            let web = wb + 2;
                            let fam_lower = creds.os_family.to_lowercase();
                            let show_winbox = fam_lower.contains("mikrotik") || fam_lower.contains("routeros");
                            let show_web = show_winbox
                                || fam_lower.contains("openwrt")
                                || fam_lower.contains("opnsense")
                                || fam_lower.contains("pfsense")
                                || matches!(node.kind, NodeKind::Server | NodeKind::Proxmox);
                            ui.add_space(10.0);
                            ui.label(RichText::new("HOST ACCESS PORTS").size(10.5).strong().color(p.fg_dim));
                            ui.separator();
                            egui::Grid::new("unified_ports_grid").striped(true).spacing([14.0, 5.0]).show(ui, |ui| {
                                if let Some(op) = node.office_vm_ports() {
                                    let ssh_user = creds.username.split_whitespace().next().unwrap_or("ubuntu");
                                    let ssh_cmd = format!("ssh -p {} {}@127.0.0.1", op.ssh, ssh_user);
                                    ui.label(RichText::new("SSH").strong());
                                    ui.label(RichText::new(&ssh_cmd).monospace().color(p.readable_accent(p.primary)));
                                    if ui.small_button("Copy").clicked() {
                                        ctx.copy_text(ssh_cmd);
                                        copied_msg = Some("Copied SSH command".to_string());
                                    }
                                    ui.end_row();

                                    match node.kind {
                                        NodeKind::Printer => {
                                            let cups_url = format!("http://127.0.0.1:{}", op.web);
                                            ui.label(RichText::new("CUPS / IPP").strong());
                                            ui.label(RichText::new(&cups_url).monospace().color(p.readable_accent(p.primary)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(cups_url);
                                                copied_msg = Some("Copied CUPS Web URL".to_string());
                                            }
                                            ui.end_row();

                                            let raw_cmd = format!("echo 'Lab-ing Test Print' | nc 127.0.0.1 {}", op.service_primary);
                                            ui.label(RichText::new("JetDirect 9100").strong());
                                            ui.label(RichText::new(&raw_cmd).monospace().color(p.readable_accent(p.accent)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(raw_cmd);
                                                copied_msg = Some("Copied JetDirect print command".to_string());
                                            }
                                            ui.end_row();

                                            let http_url = format!("http://127.0.0.1:{}", op.service_secondary);
                                            ui.label(RichText::new("Spool HTTP").strong());
                                            ui.label(RichText::new(&http_url).monospace().color(p.readable_accent(p.info)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(http_url);
                                                copied_msg = Some("Copied HTTP Spool URL".to_string());
                                            }
                                            ui.end_row();
                                        }
                                        NodeKind::Nas => {
                                            let web_url = format!("http://127.0.0.1:{}", op.web);
                                            ui.label(RichText::new("NAS Web / HTTP").strong());
                                            ui.label(RichText::new(&web_url).monospace().color(p.readable_accent(p.primary)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(web_url);
                                                copied_msg = Some("Copied NAS Web URL".to_string());
                                            }
                                            ui.end_row();

                                            let smb_url = format!("smb://127.0.0.1:{}/public", op.service_primary);
                                            ui.label(RichText::new("Samba SMB").strong());
                                            ui.label(RichText::new(&smb_url).monospace().color(p.readable_accent(p.accent)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(smb_url);
                                                copied_msg = Some("Copied SMB share URI".to_string());
                                            }
                                            ui.end_row();

                                            let nfs_addr = format!("127.0.0.1:{}", op.service_secondary);
                                            ui.label(RichText::new("NFS").strong());
                                            ui.label(RichText::new(&nfs_addr).monospace().color(p.readable_accent(p.info)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(nfs_addr);
                                                copied_msg = Some("Copied NFS address".to_string());
                                            }
                                            ui.end_row();
                                        }
                                        NodeKind::IpCamera => {
                                            let web_url = format!("http://127.0.0.1:{}", op.web);
                                            ui.label(RichText::new("Camera Web UI").strong());
                                            ui.label(RichText::new(&web_url).monospace().color(p.readable_accent(p.primary)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(web_url);
                                                copied_msg = Some("Copied Camera Web URL".to_string());
                                            }
                                            ui.end_row();

                                            let rtsp_url = format!("rtsp://127.0.0.1:{}/live", op.service_primary);
                                            ui.label(RichText::new("RTSP Stream").strong());
                                            ui.label(RichText::new(&rtsp_url).monospace().color(p.readable_accent(p.accent)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(rtsp_url);
                                                copied_msg = Some("Copied RTSP stream URL".to_string());
                                            }
                                            ui.end_row();

                                            let onvif_url = format!("http://127.0.0.1:{}/status.json", op.service_secondary);
                                            ui.label(RichText::new("ONVIF / Status").strong());
                                            ui.label(RichText::new(&onvif_url).monospace().color(p.readable_accent(p.info)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(onvif_url);
                                                copied_msg = Some("Copied ONVIF status URL".to_string());
                                            }
                                            ui.end_row();
                                        }
                                        NodeKind::IpPhone => {
                                            let web_url = format!("http://127.0.0.1:{}", op.web);
                                            ui.label(RichText::new("VoIP Web UI").strong());
                                            ui.label(RichText::new(&web_url).monospace().color(p.readable_accent(p.primary)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(web_url);
                                                copied_msg = Some("Copied VoIP Web URL".to_string());
                                            }
                                            ui.end_row();

                                            let sip_addr = format!("127.0.0.1:{} (TCP/UDP)", op.service_primary);
                                            ui.label(RichText::new("SIP Signaling").strong());
                                            ui.label(RichText::new(&sip_addr).monospace().color(p.readable_accent(p.accent)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(format!("127.0.0.1:{}", op.service_primary));
                                                copied_msg = Some("Copied SIP endpoint".to_string());
                                            }
                                            ui.end_row();

                                            let tls_addr = format!("127.0.0.1:{}", op.service_secondary);
                                            ui.label(RichText::new("SIP TLS").strong());
                                            ui.label(RichText::new(&tls_addr).monospace().color(p.readable_accent(p.info)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(tls_addr);
                                                copied_msg = Some("Copied SIP TLS address".to_string());
                                            }
                                            ui.end_row();
                                        }
                                        NodeKind::Fingerprint => {
                                            let web_url = format!("http://127.0.0.1:{}", op.web);
                                            ui.label(RichText::new("Terminal Web").strong());
                                            ui.label(RichText::new(&web_url).monospace().color(p.readable_accent(p.primary)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(web_url);
                                                copied_msg = Some("Copied terminal Web URL".to_string());
                                            }
                                            ui.end_row();

                                            let bio_addr = format!("127.0.0.1:{}", op.service_primary);
                                            ui.label(RichText::new("Biometric 4370").strong());
                                            ui.label(RichText::new(&bio_addr).monospace().color(p.readable_accent(p.accent)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(bio_addr);
                                                copied_msg = Some("Copied biometric port address".to_string());
                                            }
                                            ui.end_row();

                                            let unlock_cmd = format!("curl -X POST http://127.0.0.1:{}/unlock", op.service_secondary);
                                            ui.label(RichText::new("Door Relay API").strong());
                                            ui.label(RichText::new(&unlock_cmd).monospace().color(p.readable_accent(p.info)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(unlock_cmd);
                                                copied_msg = Some("Copied door relay curl command".to_string());
                                            }
                                            ui.end_row();
                                        }
                                        _ => {}
                                    }
                                } else {
                                    if show_winbox {
                                        let wb_addr = format!("127.0.0.1:{wb}");
                                        ui.label(RichText::new("WinBox").strong());
                                        ui.label(RichText::new(&wb_addr).monospace().color(p.readable_accent(p.primary)));
                                        if ui.small_button("Copy").clicked() {
                                            ctx.copy_text(wb_addr);
                                            copied_msg = Some("Copied WinBox address".to_string());
                                        }
                                        ui.end_row();
                                    }

                                    let ssh_user = creds.username.split_whitespace().next().unwrap_or("admin");
                                    let ssh_cmd = format!("ssh -p {ssh} {ssh_user}@127.0.0.1");
                                    ui.label(RichText::new("SSH").strong());
                                    ui.label(RichText::new(&ssh_cmd).monospace().color(p.readable_accent(p.primary)));
                                    if ui.small_button("Copy").clicked() {
                                        ctx.copy_text(ssh_cmd);
                                        copied_msg = Some("Copied SSH command".to_string());
                                    }
                                    ui.end_row();

                                    if show_web {
                                        let is_pve = is_vm && is_proxmox_node(&node);
                                        let web_lbl = if is_pve { "Proxmox Web (:8006)" } else { "Web UI" };
                                        let web_url = if is_pve {
                                            format!("https://127.0.0.1:{web}")
                                        } else {
                                            format!("http://127.0.0.1:{web}")
                                        };
                                        ui.label(RichText::new(web_lbl).strong());
                                        ui.label(RichText::new(&web_url).monospace().color(p.readable_accent(p.primary)));
                                        if ui.small_button("Copy").clicked() {
                                            ctx.copy_text(web_url);
                                            copied_msg = Some("Copied Web URL".to_string());
                                        }
                                        ui.end_row();
                                    }
                                }

                                if let Some(vp) = vm_info.as_ref().and_then(|i| i.vnc_port) {
                                    let vnc_addr = format!("127.0.0.1:{vp}");
                                    ui.label(RichText::new("Desktop (VNC)").strong());
                                    ui.label(RichText::new(&vnc_addr).monospace().color(p.readable_accent(p.violet)));
                                    if ui.small_button("Copy").clicked() {
                                        ctx.copy_text(vnc_addr);
                                        copied_msg = Some("Copied VNC address".to_string());
                                    }
                                    ui.end_row();
                                }
                            });
                            if node.is_real_vm_office() {
                                ui.add_space(6.0);
                                ui.horizontal_wrapped(|ui| {
                                    let cap_badge = match node.kind {
                                        NodeKind::Nas => "3× 2 GB RAID Bays (/dev/vdb–vdd)",
                                        NodeKind::Printer => "Cloud-init CUPS + JetDirect 9100",
                                        NodeKind::IpCamera => "Cloud-init RTSP 554 + ONVIF API",
                                        NodeKind::IpPhone => "Cloud-init Asterisk + SIP 5060",
                                        NodeKind::Fingerprint => "Cloud-init Biometric 4370 + /unlock",
                                        _ => "Real QEMU Office VM",
                                    };
                                    badge(ui, cap_badge, p.accent, p.tint(p.accent, 24));
                                    if subtle_button(ui, p, "Copy Provision Script", false).clicked() {
                                        ctx.copy_text(build_office_vm_provision_script(node.kind, &node.name));
                                        copied_msg = Some("Copied guest provisioning script to clipboard".to_string());
                                    }
                                });
                            }
                        } else if is_vm {
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new("Air-gapped: OOB Mgmt NIC disabled — connect via Serial Console.")
                                    .size(11.0)
                                    .color(p.fg_dim),
                            );
                        }

                        if is_vm && !vm_port_map.is_empty() {
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("CANVAS <-> GUEST PORT MAPPING")
                                        .size(10.5)
                                        .strong()
                                        .color(p.fg_dim),
                                );
                                if let Some(info) = &vm_info {
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui.small_button("Copy QEMU Cmdline").clicked() {
                                            ctx.copy_text(info.cmdline_preview.clone());
                                            copied_msg = Some("Copied QEMU command line".to_string());
                                        }
                                    });
                                }
                            });
                            ui.separator();
                            egui::ScrollArea::vertical()
                                .id_salt(("login_pmap", nid))
                                .max_height(130.0)
                                .show(ui, |ui| {
                                    egui::Grid::new("login_pmap_grid")
                                        .striped(true)
                                        .spacing([12.0, 3.0])
                                        .show(ui, |ui| {
                                            for h in ["PCI", "CANVAS", "GUEST OS", "MAC", "ROLE"] {
                                                ui.label(RichText::new(h).size(9.5).strong().color(p.fg_dim));
                                            }
                                            ui.end_row();
                                            for row in &vm_port_map {
                                                ui.label(RichText::new(format!("#{}", row.pci_index)).monospace().size(11.0));
                                                ui.label(RichText::new(&row.canvas_port).monospace().size(11.0));
                                                ui.label(
                                                    RichText::new(&row.guest_name)
                                                        .monospace()
                                                        .strong()
                                                        .size(11.0)
                                                        .color(if row.is_mgmt {
                                                            p.readable_accent(p.warn)
                                                        } else if row.is_wan_slirp {
                                                            p.readable_accent(p.info)
                                                        } else {
                                                            p.readable_accent(p.primary)
                                                        }),
                                                );
                                                ui.label(RichText::new(&row.mac).monospace().size(10.0).color(p.fg_dim));
                                                ui.label(RichText::new(&row.role).size(11.0).color(p.fg_muted));
                                                ui.end_row();
                                            }
                                        });
                                });
                        }

                        if is_docker {
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("LIVE CONTAINER LOGS (DOCKER LOGS)")
                                        .size(10.5)
                                        .strong()
                                        .color(p.fg_dim),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if !self.docker_logs_text.is_empty()
                                        && ui.small_button("Copy Logs").clicked()
                                    {
                                        ctx.copy_text(self.docker_logs_text.clone());
                                        copied_msg = Some("Copied container logs".to_string());
                                    }
                                    ui.add_enabled_ui(docker_info.is_some() && !self.docker_logs_loading, |ui| {
                                        if ui.small_button("Refresh").clicked() {
                                            refresh_docker_logs = true;
                                        }
                                    });
                                });
                            });
                            ui.separator();
                            egui::Frame::new()
                                .fill(p.term_bg)
                                .stroke(Stroke::new(1.0_f32, p.border))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::same(8))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    if docker_info.is_none() {
                                        ui.label(
                                            RichText::new("Container is stopped. Start it to inspect live logs.")
                                                .monospace()
                                                .size(11.0)
                                                .color(p.fg_dim),
                                        );
                                    } else if self.docker_logs_loading {
                                        ui.horizontal(|ui| {
                                            ui.spinner();
                                            ui.label(
                                                RichText::new("Fetching docker logs…")
                                                    .monospace()
                                                    .size(11.0)
                                                    .color(p.readable_accent(p.info)),
                                            );
                                        });
                                    } else {
                                        egui::ScrollArea::vertical()
                                            .id_salt(("docker_logs_scroll", nid))
                                            .max_height(145.0)
                                            .stick_to_bottom(true)
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(&self.docker_logs_text)
                                                        .monospace()
                                                        .size(10.5)
                                                        .color(p.term_fg),
                                                );
                                            });
                                    }
                                });
                        }

                        ui.add_space(10.0);
                        egui::Frame::new()
                            .fill(p.bg_elev_2)
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::same(9))
                            .show(ui, |ui| {
                                ui.label(RichText::new(&creds.notes).size(12.0).color(p.fg_muted));
                            });

                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if node.is_builtin_office()
                                && primary_button(ui, p, "Open Device Panel").clicked() {
                                    launch_office_panel = true;
                                }
                            if is_vm || is_docker {
                                if is_desktop_pc {
                                    let d_lbl = if node.state == NodeState::Running {
                                        "Open Desktop"
                                    } else {
                                        "Start & Open Desktop"
                                    };
                                    if primary_button(ui, p, d_lbl).clicked() {
                                        launch_desktop = true;
                                    }
                                }
                                let btn_lbl = if is_docker {
                                    if node.state == NodeState::Running {
                                        "Open Docker Shell"
                                    } else {
                                        "Start & Open Shell"
                                    }
                                } else if node.state == NodeState::Running {
                                    "Open Terminal"
                                } else {
                                    "Start & Open Terminal"
                                };
                                if subtle_button(ui, p, btn_lbl, !is_desktop_pc).clicked() {
                                    launch_term = true;
                                }
                            } else if !is_real_vm && node.kind.has_console() {
                                if node.kind == NodeKind::Pc && primary_button(ui, p, "Open Desktop").clicked() {
                                    launch_desktop = true;
                                }
                                if subtle_button(ui, p, "Open Console", node.kind != NodeKind::Pc).clicked() {
                                    launch_sim_console = true;
                                }
                            }
                            if is_real_vm
                                && !matches!(node.kind, NodeKind::Hub | NodeKind::Internet)
                                && !node.kind.is_fiber_device()
                                && subtle_button(ui, p, "Change Engine…", false).clicked()
                            {
                                open_edit_engine = true;
                            }
                            if ui.button("Close").clicked() {
                                close_clicked = true;
                            }
                        });
                    });

                if refresh_docker_logs {
                    self.docker_logs_loading = true;
                    if let Err(e) = self.docker.fetch_container_logs_async(
                        nid,
                        60,
                        std::sync::Arc::clone(&self.docker_logs_slot),
                    ) {
                        self.docker_logs_loading = false;
                        self.docker_logs_node_id = Some(nid);
                        self.docker_logs_text = format!("({e})");
                    }
                }
                if open_edit_engine {
                    self.handle_canvas_actions(vec![CanvasAction::OpenEditEngine(nid)], now);
                    open = false;
                }
                if close_clicked {
                    open = false;
                }
                if let Some(m) = copied_msg {
                    self.set_toast(m, now);
                }
                if launch_office_panel {
                    self.handle_canvas_actions(vec![CanvasAction::OpenOfficePanel(nid)], now);
                    open = false;
                }
                if launch_desktop {
                    if is_real_vm && node.state != NodeState::Running {
                        self.handle_canvas_actions(vec![CanvasAction::BootAndOpenDesktop(nid)], now);
                    } else {
                        self.handle_canvas_actions(vec![CanvasAction::OpenDesktop(nid)], now);
                    }
                    open = false;
                }
                if launch_term {
                    if node.state == NodeState::Running {
                        self.handle_canvas_actions(vec![CanvasAction::OpenNativeTerminal { node_id: nid, ssh: false }], now);
                    } else {
                        self.handle_canvas_actions(vec![CanvasAction::BootAndOpenTerminal(nid)], now);
                    }
                    open = false;
                }
                if launch_sim_console {
                    self.open_or_focus_console(nid);
                    open = false;
                }
            } else {
                open = false;
            }
            if !open {
                self.login_info_node_id = None;
            }
        }

        // Rename Node modal
        if self.rename_modal.open {
            let mut open = true;
            let mut submit_rename = false;
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                open = false;
            }
            egui::Window::new("Rename Device")
                .id(egui::Id::new("rename_node_modal"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("New device label:");
                    let resp = ui.add(egui::TextEdit::singleline(&mut self.rename_modal.new_name).desired_width(240.0));
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit_rename = true;
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, p, "Rename").clicked() {
                            submit_rename = true;
                        }
                        if ui.button("Cancel").clicked() {
                            self.rename_modal.open = false;
                        }
                    });
                });
            if submit_rename {
                let new_n = self.rename_modal.new_name.trim().to_string();
                let rename_id = self.rename_modal.node_id;
                if !new_n.is_empty() {
                    let dup = self
                        .active_lab()
                        .map(|l| {
                            l.nodes
                                .iter()
                                .any(|other| other.id != rename_id && other.name.eq_ignore_ascii_case(&new_n))
                        })
                        .unwrap_or(false);
                    if dup {
                        self.set_toast(format!("Another device is already named '{new_n}'"), now);
                    } else {
                        if let Some(n) = self.active_lab_mut().and_then(|l| l.node_mut(rename_id)) {
                            n.name = new_n.clone();
                        }
                        self.workspace_dirty = true;
                        self.set_toast(format!("Renamed device to {new_n}"), now);
                        self.rename_modal.open = false;
                    }
                }
            }
            if !open {
                self.rename_modal.open = false;
            }
        }

        // New Lab modal
        if self.new_lab_modal.open {
            let mut open = true;
            let mut submit_new_lab = false;
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                open = false;
            }
            egui::Window::new("Create New Lab")
                .id(egui::Id::new("new_lab_modal"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(380.0);
                    ui.label(RichText::new("Canvas Engine Mode").size(12.0).color(p.fg_muted));
                    ui.add_space(4.0);
                    segmented_tabs(
                        ui,
                        p,
                        &mut self.new_lab_modal.mode,
                        &[
                            (LabMode::Simulation, "Simulation Canvas"),
                            (LabMode::RealQemu, "Real VM Canvas (QEMU)"),
                        ],
                    );
                    ui.add_space(10.0);
                    ui.label(RichText::new("Lab Name").size(12.0).color(p.fg_muted));
                    let name_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.new_lab_modal.name)
                            .hint_text("e.g. My RouterOS OSPF Lab")
                            .desired_width(360.0),
                    );
                    if name_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit_new_lab = true;
                    }
                    ui.add_space(8.0);
                    ui.label(RichText::new("Description (optional)").size(12.0).color(p.fg_muted));
                    let desc_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.new_lab_modal.description)
                            .hint_text("What this topology practices")
                            .desired_width(360.0),
                    );
                    if desc_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit_new_lab = true;
                    }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, p, "Create & Open").clicked() {
                            submit_new_lab = true;
                        }
                        if ui.button("Cancel").clicked() {
                            self.new_lab_modal.open = false;
                        }
                    });
                });
            if submit_new_lab {
                if let Some(reason) = self.lab_change_blocker() {
                    self.set_toast(reason.into(), now);
                    submit_new_lab = false;
                }
            }
            if submit_new_lab {
                let name = self.new_lab_modal.name.trim().to_string();
                if !name.is_empty() {
                    self.reset_lab_runtime_state(true);
                    let id = unique_lab_id(&self.saved_labs, "lab");
                    let mut new_lab = Lab::empty(
                        id,
                        name.clone(),
                        self.new_lab_modal.description.trim().to_string(),
                    );
                    new_lab.mode = self.new_lab_modal.mode;
                    self.saved_labs.push(new_lab);
                    self.active_lab_idx = Some(self.saved_labs.len() - 1);
                    self.preferred_mode = self.new_lab_modal.mode;
                    self.record_active_lab_for_mode();
                    self.refresh_active_ticket_checks();
                    self.page = Page::Topology;
                    self.canvas_view.request_fit();
                    self.new_lab_modal.open = false;
                    self.workspace_dirty = true;
                    self.set_toast(format!("Created clean lab '{name}'"), now);
                }
            }
            if !open {
                self.new_lab_modal.open = false;
            }
        }

        // YAML Export / Import modal
        if self.yaml_modal.open {
            let mut open = true;
            egui::Window::new(&self.yaml_modal.title)
                .id(egui::Id::new("yaml_modal"))
                .open(&mut open)
                .collapsible(false)
                .default_size([540.0, 390.0])
                .resizable(true)
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut self.yaml_modal.text)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .desired_rows(16),
                        );
                    });
                    if let Some(err) = &self.yaml_modal.error {
                        ui.add_space(6.0);
                        notice_banner(ui, p, err, p.danger);
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if self.yaml_modal.is_import {
                            if primary_button(ui, p, "Import Lab").clicked() {
                                if let Some(reason) = self.lab_change_blocker() {
                                    self.set_toast(reason.into(), now);
                                    return;
                                }
                                match serde_yaml::from_str::<Lab>(&self.yaml_modal.text) {
                                    Ok(mut imported) => {
                                        self.reset_lab_runtime_state(true);
                                        if imported.id.trim().is_empty()
                                            || self.saved_labs.iter().any(|l| l.id == imported.id)
                                        {
                                            let base = if imported.id.trim().is_empty() {
                                                "imported-lab".to_string()
                                            } else {
                                                imported.id.clone()
                                            };
                                            imported.id = unique_lab_id(&self.saved_labs, &base);
                                        }
                                        if imported.mode == LabMode::RealQemu {
                                            imported.stop_all();
                                        }
                                        let nm = imported.name.clone();
                                        let m = imported.mode;
                                        self.saved_labs.push(imported);
                                        self.active_lab_idx = Some(self.saved_labs.len() - 1);
                                        self.preferred_mode = m;
                                        self.record_active_lab_for_mode();
                                        self.refresh_active_ticket_checks();
                                        self.page = Page::Topology;
                                        self.canvas_view.request_fit();
                                        self.yaml_modal.open = false;
                                        self.workspace_dirty = true;
                                        self.set_toast(format!("Imported lab '{nm}'"), now);
                                    }
                                    Err(e) => {
                                        self.yaml_modal.error = Some(format!("Invalid YAML lab format: {e}"));
                                    }
                                }
                            }
                        } else if primary_button(ui, p, "Copy to Clipboard").clicked() {
                            ctx.copy_text(self.yaml_modal.text.clone());
                            self.set_toast("Lab YAML copied to clipboard".to_string(), now);
                        }
                        if ui.button("Close").clicked() {
                            self.yaml_modal.open = false;
                        }
                    });
                });
            if !open {
                self.yaml_modal.open = false;
            }
        }

        // Add / Edit Room Zone Modal
        if self.zone_modal.open {
            let mut open = true;
            let mut submit_zone = false;
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                open = false;
            }
            let is_edit = self.zone_modal.editing_zone_id.is_some();
            egui::Window::new(if is_edit { "Edit Room / Network Zone" } else { "Add Room / Network Zone" })
                .id(egui::Id::new("canvas_zone_modal"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(340.0);
                    ui.label("Room / Zone Name:");
                    let zresp = ui.add(egui::TextEdit::singleline(&mut self.zone_modal.label).desired_width(310.0));
                    if zresp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit_zone = true;
                    }
                    ui.add_space(6.0);
                    ui.label(RichText::new("Quick Presets:").size(11.0).color(p.fg_dim));
                    ui.horizontal_wrapped(|ui| {
                        for (preset, cidx) in [
                            ("Server Room", 0u8),
                            ("Finance", 1u8),
                            ("Lobby", 2u8),
                            ("VoIP / Staff", 3u8),
                            ("Security / CCTV", 4u8),
                            ("DMZ", 5u8),
                        ] {
                            if subtle_button(ui, p, preset, self.zone_modal.label == preset).clicked() {
                                self.zone_modal.label = preset.to_string();
                                self.zone_modal.color_idx = cidx;
                            }
                        }
                    });
                    ui.add_space(8.0);
                    ui.label(RichText::new("Zone Color:").size(11.0).color(p.fg_dim));
                    ui.horizontal(|ui| {
                        for cidx in 0u8..6 {
                            let col = zone_accent_color(cidx, p);
                            let selected = self.zone_modal.color_idx == cidx;
                            let (r, resp) = ui.allocate_exact_size(Vec2::splat(24.0), egui::Sense::click());
                            ui.painter().circle_filled(r.center(), 9.0, col);
                            if selected {
                                ui.painter().circle_stroke(r.center(), 11.5, Stroke::new(2.0_f32, p.fg));
                            }
                            if resp.clicked() {
                                self.zone_modal.color_idx = cidx;
                            }
                        }
                    });
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let btn_lbl = if is_edit { "Save Zone" } else { "+ Add Zone" };
                        if primary_button(ui, p, btn_lbl).clicked() {
                            submit_zone = true;
                        }
                        if ui.button("Cancel").clicked() {
                            self.zone_modal.open = false;
                        }
                    });
                });
            if submit_zone {
                let lbl = self.zone_modal.label.trim().to_string();
                if !lbl.is_empty() {
                    self.push_undo_snapshot();
                    let cidx = self.zone_modal.color_idx;
                    if let Some(zid) = self.zone_modal.editing_zone_id {
                        if let Some(z) = self.active_lab_mut().and_then(|l| l.zone_mut(zid)) {
                            z.label = lbl.clone();
                            z.color_idx = cidx;
                        }
                        self.workspace_dirty = true;
                        self.set_toast(format!("Updated zone '{lbl}'"), now);
                    } else {
                        let target_floor = self.canvas_view.active_floor.unwrap_or(0);
                        if let Some(lab) = self.active_lab_mut() {
                            let offset = (lab.zones.len() as f32) * 35.0;
                            lab.add_zone_on_floor(
                                lbl.clone(),
                                80.0 + offset,
                                70.0 + offset,
                                360.0,
                                220.0,
                                cidx,
                                target_floor,
                            );
                            self.workspace_dirty = true;
                            self.set_toast(
                                format!("Added zone '{lbl}' — drag header to move, corner to resize"),
                                now,
                            );
                        }
                    }
                    self.zone_modal.open = false;
                }
            }
            if !open {
                self.zone_modal.open = false;
            }
        }

        // Destructive action confirmation dialog (Delete Device / Wipe Disk or Config)
        if let Some(pending) = self.pending_confirm.clone() {
            let mut open = true;
            let mut confirmed = false;
            let mut cancelled = false;
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                cancelled = true;
            }
            if !ctx.wants_keyboard_input() && ctx.input(|i| i.key_pressed(egui::Key::Enter)) {
                confirmed = true;
            }
            let (title, body, cta) = match &pending {
                PendingConfirmAction::ForceOff { name, .. } => (
                    format!("Force power off {name}?"),
                    "This skips guest shutdown. Unsaved changes may be lost and disk writes interrupted.".to_string(),
                    "Force Power Off",
                ),
                PendingConfirmAction::DeleteNode { name, cables, .. } => {
                    let cable_note = if *cables == 0 {
                        "This device has no connected cables.".to_string()
                    } else {
                        format!("This will also remove {cables} connected cable(s) and stop any active VM/container.")
                    };
                    (
                        format!("Delete Device — {name}"),
                        format!("Remove '{name}' from this lab? {cable_note}"),
                        "Delete Device",
                    )
                }
                PendingConfirmAction::DeleteNodes { node_ids, cables } => {
                    let count = node_ids.len();
                    let cable_note = if *cables == 0 {
                        "No connected cables will be affected.".to_string()
                    } else {
                        format!("This will also remove {cables} connected cable(s).")
                    };
                    (
                        format!("Delete {count} Selected Devices"),
                        format!("Remove all {count} selected devices from this lab? {cable_note} (You can undo with Ctrl+Z.)"),
                        "Delete Selected",
                    )
                }
                PendingConfirmAction::WipeNode { name, is_real, is_docker, .. } => {
                    let detail = if *is_real && *is_docker {
                        format!("Reset all persistent container storage on '{name}' back to a clean image?")
                    } else if *is_real {
                        format!("Reset the QEMU overlay disk on '{name}' back to a fresh factory boot?")
                    } else {
                        format!("Clear all IP addresses, routes, and OSPF settings on '{name}'?")
                    };
                    (format!("Confirm Reset — {name}"), detail, "Reset Now")
                }
            };
            egui::Window::new(title)
                .id(egui::Id::new("labing_confirm_modal"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(360.0);
                    notice_banner(ui, p, &body, p.danger);
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if crate::ui::theme::danger_button(ui, p, cta).clicked() {
                            confirmed = true;
                        }
                        if subtle_button(ui, p, "Cancel", false).clicked() {
                            cancelled = true;
                        }
                    });
                });
            if confirmed {
                self.pending_confirm = None;
                match pending {
                    PendingConfirmAction::ForceOff { node_id, pid, .. } => {
                        if self.qemu.vm_info(node_id).map(|vm| vm.pid) != Some(pid) {
                            self.set_toast("VM changed or stopped. Force off cancelled.".into(), now);
                            return;
                        }
                        let msg = self.qemu.stop_node(node_id, false);
                        if !self.qemu.is_running(node_id) {
                            let busy = self.qemu.has_queue() || self.qemu.running_count() > 0;
                            if let Some(lab) = self.active_lab_mut() {
                                if let Some(n) = lab.node_mut(node_id) {
                                    n.state = NodeState::Stopped;
                                    n.cpu_pct = 0.0;
                                    n.mem_used_mb = 0;
                                }
                                lab.running = busy || lab.running_count() > 0;
                            }
                        }
                        self.set_toast(msg, now);
                    }
                    PendingConfirmAction::DeleteNode { node_id, .. } => self.execute_delete_node(node_id, now),
                    PendingConfirmAction::DeleteNodes { node_ids, .. } => self.execute_delete_nodes(node_ids, now),
                    PendingConfirmAction::WipeNode { node_id, .. } => self.execute_wipe_node(node_id, now),
                }
            } else if cancelled || !open {
                self.pending_confirm = None;
            }
        }

        if let Some(items) = self.preflight_modal.clone() {
            let has_errors = items.iter().any(|i| i.level == PreflightLevel::Error);
            let mut open = true;
            let mut start = false;
            let mut cancel = false;
            egui::Window::new("Lab Preflight Check")
                .id(egui::Id::new("labing_preflight_modal"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(460.0);
                    for item in &items {
                        ui.horizontal_wrapped(|ui| {
                            let (tag, col) = match item.level {
                                PreflightLevel::Ok => ("OK", p.accent),
                                PreflightLevel::Warning => ("WARNING", p.warn),
                                PreflightLevel::Error => ("ERROR", p.danger),
                            };
                            ui.label(RichText::new(tag).monospace().strong().size(11.5).color(col));
                            ui.label(RichText::new(&item.subject).strong().color(p.fg));
                            ui.label(RichText::new(&item.message).color(p.fg_muted));
                        });
                    }
                    ui.add_space(12.0);
                    if has_errors {
                        notice_banner(
                            ui,
                            p,
                            "Devices with errors will not start. You can still start the rest.",
                            p.danger,
                        );
                        ui.add_space(8.0);
                    }
                    ui.horizontal(|ui| {
                        let cta = if has_errors { "Start Available Devices" } else { "Start Lab" };
                        if primary_button(ui, p, cta).clicked() {
                            start = true;
                        }
                        if subtle_button(ui, p, "Cancel", false).clicked() {
                            cancel = true;
                        }
                    });
                });
            if start {
                self.preflight_modal = None;
                self.preflight_cleared = true;
                self.handle_canvas_actions(vec![CanvasAction::ToggleLabPower], now);
                self.preflight_cleared = false;
            } else if cancel || !open {
                self.preflight_modal = None;
            }
        }

        // Toast notification overlay at bottom-right
        if let Some((msg, expires)) = &self.toast {
            if now < *expires {
                egui::Area::new(egui::Id::new("labing_toast"))
                    .anchor(Align2::RIGHT_BOTTOM, [-18.0, -38.0])
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        egui::Frame::new()
                            .fill(p.bg_elev)
                            .stroke(Stroke::new(1.2_f32, p.primary))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(14, 8))
                            .show(ui, |ui| {
                                ui.label(RichText::new(msg).strong().size(12.5).color(p.fg));
                            });
                    });
            } else {
                self.toast = None;
            }
        }
    }
}
