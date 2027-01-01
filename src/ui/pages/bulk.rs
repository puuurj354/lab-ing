//! Bulk Actions & Whole-Lab Routing/Interface/ARP Tables page.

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

/// Renders the Bulk Actions & Lab-Wide Tables page (adapts automatically between Simulation and Real VM QEMU mode).
#[allow(clippy::too_many_arguments)]
pub fn render_bulk_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    qemu: &mut QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    state: &mut BulkPageState,
    go_topology: &mut bool,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    if lab.mode == LabMode::RealQemu {
        render_qemu_bulk_page(ui, p, lab, qemu, docker, state, go_topology, workspace_dirty, toast);
        return;
    }

    let summary = compute_routing_summary(lab);
    let devices_str = lab.nodes.len().to_string();
    let links_str = lab.links.len().to_string();
    let ospf_str = summary.ospf_adjacencies.len().to_string();
    let issue_cnt = summary.address_issues.len();
    let issue_str = issue_cnt.to_string();

    page_scroll_container(ui, "bulk_sim_page_scroll", |ui| {
        page_header(
            ui,
            p,
            "Bulk Actions",
            &format!("Batch addressing, routing automation, and lab-wide tables for '{}'.", lab.name),
            |ui| {
                if action_button(ui, p, "< Back to Topology", BtnKind::Neutral, false).clicked() {
                    *go_topology = true;
                }
                soft_badge(ui, p, "Simulation", p.info);
            },
        );

        ui.columns(4, |cols| {
            stat_tile(&mut cols[0], p, "DEVICES", &devices_str, Some("Nodes in topology"), p.primary);
            stat_tile(&mut cols[1], p, "CABLES", &links_str, Some("Connected links"), p.info);
            stat_tile(&mut cols[2], p, "OSPF NEIGHBORS", &ospf_str, Some("Active adjacencies"), p.violet);
            stat_tile(
                &mut cols[3],
                p,
                "IP ISSUES",
                &issue_str,
                Some(if issue_cnt == 0 { "All subnets clean" } else { "Check Cabling & IP tab" }),
                if issue_cnt == 0 { p.accent } else { p.warn },
            );
        });
        ui.add_space(SP_M);

        segmented_tabs(
            ui,
            p,
            &mut state.tab,
            &[
                (BulkTab::AutoAddress, "Auto Addressing"),
                (BulkTab::Routing, "Routing & Services"),
                (BulkTab::CliBatch, "Batch CLI"),
                (BulkTab::Tables, "Whole-Lab Tables"),
            ],
        );
        ui.add_space(SP_M);

        match state.tab {
            BulkTab::AutoAddress => {
                page_section_card(
                    ui,
                    p,
                    "Auto Addressing Planner",
                    Some("Assign point-to-point subnets to router links and LAN subnets + gateways to connected PCs."),
                    |_| {},
                    |ui| {
                        egui::Grid::new("auto_addr_grid")
                            .num_columns(2)
                            .spacing([20.0, 10.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("Private address range").color(p.fg_muted));
                                egui::ComboBox::from_id_salt("bulk_base_range")
                                    .selected_text(&state.base_range)
                                    .width(190.0)
                                    .show_ui(ui, |ui| {
                                        for r in ["10.10.0.0/16", "172.16.0.0/16", "192.168.0.0/16"] {
                                            ui.selectable_value(&mut state.base_range, r.to_string(), r);
                                        }
                                    });
                                ui.end_row();

                                ui.label(RichText::new("Router-to-router link prefix").color(p.fg_muted));
                                segmented_tabs(
                                    ui,
                                    p,
                                    &mut state.link_mask,
                                    &[(30u8, "/30"), (29, "/29"), (28, "/28")],
                                );
                                ui.end_row();

                                ui.label(RichText::new("LAN / PC segment prefix").color(p.fg_muted));
                                segmented_tabs(
                                    ui,
                                    p,
                                    &mut state.lan_mask,
                                    &[(24u8, "/24"), (25, "/25"), (26, "/26")],
                                );
                                ui.end_row();

                                ui.label(RichText::new("Existing addresses").color(p.fg_muted));
                                ui.checkbox(&mut state.overwrite_ips, "Overwrite existing port IP addresses");
                                ui.end_row();
                            });

                        ui.add_space(SP_M);
                        if primary_button(ui, p, "Apply Auto Addressing").clicked() {
                            state.output_log = bulk_auto_address(
                                lab,
                                &state.base_range,
                                state.link_mask,
                                state.lan_mask,
                                state.overwrite_ips,
                            );
                            *workspace_dirty = true;
                            *toast = Some("Auto addressing applied to lab".to_string());
                        }
                    },
                );
            }
            BulkTab::Routing => {
                ui.columns(2, |cols| {
                    page_section_card(
                        &mut cols[0],
                        p,
                        "OSPF Dynamic Routing",
                        Some("Enable or remove OSPF across every router in the open lab."),
                        |_| {},
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Area ID").color(p.fg_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.ospf_area)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(130.0),
                                );
                            });
                            ui.add_space(SP_M);
                            ui.horizontal(|ui| {
                                if primary_button(ui, p, "Deploy OSPF").clicked() {
                                    state.output_log = bulk_deploy_ospf(lab, &state.ospf_area, true);
                                    *workspace_dirty = true;
                                    *toast = Some("OSPF deployed across routers".to_string());
                                }
                                if action_button(ui, p, "Remove OSPF", BtnKind::Danger, false).clicked() {
                                    state.output_log = bulk_deploy_ospf(lab, &state.ospf_area, false);
                                    *workspace_dirty = true;
                                    *toast = Some("OSPF removed from routers".to_string());
                                }
                            });
                        },
                    );

                    page_section_card(
                        &mut cols[1],
                        p,
                        "Loopback Addresses (lo0)",
                        Some("Assign /32 router-ID loopbacks sequentially from a /24 pool."),
                        |_| {},
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Pool").color(p.fg_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.loopback_pool)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(160.0),
                                );
                            });
                            ui.add_space(SP_M);
                            ui.horizontal(|ui| {
                                if primary_button(ui, p, "Deploy Loopbacks").clicked() {
                                    state.output_log = bulk_deploy_loopbacks(lab, &state.loopback_pool, true);
                                    *workspace_dirty = true;
                                    *toast = Some("Loopback addresses assigned".to_string());
                                }
                                if action_button(ui, p, "Clear Loopbacks", BtnKind::Danger, false).clicked() {
                                    state.output_log = bulk_deploy_loopbacks(lab, &state.loopback_pool, false);
                                    *workspace_dirty = true;
                                    *toast = Some("Loopbacks cleared".to_string());
                                }
                            });
                        },
                    );
                });

                ui.add_space(SP_M);
                page_section_card(
                    ui,
                    p,
                    "Internet Gateway & Default Route",
                    Some("Configures WAN IP, default route 0.0.0.0/0, and NAT masquerade on routers facing an Internet cloud."),
                    |_| {},
                    |ui| {
                        ui.horizontal(|ui| {
                            if primary_button(ui, p, "Deploy Internet Access").clicked() {
                                state.output_log = bulk_deploy_default_route(lab, true);
                                *workspace_dirty = true;
                                *toast = Some("Internet gateway configured".to_string());
                            }
                            if action_button(ui, p, "Remove Default Route", BtnKind::Danger, false).clicked() {
                                state.output_log = bulk_deploy_default_route(lab, false);
                                *workspace_dirty = true;
                                *toast = Some("Default route removed".to_string());
                            }
                        });
                    },
                );
            }
            BulkTab::CliBatch => {
                page_section_card(
                    ui,
                    p,
                    "Batch Router CLI Execution",
                    Some("Enter one or more RouterOS-style commands (one per line) to apply across all running L3 routers."),
                    |_| {},
                    |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut state.batch_cli)
                                .font(egui::TextStyle::Monospace)
                                .desired_rows(5)
                                .desired_width(f32::INFINITY),
                        );
                        ui.add_space(SP_M);
                        if primary_button(ui, p, "Run on All Routers").clicked() {
                            let mut out = Vec::new();
                            let router_ids: Vec<(u32, String)> = lab
                                .nodes
                                .iter()
                                .filter(|n| n.kind.is_l3_router() && n.state == NodeState::Running)
                                .map(|n| (n.id, n.name.clone()))
                                .collect();
                            let cmds: Vec<String> = state
                                .batch_cli
                                .lines()
                                .map(|l| l.trim().to_string())
                                .filter(|l| !l.is_empty())
                                .collect();
                            for (rid, rname) in router_ids {
                                out.push(format!("=== {} ===", rname));
                                for c in &cmds {
                                    out.extend(execute_console_command(lab, rid, c));
                                }
                            }
                            if out.is_empty() {
                                out.push("No running routers found. Start the lab first.".to_string());
                            } else {
                                *workspace_dirty = true;
                            }
                            state.output_log = out;
                            *toast = Some("Batch CLI completed".to_string());
                        }
                    },
                );
            }
            BulkTab::Tables => {
                render_whole_lab_tables(ui, p, lab, state);
            }
        }

        if !state.output_log.is_empty() && state.tab != BulkTab::Tables {
            ui.add_space(SP_M);
            let mut clear_log = false;
            page_section_card(
                ui,
                p,
                "Action Output",
                Some("Most recent batch execution result."),
                |ui| {
                    if action_button(ui, p, "Clear", BtnKind::Ghost, false).clicked() {
                        clear_log = true;
                    }
                },
                |ui| {
                    egui::Frame::new()
                        .fill(p.term_bg)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            for line in &state.output_log {
                                ui.label(RichText::new(line).monospace().size(11.5).color(p.term_fg));
                            }
                        });
                },
            );
            if clear_log {
                state.output_log.clear();
            }
        }
    });
}

/// Renders Real QEMU Batch Operations & Live VM Inventory when on the Real VM Canvas.
#[allow(clippy::too_many_arguments)]
fn render_qemu_bulk_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    qemu: &mut QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    state: &mut BulkPageState,
    go_topology: &mut bool,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    let accel_lbl = qemu.host.accel_label();
    let vm_running = qemu.running_count().to_string();
    let dk_running = docker.running_count().to_string();
    let total_nodes = lab.nodes.len().to_string();

    page_scroll_container(ui, "bulk_qemu_page_scroll", |ui| {
        page_header(
            ui,
            p,
            "Bulk Operations (Real VM & Docker)",
            &format!("Power control, serial broadcast, and live port inventory for '{}'.", lab.name),
            |ui| {
                if action_button(ui, p, "< Back to Topology", BtnKind::Neutral, false).clicked() {
                    *go_topology = true;
                }
                soft_badge(ui, p, "Real VM", p.violet);
            },
        );

        ui.columns(4, |cols| {
            stat_tile(
                &mut cols[0],
                p,
                "ACCELERATION",
                accel_lbl,
                Some(if qemu.host.kvm_available { "Hardware virtualized" } else { "Software emulation" }),
                if qemu.host.kvm_available { p.accent } else { p.warn },
            );
            stat_tile(&mut cols[1], p, "QEMU VMS", &vm_running, Some("Currently running"), p.violet);
            stat_tile(&mut cols[2], p, "DOCKER CONTAINERS", &dk_running, Some("Currently running"), p.primary);
            stat_tile(&mut cols[3], p, "LAB DEVICES", &total_nodes, Some(&format!("{} MB allocated", lab.total_ram_mb())), p.info);
        });
        ui.add_space(SP_M);

        ui.columns(2, |cols| {
            page_section_card(
                &mut cols[0],
                p,
                "Power Operations",
                Some("Start, reset, or stop all QEMU VMs and Docker containers together."),
                |_| {},
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if icon_action_button(ui, p, UiIcon::Play, "Boot All Nodes", None, BtnKind::Primary, false).clicked() {
                            let snap = lab.clone();
                            let mut ok_vm = 0;
                            let mut ok_dk = 0;
                            for n in &snap.nodes {
                                if n.is_docker_node() {
                                    if docker
                                        .start_node(
                                            &snap,
                                            n,
                                            std::sync::Arc::clone(&qemu.fabric),
                                            qemu.fabric_started_at(),
                                        )
                                        .is_ok()
                                    {
                                        if let Some(nm) = lab.node_mut(n.id) {
                                            nm.state = NodeState::Running;
                                        }
                                        ok_dk += 1;
                                    }
                                } else if QemuRuntimeManager::is_vm_node(n) {
                                    qemu.schedule(&snap, n);
                                    ok_vm += 1;
                                } else if let Some(nm) = lab.node_mut(n.id) {
                                    nm.state = NodeState::Running;
                                }
                            }
                            qemu.sync_fabric(lab);
                            lab.running =
                                ok_vm > 0 || ok_dk > 0 || lab.nodes.iter().any(|n| n.state == NodeState::Running);
                            *workspace_dirty = true;
                            *toast = Some(format!("Scheduled {ok_vm} QEMU VM(s); started {ok_dk} Docker container(s)"));
                        }
                        if icon_action_button(ui, p, UiIcon::Refresh, "Hard Reset (QMP)", Some(p.violet), BtnKind::Neutral, false).clicked() {
                            let mut cnt = 0;
                            for n in &lab.nodes {
                                if qemu.reset_node(n.id).is_ok() {
                                    cnt += 1;
                                }
                            }
                            *toast = Some(format!("Queued QMP reset to {cnt} VM(s)"));
                        }
                        if icon_action_button(ui, p, UiIcon::Power, "Stop All", None, BtnKind::Danger, false).clicked() {
                            docker.stop_all();
                            let vm_msg = if qemu.all_vms_shutting_down() {
                                qemu.stop_all();
                                "Force-stopped remaining QEMU VMs & Docker containers"
                            } else if qemu.running_count() > 0 {
                                qemu.shutdown_all();
                                "Requested graceful VM shutdown (click again to force off) & stopped Docker"
                            } else {
                                qemu.cancel_queue();
                                "Cancelled VM boot queue & stopped Docker containers"
                            };
                            for n in &mut lab.nodes {
                                if !qemu.is_running(n.id) {
                                    n.state = NodeState::Stopped;
                                    n.cpu_pct = 0.0;
                                    n.mem_used_mb = 0;
                                }
                            }
                            lab.running = qemu.running_count() > 0
                                || lab.nodes.iter().any(|n| n.state == NodeState::Running);
                            *workspace_dirty = true;
                            *toast = Some(vm_msg.to_string());
                        }
                    });
                },
            );

            page_section_card(
                &mut cols[1],
                p,
                "Broadcast Serial Command",
                Some("Sends a single command line directly to every running QEMU VM serial console."),
                |_| {},
                |ui| {
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.batch_cli)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("e.g. /system resource print  or  uname -a")
                                .desired_width((ui.available_width() - 105.0).max(160.0)),
                        );
                        if primary_button(ui, p, "Send to All").clicked() {
                            let mut sent = 0;
                            for n in &lab.nodes {
                                if qemu.send_serial_command(n.id, &state.batch_cli) {
                                    sent += 1;
                                }
                            }
                            *toast = Some(format!("Sent command to {sent} running QEMU VM(s)"));
                        }
                    });
                },
            );
        });

        ui.add_space(SP_M);

        page_section_card(
            ui,
            p,
            "Live Runtime Inventory & Host Ports",
            Some("Status, CPU/RAM metrics, and mapped localhost access ports for every device."),
            |_| {},
            |ui| {
                if lab.nodes.is_empty() {
                    empty_hint(
                        ui,
                        p,
                        "No devices in this lab yet",
                        "Return to the Topology canvas and click '+ Device' to place routers, servers, or containers.",
                    );
                } else {
                    egui::Grid::new("qemu_bulk_inv")
                        .striped(true)
                        .spacing([18.0, 8.0])
                        .show(ui, |ui| {
                            table_header_row(
                                ui,
                                p,
                                &["Device", "Runtime / Image", "Status", "Metrics", "Web / WinBox", "SSH", "Console"],
                            );
                            for n in &lab.nodes {
                                ui.label(RichText::new(&n.name).strong().color(p.fg));
                                let img_lbl = n
                                    .docker_image
                                    .as_deref()
                                    .or(n.vm_image_label.as_deref())
                                    .unwrap_or(if QemuRuntimeManager::is_vm_node(n) {
                                        "Auto VM"
                                    } else if n.is_builtin_office() {
                                        "Built-in Office"
                                    } else if n.kind.is_fiber_device() {
                                        "Optical PON"
                                    } else {
                                        "L2 Fabric"
                                    });
                                ui.label(RichText::new(img_lbl).monospace().size(11.5).color(p.fg_muted));
                                if let Some(info) = qemu.vm_info(n.id) {
                                    status_dot_pill(ui, p, &format!("VM ({})", info.accel), p.accent, true);
                                    ui.label(RichText::new(format!("PID {} · {}M", info.pid, info.rss_mb)).monospace().size(11.5));
                                    ui.label(
                                        RichText::new(format!(":{}", info.winbox_port))
                                            .monospace()
                                            .color(p.readable_accent(p.primary)),
                                    );
                                    ui.label(
                                        RichText::new(format!(":{}", info.ssh_port))
                                            .monospace()
                                            .color(p.readable_accent(p.info)),
                                    );
                                    if icon_action_button(ui, p, UiIcon::Terminal, "Terminal", Some(p.accent), BtnKind::Neutral, false).clicked() {
                                        match qemu.open_native_terminal(&n.name, n.id, false) {
                                            Ok(m) => *toast = Some(m),
                                            Err(e) => *toast = Some(e),
                                        }
                                    }
                                } else if let Some(dinfo) = docker.container_info(n.id) {
                                    status_dot_pill(ui, p, "Docker Up", p.accent, true);
                                    let metrics_txt = if dinfo.mem_used_mb > 0 {
                                        format!("{:.1}% · {}M", dinfo.cpu_pct, dinfo.mem_used_mb)
                                    } else {
                                        "Collecting...".to_string()
                                    };
                                    let m_resp = ui.label(RichText::new(metrics_txt).monospace().size(11.5).color(p.fg_muted));
                                    if !dinfo.mem_usage_label.is_empty() {
                                        m_resp.on_hover_text(format!("Docker RAM: {}", dinfo.mem_usage_label));
                                    }
                                    ui.label(
                                        RichText::new(format!(":{}", dinfo.web_port))
                                            .monospace()
                                            .color(p.readable_accent(p.primary)),
                                    );
                                    ui.label(
                                        RichText::new(format!(":{}", dinfo.ssh_port))
                                            .monospace()
                                            .color(p.readable_accent(p.info)),
                                    );
                                    if icon_action_button(ui, p, UiIcon::Terminal, "Shell", Some(p.accent), BtnKind::Neutral, false).clicked() {
                                        match docker.open_native_terminal(
                                            &n.name,
                                            n.id,
                                            qemu.host.detected_terminal.as_deref(),
                                            &qemu.host.detected_shell,
                                        ) {
                                            Ok(m) => *toast = Some(m),
                                            Err(e) => *toast = Some(e),
                                        }
                                    }
                                } else if n.is_docker_node() {
                                    status_dot_pill(ui, p, "Stopped", p.fg_dim, false);
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                    ui.label(RichText::new(format!(":{}", n.management_port() + 2)).monospace().color(p.fg_dim));
                                    ui.label(RichText::new(format!(":{}", n.management_port() + 1)).monospace().color(p.fg_dim));
                                    ui.label(RichText::new("Offline").size(11.5).color(p.fg_dim));
                                } else if QemuRuntimeManager::is_vm_node(n) {
                                    status_dot_pill(ui, p, "Stopped", p.fg_dim, false);
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                    ui.label(RichText::new(format!(":{}", n.management_port())).monospace().color(p.fg_dim));
                                    ui.label(RichText::new(format!(":{}", n.management_port() + 1)).monospace().color(p.fg_dim));
                                    ui.label(RichText::new("Offline").size(11.5).color(p.fg_dim));
                                } else {
                                    let non_vm_lbl = if n.is_builtin_office() {
                                        "Office Built-in"
                                    } else if n.kind.is_fiber_device() {
                                        "Optical PON"
                                    } else {
                                        "L2 Bridge"
                                    };
                                    soft_badge(ui, p, non_vm_lbl, p.info);
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                }
                                ui.end_row();
                            }
                        });
                }
            },
        );
    });
}

fn render_whole_lab_tables(ui: &mut egui::Ui, p: &ThemePalette, lab: &Lab, state: &mut BulkPageState) {
    let summary = compute_routing_summary(lab);
    page_section_card(
        ui,
        p,
        "Whole-Lab Inspection Tables",
        Some("Filterable inventory of IP addresses, routing tables, OSPF neighbors, and reachability."),
        |_| {},
        |ui| {
            ui.horizontal_wrapped(|ui| {
                segmented_tabs(
                    ui,
                    p,
                    &mut state.table_kind,
                    &[
                        (TableViewKind::Addresses, "IP Addresses"),
                        (TableViewKind::Routes, "Routing Tables"),
                        (TableViewKind::OspfNeighbors, "OSPF Neighbors"),
                        (TableViewKind::AddressCheck, "Cabling & IP Check"),
                        (TableViewKind::PingMatrix, "Ping-Sweep Matrix"),
                    ],
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.table_filter)
                            .hint_text("Filter rows...")
                            .desired_width(190.0),
                    );
                });
            });
            ui.add_space(SP_M);
            let q = state.table_filter.to_lowercase();

            match state.table_kind {
                TableViewKind::Addresses => {
                    let mut rows = 0usize;
                    egui::Grid::new("tbl_addrs").striped(true).spacing([18.0, 7.0]).show(ui, |ui| {
                        table_header_row(ui, p, &["Device", "Port", "IPv4 / CIDR", "Subnet", "Status"]);
                        for n in &lab.nodes {
                            if let Some(lo) = &n.loopback_ip {
                                if q.is_empty() || n.name.to_lowercase().contains(&q) || lo.contains(&q) {
                                    rows += 1;
                                    ui.label(RichText::new(&n.name).strong());
                                    ui.label(RichText::new("lo0").monospace());
                                    ui.label(RichText::new(lo).monospace().color(p.readable_accent(p.primary)));
                                    ui.label(RichText::new(lo).monospace().color(p.fg_muted));
                                    soft_badge(ui, p, "Loopback", p.violet);
                                    ui.end_row();
                                }
                            }
                            for iface in &n.interfaces {
                                if let Some(ip) = &iface.ip_cidr {
                                    if !q.is_empty()
                                        && !n.name.to_lowercase().contains(&q)
                                        && !ip.contains(&q)
                                        && !iface.name.to_lowercase().contains(&q)
                                    {
                                        continue;
                                    }
                                    rows += 1;
                                    let sub = Ipv4Cidr::parse(ip).map(|c| c.network_string()).unwrap_or_default();
                                    ui.label(RichText::new(&n.name).strong());
                                    ui.label(RichText::new(&iface.name).monospace());
                                    ui.label(RichText::new(ip).monospace().color(p.readable_accent(p.primary)));
                                    ui.label(RichText::new(sub).monospace().color(p.fg_muted));
                                    if iface.enabled {
                                        status_dot_pill(ui, p, "UP", p.accent, true);
                                    } else {
                                        status_dot_pill(ui, p, "DISABLED", p.danger, true);
                                    }
                                    ui.end_row();
                                }
                            }
                        }
                    });
                    if rows == 0 {
                        empty_hint(ui, p, "No IP addresses found", "Configure IPs manually or use the Auto Addressing tab.");
                    }
                }
                TableViewKind::Routes => {
                    let mut rows = 0usize;
                    egui::Grid::new("tbl_routes").striped(true).spacing([18.0, 7.0]).show(ui, |ui| {
                        table_header_row(ui, p, &["Device", "Proto", "Destination", "Gateway", "Interface", "Dist"]);
                        for n in &lab.nodes {
                            if let Some(routes) = summary.routes_by_node.get(&n.id) {
                                for r in routes {
                                    if !q.is_empty()
                                        && !n.name.to_lowercase().contains(&q)
                                        && !r.dst_cidr.contains(&q)
                                        && !r.gateway.contains(&q)
                                    {
                                        continue;
                                    }
                                    rows += 1;
                                    ui.label(RichText::new(&n.name).strong());
                                    let pcol = match r.protocol {
                                        "O" => p.violet,
                                        "S" => p.primary,
                                        _ => p.accent,
                                    };
                                    soft_badge(ui, p, r.protocol, pcol);
                                    ui.label(RichText::new(&r.dst_cidr).monospace());
                                    ui.label(RichText::new(&r.gateway).monospace().color(p.fg_muted));
                                    ui.label(RichText::new(&r.interface).monospace().color(p.fg_muted));
                                    ui.label(RichText::new(r.distance.to_string()).monospace());
                                    ui.end_row();
                                }
                            }
                        }
                    });
                    if rows == 0 {
                        empty_hint(ui, p, "No routing entries", "Assign interface subnets or deploy OSPF to populate routing tables.");
                    }
                }
                TableViewKind::OspfNeighbors => {
                    if summary.ospf_adjacencies.is_empty() {
                        empty_hint(ui, p, "No active OSPF adjacencies", "Enable OSPF in the Routing & Services tab and start the lab.");
                    } else {
                        egui::Grid::new("tbl_ospf").striped(true).spacing([20.0, 7.0]).show(ui, |ui| {
                            table_header_row(ui, p, &["Router A", "Router B", "Area", "State"]);
                            for adj in &summary.ospf_adjacencies {
                                let na = lab.node(adj.node_a).map(|n| n.name.as_str()).unwrap_or("?");
                                let nb = lab.node(adj.node_b).map(|n| n.name.as_str()).unwrap_or("?");
                                ui.label(RichText::new(na).strong());
                                ui.label(RichText::new(nb).strong());
                                ui.label(RichText::new(&adj.area).monospace());
                                if adj.up {
                                    status_dot_pill(ui, p, adj.state, p.accent, true);
                                } else {
                                    status_dot_pill(ui, p, adj.state, p.warn, true);
                                }
                                ui.end_row();
                            }
                        });
                    }
                }
                TableViewKind::AddressCheck => {
                    if summary.address_issues.is_empty() {
                        notice_banner(ui, p, "All cables and IP subnets are clean with zero conflicts.", p.accent);
                    } else {
                        for iss in &summary.address_issues {
                            ui.horizontal(|ui| {
                                let col = if iss.severity == IssueSeverity::Error { p.danger } else { p.warn };
                                soft_badge(
                                    ui,
                                    p,
                                    if iss.severity == IssueSeverity::Error { "ERROR" } else { "WARN" },
                                    col,
                                );
                                ui.label(format!("Link #{}: {}", iss.link_id, iss.message));
                            });
                            ui.add_space(SP_XS);
                        }
                    }
                }
                TableViewKind::PingMatrix => {
                    let hosts: Vec<&Node> = lab
                        .nodes
                        .iter()
                        .filter(|n| n.first_ip().is_some() && n.state == NodeState::Running)
                        .collect();
                    if hosts.is_empty() {
                        empty_hint(
                            ui,
                            p,
                            "Ping matrix unavailable",
                            "Start the lab and configure IP addresses on at least two devices to run reachability checks.",
                        );
                    } else {
                        egui::Grid::new("tbl_ping_mat").striped(true).spacing([12.0, 6.0]).show(ui, |ui| {
                            ui.label(RichText::new("FROM \\ TO").strong().size(10.0).color(p.fg_dim));
                            for dst in &hosts {
                                ui.label(RichText::new(&dst.name).strong().size(11.5));
                            }
                            ui.end_row();
                            for src in &hosts {
                                ui.label(RichText::new(&src.name).strong().size(11.5));
                                for dst in &hosts {
                                    if src.id == dst.id {
                                        ui.label(RichText::new("—").color(p.fg_dim));
                                    } else {
                                        let res = simulate_ping(lab, src.id, &dst.name, 1);
                                        if res.success {
                                            soft_badge(ui, p, &format!("{:.0}ms", res.avg_rtt_ms), p.accent);
                                        } else {
                                            soft_badge(ui, p, "FAIL", p.danger);
                                        }
                                    }
                                }
                                ui.end_row();
                            }
                        });
                    }
                }
            }
        },
    );
}
