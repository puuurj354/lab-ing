//! Unified 2D/3D Topology Toolbar (build tools, floor selector, view layers, Wireshark & Tools menu).

use super::{CanvasAction, CanvasTool, CanvasViewState};
use crate::domain::model::{Lab, LabMode, Node, NodeKind};
use crate::infra::pcap_capture::CaptureTarget;
use crate::ui::theme::{danger_button, primary_button, subtle_button, ThemePalette};
use crate::ui::ui_kit::{icon_menu_item, segmented_tabs, UiIcon};
use crate::ui::view_3d::CanvasViewMode;
use egui::{Color32, Stroke};
use std::collections::HashSet;

#[allow(clippy::too_many_arguments)]
pub fn render_topology_toolbar(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &Lab,
    view: &mut CanvasViewState,
    active_captures: &HashSet<CaptureTarget>,
    wireshark_available: bool,
    inspector_open: &mut bool,
    ticket_window_open: bool,
    undo_count: usize,
    redo_count: usize,
    actions: &mut Vec<CanvasAction>,
) {
    let is_real_vm = lab.mode == LabMode::RealQemu;
    egui::Frame::new()
        .fill(p.bg_elev)
        .stroke(Stroke::new(1.0_f32, p.border))
        .inner_margin(egui::Margin::symmetric(14, 7))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                // 1. Build & Interact cluster (Left)
                if primary_button(ui, p, "+ Device")
                    .on_hover_text("Add a router, switch, server, PC, or office device")
                    .clicked()
                {
                    actions.push(CanvasAction::OpenAddNodeModal);
                }

                let is_connect = matches!(view.tool, CanvasTool::Connect { .. });
                if subtle_button(
                    ui,
                    p,
                    if is_connect {
                        "Connecting... (Esc)"
                    } else {
                        "Connect"
                    },
                    is_connect,
                )
                .on_hover_text("Click two devices to connect a cable (Esc cancels)")
                .clicked()
                {
                    view.tool = if is_connect {
                        CanvasTool::Select
                    } else {
                        CanvasTool::Connect {
                            first: None,
                            picking_port_for: None,
                        }
                    };
                }

                if subtle_button(ui, p, "+ Zone", false)
                    .on_hover_text(
                        "Add a room or network zone box (e.g. Server Room, Finance, Lobby)",
                    )
                    .clicked()
                {
                    actions.push(CanvasAction::OpenAddZoneModal);
                }

                let is_box = matches!(view.tool, CanvasTool::BoxSelect);
                if subtle_button(
                    ui,
                    p,
                    if is_box { "Box Select..." } else { "Box Select" },
                    is_box,
                )
                .on_hover_text("Drag a rectangle to multi-select & move devices together (or Shift+Drag / Ctrl+A)")
                .clicked()
                {
                    view.tool = if is_box {
                        CanvasTool::Select
                    } else {
                        CanvasTool::BoxSelect
                    };
                }

                ui.add_enabled_ui(undo_count > 0, |ui| {
                    if subtle_button(ui, p, "Undo", false)
                        .on_hover_text(format!(
                            "Undo last topology change ({undo_count} saved) · Ctrl+Z"
                        ))
                        .clicked()
                    {
                        actions.push(CanvasAction::Undo);
                    }
                });
                ui.add_enabled_ui(redo_count > 0, |ui| {
                    if subtle_button(ui, p, "Redo", false)
                        .on_hover_text(format!(
                            "Redo topology change ({redo_count} available) · Ctrl+Y"
                        ))
                        .clicked()
                    {
                        actions.push(CanvasAction::Redo);
                    }
                });

                if !is_real_vm {
                    let is_ping = matches!(view.tool, CanvasTool::Ping { .. });
                    if subtle_button(
                        ui,
                        p,
                        if is_ping { "Ping: pick..." } else { "Ping" },
                        is_ping,
                    )
                    .on_hover_text("Click source device, then target device to run ICMP ping")
                    .clicked()
                    {
                        view.tool = if is_ping {
                            CanvasTool::Select
                        } else {
                            CanvasTool::Ping { source: None }
                        };
                    }

                    let is_trace = matches!(view.tool, CanvasTool::Trace { .. });
                    if subtle_button(
                        ui,
                        p,
                        if is_trace { "Trace: pick..." } else { "Trace" },
                        is_trace,
                    )
                    .on_hover_text(
                        "Click source device, then target device for hop-by-hop traceroute",
                    )
                    .clicked()
                    {
                        view.tool = if is_trace {
                            CanvasTool::Select
                        } else {
                            CanvasTool::Trace { source: None }
                        };
                    }
                }

                ui.separator();

                // 2. Unified 2D/3D Perspective, Floors, View Layers & Zoom cluster (Center)
                segmented_tabs(
                    ui,
                    p,
                    &mut view.view_mode,
                    &[
                        (CanvasViewMode::Mode2D, "2D"),
                        (CanvasViewMode::Mode3D, "3D"),
                    ],
                );

                let f_cnt = lab.floor_count();
                let floor_menu_lbl = match view.active_floor {
                    None => format!("Floors ({f_cnt})"),
                    Some(fi) => format!("F{} · {}", fi + 1, lab.floor_label(fi)),
                };
                ui.menu_button(
                    egui::RichText::new(floor_menu_lbl)
                        .size(12.0)
                        .strong()
                        .color(if view.active_floor.is_some() {
                            p.readable_accent(p.violet)
                        } else {
                            p.fg_muted
                        }),
                    |ui| {
                        ui.set_min_width(215.0);
                        ui.label(
                            egui::RichText::new("BUILDING FLOORS")
                                .size(10.0)
                                .strong()
                                .color(p.fg_dim),
                        );
                        ui.separator();
                        if ui
                            .selectable_label(
                                view.active_floor.is_none(),
                                format!("All Floors ({f_cnt})"),
                            )
                            .clicked()
                        {
                            view.active_floor = None;
                            ui.close_menu();
                        }
                        for fi in 0..f_cnt {
                            let dev_cnt = lab.nodes.iter().filter(|n| n.floor == fi).count();
                            let lbl =
                                format!("F{} · {} ({dev_cnt} dev)", fi + 1, lab.floor_label(fi));
                            if ui
                                .selectable_label(view.active_floor == Some(fi), lbl)
                                .clicked()
                            {
                                view.active_floor = Some(fi);
                                ui.close_menu();
                            }
                        }
                        ui.separator();
                        if ui.button("+ Add Floor").clicked() {
                            actions.push(CanvasAction::AddFloor);
                            ui.close_menu();
                        }
                        if f_cnt > 1 && ui.button("Remove Top Floor").clicked() {
                            actions.push(CanvasAction::RemoveTopFloor);
                            ui.close_menu();
                        }
                    },
                );

                ui.menu_button(
                    egui::RichText::new("View")
                        .size(12.5)
                        .strong()
                        .color(p.fg_muted),
                    |ui| {
                        ui.set_min_width(210.0);
                        ui.label(
                            egui::RichText::new("CANVAS LAYERS")
                                .size(10.0)
                                .strong()
                                .color(p.fg_dim),
                        );
                        ui.separator();
                        ui.checkbox(&mut view.show.ports, "Port names (ether1...)");
                        ui.checkbox(&mut view.show.ipv4, "IPv4 addresses");
                        ui.checkbox(&mut view.show.subnets, "Link subnets");
                        ui.checkbox(&mut view.show.cpu_ram, "CPU / RAM usage");
                        ui.checkbox(&mut view.show.traffic_flow, "Animated traffic flow");
                        ui.checkbox(&mut view.show.wifi_waves, "Wi-Fi RF waves");
                        ui.checkbox(&mut view.insights.traffic_heatmap, "Live traffic heatmap");

                        if !is_real_vm {
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new("STUDY OVERLAYS")
                                    .size(10.0)
                                    .strong()
                                    .color(p.fg_dim),
                            );
                            ui.separator();
                            ui.checkbox(
                                &mut view.insights.address_check,
                                "Address check (conflicts)",
                            );
                            ui.checkbox(
                                &mut view.insights.protocol_neighbors,
                                "OSPF neighbor arcs",
                            );
                            ui.checkbox(&mut view.insights.vlan_tags, "VLAN tags on ports");
                            if !view.highlighted_links.is_empty() {
                                ui.separator();
                                if ui.button("Clear highlighted path").clicked() {
                                    view.highlighted_links.clear();
                                    view.highlight_label = None;
                                    ui.close_menu();
                                }
                            }
                        }

                        ui.add_space(4.0);
                        ui.separator();
                        ui.checkbox(&mut view.grid_snap, "Snap nodes to grid");
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new("CABLE & LABEL FONT")
                                .size(10.0)
                                .strong()
                                .color(p.fg_dim),
                        );
                        let prev_ls = view.label_scale;
                        ui.add(
                            egui::Slider::new(&mut view.label_scale, 0.80..=1.80)
                                .step_by(0.05)
                                .custom_formatter(|v, _| format!("{:.0}%", v * 100.0)),
                        );
                        if (view.label_scale - prev_ls).abs() > 1e-4 {
                            actions.push(CanvasAction::MarkWorkspaceDirty);
                        }
                    },
                );

                // Quick Cable & Canvas Label Font Size control right on the toolbar
                ui.menu_button(
                    egui::RichText::new(format!("Aa {:.0}%", view.label_scale * 100.0))
                        .size(12.0)
                        .strong()
                        .color(if (view.label_scale - 1.15).abs() > 0.05 {
                            p.readable_accent(p.primary)
                        } else {
                            p.fg_muted
                        }),
                    |ui| {
                        ui.set_min_width(220.0);
                        ui.label(
                            egui::RichText::new("CABLE, PORT & NODE FONT SIZE")
                                .size(10.0)
                                .strong()
                                .color(p.fg_dim),
                        );
                        ui.separator();
                        let prev = view.label_scale;
                        ui.add(
                            egui::Slider::new(&mut view.label_scale, 0.80..=1.80)
                                .step_by(0.05)
                                .custom_formatter(|v, _| format!("{:.0}%", v * 100.0)),
                        );
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            for (lbl, sc) in [
                                ("90%", 0.90_f32),
                                ("115%", 1.15_f32),
                                ("140%", 1.40_f32),
                                ("165%", 1.65_f32),
                            ] {
                                if subtle_button(ui, p, lbl, (view.label_scale - sc).abs() < 0.04)
                                    .clicked()
                                {
                                    view.label_scale = sc;
                                }
                            }
                        });
                        if (view.label_scale - prev).abs() > 1e-4 {
                            actions.push(CanvasAction::MarkWorkspaceDirty);
                        }
                    },
                );

                if subtle_button(ui, p, "-", false)
                    .on_hover_text("Zoom out")
                    .clicked()
                {
                    if view.view_mode == CanvasViewMode::Mode3D {
                        view.cam_3d.zoom = (view.cam_3d.zoom * 0.85).clamp(0.28, 2.2);
                    } else {
                        view.zoom = (view.zoom * 0.85).clamp(0.35, 2.2);
                    }
                }
                let active_zoom = if view.view_mode == CanvasViewMode::Mode3D {
                    view.cam_3d.zoom
                } else {
                    view.zoom
                };
                let zoom_pct = format!("{:.0}%", active_zoom * 100.0);
                if subtle_button(ui, p, &zoom_pct, false)
                    .on_hover_text("Reset zoom")
                    .clicked()
                {
                    if view.view_mode == CanvasViewMode::Mode3D {
                        view.cam_3d.zoom = 0.72;
                    } else {
                        view.zoom = 1.0;
                    }
                }
                if subtle_button(ui, p, "+", false)
                    .on_hover_text("Zoom in")
                    .clicked()
                {
                    if view.view_mode == CanvasViewMode::Mode3D {
                        view.cam_3d.zoom = (view.cam_3d.zoom * 1.15).clamp(0.28, 2.2);
                    } else {
                        view.zoom = (view.zoom * 1.15).clamp(0.35, 2.2);
                    }
                }
                if subtle_button(ui, p, "Fit", false)
                    .on_hover_text("Fit topology to screen")
                    .clicked()
                {
                    view.request_fit();
                }

                // 3. Analyze, Inspect & Run cluster (Right)
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    if lab.running {
                        if danger_button(ui, p, "Stop Lab").clicked() {
                            actions.push(CanvasAction::ToggleLabPower);
                        }
                    } else if primary_button(ui, p, "Start Lab").clicked() {
                        actions.push(CanvasAction::ToggleLabPower);
                    }

                    ui.separator();

                    if subtle_button(ui, p, "Inspector", *inspector_open)
                        .on_hover_text("Show or hide the docked right-hand Inspector panel")
                        .clicked()
                    {
                        *inspector_open = !*inspector_open;
                    }

                    if is_real_vm
                        && subtle_button(ui, p, "Console Tabs", false)
                            .on_hover_text(
                                "Open or hide the Integrated Multi-Tab Console for QEMU VMs & Docker containers",
                            )
                            .clicked()
                    {
                        actions.push(CanvasAction::ToggleRealConsoleDrawer);
                    }

                    if let Some(tkt) = &lab.ticket {
                        let lbl = format!("Ticket: {}", tkt.ticket_id);
                        if subtle_button(ui, p, &lbl, ticket_window_open)
                            .on_hover_text("Show or hide the Floating Ticket Window (resizable & maximizable)")
                            .clicked()
                        {
                            actions.push(CanvasAction::ToggleTicketWindow);
                        }
                    } else if let Some(course) = &lab.course {
                        let lbl = format!("Guide: {}", course.code);
                        if subtle_button(ui, p, &lbl, ticket_window_open)
                            .on_hover_text("Show or hide the Floating Blueprint Guide Window")
                            .clicked()
                        {
                            actions.push(CanvasAction::ToggleTicketWindow);
                        }
                    }

                    // GNS3-style Wireshark Live Capture menu (Cable Ethernet or WiFi AP 802.11)
                    let ws_label = if active_captures.is_empty() {
                        "Wireshark".to_string()
                    } else {
                        format!("Wireshark ({})", active_captures.len())
                    };
                    let ws_color = if !active_captures.is_empty() {
                        p.readable_accent(p.accent)
                    } else if wireshark_available {
                        p.readable_accent(p.info)
                    } else {
                        p.fg_dim
                    };
                    ui.menu_button(
                        egui::RichText::new(ws_label)
                            .size(12.5)
                            .strong()
                            .color(ws_color),
                        |ui| {
                            ui.set_min_width(275.0);
                            if !wireshark_available {
                                ui.label(
                                    egui::RichText::new(
                                        "Wireshark binary not detected (install 'wireshark').",
                                    )
                                    .size(11.0)
                                    .color(p.readable_accent(p.warn)),
                                );
                                ui.separator();
                            }

                            ui.label(
                                egui::RichText::new("CAPTURE ON CABLE (ETHERNET)")
                                    .size(9.5)
                                    .strong()
                                    .color(p.fg_dim),
                            );
                            if lab.links.is_empty() {
                                ui.label(
                                    egui::RichText::new(
                                        "  (connect two devices with a cable first)",
                                    )
                                    .size(11.0)
                                    .color(p.fg_dim),
                                );
                            } else {
                                for l in &lab.links {
                                    let a =
                                        lab.node(l.a_node).map(|n| n.name.as_str()).unwrap_or("?");
                                    let b =
                                        lab.node(l.b_node).map(|n| n.name.as_str()).unwrap_or("?");
                                    let cap_on =
                                        active_captures.contains(&CaptureTarget::Cable(l.id));
                                    let item_lbl = if cap_on {
                                        format!("Stop: {}:{} <-> {}:{}", a, l.a_port, b, l.b_port)
                                    } else {
                                        format!("{}:{} <-> {}:{}", a, l.a_port, b, l.b_port)
                                    };
                                    if icon_menu_item(
                                        ui,
                                        p,
                                        if cap_on { UiIcon::Capture } else { UiIcon::Cable },
                                        if cap_on { p.danger } else { p.info },
                                        &item_lbl,
                                        cap_on,
                                    ) {
                                        actions.push(CanvasAction::ToggleWiresharkCable(l.id));
                                        ui.close_menu();
                                    }
                                }
                            }

                            ui.add_space(4.0);
                            ui.separator();
                            ui.label(
                                egui::RichText::new("CAPTURE ON WIFI AP (802.11 RADIOTAP)")
                                    .size(9.5)
                                    .strong()
                                    .color(p.fg_dim),
                            );
                            let wifi_aps: Vec<&Node> = lab
                                .nodes
                                .iter()
                                .filter(|n| n.kind == NodeKind::WifiAp)
                                .collect();
                            if wifi_aps.is_empty() {
                                ui.label(
                                    egui::RichText::new(
                                        "  (add a Wi-Fi Access Point to capture 802.11)",
                                    )
                                    .size(11.0)
                                    .color(p.fg_dim),
                                );
                            } else {
                                for ap in wifi_aps {
                                    let ssid = ap.wifi_ssid.as_deref().unwrap_or("LabWiFi");
                                    let cap_on =
                                        active_captures.contains(&CaptureTarget::WifiAp(ap.id));
                                    let item_lbl = if cap_on {
                                        format!("Stop: {} ({ssid}, Ch {})", ap.name, ap.wifi_channel)
                                    } else {
                                        format!(
                                            "{} ({ssid}, Ch {}) - 802.11",
                                            ap.name, ap.wifi_channel
                                        )
                                    };
                                    if icon_menu_item(
                                        ui,
                                        p,
                                        UiIcon::Wifi,
                                        if cap_on { p.danger } else { p.violet },
                                        &item_lbl,
                                        cap_on,
                                    ) {
                                        actions.push(CanvasAction::ToggleWiresharkWifi {
                                            node_id: ap.id,
                                            radiotap: true,
                                        });
                                        ui.close_menu();
                                    }
                                }
                            }

                            if !active_captures.is_empty() {
                                ui.add_space(4.0);
                                ui.separator();
                                if danger_button(ui, p, "Stop All Wireshark Captures").clicked() {
                                    actions.push(CanvasAction::StopAllWireshark);
                                    ui.close_menu();
                                }
                            }
                        },
                    );

                    ui.menu_button(
                        egui::RichText::new("Tools")
                            .size(12.5)
                            .strong()
                            .color(p.fg_muted),
                        |ui| {
                            ui.set_min_width(275.0);
                            ui.label(
                                egui::RichText::new("NETWORK ENGINEERING")
                                    .size(9.5)
                                    .strong()
                                    .color(p.fg_dim),
                            );
                            ui.separator();
                            if icon_menu_item(
                                ui,
                                p,
                                UiIcon::Grid,
                                p.info,
                                "VLSM / Subnet Planner & IPAM",
                                false,
                            ) {
                                actions.push(CanvasAction::OpenSubnetPlanner);
                                ui.close_menu();
                            }
                            if icon_menu_item(
                                ui,
                                p,
                                UiIcon::Shield,
                                p.danger,
                                "Packet Flow Debugger & Firewall ACL",
                                false,
                            ) {
                                actions.push(CanvasAction::OpenPacketFlowDebugger {
                                    src_node_id: None,
                                    firewall_tab: false,
                                });
                                ui.close_menu();
                            }
                            if icon_menu_item(
                                ui,
                                p,
                                UiIcon::Server,
                                p.info,
                                "DHCP Leases, Internal DNS & BGP",
                                false,
                            ) {
                                actions.push(CanvasAction::OpenNetServices {
                                    node_id: None,
                                    tab: 0,
                                });
                                ui.close_menu();
                            }
                            if icon_menu_item(
                                ui,
                                p,
                                UiIcon::Zap,
                                p.warn,
                                "Network Chaos & Failover Tester",
                                false,
                            ) {
                                actions.push(CanvasAction::OpenChaosTester(None));
                                ui.close_menu();
                            }
                            if icon_menu_item(
                                ui,
                                p,
                                UiIcon::Gauge,
                                p.accent,
                                "Traffic Generator / iperf3 Benchmark",
                                false,
                            ) {
                                actions.push(CanvasAction::OpenTrafficGen(None));
                                ui.close_menu();
                            }
                            if icon_menu_item(
                                ui,
                                p,
                                UiIcon::Download,
                                p.info,
                                "File Download Experiment (RF / Speed)",
                                false,
                            ) {
                                actions.push(CanvasAction::OpenDownloadSim(None));
                                ui.close_menu();
                            }
                            if icon_menu_item(
                                ui,
                                p,
                                UiIcon::Radar,
                                p.warn,
                                "Nmap Security Scanner",
                                false,
                            ) {
                                actions.push(CanvasAction::OpenNmap(None));
                                ui.close_menu();
                            }
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new("PHYSICAL & WIRELESS")
                                    .size(9.5)
                                    .strong()
                                    .color(p.fg_dim),
                            );
                            ui.separator();
                            if icon_menu_item(
                                ui,
                                p,
                                UiIcon::Wifi,
                                p.violet,
                                "RF Radio World (Wi-Fi & Antenna)",
                                false,
                            ) {
                                actions.push(CanvasAction::OpenRfWorld);
                                ui.close_menu();
                            }
                            if icon_menu_item(
                                ui,
                                p,
                                UiIcon::Fiber,
                                Color32::from_rgb(0xEA, 0xB3, 0x08),
                                "FTTH / GPON Optical Lab & OTDR",
                                false,
                            ) {
                                actions.push(CanvasAction::OpenPonOtdr(None));
                                ui.close_menu();
                            }
                            ui.add_space(4.0);
                            ui.separator();
                            if icon_menu_item(
                                ui,
                                p,
                                UiIcon::Save,
                                p.primary,
                                "Save Checkpoint Snapshot",
                                false,
                            ) {
                                actions.push(CanvasAction::TakeSnapshot);
                                ui.close_menu();
                            }
                        },
                    );
                });
            });
        });
}
