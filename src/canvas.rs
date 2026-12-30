use crate::model::*;
use crate::office_engine::{ActivityTone, OfficeCanvasActivity};
use crate::pcap_capture::CaptureTarget;
use crate::pro_tools::{
    compute_rf_signal_between_floors, rf_signal_color, rf_tone_solid, rf_wall_color,
    ProToolsUiState,
};
use crate::qemu_engine::QemuRuntimeManager;
use crate::sim::{compute_routing_summary, is_link_operational, Ipv4Cidr};
use crate::theme::{danger_button, primary_button, subtle_button, ThemePalette};
use crate::ui_kit::segmented_tabs;
use crate::view_3d::{Camera3DState, CanvasViewMode};
use egui::{Align2, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Shape, Stroke, Vec2};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

pub const NODE_W: f32 = 198.0;
pub const NODE_H: f32 = 58.0;
pub const GLOBE_R: f32 = 34.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanvasTool {
    Select,
    BoxSelect,
    Connect {
        first: Option<(u32, String)>,
        picking_port_for: Option<u32>,
    },
    Ping {
        source: Option<u32>,
    },
    Trace {
        source: Option<u32>,
    },
}

#[derive(Debug, Clone)]
pub enum CanvasContextMenu {
    Node { node_id: u32, pos: Pos2 },
    Link { link_id: u32, pos: Pos2 },
    Zone { zone_id: u32, pos: Pos2 },
}

#[derive(Debug, Clone)]
pub enum CanvasAction {
    OpenAddNodeModal,
    OpenAddZoneModal,
    OpenEditZoneModal(u32),
    DeleteZone(u32),
    OpenRfWorld,
    OpenRfAntenna(u32),
    ToggleWalkMode(u32),
    OpenPonStatus(u32),
    OpenPonSettings(u32),
    OpenPonOtdr(Option<u32>),
    OpenFiberModal(u32),
    OpenNmap(Option<u32>),
    OpenSubnetPlanner,
    OpenChaosTester(Option<u32>),
    OpenTrafficGen(Option<u32>),
    OpenPacketFlowDebugger { src_node_id: Option<u32>, firewall_tab: bool },
    OpenNetServices { node_id: Option<u32>, tab: u8 },
    OpenDownloadSim(Option<u32>),
    OpenConsole(u32),
    OpenDesktop(u32),
    OpenOfficePanel(u32),
    OpenProxmoxPanel(u32),
    BootAndOpenDesktop(u32),
    OpenNativeTerminal { node_id: u32, ssh: bool },
    BootAndOpenTerminal(u32),
    ShowLoginInfo(u32),
    InspectNode(u32),
    OpenQuickConfig(u32),
    ClearSwitchMacTable(u32),
    OpenRenameNode(u32),
    OpenEditEngine(u32),
    ExportNodeDiskAsBase(u32),
    NodePowerToggle(u32),
    NodeGracefulShutdown(u32),
    NodeReboot(u32),
    NodeWipe(u32),
    DeleteNode(u32),
    DeleteNodes(Vec<u32>),
    SetNodesFloor { node_ids: Vec<u32>, floor: u8 },
    PowerNodes { node_ids: Vec<u32>, power_on: bool },
    AlignNodes { node_ids: Vec<u32>, horizontal: bool },
    CaptureUndoPoint,
    Undo,
    Redo,
    OpenTicketBuilder,
    ToggleLinkUp(u32),
    OpenLinkImpairment(u32),
    OpenPacketCapture(u32),
    ToggleWiresharkCable(u32),
    ToggleWiresharkWifi { node_id: u32, radiotap: bool },
    StopAllWireshark,
    ExportCapturePcap(u32),
    DeleteLink(u32),
    RunPing(u32, u32),
    RunTrace(u32, u32),
    CreateLink { a_node: u32, a_port: String, b_node: u32, b_port: String },
    SelectNode(u32),
    SelectLink(u32),
    OpenTicketWindow,
    ToggleTicketWindow,
    VerifyActiveTicket,
    RevealTicketHint,
    SelectTicketRootCause(usize),
    CloseActiveTicket,
    ResetActiveTicket,
    ToggleInspector,
    AddFloor,
    RemoveTopFloor,
    SetNodeFloor { node_id: u32, floor: u8 },
    SetViewMode(CanvasViewMode),
    ToggleLabPower,
    TakeSnapshot,
    MarkWorkspaceDirty,
    ShowToast(String),
}

#[derive(Default)]
struct RfHeatmapCache {
    fingerprint: u64,
    cells: Vec<(f32, f32, Color32)>,
}

pub struct CanvasViewState {
    pub pan: Vec2,
    pub zoom: f32,
    pub tool: CanvasTool,
    pub selected_node: Option<u32>,
    pub selected_nodes: HashSet<u32>,
    pub selected_link: Option<u32>,
    pub marquee_start: Option<Pos2>,
    pub dragging_node: Option<u32>,
    pub dragging_zone: Option<u32>,
    pub resizing_zone: Option<u32>,
    pub context_menu: Option<CanvasContextMenu>,
    pub show: CanvasShowFlags,
    pub insights: CanvasInsightFlags,
    pub highlighted_links: Vec<u32>,
    pub highlight_label: Option<String>,
    pub grid_snap: bool,
    pub needs_fit: bool,
    pub label_scale: f32,
    pub view_mode: CanvasViewMode,
    pub active_floor: Option<u8>,
    pub cam_3d: Camera3DState,
    rf_cache: RfHeatmapCache,
}

impl Default for CanvasViewState {
    fn default() -> Self {
        Self {
            pan: Vec2::new(40.0, 26.0),
            zoom: 1.0,
            tool: CanvasTool::Select,
            selected_node: None,
            selected_nodes: HashSet::new(),
            selected_link: None,
            marquee_start: None,
            dragging_node: None,
            dragging_zone: None,
            resizing_zone: None,
            context_menu: None,
            show: CanvasShowFlags::default(),
            insights: CanvasInsightFlags {
                address_check: true,
                protocol_neighbors: true,
                vlan_tags: false,
                traffic_heatmap: false,
            },
            highlighted_links: Vec::new(),
            highlight_label: None,
            grid_snap: true,
            needs_fit: true,
            label_scale: 1.15,
            view_mode: CanvasViewMode::Mode2D,
            active_floor: None,
            cam_3d: Camera3DState::default(),
            rf_cache: RfHeatmapCache::default(),
        }
    }
}

impl CanvasViewState {
    pub fn world_to_screen(&self, canvas_origin: Pos2, world: Pos2) -> Pos2 {
        Pos2::new(
            canvas_origin.x + self.pan.x + world.x * self.zoom,
            canvas_origin.y + self.pan.y + world.y * self.zoom,
        )
    }

    pub fn screen_to_world(&self, canvas_origin: Pos2, screen: Pos2) -> Pos2 {
        Pos2::new(
            (screen.x - canvas_origin.x - self.pan.x) / self.zoom,
            (screen.y - canvas_origin.y - self.pan.y) / self.zoom,
        )
    }

    pub fn fit_to_lab(&mut self, lab: &Lab, canvas_size: Vec2) {
        if lab.nodes.is_empty() || canvas_size.x < 80.0 || canvas_size.y < 80.0 {
            self.pan = Vec2::new(40.0, 30.0);
            self.zoom = 1.0;
            return;
        }
        let mut min_x = f32::MAX;
        let mut min_y = f32::MAX;
        let mut max_x = f32::MIN;
        let mut max_y = f32::MIN;
        for n in &lab.nodes {
            min_x = min_x.min(n.x);
            min_y = min_y.min(n.y);
            max_x = max_x.max(n.x + NODE_W);
            max_y = max_y.max(n.y + NODE_H + 24.0);
        }
        let margin = 64.0;
        let content_w = (max_x - min_x).max(200.0);
        let content_h = (max_y - min_y).max(160.0);
        let zx = (canvas_size.x - margin * 2.0) / content_w;
        let zy = (canvas_size.y - margin * 2.0) / content_h;
        self.zoom = zx.min(zy).clamp(0.55, 1.15);
        let scaled_w = content_w * self.zoom;
        let scaled_h = content_h * self.zoom;
        self.pan = Vec2::new(
            (canvas_size.x - scaled_w) * 0.5 - min_x * self.zoom,
            (canvas_size.y - scaled_h) * 0.5 - min_y * self.zoom,
        );
    }
}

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
                    if is_connect { "Connecting... (Esc)" } else { "Connect" },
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
                    .on_hover_text("Add a room or network zone box (e.g. Server Room, Finance, Lobby)")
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
                    view.tool = if is_box { CanvasTool::Select } else { CanvasTool::BoxSelect };
                }

                ui.add_enabled_ui(undo_count > 0, |ui| {
                    if subtle_button(ui, p, "Undo", false)
                        .on_hover_text(format!("Undo last topology change ({undo_count} saved) · Ctrl+Z"))
                        .clicked()
                    {
                        actions.push(CanvasAction::Undo);
                    }
                });
                ui.add_enabled_ui(redo_count > 0, |ui| {
                    if subtle_button(ui, p, "Redo", false)
                        .on_hover_text(format!("Redo topology change ({redo_count} available) · Ctrl+Y"))
                        .clicked()
                    {
                        actions.push(CanvasAction::Redo);
                    }
                });

                if !is_real_vm {
                    let is_ping = matches!(view.tool, CanvasTool::Ping { .. });
                    if subtle_button(ui, p, if is_ping { "Ping: pick..." } else { "Ping" }, is_ping)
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
                    if subtle_button(ui, p, if is_trace { "Trace: pick..." } else { "Trace" }, is_trace)
                        .on_hover_text("Click source device, then target device for hop-by-hop traceroute")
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
                        ui.label(egui::RichText::new("BUILDING FLOORS").size(10.0).strong().color(p.fg_dim));
                        ui.separator();
                        if ui
                            .selectable_label(view.active_floor.is_none(), format!("All Floors ({f_cnt})"))
                            .clicked()
                        {
                            view.active_floor = None;
                            ui.close_menu();
                        }
                        for fi in 0..f_cnt {
                            let dev_cnt = lab.nodes.iter().filter(|n| n.floor == fi).count();
                            let lbl = format!("F{} · {} ({dev_cnt} dev)", fi + 1, lab.floor_label(fi));
                            if ui.selectable_label(view.active_floor == Some(fi), lbl).clicked() {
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
                    egui::RichText::new("View").size(12.5).strong().color(p.fg_muted),
                    |ui| {
                        ui.set_min_width(210.0);
                        ui.label(egui::RichText::new("CANVAS LAYERS").size(10.0).strong().color(p.fg_dim));
                        ui.separator();
                        ui.checkbox(&mut view.show.ports, "Port names (ether1...)");
                        ui.checkbox(&mut view.show.ipv4, "IPv4 addresses");
                        ui.checkbox(&mut view.show.subnets, "Link subnets");
                        ui.checkbox(&mut view.show.cpu_ram, "CPU / RAM usage");
                        ui.checkbox(&mut view.show.traffic_flow, "Animated traffic flow");
                        ui.checkbox(&mut view.show.wifi_waves, "Wi-Fi RF waves");

                        if !is_real_vm {
                            ui.add_space(4.0);
                            ui.label(egui::RichText::new("STUDY OVERLAYS").size(10.0).strong().color(p.fg_dim));
                            ui.separator();
                            ui.checkbox(&mut view.insights.address_check, "Address check (conflicts)");
                            ui.checkbox(&mut view.insights.protocol_neighbors, "OSPF neighbor arcs");
                            ui.checkbox(&mut view.insights.vlan_tags, "VLAN tags on ports");
                            ui.checkbox(&mut view.insights.traffic_heatmap, "Traffic heatmap");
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
                        ui.label(egui::RichText::new("CABLE & LABEL FONT").size(10.0).strong().color(p.fg_dim));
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
                                if subtle_button(ui, p, lbl, (view.label_scale - sc).abs() < 0.04).clicked() {
                                    view.label_scale = sc;
                                }
                            }
                        });
                        if (view.label_scale - prev).abs() > 1e-4 {
                            actions.push(CanvasAction::MarkWorkspaceDirty);
                        }
                    },
                );

                if subtle_button(ui, p, "-", false).on_hover_text("Zoom out").clicked() {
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
                if subtle_button(ui, p, &zoom_pct, false).on_hover_text("Reset zoom").clicked() {
                    if view.view_mode == CanvasViewMode::Mode3D {
                        view.cam_3d.zoom = 0.72;
                    } else {
                        view.zoom = 1.0;
                    }
                }
                if subtle_button(ui, p, "+", false).on_hover_text("Zoom in").clicked() {
                    if view.view_mode == CanvasViewMode::Mode3D {
                        view.cam_3d.zoom = (view.cam_3d.zoom * 1.15).clamp(0.28, 2.2);
                    } else {
                        view.zoom = (view.zoom * 1.15).clamp(0.35, 2.2);
                    }
                }
                if subtle_button(ui, p, "Fit", false).on_hover_text("Fit topology to screen").clicked() {
                    if view.view_mode == CanvasViewMode::Mode3D {
                        view.cam_3d.set_iso();
                        view.cam_3d.zoom = 0.72;
                    } else {
                        view.needs_fit = true;
                    }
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
                        egui::RichText::new(ws_label).size(12.5).strong().color(ws_color),
                        |ui| {
                            ui.set_min_width(275.0);
                            if !wireshark_available {
                                ui.label(
                                    egui::RichText::new("Wireshark binary not detected (install 'wireshark').")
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
                                    egui::RichText::new("  (connect two devices with a cable first)")
                                        .size(11.0)
                                        .color(p.fg_dim),
                                );
                            } else {
                                for l in &lab.links {
                                    let a = lab.node(l.a_node).map(|n| n.name.as_str()).unwrap_or("?");
                                    let b = lab.node(l.b_node).map(|n| n.name.as_str()).unwrap_or("?");
                                    let cap_on = active_captures.contains(&CaptureTarget::Cable(l.id));
                                    let item_lbl = if cap_on {
                                        format!("[STOP] {}:{} <-> {}:{}", a, l.a_port, b, l.b_port)
                                    } else {
                                        format!("{}:{} <-> {}:{}", a, l.a_port, b, l.b_port)
                                    };
                                    if ui.selectable_label(cap_on, item_lbl).clicked() {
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
                                    egui::RichText::new("  (add a Wi-Fi Access Point to capture 802.11)")
                                        .size(11.0)
                                        .color(p.fg_dim),
                                );
                            } else {
                                for ap in wifi_aps {
                                    let ssid = ap.wifi_ssid.as_deref().unwrap_or("LabWiFi");
                                    let cap_on = active_captures.contains(&CaptureTarget::WifiAp(ap.id));
                                    let item_lbl = if cap_on {
                                        format!("[STOP] {} ({ssid}, Ch {})", ap.name, ap.wifi_channel)
                                    } else {
                                        format!("{} ({ssid}, Ch {}) - 802.11", ap.name, ap.wifi_channel)
                                    };
                                    if ui.selectable_label(cap_on, item_lbl).clicked() {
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
                        egui::RichText::new("Tools").size(12.5).strong().color(p.fg_muted),
                        |ui| {
                            ui.set_min_width(235.0);
                            ui.label(egui::RichText::new("NETWORK ENGINEERING").size(9.5).strong().color(p.fg_dim));
                            ui.separator();
                            if ui.button("VLSM / Subnet Planner & IPAM").clicked() {
                                actions.push(CanvasAction::OpenSubnetPlanner);
                                ui.close_menu();
                            }
                            if ui.button("Packet Flow Debugger & Firewall ACL").clicked() {
                                actions.push(CanvasAction::OpenPacketFlowDebugger {
                                    src_node_id: None,
                                    firewall_tab: false,
                                });
                                ui.close_menu();
                            }
                            if ui.button("DHCP Leases, Internal DNS & BGP").clicked() {
                                actions.push(CanvasAction::OpenNetServices {
                                    node_id: None,
                                    tab: 0,
                                });
                                ui.close_menu();
                            }
                            if ui.button("Network Chaos & Failover Tester").clicked() {
                                actions.push(CanvasAction::OpenChaosTester(None));
                                ui.close_menu();
                            }
                            if ui.button("Traffic Generator / iperf3 Benchmark").clicked() {
                                actions.push(CanvasAction::OpenTrafficGen(None));
                                ui.close_menu();
                            }
                            if ui.button("File Download Experiment (RF / Speed)").clicked() {
                                actions.push(CanvasAction::OpenDownloadSim(None));
                                ui.close_menu();
                            }
                            if ui.button("Nmap Security Scanner").clicked() {
                                actions.push(CanvasAction::OpenNmap(None));
                                ui.close_menu();
                            }
                            ui.add_space(4.0);
                            ui.label(egui::RichText::new("PHYSICAL & WIRELESS").size(9.5).strong().color(p.fg_dim));
                            ui.separator();
                            if ui.button("RF Radio World (Wi-Fi Heatmap & Walls)").clicked() {
                                actions.push(CanvasAction::OpenRfWorld);
                                ui.close_menu();
                            }
                            if ui.button("FTTH OTDR & Optical Analyzer").clicked() {
                                actions.push(CanvasAction::OpenPonOtdr(None));
                                ui.close_menu();
                            }
                            ui.add_space(4.0);
                            ui.separator();
                            if ui.button("Save Checkpoint Snapshot").clicked() {
                                actions.push(CanvasAction::TakeSnapshot);
                                ui.close_menu();
                            }
                        },
                    );
                });
            });
        });
}

#[allow(clippy::too_many_arguments)]
pub fn render_topology_canvas(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    view: &mut CanvasViewState,
    pro: &mut ProToolsUiState,
    activities: &HashMap<u32, OfficeCanvasActivity>,
    active_captures: &HashSet<CaptureTarget>,
    chaos_badges: &HashMap<u32, String>,
    time_s: f64,
    actions: &mut Vec<CanvasAction>,
) {
    let available = ui.available_size();
    let (rect, response) = ui.allocate_exact_size(available, Sense::click_and_drag());
    let origin = rect.min;

    if view.needs_fit {
        view.fit_to_lab(lab, rect.size());
        view.needs_fit = false;
    }

    // Cancel active tool & clear multi-select on Escape
    if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
        view.tool = CanvasTool::Select;
        view.context_menu = None;
        view.marquee_start = None;
        view.selected_nodes.clear();
        pro.rf_wall_tool_active = false;
        pro.rf_wall_start_world = None;
    }

    // Power-user canvas shortcuts (only when no text box has keyboard focus)
    if !ui.ctx().wants_keyboard_input() {
        let (k_fit, k_reset_zoom, k_connect, k_insp, k_del, k_undo, k_redo, k_sel_all) = ui.input(|i| {
            let no_mods = !i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.command;
            let ctrl = i.modifiers.ctrl || i.modifiers.command;
            (
                no_mods && i.key_pressed(egui::Key::F),
                no_mods && i.key_pressed(egui::Key::Num0),
                no_mods && i.key_pressed(egui::Key::C),
                no_mods && i.key_pressed(egui::Key::I),
                i.key_pressed(egui::Key::Delete) || i.key_pressed(egui::Key::Backspace),
                ctrl && !i.modifiers.shift && i.key_pressed(egui::Key::Z),
                ctrl && (i.key_pressed(egui::Key::Y) || (i.modifiers.shift && i.key_pressed(egui::Key::Z))),
                ctrl && i.key_pressed(egui::Key::A),
            )
        });
        if k_undo {
            actions.push(CanvasAction::Undo);
        }
        if k_redo {
            actions.push(CanvasAction::Redo);
        }
        if k_sel_all {
            view.selected_nodes.clear();
            for n in &lab.nodes {
                if view.active_floor.map(|af| n.floor == af).unwrap_or(true) {
                    view.selected_nodes.insert(n.id);
                }
            }
            view.selected_node = if view.selected_nodes.len() == 1 {
                view.selected_nodes.iter().next().copied()
            } else {
                None
            };
            view.selected_link = None;
        }
        if k_fit {
            view.needs_fit = true;
        }
        if k_reset_zoom {
            view.zoom = 1.0;
        }
        if k_connect {
            view.tool = if matches!(view.tool, CanvasTool::Connect { .. }) {
                CanvasTool::Select
            } else {
                CanvasTool::Connect {
                    first: None,
                    picking_port_for: None,
                }
            };
        }
        if k_insp {
            actions.push(CanvasAction::ToggleInspector);
        }
        if k_del {
            if view.selected_nodes.len() > 1 {
                let mut ids: Vec<u32> = view.selected_nodes.iter().copied().collect();
                ids.sort_unstable();
                actions.push(CanvasAction::DeleteNodes(ids));
            } else if let Some(nid) = view.selected_node {
                actions.push(CanvasAction::DeleteNode(nid));
            } else if let Some(lid) = view.selected_link {
                actions.push(CanvasAction::DeleteLink(lid));
            }
        }
    }

    // Zoom with scroll wheel centered on pointer
    if response.hovered() {
        let scroll = ui.input(|i| i.smooth_scroll_delta.y);
        if scroll.abs() > 0.5 {
            if let Some(pointer) = ui.input(|i| i.pointer.hover_pos()) {
                let before = view.screen_to_world(origin, pointer);
                let factor = if scroll > 0.0 { 1.08 } else { 0.92 };
                view.zoom = (view.zoom * factor).clamp(0.35, 2.2);
                let after = view.screen_to_world(origin, pointer);
                view.pan += (after - before) * view.zoom;
            }
        }
    }

    let summary = compute_routing_summary(lab);
    let painter = ui.painter_at(rect);

    // 1. Canvas background & engineering grid
    painter.rect_filled(rect, 0.0, p.canvas_bg);
    draw_grid(&painter, rect, view, p.grid_line);

    // Compute link parallel offsets
    let mut pair_counts: HashMap<(u32, u32), usize> = HashMap::new();
    let mut link_offsets: HashMap<u32, f32> = HashMap::new();
    for l in &lab.links {
        let pair = if l.a_node < l.b_node { (l.a_node, l.b_node) } else { (l.b_node, l.a_node) };
        let idx = *pair_counts.get(&pair).unwrap_or(&0);
        pair_counts.insert(pair, idx + 1);
        let sign = if idx % 2 == 0 { 1.0 } else { -1.0 };
        let mag = idx.div_ceil(2) as f32 * 18.0;
        link_offsets.insert(l.id, if idx == 0 { 0.0 } else { sign * mag });
    }

    // Map address issues by link id
    let mut issue_by_link: HashMap<u32, &AddressIssue> = HashMap::new();
    if view.insights.address_check {
        for iss in &summary.address_issues {
            issue_by_link.insert(iss.link_id, iss);
        }
    }

    // Pointer state for hit testing
    let pointer_pos = ui.input(|i| i.pointer.hover_pos());
    let primary_clicked = response.clicked();
    let double_clicked = response.double_clicked();
    let secondary_clicked = response.secondary_clicked();
    let drag_started = response.drag_started();
    let dragged = response.dragged();
    let drag_stopped = response.drag_stopped();

    // Hit-test nodes (top-most last in vec, respecting active floor filter)
    let hovered_node_id = pointer_pos.and_then(|pos| {
        if !rect.contains(pos) {
            return None;
        }
        lab.nodes.iter().rev().find_map(|n| {
            if let Some(af) = view.active_floor {
                if n.floor != af {
                    return None;
                }
            }
            let nrect = node_screen_rect(n, origin, view);
            if nrect.contains(pos) { Some(n.id) } else { None }
        })
    });

    // Hit-test links if no node hovered
    let hovered_link_id = if hovered_node_id.is_none() {
        pointer_pos.and_then(|pos| {
            if !rect.contains(pos) {
                return None;
            }
            lab.links.iter().find_map(|l| {
                let (p1, p2) = link_endpoints_screen(lab, l, origin, view, *link_offsets.get(&l.id).unwrap_or(&0.0))?;
                if dist_to_segment(pos, p1, p2) <= 9.0 {
                    Some(l.id)
                } else {
                    None
                }
            })
        })
    } else {
        None
    };

    // Hit-test zone headers & resize handles (only if no node hovered)
    let hovered_zone_resize = if hovered_node_id.is_none() {
        pointer_pos.and_then(|pos| {
            if !rect.contains(pos) {
                return None;
            }
            lab.zones.iter().rev().find_map(|z| {
                let zr = zone_screen_rect(z, origin, view);
                let handle = Rect::from_min_max(zr.max - Vec2::splat(16.0), zr.max);
                if handle.contains(pos) { Some(z.id) } else { None }
            })
        })
    } else {
        None
    };
    let hovered_zone_header = if hovered_node_id.is_none() && hovered_zone_resize.is_none() {
        pointer_pos.and_then(|pos| {
            if !rect.contains(pos) {
                return None;
            }
            lab.zones.iter().rev().find_map(|z| {
                let zr = zone_screen_rect(z, origin, view);
                let hdr = Rect::from_min_max(zr.min, Pos2::new(zr.max.x, zr.min.y + (26.0 * view.zoom).max(20.0)));
                if hdr.contains(pos) { Some(z.id) } else { None }
            })
        })
    } else {
        None
    };

    // Handle drag interactions (Single/Group Node Drag, Zone Drag/Resize, Marquee Box-Select, Pan)
    let shift_held = ui.input(|i| i.modifiers.shift);
    if drag_started && matches!(view.tool, CanvasTool::Select | CanvasTool::BoxSelect) {
        if matches!(view.tool, CanvasTool::BoxSelect) {
            view.marquee_start = pointer_pos;
            view.dragging_node = None;
            view.dragging_zone = None;
            view.resizing_zone = None;
            view.context_menu = None;
        } else if let Some(nid) = hovered_node_id {
            actions.push(CanvasAction::CaptureUndoPoint);
            view.dragging_node = Some(nid);
            view.dragging_zone = None;
            view.resizing_zone = None;
            view.marquee_start = None;
            if !view.selected_nodes.contains(&nid) {
                view.selected_nodes.clear();
                view.selected_nodes.insert(nid);
                view.selected_node = Some(nid);
            }
            view.selected_link = None;
            view.context_menu = None;
        } else if let Some(zid) = hovered_zone_resize {
            actions.push(CanvasAction::CaptureUndoPoint);
            view.resizing_zone = Some(zid);
            view.dragging_zone = None;
            view.dragging_node = None;
            view.marquee_start = None;
            view.context_menu = None;
        } else if let Some(zid) = hovered_zone_header {
            actions.push(CanvasAction::CaptureUndoPoint);
            view.dragging_zone = Some(zid);
            view.resizing_zone = None;
            view.dragging_node = None;
            view.marquee_start = None;
            view.context_menu = None;
        } else if shift_held {
            view.marquee_start = pointer_pos;
            view.dragging_node = None;
            view.dragging_zone = None;
            view.resizing_zone = None;
            view.context_menu = None;
        } else {
            view.dragging_node = None;
            view.dragging_zone = None;
            view.resizing_zone = None;
            view.marquee_start = None;
        }
    }
    if dragged {
        let delta = response.drag_delta();
        if let (Some(mstart), Some(mcur)) = (view.marquee_start, pointer_pos) {
            let mrect = Rect::from_two_pos(mstart, mcur);
            view.selected_nodes.clear();
            for n in &lab.nodes {
                if let Some(af) = view.active_floor {
                    if n.floor != af {
                        continue;
                    }
                }
                if node_screen_rect(n, origin, view).intersects(mrect) {
                    view.selected_nodes.insert(n.id);
                }
            }
            view.selected_node = if view.selected_nodes.len() == 1 {
                view.selected_nodes.iter().next().copied()
            } else {
                None
            };
            view.selected_link = None;
        } else if let Some(nid) = view.dragging_node {
            let dx = delta.x / view.zoom;
            let dy = delta.y / view.zoom;
            if view.selected_nodes.len() > 1 && view.selected_nodes.contains(&nid) {
                for n in &mut lab.nodes {
                    if view.selected_nodes.contains(&n.id) {
                        n.x += dx;
                        n.y += dy;
                    }
                }
            } else if let Some(n) = lab.node_mut(nid) {
                n.x += dx;
                n.y += dy;
            }
        } else if let Some(zid) = view.resizing_zone {
            if let Some(z) = lab.zone_mut(zid) {
                z.w = (z.w + delta.x / view.zoom).max(160.0);
                z.h = (z.h + delta.y / view.zoom).max(110.0);
            }
        } else if let Some(zid) = view.dragging_zone {
            if let Some(z) = lab.zone_mut(zid) {
                z.x += delta.x / view.zoom;
                z.y += delta.y / view.zoom;
            }
        } else if matches!(view.tool, CanvasTool::Select) {
            view.pan += delta;
        }
    }
    if drag_stopped {
        if view.marquee_start.take().is_some() && matches!(view.tool, CanvasTool::BoxSelect) {
            view.tool = CanvasTool::Select;
        }
        if let Some(nid) = view.dragging_node.take() {
            if view.grid_snap {
                if view.selected_nodes.len() > 1 && view.selected_nodes.contains(&nid) {
                    for n in &mut lab.nodes {
                        if view.selected_nodes.contains(&n.id) {
                            n.x = (n.x / 20.0).round() * 20.0;
                            n.y = (n.y / 20.0).round() * 20.0;
                        }
                    }
                } else if let Some(n) = lab.node_mut(nid) {
                    n.x = (n.x / 20.0).round() * 20.0;
                    n.y = (n.y / 20.0).round() * 20.0;
                }
            }
            actions.push(CanvasAction::MarkWorkspaceDirty);
        }
        if let Some(zid) = view.dragging_zone.take() {
            if view.grid_snap {
                if let Some(z) = lab.zone_mut(zid) {
                    z.x = (z.x / 20.0).round() * 20.0;
                    z.y = (z.y / 20.0).round() * 20.0;
                }
            }
            actions.push(CanvasAction::MarkWorkspaceDirty);
        }
        if let Some(zid) = view.resizing_zone.take() {
            if view.grid_snap {
                if let Some(z) = lab.zone_mut(zid) {
                    z.w = ((z.w / 20.0).round() * 20.0).max(160.0);
                    z.h = ((z.h / 20.0).round() * 20.0).max(110.0);
                }
            }
            actions.push(CanvasAction::MarkWorkspaceDirty);
        }
    }

    // Handle RF Wall 2-click placement when active
    if pro.rf_wall_tool_active && primary_clicked {
        if let Some(pos) = pointer_pos {
            if rect.contains(pos) {
                let mut wpos = view.screen_to_world(origin, pos);
                if view.grid_snap {
                    wpos.x = (wpos.x / 20.0).round() * 20.0;
                    wpos.y = (wpos.y / 20.0).round() * 20.0;
                }
                if let Some(start) = pro.rf_wall_start_world.take() {
                    if (wpos - start).length() > 12.0 {
                        actions.push(CanvasAction::CaptureUndoPoint);
                        let id = lab.rf_cfg.next_wall_id.max(1);
                        lab.rf_cfg.next_wall_id = id + 1;
                        lab.rf_cfg.walls.push(RfWall {
                            id,
                            x1: start.x,
                            y1: start.y,
                            x2: wpos.x,
                            y2: wpos.y,
                            material: pro.rf_wall_material,
                            floor: view.active_floor.unwrap_or(0),
                        });
                        actions.push(CanvasAction::MarkWorkspaceDirty);
                        actions.push(CanvasAction::ShowToast(format!(
                            "Added {} RF wall (-{:.0} dB @ {})",
                            pro.rf_wall_material.label(),
                            pro.rf_wall_material.loss_db(lab.rf_cfg.band),
                            lab.rf_cfg.band.label()
                        )));
                    }
                } else {
                    pro.rf_wall_start_world = Some(wpos);
                }
            }
        }
    }

    // Handle clicks & double clicks
    let prev_selection = (view.selected_node, view.selected_link);
    if !pro.rf_wall_tool_active && double_clicked {
        if let Some(nid) = hovered_node_id {
            if let Some(n) = lab.node(nid) {
                let is_real = lab.mode == LabMode::RealQemu;
                let is_vm_node = QemuRuntimeManager::is_vm_node(n);
                let is_desktop_pc = QemuRuntimeManager::is_desktop_node(n);
                if n.is_builtin_office() {
                    actions.push(CanvasAction::OpenOfficePanel(nid));
                } else if n.kind.is_fiber_device() {
                    actions.push(CanvasAction::OpenPonStatus(nid));
                } else if is_real && (is_vm_node || n.is_docker_node()) {
                    if is_desktop_pc {
                        if n.state == NodeState::Running {
                            actions.push(CanvasAction::OpenDesktop(nid));
                        } else {
                            actions.push(CanvasAction::BootAndOpenDesktop(nid));
                        }
                    } else if n.state == NodeState::Running {
                        actions.push(CanvasAction::OpenNativeTerminal { node_id: nid, ssh: false });
                    } else {
                        actions.push(CanvasAction::BootAndOpenTerminal(nid));
                    }
                } else if !is_real && n.kind == NodeKind::Proxmox {
                    actions.push(CanvasAction::OpenProxmoxPanel(nid));
                } else if !is_real && n.kind.has_console() {
                    actions.push(CanvasAction::OpenConsole(nid));
                }
            }
        }
    } else if !pro.rf_wall_tool_active && primary_clicked {
        view.context_menu = None;
        match &mut view.tool {
            CanvasTool::Select | CanvasTool::BoxSelect => {
                if let Some(nid) = hovered_node_id {
                    if shift_held {
                        // Seed existing single selection into the set before toggling
                        if let Some(prev) = view.selected_node {
                            view.selected_nodes.insert(prev);
                        }
                        if !view.selected_nodes.remove(&nid) {
                            view.selected_nodes.insert(nid);
                        }
                        view.selected_node = if view.selected_nodes.len() == 1 {
                            view.selected_nodes.iter().next().copied()
                        } else {
                            None
                        };
                    } else {
                        view.selected_nodes.clear();
                        view.selected_nodes.insert(nid);
                        view.selected_node = Some(nid);
                    }
                    view.selected_link = None;
                } else {
                    view.selected_nodes.clear();
                    view.selected_node = None;
                    view.selected_link = hovered_link_id;
                }
            }
            CanvasTool::Connect { first, picking_port_for } => {
                if let Some(nid) = hovered_node_id {
                    if let Some((a_id, _)) = first.as_ref() {
                        if *a_id == nid {
                            *picking_port_for = None;
                            actions.push(CanvasAction::ShowToast(
                                "Pick a different destination device (Esc cancels)".to_string(),
                            ));
                            // Keep `first` selected so user can pick the second device
                        } else {
                            let free = lab.free_ports(nid);
                            if free.is_empty() {
                                actions.push(CanvasAction::ShowToast("No free ports on that device.".to_string()));
                            } else if free.len() == 1 {
                                let port = free[0].clone();
                                if let Some((a_id, a_port)) = first.take() {
                                    actions.push(CanvasAction::CreateLink {
                                        a_node: a_id,
                                        a_port,
                                        b_node: nid,
                                        b_port: port,
                                    });
                                }
                                *picking_port_for = None;
                            } else {
                                *picking_port_for = Some(nid);
                            }
                        }
                    } else {
                        let free = lab.free_ports(nid);
                        if free.is_empty() {
                            actions.push(CanvasAction::ShowToast("No free ports on that device.".to_string()));
                        } else if free.len() == 1 {
                            *first = Some((nid, free[0].clone()));
                            *picking_port_for = None;
                        } else {
                            *picking_port_for = Some(nid);
                        }
                    }
                } else {
                    // Clicking empty canvas dismisses port picker cleanly
                    *picking_port_for = None;
                }
            }
            CanvasTool::Ping { source } => {
                if let Some(nid) = hovered_node_id {
                    if let Some(src_id) = source.take() {
                        if src_id != nid {
                            actions.push(CanvasAction::RunPing(src_id, nid));
                            view.tool = CanvasTool::Select;
                        }
                    } else {
                        *source = Some(nid);
                    }
                }
            }
            CanvasTool::Trace { source } => {
                if let Some(nid) = hovered_node_id {
                    if let Some(src_id) = source.take() {
                        if src_id != nid {
                            actions.push(CanvasAction::RunTrace(src_id, nid));
                            view.tool = CanvasTool::Select;
                        }
                    } else {
                        *source = Some(nid);
                    }
                }
            }
        }
    }

    if secondary_clicked {
        if let Some(pos) = pointer_pos {
            if let Some(nid) = hovered_node_id {
                view.selected_node = Some(nid);
                view.selected_link = None;
                view.context_menu = Some(CanvasContextMenu::Node { node_id: nid, pos });
            } else if let Some(lid) = hovered_link_id {
                view.selected_link = Some(lid);
                view.selected_node = None;
                view.context_menu = Some(CanvasContextMenu::Link { link_id: lid, pos });
            } else if let Some(zid) = hovered_zone_header {
                view.context_menu = Some(CanvasContextMenu::Zone { zone_id: zid, pos });
            } else {
                view.context_menu = None;
            }
        }
    }

    if (view.selected_node, view.selected_link) != prev_selection {
        ui.ctx().request_repaint();
    }

    // 1.5. Draw Room / Network Zones cleanly behind devices & cables (respecting active floor filter)
    for zone in &lab.zones {
        if let Some(af) = view.active_floor {
            if zone.floor != af {
                continue;
            }
        }
        let is_hov = hovered_zone_header == Some(zone.id)
            || hovered_zone_resize == Some(zone.id)
            || view.dragging_zone == Some(zone.id)
            || view.resizing_zone == Some(zone.id);
        draw_canvas_zone(&painter, zone, origin, view, p, is_hov);
    }

    // 1.6. SILAB Pro: RF Radio World Coverage Heatmap & Walls (cached across static frames)
    if lab.rf_cfg.enabled && lab.rf_cfg.show_heatmap {
        draw_rf_heatmap_layer(&painter, rect, origin, view, lab);
    }
    if lab.rf_cfg.enabled || !lab.rf_cfg.walls.is_empty() {
        let multi_floor = lab.floor_count() > 1;
        let ls = view.label_scale.clamp(0.80, 1.80);
        for w in &lab.rf_cfg.walls {
            if let Some(af) = view.active_floor {
                if w.floor != af {
                    continue;
                }
            }
            let a = view.world_to_screen(origin, Pos2::new(w.x1, w.y1));
            let b = view.world_to_screen(origin, Pos2::new(w.x2, w.y2));
            let col = rf_wall_color(w.material);
            painter.line_segment([a, b], Stroke::new((4.5 * view.zoom).clamp(2.5, 7.0), col));
            let mid = Pos2::new((a.x + b.x) * 0.5, (a.y + b.y) * 0.5 - 8.0);
            let lbl = if multi_floor && view.active_floor.is_none() {
                format!("{} (F{})", w.material.label(), w.floor + 1)
            } else {
                w.material.label().to_string()
            };
            draw_pill_label(&painter, mid, &lbl, col, p.surface, (9.0 * view.zoom * ls).clamp(8.0, 17.0));
        }
    }
    if pro.rf_wall_tool_active {
        if let (Some(start_w), Some(cur_s)) = (pro.rf_wall_start_world, pointer_pos) {
            let a = view.world_to_screen(origin, start_w);
            painter.line_segment([a, cur_s], Stroke::new(3.0_f32, rf_wall_color(pro.rf_wall_material)));
        }
    }

    // 1.7. SILAB Pro: Walk Mode & RF Link Budget Preview Lines
    draw_rf_walk_links(&painter, origin, view, lab, p);

    // 2. Draw Wi-Fi RF coverage waves under nodes
    if view.show.wifi_waves {
        for n in &lab.nodes {
            if n.kind == NodeKind::WifiAp && n.state == NodeState::Running {
                let c = node_center_screen(n, origin, view);
                let pulse = (time_s as f32 * 0.65).fract();
                for ring in 0..3 {
                    let frac = (ring as f32 / 3.0 + pulse * 0.33).fract();
                    let r = (55.0 + frac * 115.0) * view.zoom;
                    let alpha = ((1.0 - frac) * 52.0) as u8;
                    painter.circle_stroke(c, r, Stroke::new(1.5_f32, p.tint(p.violet, alpha)));
                }
            }
        }
    }

    // 3. Draw Links / Cables
    for link in &lab.links {
        let off = *link_offsets.get(&link.id).unwrap_or(&0.0);
        let Some((p1, p2)) = link_endpoints_screen(lab, link, origin, view, off) else {
            continue;
        };
        let is_hov = hovered_link_id == Some(link.id) || view.selected_link == Some(link.id);
        let is_highlighted = view.highlighted_links.contains(&link.id);
        let issue = issue_by_link.get(&link.id).copied();
        let operational = is_link_operational(lab, link);

        let base_color = if !link.up {
            p.danger
        } else if let Some(iss) = issue {
            match iss.severity {
                IssueSeverity::Error => p.danger,
                IssueSeverity::Warning => p.warn,
            }
        } else if is_highlighted {
            p.accent
        } else if link.fiber {
            Color32::from_rgb(0xEA, 0xB3, 0x08)
        } else if link.impairment.is_impaired() {
            p.warn
        } else if view.insights.traffic_heatmap && operational {
            p.info
        } else if is_hov {
            p.primary
        } else {
            p.border_strong
        };

        let width = if is_highlighted {
            3.4_f32
        } else if is_hov {
            3.0_f32
        } else if view.insights.traffic_heatmap && operational {
            2.8_f32
        } else {
            2.0_f32
        };

        if !link.up || link.impairment.is_impaired() {
            draw_dashed_line(&painter, p1, p2, 8.0, 5.0, Stroke::new(width, base_color));
        } else {
            painter.line_segment([p1, p2], Stroke::new(width, base_color));
        }

        // Animated traffic flow packets along operational links
        if view.show.traffic_flow && operational {
            let dir_vec = p2 - p1;
            let len = dir_vec.length();
            if len > 40.0 {
                let speed = if is_highlighted { 0.55 } else { 0.22 };
                let phase = ((time_s as f32 * speed) + (link.id as f32 * 0.37)).fract();
                let dot_pos = p1 + dir_vec * phase;
                let dot_col = if is_highlighted { p.accent } else { p.primary };
                painter.circle_filled(dot_pos, if is_highlighted { 4.2 } else { 2.8 }, dot_col);
            }
        }

        // Unplugged / Cut badge at midpoint
        let mid = Pos2::new((p1.x + p2.x) * 0.5, (p1.y + p2.y) * 0.5);
        if !link.up {
            painter.circle_filled(mid, 10.0, p.danger);
            painter.circle_stroke(mid, 10.0, Stroke::new(1.5_f32, p.surface));
            painter.line_segment(
                [mid + Vec2::new(-3.8, -3.8), mid + Vec2::new(3.8, 3.8)],
                Stroke::new(2.0_f32, Color32::WHITE),
            );
            painter.line_segment(
                [mid + Vec2::new(3.8, -3.8), mid + Vec2::new(-3.8, 3.8)],
                Stroke::new(2.0_f32, Color32::WHITE),
            );
        } else if link.impairment.is_impaired() {
            let txt = link.impairment.summary();
            let ls = view.label_scale.clamp(0.80, 1.80);
            draw_pill_label(&painter, mid + Vec2::new(0.0, 14.0 * ls.min(1.3)), &txt, p.warn, p.surface, (9.8 * ls).clamp(8.5, 18.0));
        }

        let ls = view.label_scale.clamp(0.80, 1.80);

        // Address issue indicator badge
        if let Some(iss) = issue {
            if link.up {
                let col = if iss.severity == IssueSeverity::Error { p.danger } else { p.warn };
                draw_pill_label(&painter, mid + Vec2::new(0.0, 13.0 * ls.min(1.3)), "! Check IP", col, p.surface, (9.5 * ls).clamp(8.5, 17.0));
            }
        }

        // Live Wireshark capture indicator pill right on the cable midpoint (GNS3-style!)
        let is_ws_captured = active_captures.contains(&CaptureTarget::Cable(link.id));
        if is_ws_captured {
            let pulse = ((time_s * 2.4).sin() as f32 * 0.5 + 0.5).clamp(0.0, 1.0);
            let pill_col = p.blend(p.info, p.accent, pulse);
            draw_pill_label(&painter, mid - Vec2::new(0.0, 14.0 * ls.min(1.3)), "WIRESHARK", pill_col, p.surface, (9.2 * ls).clamp(8.5, 16.5));
        }

        // Active Chaos countdown badge right on affected cable
        let chaos_badge = chaos_badges.get(&link.id);
        if let Some(lbl) = chaos_badge {
            let pulse = ((time_s * 3.0).sin() as f32 * 0.5 + 0.5).clamp(0.0, 1.0);
            let col = p.blend(p.danger, p.warn, pulse);
            let y_off = if is_ws_captured { 26.0 } else { 15.0 } * ls.min(1.3);
            draw_pill_label(&painter, mid + Vec2::new(0.0, y_off), lbl, col, p.surface, (9.2 * ls).clamp(8.5, 16.5));
        }

        // Inter-floor riser badge on 2D cables connecting two different floors
        if let (Some(na), Some(nb)) = (lab.node(link.a_node), lab.node(link.b_node)) {
            if na.floor != nb.floor && link.up && !is_ws_captured && chaos_badge.is_none() {
                let rtag = format!("F{} <-> F{}", na.floor + 1, nb.floor + 1);
                draw_pill_label(&painter, mid - Vec2::new(0.0, 13.0 * ls.min(1.3)), &rtag, p.readable_accent(p.violet), p.surface, (9.2 * ls).clamp(8.5, 16.5));
            }
        }

        // Subnet label at midpoint
        if view.show.subnets && link.up && !link.impairment.is_impaired() && issue.is_none() && !is_ws_captured && chaos_badge.is_none() {
            if let Some(subnet) = infer_link_subnet(lab, link) {
                draw_pill_label(&painter, mid, &subnet, p.fg_dim, p.canvas_bg, (9.8 * view.zoom.clamp(0.85, 1.15) * ls).clamp(8.5, 18.5));
            }
        }
    }

    // 4. Draw OSPF Neighbor Arcs (Simulation mode only)
    if lab.mode == LabMode::Simulation && view.insights.protocol_neighbors && lab.running {
        let ls = view.label_scale.clamp(0.80, 1.80);
        for adj in &summary.ospf_adjacencies {
            let (Some(na), Some(nb)) = (lab.node(adj.node_a), lab.node(adj.node_b)) else {
                continue;
            };
            let c1 = node_center_screen(na, origin, view);
            let c2 = node_center_screen(nb, origin, view);
            let mid = Pos2::new((c1.x + c2.x) * 0.5, (c1.y + c2.y) * 0.5);
            let diff = c2 - c1;
            let perp = Vec2::new(-diff.y, diff.x).normalized() * (44.0 * view.zoom);
            let ctrl = mid - perp;
            let arc_col = if adj.up { p.violet } else { p.warn };
            draw_quadratic_curve(&painter, c1, ctrl, c2, Stroke::new(1.7_f32, arc_col), !adj.up);
            let label = if adj.up {
                format!("OSPF {}", adj.area)
            } else {
                "OSPF Mismatch".to_string()
            };
            let label_pos = Pos2::new(
                0.25 * c1.x + 0.5 * ctrl.x + 0.25 * c2.x,
                0.25 * c1.y + 0.5 * ctrl.y + 0.25 * c2.y,
            );
            draw_pill_label(&painter, label_pos, &label, arc_col, p.surface, (9.4 * ls).clamp(8.5, 17.5));
        }
    }

    // 5. Rubber-band cable preview when connecting
    if let CanvasTool::Connect { first: Some((a_id, _)), .. } = &view.tool {
        if let (Some(na), Some(ptr)) = (lab.node(*a_id), pointer_pos) {
            let c1 = node_center_screen(na, origin, view);
            draw_dashed_line(&painter, c1, ptr, 6.0, 4.0, Stroke::new(2.2_f32, p.primary));
        }
    }

    // 6. Draw Nodes (Cards & Internet Globes)
    let is_real_vm = lab.mode == LabMode::RealQemu;
    let wifi_cap_act = OfficeCanvasActivity {
        label: "WIFI CAP".to_string(),
        tone: ActivityTone::Info,
        pulsing: true,
    };
    let multi_floor = lab.floor_count() > 1;
    for node in &lab.nodes {
        if let Some(af) = view.active_floor {
            if node.floor != af {
                continue;
            }
        }
        let is_selected = view.selected_node == Some(node.id) || view.selected_nodes.contains(&node.id);
        let is_hovered = hovered_node_id == Some(node.id);
        let is_tool_src = matches!(&view.tool, CanvasTool::Ping { source: Some(id) } | CanvasTool::Trace { source: Some(id) } if *id == node.id)
            || matches!(&view.tool, CanvasTool::Connect { first: Some((id, _)), .. } if *id == node.id);
        let activity = if active_captures.contains(&CaptureTarget::WifiAp(node.id)) {
            Some(&wifi_cap_act)
        } else {
            activities.get(&node.id)
        };
        draw_node(&painter, node, origin, view, p, is_selected, is_hovered, is_tool_src, is_real_vm, activity, time_s);
        if multi_floor && view.active_floor.is_none() {
            let nrect = node_screen_rect(node, origin, view);
            draw_pill_label(
                &painter,
                Pos2::new(nrect.max.x - 14.0, nrect.min.y - 2.0),
                &format!("F{}", node.floor + 1),
                p.readable_accent(p.violet),
                p.surface,
                8.5,
            );
        }
    }

    // 7.5. Draw active Marquee Box-Selection rectangle
    if let (Some(mstart), Some(mcur)) = (view.marquee_start, pointer_pos) {
        let mrect = Rect::from_two_pos(mstart, mcur);
        painter.rect(
            mrect,
            CornerRadius::same(4),
            p.tint(p.primary, if p.is_dark() { 38 } else { 28 }),
            Stroke::new(1.5_f32, p.primary),
            egui::StrokeKind::Inside,
        );
    }

    // 7. Draw Port Names & IPv4 Labels cleanly outside each node's bounding box
    if view.show.ports || view.show.ipv4 || view.insights.vlan_tags {
        for link in &lab.links {
            let off = *link_offsets.get(&link.id).unwrap_or(&0.0);
            let Some((p1, p2)) = link_endpoints_screen(lab, link, origin, view, off) else {
                continue;
            };
            let diff = p2 - p1;
            let dist = diff.length();
            if dist < 60.0 {
                continue;
            }
            let dir = diff / dist;
            let exit_a = lab
                .node(link.a_node)
                .map(|n| node_exit_distance(n, dir, view.zoom))
                .unwrap_or(NODE_W * 0.5 * view.zoom);
            let exit_b = lab
                .node(link.b_node)
                .map(|n| node_exit_distance(n, -dir, view.zoom))
                .unwrap_or(NODE_W * 0.5 * view.zoom);

            let clearance = (dist - exit_a - exit_b).max(0.0);
            let margin_a = (30.0 * view.zoom).min(clearance * 0.28);
            let margin_b = (30.0 * view.zoom).min(clearance * 0.28);
            let end_a = p1 + dir * (exit_a + margin_a);
            let end_b = p2 - dir * (exit_b + margin_b);

            draw_port_caption(&painter, lab, link.a_node, &link.a_port, end_a, view, p);
            draw_port_caption(&painter, lab, link.b_node, &link.b_port, end_b, view, p);
        }
    }

    // 8. Empty-lab clean centered welcome card with direct '+ Add First Device' button
    if lab.nodes.is_empty() {
        let center = rect.center();
        let card_rect = Rect::from_center_size(center, Vec2::new(370.0, 168.0));
        painter.rect(
            card_rect,
            CornerRadius::same(14),
            p.surface,
            Stroke::new(1.0_f32, p.border),
            egui::StrokeKind::Middle,
        );
        egui::Area::new(egui::Id::new("empty_canvas_cta"))
            .fixed_pos(card_rect.min)
            .order(egui::Order::Middle)
            .show(ui.ctx(), |ui| {
                ui.allocate_ui_with_layout(
                    card_rect.size(),
                    egui::Layout::top_down(egui::Align::Center),
                    |ui| {
                        ui.add_space(22.0);
                        ui.label(
                            egui::RichText::new("This lab is empty")
                                .size(17.0)
                                .strong()
                                .color(p.fg),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(if is_real_vm {
                                "Add your first QEMU virtual machine or L2 bridge switch."
                            } else {
                                "Add your first router, switch, server, or PC to start building."
                            })
                            .size(12.5)
                            .color(p.fg_dim),
                        );
                        ui.add_space(16.0);
                        if primary_button(ui, p, "+ Add First Device").clicked() {
                            actions.push(CanvasAction::OpenAddNodeModal);
                        }
                    },
                );
            });
    }

    // 9. Active tool floating banner at top-left of canvas
    let mode_banner: Option<String> = if pro.rf_wall_tool_active {
        Some(format!(
            "RF Wall mode ({}): click start & end points on canvas (Esc to cancel)",
            pro.rf_wall_material.label()
        ))
    } else {
        match &view.tool {
            CanvasTool::Select => {
                if view.selected_nodes.len() > 1 {
                    Some(format!(
                        "{} devices selected — drag any selected device to move group, or Delete to remove (Esc to clear)",
                        view.selected_nodes.len()
                    ))
                } else {
                    view.highlight_label.clone()
                }
            }
            CanvasTool::BoxSelect => {
                Some("Box Select mode: drag a rectangle around devices to select & move them together (Esc to cancel)".to_string())
            }
            CanvasTool::Connect { first: None, .. } => {
                Some("Connect mode: click the first device to cable (Esc to cancel)".to_string())
            }
            CanvasTool::Connect { first: Some((nid, port)), .. } => {
                let name = lab.node(*nid).map(|n| n.name.as_str()).unwrap_or("?");
                Some(format!("Connecting from {name}:{port} — click the second device (Esc to cancel)"))
            }
            CanvasTool::Ping { source: None } => Some("Ping mode: click the source device".to_string()),
            CanvasTool::Ping { source: Some(nid) } => {
                let name = lab.node(*nid).map(|n| n.name.as_str()).unwrap_or("?");
                Some(format!("Ping from {name} — click the target device"))
            }
            CanvasTool::Trace { source: None } => Some("Traceroute mode: click the source device".to_string()),
            CanvasTool::Trace { source: Some(nid) } => {
                let name = lab.node(*nid).map(|n| n.name.as_str()).unwrap_or("?");
                Some(format!("Trace from {name} — click the target device"))
            }
        }
    };

    if let Some(banner) = mode_banner {
        let banner_pos = rect.min + Vec2::new(14.0, 14.0);
        let accent_fg = p.readable_accent(p.primary);
        let galley = painter.layout_no_wrap(banner, FontId::proportional(12.0), accent_fg);
        let pill = Rect::from_min_size(banner_pos, galley.size() + Vec2::new(20.0, 10.0));
        painter.rect(
            pill,
            CornerRadius::same(8),
            p.surface,
            Stroke::new(1.2_f32, p.primary),
            egui::StrokeKind::Middle,
        );
        painter.galley(banner_pos + Vec2::new(10.0, 5.0), galley, accent_fg);
    }

    // 10. Bottom-right canvas status & shortcut hint pill
    let legend_pos = Pos2::new(rect.max.x - 14.0, rect.max.y - 14.0);
    let dev_word = if lab.nodes.len() == 1 { "device" } else { "devices" };
    let lnk_word = if lab.links.len() == 1 { "cable" } else { "cables" };
    let legend_text = format!(
        "{} {dev_word} · {} {lnk_word} · F Fit · C Connect · I Inspector · Del Remove",
        lab.nodes.len(),
        lab.links.len()
    );
    let lgalley = painter.layout_no_wrap(legend_text, FontId::proportional(11.0), p.fg_dim);
    let lrect = Rect::from_min_size(
        Pos2::new(legend_pos.x - lgalley.size().x - 18.0, legend_pos.y - lgalley.size().y - 8.0),
        lgalley.size() + Vec2::new(18.0, 8.0),
    );
    painter.rect(
        lrect,
        CornerRadius::same(7),
        p.tint(p.surface, 235),
        Stroke::new(1.0_f32, p.border),
        egui::StrokeKind::Middle,
    );
    painter.galley(lrect.min + Vec2::new(9.0, 4.0), lgalley, p.fg_dim);

    // 11. Port picker popup for Connect mode
    let mut picked_port_event: Option<(u32, String)> = None;
    if let CanvasTool::Connect { picking_port_for: Some(target_nid), .. } = &view.tool {
        let target_nid = *target_nid;
        if let Some(node) = lab.node(target_nid) {
            let screen_pos = node_center_screen(node, origin, view) + Vec2::new(24.0, -10.0);
            let free = lab.free_ports(target_nid);
            egui::Area::new(egui::Id::new("port_picker_popup"))
                .fixed_pos(screen_pos)
                .order(egui::Order::Foreground)
                .show(ui.ctx(), |ui| {
                    egui::Frame::new()
                        .fill(p.bg_elev)
                        .stroke(Stroke::new(1.2_f32, p.primary))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(8))
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(format!("{}: pick port", node.name))
                                    .size(11.5)
                                    .strong()
                                    .color(p.fg),
                            );
                            ui.separator();
                            for port in &free {
                                if ui.button(port).clicked() {
                                    picked_port_event = Some((target_nid, port.clone()));
                                }
                            }
                        });
                });
        }
    }
    if let Some((nid, port)) = picked_port_event {
        if let CanvasTool::Connect { first, picking_port_for } = &mut view.tool {
            if let Some((a_id, a_port)) = first.take() {
                if a_id != nid {
                    actions.push(CanvasAction::CreateLink {
                        a_node: a_id,
                        a_port,
                        b_node: nid,
                        b_port: port,
                    });
                }
            } else {
                *first = Some((nid, port));
            }
            *picking_port_for = None;
        }
    }

    // 12. Right-Click Context Menus (Node, Link, or Zone — clamped inside viewport)
    if let Some(ctx_menu) = view.context_menu.clone() {
        let mut close_menu = false;
        let screen_r = ui.ctx().screen_rect();
        let clamp_menu = |pos: Pos2, est_w: f32, est_h: f32| -> Pos2 {
            Pos2::new(
                pos.x.clamp(screen_r.min.x + 8.0, (screen_r.max.x - est_w - 8.0).max(screen_r.min.x + 8.0)),
                pos.y.clamp(screen_r.min.y + 8.0, (screen_r.max.y - est_h - 8.0).max(screen_r.min.y + 8.0)),
            )
        };
        match ctx_menu {
            CanvasContextMenu::Node { node_id, pos } => {
                if let Some(node) = lab.node(node_id) {
                    let menu_pos = clamp_menu(pos, 255.0, 380.0);
                    egui::Area::new(egui::Id::new("node_context_menu"))
                        .fixed_pos(menu_pos)
                        .order(egui::Order::Foreground)
                        .show(ui.ctx(), |ui| {
                            egui::Frame::new()
                                .fill(p.bg_elev)
                                .stroke(Stroke::new(1.0_f32, p.border_strong))
                                .corner_radius(CornerRadius::same(9))
                                .inner_margin(egui::Margin::same(6))
                                .show(ui, |ui| {
                                    ui.set_min_width(235.0);
                                    ui.horizontal(|ui| {
                                        let (ir, _) = ui.allocate_exact_size(Vec2::new(22.0, 18.0), Sense::hover());
                                        draw_device_symbol_with_tag(
                                            ui.painter(),
                                            node.kind,
                                            ir,
                                            p,
                                            if node.kind == NodeKind::Splitter {
                                                Some(node.pon.splitter_ratio.as_str())
                                            } else {
                                                None
                                            },
                                        );
                                        ui.label(
                                            egui::RichText::new(format!("{} · {}", node.name, node.kind.label()))
                                                .size(11.5)
                                                .strong()
                                                .color(p.fg),
                                        );
                                    });
                                    ui.separator();
                                    if is_real_vm {
                                        let is_office = node.is_builtin_office();
                                        let is_fiber = node.kind.is_fiber_device();
                                        let is_docker = node.is_docker_node();
                                        let is_vm = QemuRuntimeManager::is_vm_node(node);
                                        let is_desktop_pc = QemuRuntimeManager::is_desktop_node(node);
                                        if is_office {
                                            if ctx_menu_item(ui, p, CtxIcon::Monitor, "Open Device Panel", false) {
                                                actions.push(CanvasAction::OpenOfficePanel(node_id));
                                                close_menu = true;
                                            }
                                            if ctx_menu_item(ui, p, CtxIcon::Key, "Login & Access Info…", false) {
                                                actions.push(CanvasAction::ShowLoginInfo(node_id));
                                                close_menu = true;
                                            }
                                        } else if is_fiber {
                                            if node.kind.has_console()
                                                && ctx_menu_item(ui, p, CtxIcon::Terminal, "Open OLT / ONU Console", false)
                                            {
                                                actions.push(CanvasAction::OpenConsole(node_id));
                                                close_menu = true;
                                            }
                                        } else if is_docker {
                                            if node.state == NodeState::Running {
                                                if ctx_menu_item(ui, p, CtxIcon::Terminal, "Open Docker Shell", false) {
                                                    actions.push(CanvasAction::OpenNativeTerminal { node_id, ssh: false });
                                                    close_menu = true;
                                                }
                                            } else if ctx_menu_item(ui, p, CtxIcon::Play, "Start & Open Shell", false) {
                                                actions.push(CanvasAction::BootAndOpenTerminal(node_id));
                                                close_menu = true;
                                            }
                                            if ctx_menu_item(ui, p, CtxIcon::Key, "Login & Access Info…", false) {
                                                actions.push(CanvasAction::ShowLoginInfo(node_id));
                                                close_menu = true;
                                            }
                                        } else if is_vm {
                                            if node.state == NodeState::Running {
                                                if is_desktop_pc
                                                    && ctx_menu_item(ui, p, CtxIcon::Monitor, "Open Desktop", false)
                                                {
                                                    actions.push(CanvasAction::OpenDesktop(node_id));
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(ui, p, CtxIcon::Terminal, "Open Terminal", false) {
                                                    actions.push(CanvasAction::OpenNativeTerminal { node_id, ssh: false });
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(ui, p, CtxIcon::Ssh, "Open SSH", false) {
                                                    actions.push(CanvasAction::OpenNativeTerminal { node_id, ssh: true });
                                                    close_menu = true;
                                                }
                                            } else {
                                                if is_desktop_pc
                                                    && ctx_menu_item(ui, p, CtxIcon::Monitor, "Start & Open Desktop", false)
                                                {
                                                    actions.push(CanvasAction::BootAndOpenDesktop(node_id));
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(ui, p, CtxIcon::Play, "Start & Open Terminal", false) {
                                                    actions.push(CanvasAction::BootAndOpenTerminal(node_id));
                                                    close_menu = true;
                                                }
                                            }
                                            if ctx_menu_item(ui, p, CtxIcon::Key, "Login & Access Info…", false) {
                                                actions.push(CanvasAction::ShowLoginInfo(node_id));
                                                close_menu = true;
                                            }
                                        } else if ctx_menu_item(ui, p, CtxIcon::Info, "Device Info…", false) {
                                            actions.push(CanvasAction::ShowLoginInfo(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, CtxIcon::Edit, "Rename…", false) {
                                            actions.push(CanvasAction::OpenRenameNode(node_id));
                                            close_menu = true;
                                        }
                                        if !matches!(node.kind, NodeKind::Hub | NodeKind::Internet)
                                            && !node.kind.is_fiber_device()
                                            && ctx_menu_item(ui, p, CtxIcon::Sliders, "Change Engine / Image…", false)
                                        {
                                            actions.push(CanvasAction::OpenEditEngine(node_id));
                                            close_menu = true;
                                        }
                                        if node.kind == NodeKind::Switch
                                            && node.vm_image_path.is_none()
                                            && ctx_menu_item(ui, p, CtxIcon::Sliders, "Configure VLAN / Ports…", false)
                                        {
                                            actions.push(CanvasAction::OpenQuickConfig(node_id));
                                            close_menu = true;
                                        }
                                        if is_office || is_fiber {
                                            ui.separator();
                                            let pwr_lbl = if node.state == NodeState::Running {
                                                "Power Off"
                                            } else {
                                                "Power On"
                                            };
                                            let pwr_icon = if node.state == NodeState::Running {
                                                CtxIcon::Power
                                            } else {
                                                CtxIcon::Play
                                            };
                                            if ctx_menu_item(ui, p, pwr_icon, pwr_lbl, false) {
                                                actions.push(CanvasAction::NodePowerToggle(node_id));
                                                close_menu = true;
                                            }
                                        } else if is_docker {
                                            ui.separator();
                                            if node.state == NodeState::Running {
                                                if ctx_menu_item(ui, p, CtxIcon::Refresh, "Restart Container", false) {
                                                    actions.push(CanvasAction::NodeReboot(node_id));
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(ui, p, CtxIcon::Power, "Stop Container", true) {
                                                    actions.push(CanvasAction::NodePowerToggle(node_id));
                                                    close_menu = true;
                                                }
                                            } else if ctx_menu_item(ui, p, CtxIcon::Play, "Start Container", false) {
                                                actions.push(CanvasAction::NodePowerToggle(node_id));
                                                close_menu = true;
                                            }
                                            if ctx_menu_item(ui, p, CtxIcon::Wipe, "Reset Storage", false) {
                                                actions.push(CanvasAction::NodeWipe(node_id));
                                                close_menu = true;
                                            }
                                        } else if is_vm {
                                            ui.separator();
                                            if node.state == NodeState::Running {
                                                if ctx_menu_item(ui, p, CtxIcon::Power, "Shut Down", false) {
                                                    actions.push(CanvasAction::NodeGracefulShutdown(node_id));
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(ui, p, CtxIcon::Refresh, "Restart", false) {
                                                    actions.push(CanvasAction::NodeReboot(node_id));
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(ui, p, CtxIcon::Power, "Force Power Off", true) {
                                                    actions.push(CanvasAction::NodePowerToggle(node_id));
                                                    close_menu = true;
                                                }
                                            } else if ctx_menu_item(ui, p, CtxIcon::Play, "Start VM", false) {
                                                actions.push(CanvasAction::NodePowerToggle(node_id));
                                                close_menu = true;
                                            }
                                            if ctx_menu_item(ui, p, CtxIcon::Wipe, "Reset Disk", false) {
                                                actions.push(CanvasAction::NodeWipe(node_id));
                                                close_menu = true;
                                            }
                                        }
                                    } else {
                                        if node.kind == NodeKind::Proxmox
                                            && ctx_menu_item(ui, p, CtxIcon::Monitor, "Open Proxmox UI (:8006)", false)
                                        {
                                            actions.push(CanvasAction::OpenProxmoxPanel(node_id));
                                            close_menu = true;
                                        }
                                        if node.kind.is_office_device()
                                            && ctx_menu_item(ui, p, CtxIcon::Monitor, "Open Device Panel", false)
                                        {
                                            actions.push(CanvasAction::OpenOfficePanel(node_id));
                                            close_menu = true;
                                        }
                                        if node.kind == NodeKind::Pc
                                            && ctx_menu_item(ui, p, CtxIcon::Monitor, "Open Desktop", false)
                                        {
                                            actions.push(CanvasAction::OpenDesktop(node_id));
                                            close_menu = true;
                                        }
                                        if node.kind.has_console()
                                            && ctx_menu_item(ui, p, CtxIcon::Terminal, "Open Console", false)
                                        {
                                            actions.push(CanvasAction::OpenConsole(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, CtxIcon::Key, "Login & Access Info…", false) {
                                            actions.push(CanvasAction::ShowLoginInfo(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, CtxIcon::Info, "Routes & Addresses", false) {
                                            actions.push(CanvasAction::InspectNode(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, CtxIcon::Sliders, "Configure IP / OSPF…", false) {
                                            actions.push(CanvasAction::OpenQuickConfig(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, CtxIcon::Edit, "Rename…", false) {
                                            actions.push(CanvasAction::OpenRenameNode(node_id));
                                            close_menu = true;
                                        }
                                        if !matches!(node.kind, NodeKind::Hub | NodeKind::Internet)
                                            && !node.kind.is_fiber_device()
                                            && ctx_menu_item(ui, p, CtxIcon::Sliders, "Change Engine / Image…", false)
                                        {
                                            actions.push(CanvasAction::OpenEditEngine(node_id));
                                            close_menu = true;
                                        }
                                        ui.separator();
                                        let pwr_lbl = if node.state == NodeState::Running {
                                            "Power Off"
                                        } else {
                                            "Power On"
                                        };
                                        let pwr_icon = if node.state == NodeState::Running {
                                            CtxIcon::Power
                                        } else {
                                            CtxIcon::Play
                                        };
                                        if ctx_menu_item(ui, p, pwr_icon, pwr_lbl, false) {
                                            actions.push(CanvasAction::NodePowerToggle(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, CtxIcon::Refresh, "Restart", false) {
                                            actions.push(CanvasAction::NodeReboot(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, CtxIcon::Wipe, "Reset Config", false) {
                                            actions.push(CanvasAction::NodeWipe(node_id));
                                            close_menu = true;
                                        }
                                    }
                                    ui.separator();
                                    // SILAB Pro contextual actions (Wi-Fi RF, FTTH PON, Pentest Nmap)
                                    if node.kind.is_fiber_device() {
                                        if ctx_menu_item(ui, p, CtxIcon::Info, "PON Optical Status…", false) {
                                            actions.push(CanvasAction::OpenPonStatus(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, CtxIcon::Capture, "OTDR Optical Trace…", false) {
                                            actions.push(CanvasAction::OpenPonOtdr(if node.kind == NodeKind::Onu { Some(node_id) } else { None }));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, CtxIcon::Sliders, "PON Settings…", false) {
                                            actions.push(CanvasAction::OpenPonSettings(node_id));
                                            close_menu = true;
                                        }
                                        ui.separator();
                                    }
                                    if matches!(node.kind, NodeKind::WifiAp | NodeKind::Pc | NodeKind::Router) {
                                        if node.kind == NodeKind::WifiAp {
                                            let cap_on = active_captures.contains(&CaptureTarget::WifiAp(node_id));
                                            let ws_lbl = if cap_on {
                                                "Stop WiFi Wireshark Capture"
                                            } else {
                                                "Capture WiFi in Wireshark (802.11)"
                                            };
                                            if ctx_menu_item(ui, p, CtxIcon::Capture, ws_lbl, cap_on) {
                                                actions.push(CanvasAction::ToggleWiresharkWifi {
                                                    node_id,
                                                    radiotap: true,
                                                });
                                                close_menu = true;
                                            }
                                            if !cap_on
                                                && ctx_menu_item(
                                                    ui,
                                                    p,
                                                    CtxIcon::Capture,
                                                    "Capture WiFi AP (Ethernet Mode)",
                                                    false,
                                                )
                                            {
                                                actions.push(CanvasAction::ToggleWiresharkWifi {
                                                    node_id,
                                                    radiotap: false,
                                                });
                                                close_menu = true;
                                            }
                                            if ctx_menu_item(ui, p, CtxIcon::Info, "RF Heatmap & Walls…", false) {
                                                actions.push(CanvasAction::OpenRfWorld);
                                                close_menu = true;
                                            }
                                        }
                                        if ctx_menu_item(ui, p, CtxIcon::Sliders, "Antenna & RF Power…", false) {
                                            actions.push(CanvasAction::OpenRfAntenna(node_id));
                                            close_menu = true;
                                        }
                                        let walk_lbl = if node.rf.walk_mode { "Walk Mode: ON" } else { "Walk Mode: OFF" };
                                        if ctx_menu_item(ui, p, CtxIcon::Cable, walk_lbl, false) {
                                            actions.push(CanvasAction::ToggleWalkMode(node_id));
                                            close_menu = true;
                                        }
                                    }
                                    if !node.kind.is_l2_transparent() && node.kind != NodeKind::Internet
                                        && ctx_menu_item(ui, p, CtxIcon::Capture, "Nmap Security Scanner…", false) {
                                            actions.push(CanvasAction::OpenNmap(Some(node_id)));
                                            close_menu = true;
                                        }
                                    ui.separator();
                                    if ctx_menu_item(ui, p, CtxIcon::Trash, "Delete Device", true) {
                                        actions.push(CanvasAction::DeleteNode(node_id));
                                        close_menu = true;
                                    }
                                });
                        });
                }
            }
            CanvasContextMenu::Link { link_id, pos } => {
                if let Some(link) = lab.link(link_id) {
                    let a_name = lab.node(link.a_node).map(|n| n.name.as_str()).unwrap_or("?");
                    let b_name = lab.node(link.b_node).map(|n| n.name.as_str()).unwrap_or("?");
                    let menu_pos = clamp_menu(pos, 245.0, 230.0);
                    egui::Area::new(egui::Id::new("link_context_menu"))
                        .fixed_pos(menu_pos)
                        .order(egui::Order::Foreground)
                        .show(ui.ctx(), |ui| {
                            egui::Frame::new()
                                .fill(p.bg_elev)
                                .stroke(Stroke::new(1.0_f32, p.border_strong))
                                .corner_radius(CornerRadius::same(9))
                                .inner_margin(egui::Margin::same(6))
                                .show(ui, |ui| {
                                    ui.set_min_width(225.0);
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "{}:{} — {}:{}",
                                            a_name, link.a_port, b_name, link.b_port
                                        ))
                                        .size(11.5)
                                        .strong()
                                        .color(p.fg),
                                    );
                                    ui.separator();
                                    let toggle_txt = if link.up { "Unplug Cable" } else { "Plug In Cable" };
                                    if ctx_menu_item(ui, p, CtxIcon::Cable, toggle_txt, false) {
                                        actions.push(CanvasAction::ToggleLinkUp(link_id));
                                        close_menu = true;
                                    }
                                    if ctx_menu_item(ui, p, CtxIcon::Sliders, "Link Quality (Delay / Loss)…", false) {
                                        actions.push(CanvasAction::OpenLinkImpairment(link_id));
                                        close_menu = true;
                                    }
                                    if ctx_menu_item(ui, p, CtxIcon::Power, "Chaos / Failover Test…", false) {
                                        actions.push(CanvasAction::OpenChaosTester(Some(link_id)));
                                        close_menu = true;
                                    }
                                    if link.fiber {
                                        if ctx_menu_item(ui, p, CtxIcon::Sliders, "Fiber Properties (km / bends)…", false) {
                                            actions.push(CanvasAction::OpenFiberModal(link_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, CtxIcon::Capture, "OTDR Optical Trace…", false) {
                                            actions.push(CanvasAction::OpenPonOtdr(None));
                                            close_menu = true;
                                        }
                                    }
                                    let ws_on = active_captures.contains(&CaptureTarget::Cable(link_id));
                                    let ws_txt = if ws_on {
                                        "Stop Wireshark Capture"
                                    } else {
                                        "Start Wireshark Capture"
                                    };
                                    if ctx_menu_item(ui, p, CtxIcon::Capture, ws_txt, ws_on) {
                                        actions.push(CanvasAction::ToggleWiresharkCable(link_id));
                                        close_menu = true;
                                    }
                                    if ctx_menu_item(ui, p, CtxIcon::Capture, "Packet Capture (Built-in)", false) {
                                        actions.push(CanvasAction::OpenPacketCapture(link_id));
                                        close_menu = true;
                                    }
                                    ui.separator();
                                    if ctx_menu_item(ui, p, CtxIcon::Trash, "Delete Cable", true) {
                                        actions.push(CanvasAction::DeleteLink(link_id));
                                        close_menu = true;
                                    }
                                });
                        });
                }
            }
            CanvasContextMenu::Zone { zone_id, pos } => {
                if let Some(zone) = lab.zones.iter().find(|z| z.id == zone_id) {
                    let z_label = zone.label.clone();
                    let menu_pos = clamp_menu(pos, 220.0, 120.0);
                    egui::Area::new(egui::Id::new("zone_context_menu"))
                        .fixed_pos(menu_pos)
                        .order(egui::Order::Foreground)
                        .show(ui.ctx(), |ui| {
                            egui::Frame::new()
                                .fill(p.bg_elev)
                                .stroke(Stroke::new(1.0_f32, p.border_strong))
                                .corner_radius(CornerRadius::same(9))
                                .inner_margin(egui::Margin::same(6))
                                .show(ui, |ui| {
                                    ui.set_min_width(200.0);
                                    ui.label(
                                        egui::RichText::new(format!("Zone · {z_label}"))
                                            .size(11.5)
                                            .strong()
                                            .color(p.fg),
                                    );
                                    ui.separator();
                                    if ctx_menu_item(ui, p, CtxIcon::Edit, "Edit Zone…", false) {
                                        actions.push(CanvasAction::OpenEditZoneModal(zone_id));
                                        close_menu = true;
                                    }
                                    if ctx_menu_item(ui, p, CtxIcon::Trash, "Delete Zone", true) {
                                        actions.push(CanvasAction::DeleteZone(zone_id));
                                        close_menu = true;
                                    }
                                });
                        });
                }
            }
        }
        if close_menu {
            view.context_menu = None;
        }
    }
}

fn node_screen_rect(node: &Node, origin: Pos2, view: &CanvasViewState) -> Rect {
    if node.kind == NodeKind::Internet {
        let center = node_center_screen(node, origin, view);
        let r = GLOBE_R * view.zoom;
        Rect::from_center_size(center, Vec2::splat(r * 2.15))
    } else {
        let min = view.world_to_screen(origin, Pos2::new(node.x, node.y));
        Rect::from_min_size(min, Vec2::new(NODE_W * view.zoom, NODE_H * view.zoom))
    }
}

fn node_center_screen(node: &Node, origin: Pos2, view: &CanvasViewState) -> Pos2 {
    view.world_to_screen(origin, Pos2::new(node.x + NODE_W * 0.5, node.y + NODE_H * 0.5))
}

fn node_exit_distance(node: &Node, dir: Vec2, zoom: f32) -> f32 {
    if node.kind == NodeKind::Internet {
        return GLOBE_R * zoom;
    }
    let hw = NODE_W * 0.5 * zoom;
    let hh = NODE_H * 0.5 * zoom;
    let tx = if dir.x.abs() > 1e-4 { hw / dir.x.abs() } else { f32::MAX };
    let ty = if dir.y.abs() > 1e-4 { hh / dir.y.abs() } else { f32::MAX };
    tx.min(ty)
}

fn link_endpoints_screen(
    lab: &Lab,
    link: &Link,
    origin: Pos2,
    view: &CanvasViewState,
    offset: f32,
) -> Option<(Pos2, Pos2)> {
    let na = lab.node(link.a_node)?;
    let nb = lab.node(link.b_node)?;
    let c1 = node_center_screen(na, origin, view);
    let c2 = node_center_screen(nb, origin, view);
    let diff = c2 - c1;
    let perp = if diff.length_sq() > 1.0 {
        Vec2::new(-diff.y, diff.x).normalized() * (offset * view.zoom)
    } else {
        Vec2::ZERO
    };
    Some((c1 + perp, c2 + perp))
}

fn infer_link_subnet(lab: &Lab, link: &Link) -> Option<String> {
    let na = lab.node(link.a_node)?;
    let nb = lab.node(link.b_node)?;
    if let Some(c) = na.interface(&link.a_port).and_then(|i| i.ip_cidr.as_deref()).and_then(Ipv4Cidr::parse) {
        return Some(c.network_string());
    }
    if let Some(c) = nb.interface(&link.b_port).and_then(|i| i.ip_cidr.as_deref()).and_then(Ipv4Cidr::parse) {
        return Some(c.network_string());
    }
    None
}

fn draw_port_caption(
    painter: &egui::Painter,
    lab: &Lab,
    node_id: u32,
    port_name: &str,
    pos: Pos2,
    view: &CanvasViewState,
    p: &ThemePalette,
) {
    let Some(node) = lab.node(node_id) else {
        return;
    };
    if node.kind == NodeKind::Internet {
        return;
    }
    let iface = node.interface(port_name);
    let ls = view.label_scale.clamp(0.80, 1.80);
    let fs = (9.8 * view.zoom * ls).clamp(8.5, 20.0);
    let half_step = (fs * 0.80).max(7.5);
    if view.show.ports {
        draw_pill_label(painter, pos + Vec2::new(0.0, -half_step), port_name, p.fg_dim, p.canvas_bg, fs);
    }
    if view.show.ipv4 {
        if let Some(ip) = iface.and_then(|i| i.ip_cidr.as_deref()) {
            draw_pill_label(painter, pos + Vec2::new(0.0, half_step), ip, p.primary, p.canvas_bg, (fs * 0.96).clamp(8.0, 19.0));
        }
    }
    if view.insights.vlan_tags {
        if let Some(vid) = iface.and_then(|i| i.vlan_id) {
            let tag = format!("{}{}", if iface.map(|i| i.vlan_tagged).unwrap_or(false) { "T" } else { "U" }, vid);
            draw_pill_label(painter, pos + Vec2::new(0.0, half_step * 2.7), &tag, p.violet, p.surface, (fs * 0.90).clamp(8.0, 17.5));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_node(
    painter: &egui::Painter,
    node: &Node,
    origin: Pos2,
    view: &CanvasViewState,
    p: &ThemePalette,
    selected: bool,
    hovered: bool,
    is_tool_src: bool,
    is_real_vm: bool,
    activity: Option<&OfficeCanvasActivity>,
    time_s: f64,
) {
    let z = view.zoom;

    // Special Internet Globe Node (matching SILAB's Internet globe!)
    if node.kind == NodeKind::Internet {
        let center = node_center_screen(node, origin, view);
        let r = GLOBE_R * z;
        let fill = p.blend(p.surface, p.info, 0.14);
        let stroke_col = if is_tool_src || selected {
            p.primary
        } else if hovered {
            p.info
        } else {
            p.border_strong
        };
        painter.circle_filled(center, r, fill);
        painter.circle_stroke(center, r, Stroke::new(if selected || hovered { 2.2_f32 } else { 1.5_f32 }, stroke_col));

        // Globe icon lines inside circle
        let gr = r * 0.56;
        let g_stroke = Stroke::new(1.5 * z.clamp(0.75, 1.3), p.info);
        painter.circle_stroke(center, gr, g_stroke);
        painter.line_segment([center - Vec2::new(gr, 0.0), center + Vec2::new(gr, 0.0)], g_stroke);
        painter.line_segment([center - Vec2::new(0.0, gr), center + Vec2::new(0.0, gr)], g_stroke);
        // Meridian arcs approximated with polylines
        let mut left_arc = Vec::new();
        let mut right_arc = Vec::new();
        for i in 0..=12 {
            let a = -std::f32::consts::FRAC_PI_2 + (i as f32 / 12.0) * std::f32::consts::PI;
            let y = a.sin() * gr;
            let x = a.cos() * gr * 0.48;
            left_arc.push(center + Vec2::new(-x, y));
            right_arc.push(center + Vec2::new(x, y));
        }
        painter.add(Shape::line(left_arc, g_stroke));
        painter.add(Shape::line(right_arc, g_stroke));

        painter.text(
            center + Vec2::new(0.0, r + 12.0 * z),
            Align2::CENTER_CENTER,
            &node.name,
            FontId::proportional((12.0 * z).clamp(9.0, 15.0)),
            p.fg,
        );
        return;
    }

    let rect = node_screen_rect(node, origin, view);
    let state_fill = match node.state {
        NodeState::Running => p.blend(p.surface, p.accent, 0.08),
        NodeState::Booting => p.blend(p.surface, p.warn, 0.12),
        NodeState::Fault => p.blend(p.surface, p.danger, 0.12),
        NodeState::Stopped => p.surface,
    };

    let border_col = if is_tool_src {
        p.accent
    } else if selected {
        p.primary
    } else if node.state == NodeState::Fault {
        p.danger
    } else if node.kind == NodeKind::Router {
        p.blend(p.border_strong, p.primary, 0.45)
    } else {
        p.border_strong
    };

    let stroke_w = if selected || is_tool_src {
        2.3_f32
    } else if hovered {
        1.9_f32
    } else {
        1.3_f32
    };

    // Subtle card drop shadow
    let shadow_rect = rect.translate(Vec2::new(0.0, 2.0 * z));
    painter.rect_filled(
        shadow_rect,
        CornerRadius::same((9.0 * z) as u8),
        Color32::from_rgba_unmultiplied(15, 23, 42, 22),
    );

    painter.rect(
        rect,
        CornerRadius::same((9.0 * z) as u8),
        state_fill,
        Stroke::new(stroke_w, border_col),
        egui::StrokeKind::Middle,
    );

    // Draw custom vector network schema icon on the left side of the card
    let icon_rect = Rect::from_min_size(
        rect.min + Vec2::new(8.0 * z, 9.0 * z),
        Vec2::new(48.0 * z, 38.0 * z),
    );
    draw_device_symbol_with_tag(
        painter,
        node.kind,
        icon_rect,
        p,
        if node.kind == NodeKind::Splitter {
            Some(node.pon.splitter_ratio.as_str())
        } else {
            None
        },
    );

    // Status LED dot
    let dot_col = match node.state {
        NodeState::Running => p.accent,
        NodeState::Booting => p.warn,
        NodeState::Fault => p.danger,
        NodeState::Stopped => p.fg_dim,
    };
    let dot_pos = rect.min + Vec2::new(66.0 * z, 21.0 * z);
    painter.circle_filled(dot_pos, 4.2 * z, dot_col);

    // Device Name
    let ls = view.label_scale.clamp(0.80, 1.80);
    painter.text(
        rect.min + Vec2::new(76.0 * z, 21.0 * z),
        Align2::LEFT_CENTER,
        &node.name,
        FontId::proportional((13.0 * z * ls.min(1.35)).clamp(9.5, 20.0)),
        p.fg,
    );

    // Subtitle line (QEMU image / Docker container / Office Live Device / Optical PON / Virtual Switch)
    let is_l2_fabric = node.kind.is_l2_transparent() && !node.kind.is_fiber_device() && node.vm_image_path.is_none();
    let is_office = node.is_builtin_office();
    let is_docker = node.is_docker_node();
    let is_fiber = node.kind.is_fiber_device();
    if view.show.cpu_ram {
        let sub = if is_real_vm {
            if is_l2_fabric {
                "Virtual Switch".to_string()
            } else if is_fiber {
                match node.kind {
                    NodeKind::Splitter => format!("Splitter {} (-{:.1} dB)", node.pon.splitter_ratio, node.pon.splitter_loss_db()),
                    NodeKind::Olt => format!("GPON OLT · {:+.1} dBm", node.pon.tx_power_dbm),
                    _ => format!("ONU · {}", if node.pon.power_adapter_on { node.state.label() } else { "Power Off" }),
                }
            } else if is_office {
                if let Some(ip) = node.first_ip() {
                    ip
                } else {
                    node.kind.label().to_string()
                }
            } else if is_docker {
                let img = node.docker_image.as_deref().unwrap_or("docker");
                if node.state == NodeState::Running {
                    if node.mem_used_mb > 0 {
                        format!("Docker {:.1}% · {}M", node.cpu_pct, node.mem_used_mb)
                    } else {
                        format!("Docker · :{}", node.management_port() + 2)
                    }
                } else {
                    img.to_string()
                }
            } else if node.state == NodeState::Running {
                format!("QEMU {}M · :{}", node.mem_used_mb.max(node.ram_mb / 2), node.management_port())
            } else {
                node.vm_image_label
                    .clone()
                    .unwrap_or_else(|| "Stopped · QEMU".to_string())
            }
        } else if node.state == NodeState::Running {
            if is_office {
                node.first_ip().unwrap_or_else(|| node.kind.label().to_string())
            } else if node.ram_mb > 0 {
                format!("{:.0}% CPU · {}M", node.cpu_pct, node.mem_used_mb)
            } else {
                "Optical Passive".to_string()
            }
        } else {
            node.state.label().to_string()
        };
        painter.text(
            rect.min + Vec2::new(63.0 * z, 41.0 * z),
            Align2::LEFT_CENTER,
            sub,
            FontId::monospace((9.8 * z * ls.min(1.35)).clamp(8.0, 16.0)),
            p.fg_dim,
        );
    }

    // Small OSPF, live Office Activity (animated), or QEMU VM badge at top-right corner of card
    if let Some(act) = activity {
        let act_col = match act.tone {
            ActivityTone::Info => p.info,
            ActivityTone::Success => p.accent,
            ActivityTone::Warn => p.warn,
            ActivityTone::Danger => p.danger,
        };
        if act.pulsing {
            let phase = (time_s as f32 * 1.4).fract();
            let expand = phase * 7.0 * z;
            let alpha = ((1.0 - phase) * 140.0) as u8;
            let pulse_rect = rect.expand(expand);
            painter.rect_stroke(
                pulse_rect,
                CornerRadius::same(((9.0 + expand * 0.5) * z).clamp(4.0, 18.0) as u8),
                Stroke::new(1.6_f32, p.tint(act_col, alpha)),
                egui::StrokeKind::Outside,
            );
        }
        let pill_offset = (16.0 + act.label.len() as f32 * 3.1) * z;
        let tag_pos = Pos2::new(rect.max.x - pill_offset, rect.min.y + 11.0 * z);
        draw_pill_label(painter, tag_pos, &act.label, act_col, p.surface, (7.6 * z).clamp(6.8, 9.5));
    } else if is_real_vm && is_fiber {
        let tag_pos = Pos2::new(rect.max.x - 19.0 * z, rect.min.y + 11.0 * z);
        let col = if node.state == NodeState::Running {
            Color32::from_rgb(0xEA, 0xB3, 0x08)
        } else {
            p.fg_dim
        };
        draw_pill_label(painter, tag_pos, "PON", col, p.surface, (7.8 * z).clamp(7.0, 9.5));
    } else if is_real_vm && is_office {
        let tag_pos = Pos2::new(rect.max.x - 20.0 * z, rect.min.y + 11.0 * z);
        let col = if node.state == NodeState::Running { p.accent } else { p.info };
        draw_pill_label(painter, tag_pos, "LIVE", col, p.surface, (7.8 * z).clamp(7.0, 9.5));
    } else if is_real_vm && is_docker {
        let tag_pos = Pos2::new(rect.max.x - 26.0 * z, rect.min.y + 11.0 * z);
        let col = if node.state == NodeState::Running { p.accent } else { p.info };
        draw_pill_label(painter, tag_pos, "DOCKER", col, p.surface, (7.4 * z).clamp(6.8, 9.2));
    } else if is_real_vm && !is_l2_fabric {
        let tag_pos = Pos2::new(rect.max.x - 22.0 * z, rect.min.y + 11.0 * z);
        let col = if node.state == NodeState::Running { p.accent } else { p.violet };
        draw_pill_label(painter, tag_pos, "QEMU", col, p.surface, (7.8 * z).clamp(7.0, 9.5));
    } else if node.ospf_enabled && node.state == NodeState::Running {
        let tag_pos = Pos2::new(rect.max.x - 22.0 * z, rect.min.y + 11.0 * z);
        draw_pill_label(painter, tag_pos, "OSPF", p.violet, p.surface, (8.0 * z).clamp(7.0, 10.0));
    }
}

pub fn zone_accent_color(color_idx: u8, p: &ThemePalette) -> Color32 {
    match color_idx % 6 {
        0 => p.primary,                               // Server Room (Blue)
        1 => p.accent,                                // Finance / Ops (Emerald)
        2 => p.warn,                                  // Lobby / Reception (Amber)
        3 => p.violet,                                // Staff / VoIP (Violet)
        4 => p.info,                                  // Security / CCTV (Cyan)
        _ => Color32::from_rgb(0xE1, 0x1D, 0x48),     // DMZ / Restricted (Rose)
    }
}

fn zone_screen_rect(zone: &CanvasZone, origin: Pos2, view: &CanvasViewState) -> Rect {
    let min = view.world_to_screen(origin, Pos2::new(zone.x, zone.y));
    let max = view.world_to_screen(origin, Pos2::new(zone.x + zone.w, zone.y + zone.h));
    Rect::from_min_max(min, max)
}

fn draw_canvas_zone(
    painter: &egui::Painter,
    zone: &CanvasZone,
    origin: Pos2,
    view: &CanvasViewState,
    p: &ThemePalette,
    hovered: bool,
) {
    let zr = zone_screen_rect(zone, origin, view);
    let col = zone_accent_color(zone.color_idx, p);
    let fill = p.tint(col, if hovered { 26 } else { 16 });
    let border = p.tint(col, if hovered { 185 } else { 110 });
    let hdr_h = (24.0 * view.zoom).clamp(18.0, 30.0);

    painter.rect(
        zr,
        CornerRadius::same((10.0 * view.zoom).clamp(6.0, 14.0) as u8),
        fill,
        Stroke::new(if hovered { 1.6_f32 } else { 1.1_f32 }, border),
        egui::StrokeKind::Inside,
    );

    let hdr = Rect::from_min_max(zr.min, Pos2::new(zr.max.x, zr.min.y + hdr_h));
    painter.rect_filled(
        hdr,
        CornerRadius {
            nw: (10.0 * view.zoom).clamp(6.0, 14.0) as u8,
            ne: (10.0 * view.zoom).clamp(6.0, 14.0) as u8,
            sw: 0,
            se: 0,
        },
        p.tint(col, if hovered { 55 } else { 36 }),
    );
    painter.text(
        Pos2::new(hdr.min.x + 10.0 * view.zoom, hdr.center().y),
        Align2::LEFT_CENTER,
        &zone.label,
        FontId::proportional((11.5 * view.zoom).clamp(9.0, 14.0)),
        col,
    );

    let g = 10.0 * view.zoom.clamp(0.7, 1.3);
    painter.line_segment(
        [Pos2::new(zr.max.x - g, zr.max.y - 3.0), Pos2::new(zr.max.x - 3.0, zr.max.y - g)],
        Stroke::new(1.2_f32, border),
    );
    painter.line_segment(
        [Pos2::new(zr.max.x - g * 0.55, zr.max.y - 3.0), Pos2::new(zr.max.x - 3.0, zr.max.y - g * 0.55)],
        Stroke::new(1.2_f32, border),
    );
}

pub fn draw_device_symbol(painter: &egui::Painter, kind: NodeKind, r: Rect, p: &ThemePalette) {
    draw_device_symbol_with_tag(painter, kind, r, p, None);
}

fn draw_device_symbol_with_tag(
    painter: &egui::Painter,
    kind: NodeKind,
    r: Rect,
    p: &ThemePalette,
    splitter_ratio_override: Option<&str>,
) {
    let w = r.width();
    let h = r.height();
    let c = r.center();

    match kind {
        NodeKind::Router => {
            let col = p.primary;
            let dark = p.blend(col, Color32::BLACK, 0.22);
            let light = p.blend(col, Color32::WHITE, 0.20);
            // Cylinder body
            let body = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.08, r.min.y + h * 0.28),
                Pos2::new(r.max.x - w * 0.08, r.max.y - h * 0.14),
            );
            painter.rect_filled(body, CornerRadius::same((w * 0.16) as u8), dark);
            // Top face
            let top = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.08, r.min.y + h * 0.12),
                Pos2::new(r.max.x - w * 0.08, r.min.y + h * 0.56),
            );
            painter.rect_filled(top, CornerRadius::same((w * 0.22) as u8), light);
            painter.rect_stroke(top, CornerRadius::same((w * 0.22) as u8), Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 140)), egui::StrokeKind::Inside);
            // Crossing routing arrows in white
            let tc = top.center();
            let aw = w * 0.22;
            let ah = h * 0.10;
            let ws = Stroke::new(1.5_f32, Color32::WHITE);
            painter.line_segment([tc - Vec2::new(aw, ah), tc + Vec2::new(aw, ah)], ws);
            painter.line_segment([tc - Vec2::new(aw, -ah), tc + Vec2::new(aw, -ah)], ws);
        }
        NodeKind::Switch => {
            let col = p.info;
            let body = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.06, r.min.y + h * 0.24),
                Pos2::new(r.max.x - w * 0.06, r.max.y - h * 0.18),
            );
            painter.rect_filled(body, CornerRadius::same(4), col);
            painter.rect_stroke(body, CornerRadius::same(4), Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 130)), egui::StrokeKind::Inside);
            let ws = Stroke::new(1.5_f32, Color32::WHITE);
            painter.line_segment([Pos2::new(body.min.x + w * 0.14, c.y - h * 0.08), Pos2::new(body.max.x - w * 0.14, c.y - h * 0.08)], ws);
            painter.line_segment([Pos2::new(body.min.x + w * 0.14, c.y + h * 0.08), Pos2::new(body.max.x - w * 0.14, c.y + h * 0.08)], ws);
        }
        NodeKind::Hub => {
            let col = Color32::from_rgb(0x47, 0x55, 0x69);
            let body = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.06, r.min.y + h * 0.30),
                Pos2::new(r.max.x - w * 0.06, r.max.y - h * 0.22),
            );
            painter.rect_filled(body, CornerRadius::same(4), col);
            for i in 0..4 {
                let x = body.min.x + w * (0.20 + i as f32 * 0.17);
                painter.circle_filled(Pos2::new(x, body.center().y), 2.1, Color32::from_rgb(0x34, 0xD3, 0x99));
            }
        }
        NodeKind::Pc => {
            let col = Color32::from_rgb(0x4F, 0x46, 0xE5);
            let monitor = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.16, r.min.y + h * 0.08),
                Pos2::new(r.max.x - w * 0.16, r.min.y + h * 0.66),
            );
            painter.rect_filled(monitor, CornerRadius::same(3), col);
            let screen = monitor.shrink(3.2);
            painter.rect_filled(screen, CornerRadius::same(2), Color32::from_rgba_unmultiplied(255, 255, 255, 220));
            // Stand + keyboard base
            let stand = Rect::from_min_max(
                Pos2::new(c.x - w * 0.08, monitor.max.y),
                Pos2::new(c.x + w * 0.08, r.max.y - h * 0.18),
            );
            painter.rect_filled(stand, CornerRadius::ZERO, col);
            let kb = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.12, r.max.y - h * 0.18),
                Pos2::new(r.max.x - w * 0.12, r.max.y - h * 0.04),
            );
            painter.rect_filled(kb, CornerRadius::same(2), col);
        }
        NodeKind::Printer => {
            let col = Color32::from_rgb(0x0D, 0x94, 0x88);
            let top_paper = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.24, r.min.y + h * 0.06),
                Pos2::new(r.max.x - w * 0.24, r.min.y + h * 0.30),
            );
            painter.rect_filled(top_paper, CornerRadius::same(2), Color32::from_rgb(0xE2, 0xE8, 0xF0));
            let body = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.08, r.min.y + h * 0.26),
                Pos2::new(r.max.x - w * 0.08, r.max.y - h * 0.24),
            );
            painter.rect_filled(body, CornerRadius::same(4), col);
            painter.circle_filled(
                Pos2::new(body.max.x - w * 0.12, body.min.y + body.height() * 0.38),
                2.0,
                Color32::from_rgb(0x86, 0xEF, 0xAC),
            );
            let out_paper = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.22, body.max.y - h * 0.10),
                Pos2::new(r.max.x - w * 0.22, r.max.y - h * 0.04),
            );
            painter.rect_filled(out_paper, CornerRadius::same(2), Color32::WHITE);
            painter.line_segment(
                [Pos2::new(out_paper.min.x + 3.0, out_paper.center().y), Pos2::new(out_paper.max.x - 3.0, out_paper.center().y)],
                Stroke::new(1.1_f32, col),
            );
        }
        NodeKind::Nas => {
            let col = Color32::from_rgb(0xD9, 0x77, 0x06);
            let chassis = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.14, r.min.y + h * 0.10),
                Pos2::new(r.max.x - w * 0.14, r.max.y - h * 0.10),
            );
            painter.rect_filled(chassis, CornerRadius::same(4), col);
            let bay_w = (chassis.width() - 10.0) / 3.0;
            for i in 0..3 {
                let bx = chassis.min.x + 3.5 + (i as f32) * (bay_w + 1.5);
                let bay = Rect::from_min_max(
                    Pos2::new(bx, chassis.min.y + 4.0),
                    Pos2::new(bx + bay_w, chassis.max.y - 4.0),
                );
                painter.rect_filled(bay, CornerRadius::same(2), p.blend(col, Color32::BLACK, 0.35));
                painter.circle_filled(Pos2::new(bay.center().x, bay.min.y + 4.0), 1.5, Color32::from_rgb(0x86, 0xEF, 0xAC));
            }
        }
        NodeKind::IpCamera => {
            let col = Color32::from_rgb(0x33, 0x41, 0x55);
            let cam_body = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.10, r.min.y + h * 0.22),
                Pos2::new(r.max.x - w * 0.24, r.max.y - h * 0.26),
            );
            painter.rect_filled(cam_body, CornerRadius::same(4), col);
            painter.rect_stroke(
                cam_body,
                CornerRadius::same(4),
                Stroke::new(1.0_f32, Color32::from_rgb(0x38, 0xBD, 0xF8)),
                egui::StrokeKind::Inside,
            );
            let lens = Rect::from_min_max(
                Pos2::new(cam_body.max.x - 1.0, cam_body.min.y + 3.0),
                Pos2::new(r.max.x - w * 0.08, cam_body.max.y - 3.0),
            );
            painter.rect_filled(lens, CornerRadius::same(2), Color32::from_rgb(0x0E, 0xA5, 0xE9));
            painter.circle_filled(Pos2::new(cam_body.min.x + 5.5, cam_body.min.y + 5.5), 2.1, p.danger);
            painter.line_segment(
                [Pos2::new(cam_body.center().x, cam_body.max.y), Pos2::new(cam_body.center().x, r.max.y - h * 0.10)],
                Stroke::new(2.0_f32, col),
            );
            painter.line_segment(
                [Pos2::new(cam_body.center().x - w * 0.14, r.max.y - h * 0.10), Pos2::new(cam_body.center().x + w * 0.14, r.max.y - h * 0.10)],
                Stroke::new(2.0_f32, col),
            );
        }
        NodeKind::IpPhone => {
            let col = Color32::from_rgb(0x02, 0x84, 0xC7);
            let body = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.10, r.min.y + h * 0.14),
                Pos2::new(r.max.x - w * 0.10, r.max.y - h * 0.12),
            );
            painter.rect_filled(body, CornerRadius::same(5), col);
            let handset = Rect::from_min_max(
                Pos2::new(body.min.x + 3.0, body.min.y + 3.0),
                Pos2::new(body.min.x + w * 0.20, body.max.y - 3.0),
            );
            painter.rect_filled(handset, CornerRadius::same(3), p.blend(col, Color32::BLACK, 0.30));
            let lcd = Rect::from_min_max(
                Pos2::new(handset.max.x + 3.5, body.min.y + 4.0),
                Pos2::new(body.max.x - 4.0, body.min.y + body.height() * 0.48),
            );
            painter.rect_filled(lcd, CornerRadius::same(2), Color32::from_rgb(0xBA, 0xE6, 0xFD));
            for r_i in 0..2 {
                for c_i in 0..3 {
                    let kx = lcd.min.x + 3.0 + (c_i as f32) * ((lcd.width() - 6.0) / 2.0);
                    let ky = lcd.max.y + 4.0 + (r_i as f32) * 5.0;
                    painter.circle_filled(Pos2::new(kx, ky), 1.3, Color32::WHITE);
                }
            }
        }
        NodeKind::Fingerprint => {
            let col = Color32::from_rgb(0x05, 0x96, 0x69);
            let pad = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.20, r.min.y + h * 0.08),
                Pos2::new(r.max.x - w * 0.20, r.max.y - h * 0.08),
            );
            painter.rect_filled(pad, CornerRadius::same(4), col);
            let disp = Rect::from_min_max(
                Pos2::new(pad.min.x + 4.0, pad.min.y + 3.5),
                Pos2::new(pad.max.x - 4.0, pad.min.y + pad.height() * 0.36),
            );
            painter.rect_filled(disp, CornerRadius::same(2), Color32::from_rgb(0xD1, 0xFA, 0xE5));
            let sc = Pos2::new(pad.center().x, pad.min.y + pad.height() * 0.70);
            painter.circle_stroke(sc, (w * 0.12).min(6.0), Stroke::new(1.4_f32, Color32::WHITE));
            painter.circle_stroke(sc, (w * 0.06).min(3.0), Stroke::new(1.2_f32, Color32::from_rgb(0xA7, 0xF3, 0xD0)));
        }
        NodeKind::Server => {
            let col = Color32::from_rgb(0xEA, 0x58, 0x0C);
            let rack = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.18, r.min.y + h * 0.08),
                Pos2::new(r.max.x - w * 0.18, r.max.y - h * 0.08),
            );
            painter.rect_filled(rack, CornerRadius::same(4), col);
            for row in 0..3 {
                let y = rack.min.y + rack.height() * (0.22 + row as f32 * 0.28);
                painter.line_segment(
                    [Pos2::new(rack.min.x + 5.0, y), Pos2::new(rack.max.x - 10.0, y)],
                    Stroke::new(1.8_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 210)),
                );
                painter.circle_filled(Pos2::new(rack.max.x - 5.5, y), 1.8, Color32::from_rgb(0x86, 0xEF, 0xAC));
            }
        }
        NodeKind::Proxmox => {
            let chassis = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.10, r.min.y + h * 0.10),
                Pos2::new(r.max.x - w * 0.10, r.max.y - h * 0.10),
            );
            let bg = Color32::from_rgb(0x1E, 0x24, 0x30);
            let pve_orange = Color32::from_rgb(0xE5, 0x70, 0x00);
            painter.rect_filled(chassis, CornerRadius::same(5), bg);
            painter.rect_stroke(chassis, CornerRadius::same(5), Stroke::new(1.5_f32, pve_orange), egui::StrokeKind::Inside);
            // Proxmox signature opposing orange chevrons (><) representing hypervisor cluster
            let cx = chassis.center().x;
            let cy = chassis.center().y;
            let dx = chassis.width() * 0.24;
            let dy = chassis.height() * 0.22;
            let st = Stroke::new(2.2_f32, pve_orange);
            painter.line_segment([Pos2::new(cx - dx, cy - dy), Pos2::new(cx - 2.0, cy)], st);
            painter.line_segment([Pos2::new(cx - 2.0, cy), Pos2::new(cx - dx, cy + dy)], st);
            painter.line_segment([Pos2::new(cx + dx, cy - dy), Pos2::new(cx + 2.0, cy)], st);
            painter.line_segment([Pos2::new(cx + 2.0, cy), Pos2::new(cx + dx, cy + dy)], st);
            // Top & bottom subtle white chevrons
            let wst = Stroke::new(1.5_f32, Color32::from_rgba_unmultiplied(245, 248, 255, 220));
            painter.line_segment([Pos2::new(cx - dx * 0.55, cy - dy * 1.15), Pos2::new(cx, cy - dy * 0.45)], wst);
            painter.line_segment([Pos2::new(cx, cy - dy * 0.45), Pos2::new(cx + dx * 0.55, cy - dy * 1.15)], wst);
            painter.line_segment([Pos2::new(cx - dx * 0.55, cy + dy * 1.15), Pos2::new(cx, cy + dy * 0.45)], wst);
            painter.line_segment([Pos2::new(cx, cy + dy * 0.45), Pos2::new(cx + dx * 0.55, cy + dy * 1.15)], wst);
        }
        NodeKind::Firewall => {
            let col = p.danger;
            let wall = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.10, r.min.y + h * 0.16),
                Pos2::new(r.max.x - w * 0.10, r.max.y - h * 0.14),
            );
            painter.rect_filled(wall, CornerRadius::same(4), col);
            let ws = Stroke::new(1.2_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 185));
            let y1 = wall.min.y + wall.height() * 0.35;
            let y2 = wall.min.y + wall.height() * 0.68;
            painter.line_segment([Pos2::new(wall.min.x, y1), Pos2::new(wall.max.x, y1)], ws);
            painter.line_segment([Pos2::new(wall.min.x, y2), Pos2::new(wall.max.x, y2)], ws);
            painter.line_segment([Pos2::new(c.x, wall.min.y), Pos2::new(c.x, y1)], ws);
            painter.line_segment([Pos2::new(c.x - w * 0.15, y1), Pos2::new(c.x - w * 0.15, y2)], ws);
            painter.line_segment([Pos2::new(c.x + w * 0.15, y1), Pos2::new(c.x + w * 0.15, y2)], ws);
        }
        NodeKind::WifiAp => {
            let col = p.violet;
            let base = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.12, r.min.y + h * 0.50),
                Pos2::new(r.max.x - w * 0.12, r.max.y - h * 0.14),
            );
            painter.rect_filled(base, CornerRadius::same(5), col);
            // Radio arcs above AP
            let ap_c = Pos2::new(c.x, base.min.y - 2.0);
            painter.circle_filled(ap_c, 2.5, col);
            for rad in [7.0, 12.0] {
                let mut pts = Vec::new();
                for i in 0..=8 {
                    let a = -std::f32::consts::FRAC_PI_4 * 3.0 + (i as f32 / 8.0) * std::f32::consts::FRAC_PI_2;
                    pts.push(ap_c + Vec2::new(a.cos() * rad, a.sin() * rad));
                }
                painter.add(Shape::line(pts, Stroke::new(1.6_f32, col)));
            }
        }
        NodeKind::Olt | NodeKind::Onu | NodeKind::Splitter => {
            let col = Color32::from_rgb(0xCA, 0x8A, 0x04);
            let box_r = Rect::from_min_max(
                Pos2::new(r.min.x + w * 0.08, r.min.y + h * 0.22),
                Pos2::new(r.max.x - w * 0.08, r.max.y - h * 0.18),
            );
            painter.rect_filled(box_r, CornerRadius::same(4), col);
            let tag = match kind {
                NodeKind::Olt => "OLT",
                NodeKind::Onu => "ONU",
                _ => splitter_ratio_override.unwrap_or("1:8"),
            };
            painter.text(
                box_r.center(),
                Align2::CENTER_CENTER,
                tag,
                FontId::proportional((10.5 * (w / 48.0)).clamp(7.5, 13.0)),
                Color32::WHITE,
            );
        }
        NodeKind::Internet => {
            painter.circle_filled(c, w.min(h) * 0.42, p.info);
        }
    }
}

fn draw_rf_heatmap_layer(
    painter: &egui::Painter,
    rect: Rect,
    origin: Pos2,
    view: &mut CanvasViewState,
    lab: &Lab,
) {
    let emitters: Vec<(Pos2, &RfNodeConfig, u8)> = lab
        .nodes
        .iter()
        .filter(|n| {
            let is_running = n.state == NodeState::Running;
            let is_radio = n.kind == NodeKind::WifiAp || n.rf.radio_enabled;
            let matches_sel = lab.rf_cfg.heatmap_node_id.map(|id| id == n.id).unwrap_or(true);
            is_running && is_radio && matches_sel
        })
        .map(|n| (Pos2::new(n.x + NODE_W * 0.5, n.y + NODE_H * 0.5), &n.rf, n.floor))
        .collect();

    if emitters.is_empty() {
        return;
    }

    // Build deterministic cache key so static frames avoid recomputing path-loss + wall intersections
    let mut hasher = DefaultHasher::new();
    (rect.min.x.round() as i32).hash(&mut hasher);
    (rect.min.y.round() as i32).hash(&mut hasher);
    (rect.width().round() as i32).hash(&mut hasher);
    (rect.height().round() as i32).hash(&mut hasher);
    (view.pan.x.round() as i32).hash(&mut hasher);
    (view.pan.y.round() as i32).hash(&mut hasher);
    view.zoom.to_bits().hash(&mut hasher);
    view.active_floor.hash(&mut hasher);
    lab.rf_cfg.path_loss_exp.to_bits().hash(&mut hasher);
    lab.rf_cfg.scale_m_per_100px.to_bits().hash(&mut hasher);
    lab.rf_cfg.heatmap_node_id.hash(&mut hasher);
    for w in &lab.rf_cfg.walls {
        w.id.hash(&mut hasher);
        w.floor.hash(&mut hasher);
        (w.x1.round() as i32).hash(&mut hasher);
        (w.y1.round() as i32).hash(&mut hasher);
        (w.x2.round() as i32).hash(&mut hasher);
        (w.y2.round() as i32).hash(&mut hasher);
        (w.material as u8).hash(&mut hasher);
    }
    for &(epos, erf, efloor) in &emitters {
        (epos.x.round() as i32).hash(&mut hasher);
        (epos.y.round() as i32).hash(&mut hasher);
        efloor.hash(&mut hasher);
        (erf.band as u8).hash(&mut hasher);
        (erf.antenna as u8).hash(&mut hasher);
        erf.tx_power_dbm.to_bits().hash(&mut hasher);
        erf.gain_dbi.to_bits().hash(&mut hasher);
        erf.azimuth_deg.to_bits().hash(&mut hasher);
        erf.beamwidth_deg.to_bits().hash(&mut hasher);
    }
    let fp = hasher.finish();
    let step = 22.0_f32;

    if view.rf_cache.fingerprint != fp {
        view.rf_cache.cells.clear();
        let mut sx = rect.min.x;
        while sx < rect.max.x {
            let mut sy = rect.min.y;
            while sy < rect.max.y {
                let world_pt = view.screen_to_world(origin, Pos2::new(sx + step * 0.5, sy + step * 0.5));
                let mut best_dbm = -120.0_f32;
                for &(epos, erf, efloor) in &emitters {
                    let target_floor = view.active_floor.unwrap_or(efloor);
                    let sig = compute_rf_signal_between_floors(
                        &lab.rf_cfg,
                        epos,
                        erf,
                        efloor,
                        world_pt,
                        None,
                        target_floor,
                    );
                    if sig.dbm > best_dbm {
                        best_dbm = sig.dbm;
                    }
                }
                let col = rf_signal_color(best_dbm);
                if col != Color32::TRANSPARENT {
                    view.rf_cache.cells.push((sx, sy, col));
                }
                sy += step;
            }
            sx += step;
        }
        view.rf_cache.fingerprint = fp;
    }

    for &(sx, sy, col) in &view.rf_cache.cells {
        painter.rect_filled(
            Rect::from_min_size(Pos2::new(sx, sy), Vec2::splat(step + 0.5)),
            CornerRadius::ZERO,
            col,
        );
    }
}

fn draw_rf_walk_links(
    painter: &egui::Painter,
    origin: Pos2,
    view: &CanvasViewState,
    lab: &Lab,
    p: &ThemePalette,
) {
    let radios: Vec<&Node> = lab
        .nodes
        .iter()
        .filter(|n| {
            n.state == NodeState::Running
                && (n.kind == NodeKind::WifiAp || n.rf.radio_enabled || n.rf.walk_mode)
        })
        .collect();

    if radios.len() < 2 {
        return;
    }
    let any_walk = radios.iter().any(|n| n.rf.walk_mode);
    if !any_walk && !lab.rf_cfg.enabled {
        return;
    }

    for i in 0..radios.len() {
        for j in (i + 1)..radios.len() {
            let a = radios[i];
            let b = radios[j];
            if a.kind == NodeKind::Pc && b.kind == NodeKind::Pc {
                continue;
            }
            if !a.rf.walk_mode && !b.rf.walk_mode && !lab.rf_cfg.enabled {
                continue;
            }
            if let Some(af) = view.active_floor {
                if a.floor != af || b.floor != af {
                    continue;
                }
            }
            let wa = Pos2::new(a.x + NODE_W * 0.5, a.y + NODE_H * 0.5);
            let wb = Pos2::new(b.x + NODE_W * 0.5, b.y + NODE_H * 0.5);
            let sig = compute_rf_signal_between_floors(
                &lab.rf_cfg,
                wa,
                &a.rf,
                a.floor,
                wb,
                Some(&b.rf),
                b.floor,
            );
            if !sig.in_range {
                continue;
            }
            let sa = node_center_screen(a, origin, view);
            let sb = node_center_screen(b, origin, view);
            let col = rf_tone_solid(sig.dbm, p);
            draw_dashed_line(painter, sa, sb, 7.0, 5.0, Stroke::new(1.6_f32, col));
            let mid = Pos2::new((sa.x + sb.x) * 0.5, (sa.y + sb.y) * 0.5 - 10.0);
            let txt = if let Some(mcs) = sig.mcs_label {
                format!("{:.0} dBm · {mcs}", sig.dbm)
            } else {
                format!("{:.0} dBm", sig.dbm)
            };
            let ls = view.label_scale.clamp(0.80, 1.80);
            draw_pill_label(painter, mid, &txt, col, p.surface, (9.2 * view.zoom * ls).clamp(8.0, 17.5));
        }
    }
}

fn draw_grid(painter: &egui::Painter, rect: Rect, view: &CanvasViewState, col: Color32) {
    let step = (40.0 * view.zoom).max(16.0);
    let ox = view.pan.x.rem_euclid(step);
    let oy = view.pan.y.rem_euclid(step);
    let stroke = Stroke::new(1.0_f32, col);

    let mut x = rect.min.x + ox;
    while x < rect.max.x {
        painter.line_segment([Pos2::new(x, rect.min.y), Pos2::new(x, rect.max.y)], stroke);
        x += step;
    }
    let mut y = rect.min.y + oy;
    while y < rect.max.y {
        painter.line_segment([Pos2::new(rect.min.x, y), Pos2::new(rect.max.x, y)], stroke);
        y += step;
    }
}

fn draw_dashed_line(painter: &egui::Painter, a: Pos2, b: Pos2, dash: f32, gap: f32, stroke: Stroke) {
    let diff = b - a;
    let len = diff.length();
    if len < 1.0 {
        return;
    }
    let dir = diff / len;
    let mut t = 0.0;
    while t < len {
        let end = (t + dash).min(len);
        painter.line_segment([a + dir * t, a + dir * end], stroke);
        t += dash + gap;
    }
}

fn draw_quadratic_curve(painter: &egui::Painter, p0: Pos2, p1: Pos2, p2: Pos2, stroke: Stroke, dashed: bool) {
    let steps = 20;
    let mut pts = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let inv = 1.0 - t;
        let x = inv * inv * p0.x + 2.0 * inv * t * p1.x + t * t * p2.x;
        let y = inv * inv * p0.y + 2.0 * inv * t * p1.y + t * t * p2.y;
        pts.push(Pos2::new(x, y));
    }
    if dashed {
        for pair in pts.chunks(2) {
            if pair.len() == 2 {
                painter.line_segment([pair[0], pair[1]], stroke);
            }
        }
    } else {
        painter.add(Shape::line(pts, stroke));
    }
}

fn draw_pill_label(painter: &egui::Painter, center: Pos2, text: &str, fg: Color32, bg: Color32, font_size: f32) {
    let galley = painter.layout_no_wrap(text.to_string(), FontId::monospace(font_size), fg);
    let pad = Vec2::new(5.0, 1.5);
    let r = Rect::from_center_size(center, galley.size() + pad * 2.0);
    painter.rect_filled(r, CornerRadius::same(4), Color32::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), 230));
    painter.galley(r.min + pad, galley, fg);
}

fn dist_to_segment(pt: Pos2, a: Pos2, b: Pos2) -> f32 {
    let ab = b - a;
    let len_sq = ab.length_sq();
    if len_sq < 0.001 {
        return pt.distance(a);
    }
    let t = ((pt - a).dot(ab) / len_sq).clamp(0.0, 1.0);
    let proj = a + ab * t;
    pt.distance(proj)
}

#[derive(Debug, Clone, Copy)]
enum CtxIcon {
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
}

fn ctx_menu_item(ui: &mut egui::Ui, p: &ThemePalette, icon: CtxIcon, label: &str, is_danger: bool) -> bool {
    let desired = Vec2::new(ui.available_width().max(210.0), 27.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    if resp.hovered() {
        let hfill = if is_danger { p.tint(p.danger, 28) } else { p.bg_hover };
        ui.painter().rect_filled(rect, CornerRadius::same(6), hfill);
    }

    let icon_col = if is_danger {
        p.danger
    } else {
        match icon {
            CtxIcon::Monitor => p.violet,
            CtxIcon::Terminal | CtxIcon::Play => p.accent,
            CtxIcon::Ssh | CtxIcon::Info => p.info,
            CtxIcon::Key => p.warn,
            CtxIcon::Sliders | CtxIcon::Capture => p.primary,
            CtxIcon::Refresh => p.violet,
            _ => p.fg_dim,
        }
    };
    let text_col = if is_danger { p.danger } else { p.fg };

    let c = Pos2::new(rect.min.x + 14.0, rect.center().y);
    draw_ctx_icon(ui.painter(), icon, c, icon_col);

    ui.painter().text(
        Pos2::new(rect.min.x + 28.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(12.5),
        text_col,
    );

    resp.clicked()
}

fn draw_ctx_icon(painter: &egui::Painter, icon: CtxIcon, c: Pos2, col: Color32) {
    let s = Stroke::new(1.5_f32, col);
    match icon {
        CtxIcon::Monitor => {
            let scr = Rect::from_center_size(c + Vec2::new(0.0, -1.5), Vec2::new(13.0, 9.0));
            painter.rect_stroke(scr, CornerRadius::same(2), s, egui::StrokeKind::Middle);
            painter.line_segment([c + Vec2::new(0.0, 3.0), c + Vec2::new(0.0, 5.4)], s);
            painter.line_segment([c + Vec2::new(-3.8, 5.4), c + Vec2::new(3.8, 5.4)], s);
        }
        CtxIcon::Terminal => {
            let r = Rect::from_center_size(c, Vec2::new(13.0, 10.5));
            painter.rect_stroke(r, CornerRadius::same(2), s, egui::StrokeKind::Middle);
            painter.line_segment([c + Vec2::new(-3.5, -2.0), c + Vec2::new(-1.0, 0.0)], s);
            painter.line_segment([c + Vec2::new(-3.5, 2.0), c + Vec2::new(-1.0, 0.0)], s);
            painter.line_segment([c + Vec2::new(0.5, 2.0), c + Vec2::new(3.8, 2.0)], s);
        }
        CtxIcon::Ssh => {
            let body = Rect::from_center_size(c + Vec2::new(0.0, 2.0), Vec2::new(9.5, 7.0));
            painter.rect_stroke(body, CornerRadius::same(2), s, egui::StrokeKind::Middle);
            painter.line_segment([c + Vec2::new(-2.5, -1.5), c + Vec2::new(-2.5, -4.2)], s);
            painter.line_segment([c + Vec2::new(2.5, -1.5), c + Vec2::new(2.5, -4.2)], s);
            painter.line_segment([c + Vec2::new(-2.5, -4.2), c + Vec2::new(2.5, -4.2)], s);
        }
        CtxIcon::Key => {
            painter.circle_stroke(c + Vec2::new(-3.0, 0.0), 3.0, s);
            painter.line_segment([c + Vec2::new(0.0, 0.0), c + Vec2::new(6.0, 0.0)], s);
            painter.line_segment([c + Vec2::new(3.8, 0.0), c + Vec2::new(3.8, 2.8)], s);
            painter.line_segment([c + Vec2::new(5.8, 0.0), c + Vec2::new(5.8, 2.4)], s);
        }
        CtxIcon::Info => {
            painter.circle_stroke(c, 5.8, s);
            painter.circle_filled(c + Vec2::new(0.0, -2.5), 1.0, col);
            painter.line_segment([c + Vec2::new(0.0, -0.3), c + Vec2::new(0.0, 3.2)], s);
        }
        CtxIcon::Sliders => {
            painter.line_segment([c + Vec2::new(-5.5, -2.5), c + Vec2::new(5.5, -2.5)], s);
            painter.line_segment([c + Vec2::new(-5.5, 2.5), c + Vec2::new(5.5, 2.5)], s);
            painter.circle_filled(c + Vec2::new(-1.8, -2.5), 2.0, col);
            painter.circle_filled(c + Vec2::new(2.0, 2.5), 2.0, col);
        }
        CtxIcon::Edit => {
            painter.line_segment([c + Vec2::new(-4.5, 4.5), c + Vec2::new(3.8, -3.8)], s);
            painter.line_segment([c + Vec2::new(-4.5, 4.5), c + Vec2::new(-1.5, 4.5)], s);
            painter.line_segment([c + Vec2::new(2.0, -4.5), c + Vec2::new(4.8, -1.7)], s);
        }
        CtxIcon::Play => {
            let pts = vec![
                c + Vec2::new(-3.5, -4.8),
                c + Vec2::new(5.0, 0.0),
                c + Vec2::new(-3.5, 4.8),
            ];
            painter.add(Shape::convex_polygon(pts, col, Stroke::NONE));
        }
        CtxIcon::Power => {
            painter.circle_stroke(c + Vec2::new(0.0, 0.8), 4.8, s);
            painter.line_segment([c + Vec2::new(0.0, -5.5), c + Vec2::new(0.0, 0.5)], Stroke::new(1.8_f32, col));
        }
        CtxIcon::Refresh => {
            painter.circle_stroke(c, 4.8, s);
            painter.line_segment([c + Vec2::new(2.5, -4.8), c + Vec2::new(5.5, -4.8)], s);
            painter.line_segment([c + Vec2::new(5.5, -4.8), c + Vec2::new(5.5, -1.8)], s);
        }
        CtxIcon::Wipe => {
            let r = Rect::from_center_size(c + Vec2::new(0.0, 1.0), Vec2::new(10.0, 8.0));
            painter.rect_stroke(r, CornerRadius::same(2), s, egui::StrokeKind::Middle);
            painter.line_segment([c + Vec2::new(-3.0, -3.0), c + Vec2::new(3.0, 3.0)], s);
            painter.line_segment([c + Vec2::new(3.0, -3.0), c + Vec2::new(-3.0, 3.0)], s);
        }
        CtxIcon::Trash => {
            painter.line_segment([c + Vec2::new(-5.5, -3.5), c + Vec2::new(5.5, -3.5)], s);
            painter.line_segment([c + Vec2::new(-2.0, -5.5), c + Vec2::new(2.0, -5.5)], s);
            let bin = Rect::from_min_max(c + Vec2::new(-4.0, -3.5), c + Vec2::new(4.0, 5.2));
            painter.rect_stroke(bin, CornerRadius::same(1), s, egui::StrokeKind::Middle);
            painter.line_segment([c + Vec2::new(-1.4, -1.2), c + Vec2::new(-1.4, 3.2)], s);
            painter.line_segment([c + Vec2::new(1.4, -1.2), c + Vec2::new(1.4, 3.2)], s);
        }
        CtxIcon::Cable => {
            painter.line_segment([c + Vec2::new(-5.5, 0.0), c + Vec2::new(-1.2, 0.0)], s);
            painter.line_segment([c + Vec2::new(1.2, 0.0), c + Vec2::new(5.5, 0.0)], s);
            painter.circle_filled(c + Vec2::new(-1.5, 0.0), 2.0, col);
            painter.circle_filled(c + Vec2::new(1.5, 0.0), 2.0, col);
        }
        CtxIcon::Capture => {
            let pts = vec![
                c + Vec2::new(-6.0, 0.0),
                c + Vec2::new(-3.0, 0.0),
                c + Vec2::new(-1.2, -4.5),
                c + Vec2::new(1.2, 4.5),
                c + Vec2::new(3.0, 0.0),
                c + Vec2::new(6.0, 0.0),
            ];
            painter.add(Shape::line(pts, s));
        }
    }
}
