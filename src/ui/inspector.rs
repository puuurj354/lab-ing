//! Docked right-hand Inspector: selecting a device or cable on the canvas shows its status,
//! primary actions, network info, runtime metrics and tools in one calm, persistent panel
//! instead of spawning yet another floating window.
//!
//! The panel is purely presentational: every button emits an existing [`CanvasAction`], so all
//! behaviour stays in `LabingApp::handle_canvas_actions`.

use crate::ui::canvas::{draw_device_symbol, CanvasAction};
use crate::infra::docker_engine::DockerRuntimeManager;
use crate::domain::model::*;
use crate::infra::pcap_capture::CaptureTarget;
use crate::infra::qemu_engine::{
    compute_guest_port_mapping, GuestReadiness, is_proxmox_node, node_has_host_port_forwards, QemuRuntimeManager,
};
use crate::ui::theme::{soft_badge, ThemePalette};
use crate::ui::ui_kit::{
    action_button, caption, collapsible_section, copy_chip, icon_action_button, kv_grid, kv_row, section_heading,
    status_dot_pill, BtnKind, UiIcon, SP_M, SP_S, SP_XS,
};
use egui::{Color32, CornerRadius, Margin, RichText, Sense, Stroke, Vec2};
use std::collections::{HashMap, HashSet};

pub const INSPECTOR_DEFAULT_WIDTH: f32 = 320.0;
const INSPECTOR_COLLAPSED_WIDTH: f32 = 34.0;
const MAX_IFACE_ROWS: usize = 10;

/// Read-only snapshot of everything the Inspector needs to render.
pub struct InspectorCtx<'a> {
    pub lab: &'a Lab,
    pub qemu: &'a QemuRuntimeManager,
    pub docker: &'a DockerRuntimeManager,
    pub active_captures: &'a HashSet<CaptureTarget>,
    pub chaos_badges: &'a HashMap<u32, String>,
    pub ticket_checks: &'a [CheckResult],
    pub selected_node: Option<u32>,
    pub selected_nodes: &'a HashSet<u32>,
    pub selected_link: Option<u32>,
}

/// Which engine actually runs a node (drives which actions the Inspector offers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeEngine {
    Simulation,
    BuiltInOffice,
    Docker,
    RealQemu,
    OpticalPon,
    VirtualFabric,
}

impl NodeEngine {
    pub fn of(node: &Node, lab_mode: LabMode) -> Self {
        if lab_mode != LabMode::RealQemu {
            return Self::Simulation;
        }
        if node.is_docker_node() {
            Self::Docker
        } else if node.kind.is_fiber_device() {
            Self::OpticalPon
        } else if node.is_builtin_office() {
            Self::BuiltInOffice
        } else if QemuRuntimeManager::is_vm_node(node) {
            Self::RealQemu
        } else {
            Self::VirtualFabric
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Simulation => "Simulation",
            Self::BuiltInOffice => "Built-in Engine",
            Self::Docker => "Docker",
            Self::RealQemu => "Real QEMU VM",
            Self::OpticalPon => "Optical PON",
            Self::VirtualFabric => "Virtual Fabric",
        }
    }

    /// Whether the node has a meaningful Power On / Off switch in this engine.
    pub fn has_power(self) -> bool {
        !matches!(self, Self::VirtualFabric)
    }
}

fn engine_color(p: &ThemePalette, e: NodeEngine) -> Color32 {
    match e {
        NodeEngine::Simulation => p.info,
        NodeEngine::BuiltInOffice => p.accent,
        NodeEngine::Docker => p.primary,
        NodeEngine::RealQemu => p.violet,
        NodeEngine::OpticalPon => p.warn,
        NodeEngine::VirtualFabric => p.fg_dim,
    }
}

fn node_state_pill(ui: &mut egui::Ui, p: &ThemePalette, state: NodeState) {
    match state {
        NodeState::Running => status_dot_pill(ui, p, "Running", p.accent, true),
        NodeState::Booting => status_dot_pill(ui, p, "Booting", p.warn, true),
        NodeState::Fault => status_dot_pill(ui, p, "Fault", p.danger, true),
        NodeState::Stopped => status_dot_pill(ui, p, "Stopped", p.fg_dim, false),
    }
}

/// Renders the docked Inspector (or its slim collapsed rail). Call before `CentralPanel`.
pub fn render_inspector_panel(
    ctx: &egui::Context,
    p: &ThemePalette,
    c: &InspectorCtx,
    open: &mut bool,
    actions: &mut Vec<CanvasAction>,
) {
    let frame = egui::Frame::new()
        .fill(p.bg_elev)
        .stroke(Stroke::new(1.0_f32, p.border))
        .inner_margin(Margin::symmetric(14, 12));

    if !*open {
        egui::SidePanel::right("labing_inspector_rail")
            .exact_width(INSPECTOR_COLLAPSED_WIDTH)
            .resizable(false)
            .frame(frame.inner_margin(Margin::symmetric(4, 10)))
            .show(ctx, |ui| {
                if ui
                    .add(egui::Button::new(RichText::new("<").strong().color(p.fg_muted)).min_size(Vec2::new(24.0, 28.0)))
                    .on_hover_text("Show Inspector")
                    .clicked()
                {
                    *open = true;
                }
            });
        return;
    }

    egui::SidePanel::right("labing_inspector")
        .default_width(INSPECTOR_DEFAULT_WIDTH)
        .min_width(272.0)
        .max_width(440.0)
        .resizable(true)
        .frame(frame)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("INSPECTOR").size(10.5).strong().color(p.fg_dim));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(egui::Button::new(RichText::new(">").strong().color(p.fg_muted)).min_size(Vec2::new(24.0, 22.0)))
                        .on_hover_text("Hide Inspector")
                        .clicked()
                    {
                        *open = false;
                    }
                });
            });
            ui.add_space(SP_XS);

            let single_node = if c.selected_nodes.len() > 1 {
                None
            } else {
                c.selected_node.and_then(|id| c.lab.node(id))
            };
            if let Some(node) = single_node {
                render_node_header(ui, p, c, node, actions);
                ui.add_space(SP_XS);
                ui.separator();
            }

            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    // Reserve right padding so the scrollbar never overlaps buttons
                    ui.set_max_width(ui.available_width() - 8.0);
                    if c.selected_nodes.len() > 1 {
                        render_compact_ticket_banner(ui, p, c, actions);
                        render_multi_select_inspector(ui, p, c, actions);
                    } else if let Some(node) = c.selected_node.and_then(|id| c.lab.node(id)) {
                        render_compact_ticket_banner(ui, p, c, actions);
                        render_node_body(ui, p, c, node, actions);
                    } else if let Some(link) = c.selected_link.and_then(|id| c.lab.link(id)) {
                        render_compact_ticket_banner(ui, p, c, actions);
                        render_link_inspector(ui, p, c, link, actions);
                    } else {
                        render_lab_summary(ui, p, c, actions);
                    }
                });
        });
}

// =============================================================================
// Node
// =============================================================================

/// Pinned above the scrolling body: identity, state and the power controls stay reachable
/// however far the sections below are scrolled.
fn render_node_header(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    c: &InspectorCtx,
    node: &Node,
    actions: &mut Vec<CanvasAction>,
) {
    let lab = c.lab;
    let nid = node.id;
    let engine = NodeEngine::of(node, lab.mode);
    let running = node.state == NodeState::Running;

    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::new(48.0, 34.0), Sense::hover());
        draw_device_symbol(ui.painter(), node.kind, r, p);
        ui.vertical(|ui| {
            ui.label(RichText::new(&node.name).size(16.0).strong().color(p.fg));
            ui.label(RichText::new(node.kind.label()).size(11.5).color(p.fg_dim));
        });
    });
    ui.add_space(SP_S);
    ui.horizontal_wrapped(|ui| {
        node_state_pill(ui, p, node.state);
        soft_badge(ui, p, engine.label(), engine_color(p, engine));
        if lab.floor_count() > 1 {
            soft_badge(ui, p, &format!("F{} · {}", node.floor + 1, lab.floor_label(node.floor)), p.violet);
        }
    });

    if engine == NodeEngine::RealQemu && running {
        if let Some(gs) = c.qemu.guest_status(nid) {
            ui.add_space(SP_XS);
            ui.horizontal_wrapped(|ui| {
                crate::ui::ui_kit::guest_readiness_pill(ui, p, &gs);
                if let (GuestReadiness::Ready, Some(sig), Some(after)) = (gs.state, gs.signal, gs.ready_after) {
                    ui.label(RichText::new(format!("{sig} after {}s", after.as_secs())).size(11.0).color(p.fg_dim));
                }
            });
            if gs.state == GuestReadiness::Unverified {
                ui.label(
                    RichText::new("No prompt was recognized on the serial console. The guest may still be usable.")
                        .size(11.0)
                        .color(p.fg_dim),
                );
            }
        }
    }

    if engine.has_power() {
        ui.add_space(SP_S);
        ui.columns(2, |cols| {
            if running {
                let vm = engine == NodeEngine::RealQemu;
                let label = if vm { "Shut Down" } else { "Power Off" };
                if icon_action_button(&mut cols[0], p, UiIcon::Power, label, Some(p.danger), BtnKind::Danger, true).clicked() {
                    actions.push(if vm { CanvasAction::NodeGracefulShutdown(nid) } else { CanvasAction::NodePowerToggle(nid) });
                }
                let can_restart = matches!(engine, NodeEngine::Docker | NodeEngine::RealQemu | NodeEngine::Simulation);
                cols[1].add_enabled_ui(can_restart, |ui| {
                    if icon_action_button(ui, p, UiIcon::Refresh, "Restart", Some(p.violet), BtnKind::Neutral, true).clicked() {
                        actions.push(CanvasAction::NodeReboot(nid));
                    }
                });
            } else {
                if icon_action_button(&mut cols[0], p, UiIcon::Play, "Power On", None, BtnKind::Primary, true).clicked() {
                    actions.push(CanvasAction::NodePowerToggle(nid));
                }
                cols[1].add_enabled_ui(false, |ui| {
                    icon_action_button(ui, p, UiIcon::Refresh, "Restart", None, BtnKind::Neutral, true);
                });
            }
        });
    }
}

/// Short "4 ports · 2 cabled" text shown on the folded NETWORK section.
pub(crate) fn network_summary(lab: &Lab, node: &Node) -> String {
    let cabled = node.interfaces.iter().filter(|i| lab.is_port_connected(node.id, &i.name)).count();
    let ports = node.interfaces.len();
    format!("{ports} port{} · {cabled} cabled", if ports == 1 { "" } else { "s" })
}

fn render_node_body(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    c: &InspectorCtx,
    node: &Node,
    actions: &mut Vec<CanvasAction>,
) {
    let lab = c.lab;
    let nid = node.id;
    let engine = NodeEngine::of(node, lab.mode);
    let running = node.state == NodeState::Running;

    // ---- Floor placement selector ----
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Floor:").size(11.5).color(p.fg_dim));
        let f_cnt = lab.floor_count();
        for fi in 0..f_cnt {
            let active = node.floor == fi;
            let lbl = format!("F{}", fi + 1);
            if crate::ui::theme::subtle_button(ui, p, &lbl, active)
                .on_hover_text(lab.floor_label(fi))
                .clicked()
                && !active
            {
                actions.push(CanvasAction::SetNodeFloor { node_id: nid, floor: fi });
            }
        }
        if f_cnt < 8 && ui.small_button("+ Floor").on_hover_text("Add a new building floor").clicked() {
            actions.push(CanvasAction::AddFloor);
        }
    });
    ui.add_space(SP_S);

    render_open_actions(ui, p, node, engine, running, actions);

    // ---- Network ----
    collapsible_section(ui, p, "NETWORK", &network_summary(lab, node), true, |ui| {
        render_interfaces(ui, p, lab, node, actions);
        let has_l3_meta = node.default_gateway.is_some()
            || node.loopback_ip.is_some()
            || node.ospf_enabled
            || node.bgp_as.is_some()
            || node.dhcp_server
            || node.dns_enabled
            || !node.firewall_rules.is_empty()
            || node.firewall_default_drop;
        if has_l3_meta {
            ui.add_space(SP_S);
            kv_grid(ui, &format!("insp_l3_{nid}"), |ui| {
                if let Some(gw) = &node.default_gateway {
                    kv_row(ui, p, "Gateway", RichText::new(gw).monospace().color(p.fg));
                }
                if let Some(lo) = &node.loopback_ip {
                    kv_row(ui, p, "Loopback", RichText::new(lo).monospace().color(p.fg));
                }
                if node.ospf_enabled {
                    kv_row(
                        ui,
                        p,
                        "OSPF",
                        RichText::new(format!("Area {}", node.ospf_area)).monospace().color(p.readable_accent(p.violet)),
                    );
                }
                if let Some(asn) = node.bgp_as {
                    kv_row(
                        ui,
                        p,
                        "BGP",
                        RichText::new(format!("AS {asn} ({} nbrs)", node.bgp_neighbors.len()))
                            .monospace()
                            .color(p.readable_accent(p.violet)),
                    );
                }
                if node.dhcp_server {
                    kv_row(
                        ui,
                        p,
                        "DHCP",
                        RichText::new(format!("{} lease(s)", node.dhcp_leases.len()))
                            .monospace()
                            .color(p.readable_accent(p.info)),
                    );
                }
                if node.dns_enabled {
                    kv_row(
                        ui,
                        p,
                        "DNS",
                        RichText::new(format!("{} record(s)", node.dns_records.len()))
                            .monospace()
                            .color(p.readable_accent(p.info)),
                    );
                }
                if !node.firewall_rules.is_empty() || node.firewall_default_drop {
                    let pol = if node.firewall_default_drop { "drop" } else { "allow" };
                    kv_row(
                        ui,
                        p,
                        "Firewall",
                        RichText::new(format!("{} rule(s) ({pol})", node.firewall_rules.len()))
                            .monospace()
                            .color(p.readable_accent(p.warn)),
                    );
                }
            });
        }
    });

    // ---- Runtime ----
    if node.kind != NodeKind::Hub && node.kind != NodeKind::Internet {
        collapsible_section(ui, p, "RUNTIME", node.state.label(), true, |ui| {
            render_runtime(ui, p, c, node, engine, running, actions);
        });
    }

    // ---- Live CAM / MAC Address Table for Managed Virtual Switch ----
    if engine == NodeEngine::VirtualFabric && node.kind == NodeKind::Switch {
        collapsible_section(ui, p, "MAC ADDRESS TABLE (FDB)", "", true, |ui| {
            render_switch_mac_table(ui, p, c, nid, actions);
        });
    }

    // ---- Tools ----
    collapsible_section(ui, p, "TOOLS", "", true, |ui| {
        render_node_tools(ui, p, c, node, engine, actions);
    });

    ui.add_space(SP_M);
    if icon_action_button(ui, p, UiIcon::Trash, "Delete Device", None, BtnKind::Danger, true).clicked() {
        actions.push(CanvasAction::DeleteNode(nid));
    }
    ui.add_space(SP_M);
}

fn render_open_actions(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    node: &Node,
    engine: NodeEngine,
    running: bool,
    actions: &mut Vec<CanvasAction>,
) {
    let nid = node.id;
    match engine {
        NodeEngine::BuiltInOffice => {
            let kind = if running { BtnKind::Primary } else { BtnKind::Neutral };
            if icon_action_button(ui, p, UiIcon::Monitor, "Open Device Panel", Some(p.accent), kind, true).clicked() {
                actions.push(CanvasAction::OpenOfficePanel(nid));
            }
        }
        NodeEngine::Docker => {
            if running {
                if icon_action_button(ui, p, UiIcon::Terminal, "In-App Console (Tab)", Some(p.accent), BtnKind::Primary, true).clicked() {
                    actions.push(CanvasAction::OpenRealConsole(nid));
                }
                ui.add_space(SP_XS);
                ui.columns(2, |cols| {
                    if icon_action_button(&mut cols[0], p, UiIcon::Ssh, "Pop-Out", Some(p.info), BtnKind::Ghost, true)
                        .on_hover_text("Open Docker shell in native OS terminal")
                        .clicked()
                    {
                        actions.push(CanvasAction::OpenNativeTerminal { node_id: nid, ssh: false });
                    }
                    if icon_action_button(&mut cols[1], p, UiIcon::Zap, "Push ZTP", Some(p.warn), BtnKind::Ghost, true)
                        .on_hover_text("Apply configured IPv4, gateway, routing & startup script now")
                        .clicked()
                    {
                        actions.push(CanvasAction::PushZtpNow(nid));
                    }
                });
            } else if icon_action_button(ui, p, UiIcon::Play, "Start & Open Shell", Some(p.accent), BtnKind::Neutral, true).clicked() {
                actions.push(CanvasAction::BootAndOpenTerminal(nid));
            }
            ui.add_space(SP_XS);
            if icon_action_button(ui, p, UiIcon::Sliders, "Configure IP & ZTP…", Some(p.primary), BtnKind::Ghost, true).clicked() {
                actions.push(CanvasAction::OpenQuickConfig(nid));
            }
        }
        NodeEngine::RealQemu => {
            if QemuRuntimeManager::is_desktop_node(node) {
                let (lbl, act) = if running {
                    ("Open Desktop", CanvasAction::OpenDesktop(nid))
                } else {
                    ("Start & Open Desktop", CanvasAction::BootAndOpenDesktop(nid))
                };
                if icon_action_button(ui, p, UiIcon::Monitor, lbl, Some(p.violet), BtnKind::Neutral, true).clicked() {
                    actions.push(act);
                }
                ui.add_space(SP_XS);
            }
            if running {
                if icon_action_button(ui, p, UiIcon::Terminal, "In-App Serial (Tab)", Some(p.accent), BtnKind::Primary, true).clicked() {
                    actions.push(CanvasAction::OpenRealConsole(nid));
                }
                ui.add_space(SP_XS);
                ui.columns(2, |cols| {
                    if icon_action_button(&mut cols[0], p, UiIcon::Terminal, "Pop-Out", Some(p.info), BtnKind::Ghost, true)
                        .on_hover_text("Open QEMU serial console in native OS terminal")
                        .clicked()
                    {
                        actions.push(CanvasAction::OpenNativeTerminal { node_id: nid, ssh: false });
                    }
                    if icon_action_button(&mut cols[1], p, UiIcon::Ssh, "Open SSH", Some(p.info), BtnKind::Ghost, true).clicked() {
                        actions.push(CanvasAction::OpenNativeTerminal { node_id: nid, ssh: true });
                    }
                });
                ui.add_space(SP_XS);
                if icon_action_button(ui, p, UiIcon::Zap, "Push ZTP via Serial", Some(p.warn), BtnKind::Ghost, true)
                    .on_hover_text("Inject configured IPs, gateway, routing & startup script into serial console")
                    .clicked()
                {
                    actions.push(CanvasAction::PushZtpNow(nid));
                }
            } else if icon_action_button(ui, p, UiIcon::Play, "Start & Open Terminal", Some(p.accent), BtnKind::Neutral, true).clicked() {
                actions.push(CanvasAction::BootAndOpenTerminal(nid));
            }
            ui.add_space(SP_XS);
            if icon_action_button(ui, p, UiIcon::Sliders, "Configure IP & ZTP…", Some(p.primary), BtnKind::Ghost, true).clicked() {
                actions.push(CanvasAction::OpenQuickConfig(nid));
            }
        }
        NodeEngine::OpticalPon => {
            if icon_action_button(
                ui,
                p,
                UiIcon::Fiber,
                "PON Optical Status",
                Some(Color32::from_rgb(0xEA, 0xB3, 0x08)),
                BtnKind::Neutral,
                true,
            )
            .clicked()
            {
                actions.push(CanvasAction::OpenPonStatus(nid));
            }
        }
        NodeEngine::Simulation => {
            if node.kind == NodeKind::Proxmox {
                let kind = if running { BtnKind::Primary } else { BtnKind::Neutral };
                if icon_action_button(
                    ui,
                    p,
                    UiIcon::Monitor,
                    "Open Proxmox UI (:8006)",
                    Some(Color32::from_rgb(0xE5, 0x70, 0x00)),
                    kind,
                    true,
                )
                .clicked()
                {
                    actions.push(CanvasAction::OpenProxmoxPanel(nid));
                }
                ui.add_space(SP_XS);
            }
            if node.kind == NodeKind::Pc {
                if icon_action_button(ui, p, UiIcon::Monitor, "Open Desktop", Some(p.violet), BtnKind::Neutral, true).clicked() {
                    actions.push(CanvasAction::OpenDesktop(nid));
                }
                ui.add_space(SP_XS);
            }
            if node.kind.has_console()
                && icon_action_button(ui, p, UiIcon::Terminal, "Open Console", Some(p.accent), BtnKind::Neutral, true).clicked()
            {
                actions.push(CanvasAction::OpenConsole(nid));
            }
            if node.kind.is_office_device() {
                ui.add_space(SP_XS);
                if icon_action_button(ui, p, UiIcon::Monitor, "Open Device Panel", Some(p.accent), BtnKind::Neutral, true).clicked() {
                    actions.push(CanvasAction::OpenOfficePanel(nid));
                }
            }
        }
        NodeEngine::VirtualFabric => {
            caption(ui, p, "Built-in L2 fabric device \u{2014} no power or console needed.");
        }
    }
}

fn render_interfaces(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &Lab,
    node: &Node,
    actions: &mut Vec<CanvasAction>,
) {
    if node.interfaces.is_empty() {
        caption(ui, p, "No interfaces.");
        return;
    }
    let peer_of = |iface: &str| -> Option<(u32, String)> {
        lab.links.iter().find_map(|l| {
            if l.a_node == node.id && l.a_port == iface {
                let peer = lab.node(l.b_node)?;
                Some((l.id, format!("{}:{}", peer.name, l.b_port)))
            } else if l.b_node == node.id && l.b_port == iface {
                let peer = lab.node(l.a_node)?;
                Some((l.id, format!("{}:{}", peer.name, l.a_port)))
            } else {
                None
            }
        })
    };

    let guest_map: HashMap<String, (String, bool)> =
        if lab.mode == LabMode::RealQemu && QemuRuntimeManager::is_vm_node(node) {
            let def_nic = node.qemu_nic_model.as_deref().unwrap_or("virtio-net-pci");
            compute_guest_port_mapping(lab, node, def_nic)
                .into_iter()
                .filter(|r| !r.is_mgmt)
                .map(|r| (r.canvas_port, (r.guest_name, r.is_wan_slirp)))
                .collect()
        } else {
            HashMap::new()
        };

    for iface in node.interfaces.iter().take(MAX_IFACE_ROWS) {
        egui::Frame::new()
            .fill(p.bg_elev_2)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(7))
            .inner_margin(Margin::symmetric(9, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let dot_col = if !iface.enabled {
                        p.fg_dim
                    } else if peer_of(&iface.name).is_some() {
                        p.accent
                    } else {
                        p.warn
                    };
                    let (dr, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                    ui.painter().circle_filled(dr.center(), 3.3, dot_col);
                    ui.label(RichText::new(&iface.name).monospace().strong().size(12.0).color(p.fg));
                    if let Some((gname, is_wan)) = guest_map.get(&iface.name) {
                        if gname != &iface.name {
                            soft_badge(ui, p, &format!("-> {gname}"), p.fg_dim);
                        }
                        if *is_wan {
                            soft_badge(ui, p, "WAN NAT", p.info);
                        }
                    }
                    if !iface.enabled {
                        soft_badge(ui, p, "DOWN", p.danger);
                    } else if iface.vlan_tagged {
                        let lbl = match iface.vlan_id {
                            Some(v) => format!("Trunk {v}"),
                            None => "Trunk".to_string(),
                        };
                        soft_badge(ui, p, &lbl, p.violet);
                    } else if let Some(v) = iface.vlan_id {
                        soft_badge(ui, p, &format!("VLAN {v}"), p.info);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        match iface.ip_cidr.as_deref() {
                            Some(ip) => ui.label(RichText::new(ip).monospace().size(11.5).color(p.readable_accent(p.primary))),
                            None => ui.label(RichText::new("no IP").size(11.0).color(p.fg_dim)),
                        };
                    });
                });
                if let Some((lid, peer_lbl)) = peer_of(&iface.name) {
                    if ui
                        .link(RichText::new(format!("connected to {peer_lbl}")).size(11.0))
                        .on_hover_text("Select this cable")
                        .clicked()
                    {
                        actions.push(CanvasAction::SelectLink(lid));
                    }
                } else {
                    ui.label(RichText::new("not connected").size(11.0).color(p.fg_dim));
                }
            });
        ui.add_space(3.0);
    }
    if node.interfaces.len() > MAX_IFACE_ROWS {
        caption(ui, p, &format!("+{} more interface(s)", node.interfaces.len() - MAX_IFACE_ROWS));
    }
}

fn render_runtime(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    c: &InspectorCtx,
    node: &Node,
    engine: NodeEngine,
    running: bool,
    actions: &mut Vec<CanvasAction>,
) {
    let nid = node.id;
    kv_grid(ui, &format!("insp_rt_{nid}"), |ui| {
        if let Some(img) = node.docker_image.as_deref().or(node.vm_image_label.as_deref()) {
            kv_row(ui, p, "Image", RichText::new(img).size(12.0).color(p.fg));
        } else if !node.os_version.is_empty() {
            kv_row(ui, p, "OS", RichText::new(&node.os_version).size(12.0).color(p.fg));
        }
        if node.ram_mb > 0 {
            kv_row(
                ui,
                p,
                "Resources",
                RichText::new(format!("{} MB \u{00b7} {} vCPU", node.ram_mb, node.cpus)).monospace().size(12.0).color(p.fg),
            );
        }
        if running {
            match engine {
                NodeEngine::RealQemu => {
                    if let Some(vm) = c.qemu.vm_info(nid) {
                        kv_row(
                            ui,
                            p,
                            "Live",
                            RichText::new(format!("PID {} \u{00b7} {} \u{00b7} RSS {} MB", vm.pid, vm.accel, vm.rss_mb))
                                .monospace()
                                .size(11.5)
                                .color(p.fg),
                        );
                    }
                }
                NodeEngine::Docker => {
                    if let Some(d) = c.docker.container_info(nid) {
                        let live = if d.mem_usage_label.is_empty() {
                            "collecting stats\u{2026}".to_string()
                        } else {
                            format!("CPU {:.1}% \u{00b7} {}", d.cpu_pct, d.mem_usage_label)
                        };
                        kv_row(ui, p, "Live", RichText::new(live).monospace().size(11.5).color(p.fg));
                    }
                }
                _ => {
                    if node.ram_mb > 0 {
                        kv_row(
                            ui,
                            p,
                            "Live",
                            RichText::new(format!("CPU {:.0}% \u{00b7} {} MB", node.cpu_pct, node.mem_used_mb))
                                .monospace()
                                .size(11.5)
                                .color(p.fg),
                        );
                    }
                }
            }
        }
        if engine == NodeEngine::RealQemu {
            let nic_lbl = node.qemu_nic_model.as_deref().unwrap_or("Auto");
            let disk_lbl = node.qemu_disk_if.as_deref().unwrap_or("Auto");
            let chip_lbl = match node.qemu_machine.as_deref() {
                Some("q35") => "Q35",
                Some("pc") => "PC",
                _ if node.interfaces.len() > 6 => "Q35*",
                _ => "PC*",
            };
            let cpu_lbl = node.qemu_cpu_model.as_deref().unwrap_or("Auto");
            kv_row(
                ui,
                p,
                "Hardware",
                RichText::new(format!("{nic_lbl} \u{00b7} {disk_lbl} \u{00b7} {chip_lbl} \u{00b7} {cpu_lbl}"))
                    .monospace()
                    .size(11.0)
                    .color(p.fg),
            );
            kv_row(
                ui,
                p,
                "NIC Order",
                RichText::new(node.effective_qemu_mgmt_mode().short_label())
                    .size(11.5)
                    .color(p.readable_accent(p.violet)),
            );
            if node.qemu_iso_path.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                kv_row(ui, p, "Boot ISO", RichText::new("Attached").size(11.5).color(p.readable_accent(p.info)));
            }
        }
        if engine == NodeEngine::Simulation && node.kind == NodeKind::Proxmox {
            let run_g = node.proxmox.running_guest_count();
            let tot_g = node.proxmox.guests.len();
            let br_list: String = node
                .proxmox
                .bridges
                .iter()
                .map(|b| b.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            kv_row(
                ui,
                p,
                "Guests",
                RichText::new(format!("{run_g} / {tot_g} running"))
                    .size(11.5)
                    .color(if run_g > 0 { p.readable_accent(p.accent) } else { p.fg_muted }),
            );
            kv_row(
                ui,
                p,
                "Bridges",
                RichText::new(if br_list.is_empty() { "none".to_string() } else { br_list })
                    .monospace()
                    .size(11.0)
                    .color(p.fg),
            );
        }
    });

    // Host access ports (only for engines that expose localhost ports)
    if matches!(engine, NodeEngine::RealQemu | NodeEngine::Docker) {
        ui.add_space(SP_S);
        let has_fwd = engine == NodeEngine::Docker || node_has_host_port_forwards(c.lab, node);
        if !has_fwd {
            caption(ui, p, "Air-gapped: OOB Mgmt NIC disabled (use Serial Console).");
        } else {
            let (ssh, web) = match node.office_vm_ports() {
                Some(op) => (op.ssh, op.web),
                None => (node.management_port() + 1, node.management_port() + 2),
            };
            ui.label(RichText::new("HOST ACCESS").size(10.0).strong().color(p.fg_dim));
            ui.add_space(2.0);
            if copy_chip(ui, p, &format!("ssh -p {ssh} 127.0.0.1"), p.primary) {
                actions.push(CanvasAction::ShowToast("Copied SSH command".to_string()));
            }
            let web_url = if engine == NodeEngine::RealQemu && is_proxmox_node(node) {
                format!("https://127.0.0.1:{web}")
            } else {
                format!("http://127.0.0.1:{web}")
            };
            if copy_chip(ui, p, &web_url, p.info) {
                actions.push(CanvasAction::ShowToast("Copied Web URL".to_string()));
            }
            if engine == NodeEngine::RealQemu {
                caption(
                    ui,
                    p,
                    &format!(
                        "Canvas ports = 1..{} \u{00b7} {}",
                        node.interfaces.len().min(16),
                        node.effective_qemu_mgmt_mode().short_label()
                    ),
                );
            }
        }
    }
}

fn render_switch_mac_table(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    c: &InspectorCtx,
    switch_id: u32,
    actions: &mut Vec<CanvasAction>,
) {
    let entries = c.qemu.switch_mac_table(switch_id);
    if entries.is_empty() {
        caption(ui, p, "No MAC addresses learned yet.");
        return;
    }
    caption(ui, p, &format!("{} dynamic entry(ies) (300s aging)", entries.len()));
    ui.add_space(2.0);
    egui::Frame::new()
        .fill(p.bg_elev_2)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::symmetric(8, 6))
        .show(ui, |ui| {
            egui::Grid::new(format!("insp_fdb_{switch_id}"))
                .num_columns(4)
                .spacing([8.0, 3.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("VLAN").size(9.5).strong().color(p.fg_dim));
                    ui.label(RichText::new("MAC").size(9.5).strong().color(p.fg_dim));
                    ui.label(RichText::new("PORT").size(9.5).strong().color(p.fg_dim));
                    ui.label(RichText::new("AGE").size(9.5).strong().color(p.fg_dim));
                    ui.end_row();
                    for (entry, age_s) in entries.iter().take(24) {
                        let mac_s = format!(
                            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                            entry.mac[0], entry.mac[1], entry.mac[2],
                            entry.mac[3], entry.mac[4], entry.mac[5]
                        );
                        ui.label(RichText::new(entry.vlan_id.to_string()).monospace().size(11.0).color(p.readable_accent(p.info)));
                        ui.label(RichText::new(mac_s).monospace().size(10.5).color(p.fg));
                        ui.label(RichText::new(&entry.port_name).monospace().size(11.0).color(p.fg));
                        ui.label(RichText::new(format!("{:.0}s", age_s)).monospace().size(10.5).color(p.fg_dim));
                        ui.end_row();
                    }
                });
        });
    if entries.len() > 24 {
        caption(ui, p, &format!("+{} more learned MAC(s)", entries.len() - 24));
    }
    ui.add_space(SP_XS);
    if icon_action_button(ui, p, UiIcon::Wipe, "Flush MAC Table", Some(p.warn), BtnKind::Ghost, true).clicked() {
        actions.push(CanvasAction::ClearSwitchMacTable(switch_id));
    }
}

struct NodeToolItem {
    icon: UiIcon,
    color: Color32,
    label: &'static str,
    tooltip: &'static str,
    action: CanvasAction,
}

fn render_node_tools(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    c: &InspectorCtx,
    node: &Node,
    engine: NodeEngine,
    actions: &mut Vec<CanvasAction>,
) {
    let nid = node.id;
    let is_real = c.lab.mode == LabMode::RealQemu;
    let mut tools: Vec<NodeToolItem> = Vec::new();

    tools.push(NodeToolItem {
        icon: UiIcon::Key,
        color: p.warn,
        label: "Access Info",
        tooltip: "Show login credentials & forwarded host ports",
        action: CanvasAction::ShowLoginInfo(nid),
    });
    if is_real
        && !matches!(node.kind, NodeKind::Hub | NodeKind::Internet)
        && !node.kind.is_fiber_device()
    {
        tools.push(NodeToolItem {
            icon: UiIcon::Cpu,
            color: p.violet,
            label: "HW / Engine",
            tooltip: "Edit engine mode (Built-in / Docker / QEMU), image, CPU, RAM, NIC & Boot ISO",
            action: CanvasAction::OpenEditEngine(nid),
        });
        if engine == NodeEngine::RealQemu && c.qemu.has_node_overlay_disk(&c.lab.id, nid) {
            tools.push(NodeToolItem {
                icon: UiIcon::Save,
                color: p.accent,
                label: "Save Base Disk",
                tooltip: "Flatten this VM's overlay disk into a reusable base .qcow2 image",
                action: CanvasAction::ExportNodeDiskAsBase(nid),
            });
        }
    }
    if is_real && node.kind == NodeKind::Switch && node.vm_image_path.is_none() {
        tools.push(NodeToolItem {
            icon: UiIcon::Layers,
            color: p.info,
            label: "VLAN / Ports",
            tooltip: "Configure 802.1Q VLAN access & trunk ports",
            action: CanvasAction::OpenQuickConfig(nid),
        });
    }
    if !is_real {
        tools.push(NodeToolItem {
            icon: UiIcon::Sliders,
            color: p.primary,
            label: "IP / OSPF",
            tooltip: "Configure interface IPv4, gateway, and OSPF settings",
            action: CanvasAction::OpenQuickConfig(nid),
        });
        tools.push(NodeToolItem {
            icon: UiIcon::Route,
            color: p.info,
            label: "Routes & IPs",
            tooltip: "Inspect routing table and interface addresses",
            action: CanvasAction::InspectNode(nid),
        });
        if !node.kind.is_l2_transparent() && node.kind != NodeKind::Internet {
            tools.push(NodeToolItem {
                icon: UiIcon::Route,
                color: p.primary,
                label: "Packet Flow",
                tooltip: "Open hop-by-hop Packet Flow Debugger",
                action: CanvasAction::OpenPacketFlowDebugger {
                    src_node_id: Some(nid),
                    firewall_tab: false,
                },
            });
        }
        if node.kind.is_l3_router() || matches!(node.kind, NodeKind::Server | NodeKind::Proxmox) {
            tools.push(NodeToolItem {
                icon: UiIcon::Shield,
                color: p.danger,
                label: "Firewall ACL",
                tooltip: "Configure ordered ALLOW/DENY Firewall ACL rules",
                action: CanvasAction::OpenPacketFlowDebugger {
                    src_node_id: Some(nid),
                    firewall_tab: true,
                },
            });
            tools.push(NodeToolItem {
                icon: UiIcon::Server,
                color: p.info,
                label: "DHCP & DNS",
                tooltip: "Manage DHCP pools, leases & internal DNS records",
                action: CanvasAction::OpenNetServices {
                    node_id: Some(nid),
                    tab: 0,
                },
            });
        }
        if node.kind.is_l3_router() {
            tools.push(NodeToolItem {
                icon: UiIcon::Globe,
                color: p.violet,
                label: "BGP Multi-AS",
                tooltip: "Configure AS number, eBGP/iBGP peers & advertised prefixes",
                action: CanvasAction::OpenNetServices {
                    node_id: Some(nid),
                    tab: 2,
                },
            });
        }
    }
    tools.push(NodeToolItem {
        icon: UiIcon::Edit,
        color: p.fg_muted,
        label: "Rename",
        tooltip: "Rename this device",
        action: CanvasAction::OpenRenameNode(nid),
    });
    if !node.kind.is_l2_transparent() && node.kind != NodeKind::Internet {
        tools.push(NodeToolItem {
            icon: UiIcon::Gauge,
            color: p.accent,
            label: "Traffic iperf3",
            tooltip: "Run TCP/UDP throughput benchmark from this device",
            action: CanvasAction::OpenTrafficGen(Some(nid)),
        });
        tools.push(NodeToolItem {
            icon: UiIcon::Download,
            color: p.info,
            label: "Download Test",
            tooltip: "Simulate file download over live link/RF conditions",
            action: CanvasAction::OpenDownloadSim(Some(nid)),
        });
        tools.push(NodeToolItem {
            icon: UiIcon::Radar,
            color: p.warn,
            label: "Nmap Scan",
            tooltip: "Open ACL-aware Nmap Security Scanner",
            action: CanvasAction::OpenNmap(Some(nid)),
        });
    }
    if node.kind == NodeKind::WifiAp {
        let cap_on = c.active_captures.contains(&CaptureTarget::WifiAp(nid));
        tools.push(NodeToolItem {
            icon: UiIcon::Wifi,
            color: if cap_on { p.danger } else { p.info },
            label: if cap_on { "Stop Capture" } else { "WiFi Capture" },
            tooltip: "Capture 802.11 Radiotap frames in Wireshark",
            action: CanvasAction::ToggleWiresharkWifi { node_id: nid, radiotap: true },
        });
        tools.push(NodeToolItem {
            icon: UiIcon::Wifi,
            color: p.violet,
            label: "RF Heatmap",
            tooltip: "Open unified RF Radio World (Coverage, Walls & Antenna)",
            action: CanvasAction::OpenRfWorld,
        });
    }
    if node.kind.is_fiber_device() {
        tools.push(NodeToolItem {
            icon: UiIcon::Fiber,
            color: Color32::from_rgb(0xEA, 0xB3, 0x08),
            label: "OTDR Trace",
            tooltip: "Open FTTH / GPON Optical Lab & OTDR trace",
            action: CanvasAction::OpenPonOtdr(if node.kind == NodeKind::Onu { Some(nid) } else { None }),
        });
    }
    if matches!(engine, NodeEngine::RealQemu | NodeEngine::Docker | NodeEngine::Simulation) && !node.kind.is_fiber_device() {
        let (lbl, tip) = match engine {
            NodeEngine::Simulation => ("Reset Config", "Reset this node's simulation configuration"),
            NodeEngine::Docker => ("Reset Storage", "Remove & recreate this container's writable layer"),
            _ => ("Reset Disk", "Wipe this VM's copy-on-write disk overlay"),
        };
        tools.push(NodeToolItem {
            icon: UiIcon::Wipe,
            color: p.danger,
            label: lbl,
            tooltip: tip,
            action: CanvasAction::NodeWipe(nid),
        });
    }

    for pair in tools.chunks(2) {
        ui.columns(2, |cols| {
            for (i, item) in pair.iter().enumerate() {
                if icon_action_button(
                    &mut cols[i],
                    p,
                    item.icon,
                    item.label,
                    Some(item.color),
                    BtnKind::Ghost,
                    true,
                )
                .on_hover_text(item.tooltip)
                .clicked()
                {
                    actions.push(item.action.clone());
                }
            }
        });
        ui.add_space(2.0);
    }
}

// =============================================================================
// Cable
// =============================================================================

fn render_link_inspector(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    c: &InspectorCtx,
    link: &Link,
    actions: &mut Vec<CanvasAction>,
) {
    let lab = c.lab;
    let lid = link.id;
    let a = lab.node(link.a_node);
    let b = lab.node(link.b_node);
    let a_name = a.map(|n| n.name.as_str()).unwrap_or("?");
    let b_name = b.map(|n| n.name.as_str()).unwrap_or("?");

    ui.label(
        RichText::new(if link.fiber { "Fiber Cable" } else { "Ethernet Cable" })
            .size(16.0)
            .strong()
            .color(p.fg),
    );
    ui.label(
        RichText::new(format!("{a_name}:{}  <->  {b_name}:{}", link.a_port, link.b_port))
            .monospace()
            .size(11.5)
            .color(p.fg_muted),
    );
    ui.add_space(SP_S);
    ui.horizontal_wrapped(|ui| {
        if link.up {
            status_dot_pill(ui, p, "Link Up", p.accent, true);
        } else {
            status_dot_pill(ui, p, "Link Down", p.danger, true);
        }
        if link.impairment.is_impaired() {
            soft_badge(ui, p, &link.impairment.summary(), p.warn);
        }
        if let Some(lbl) = c.chaos_badges.get(&lid) {
            soft_badge(ui, p, lbl, p.danger);
        }
        if c.active_captures.contains(&CaptureTarget::Cable(lid)) {
            soft_badge(ui, p, "Wireshark live", p.info);
        }
    });
    ui.add_space(SP_M);

    // ---- Primary actions ----
    ui.columns(2, |cols| {
        let (lbl, kind, ic) = if link.up {
            ("Unplug Cable", BtnKind::Neutral, UiIcon::Cable)
        } else {
            ("Plug In Cable", BtnKind::Primary, UiIcon::Cable)
        };
        if icon_action_button(&mut cols[0], p, ic, lbl, Some(p.accent), kind, true).clicked() {
            actions.push(CanvasAction::ToggleLinkUp(lid));
        }
        if icon_action_button(&mut cols[1], p, UiIcon::Sliders, "Link Quality", Some(p.primary), BtnKind::Neutral, true).clicked() {
            actions.push(CanvasAction::OpenLinkImpairment(lid));
        }
    });

    // ---- Endpoints ----
    section_heading(ui, p, "ENDPOINTS");
    for (node, port, nid) in [(a, &link.a_port, link.a_node), (b, &link.b_port, link.b_node)] {
        let Some(n) = node else { continue };
        let ip = n
            .interface(port)
            .and_then(|i| i.ip_cidr.clone())
            .unwrap_or_else(|| "no IP".to_string());
        ui.horizontal(|ui| {
            if ui.link(RichText::new(&n.name).strong().size(12.5)).on_hover_text("Select device").clicked() {
                actions.push(CanvasAction::SelectNode(nid));
            }
            ui.label(RichText::new(port).monospace().size(11.5).color(p.fg_dim));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(ip).monospace().size(11.5).color(p.readable_accent(p.primary)));
            });
        });
    }

    // ---- Quality ----
    section_heading(ui, p, "LINK QUALITY");
    kv_grid(ui, &format!("insp_lq_{lid}"), |ui| {
        let imp = &link.impairment;
        kv_row(ui, p, "Delay", RichText::new(format!("{} ms", imp.delay_ms)).monospace().color(p.fg));
        kv_row(ui, p, "Jitter", RichText::new(format!("{} ms", imp.jitter_ms)).monospace().color(p.fg));
        kv_row(ui, p, "Loss", RichText::new(format!("{:.1} %", imp.loss_pct)).monospace().color(p.fg));
        kv_row(ui, p, "Bandwidth", RichText::new(format!("{} Mbps", imp.bandwidth_mbps)).monospace().color(p.fg));
        let mtu_col = if imp.mtu != 1500 {
            p.readable_accent(p.warn)
        } else {
            p.fg
        };
        let mtu_lbl = if imp.mtu >= 9000 {
            format!("{} B (Jumbo)", imp.mtu)
        } else {
            format!("{} B", imp.mtu)
        };
        kv_row(ui, p, "MTU", RichText::new(mtu_lbl).monospace().color(mtu_col));
    });

    // ---- Live L2Fabric Telemetry ----
    if c.lab.mode == LabMode::RealQemu
        || link.traffic_kbps > 0.0
        || link.live_packets_total > 0
        || link.live_drops_total > 0
    {
        section_heading(ui, p, "LIVE FABRIC TELEMETRY");
        kv_grid(ui, &format!("insp_telem_{lid}"), |ui| {
            let util_pct = (link.utilization_ratio() * 100.0).min(100.0);
            let rate_col = if link.live_drops_total > 0 || util_pct >= 85.0 {
                p.readable_accent(p.danger)
            } else if util_pct >= 55.0 {
                p.readable_accent(p.warn)
            } else if link.traffic_kbps >= 0.5 {
                p.readable_accent(p.accent)
            } else {
                p.fg_dim
            };
            kv_row(
                ui,
                p,
                "Throughput",
                RichText::new(format!("{} ({:.1}%)", link.format_rate_label(), util_pct))
                    .monospace()
                    .color(rate_col),
            );
            kv_row(
                ui,
                p,
                "Packet Rate",
                RichText::new(format!("{:.1} pps", link.live_pps)).monospace().color(p.fg),
            );
            let bytes_lbl = if link.live_bytes_total >= 1024 * 1024 {
                format!("{:.2} MB", link.live_bytes_total as f64 / (1024.0 * 1024.0))
            } else if link.live_bytes_total >= 1024 {
                format!("{:.1} KB", link.live_bytes_total as f64 / 1024.0)
            } else {
                format!("{} B", link.live_bytes_total)
            };
            kv_row(
                ui,
                p,
                "Total",
                RichText::new(format!("{} frames · {bytes_lbl}", link.live_packets_total))
                    .monospace()
                    .color(p.fg_muted),
            );
            kv_row(
                ui,
                p,
                "Drops",
                RichText::new(format!("{} frames", link.live_drops_total)).monospace().color(
                    if link.live_drops_total > 0 {
                        p.readable_accent(p.danger)
                    } else {
                        p.fg_dim
                    },
                ),
            );
        });
    }

    // ---- Tools ----
    section_heading(ui, p, "TOOLS");
    let cap_on = c.active_captures.contains(&CaptureTarget::Cable(lid));
    let (ws_lbl, ws_kind) = if cap_on {
        ("Stop Wireshark", BtnKind::Danger)
    } else {
        ("Open in Wireshark", BtnKind::Primary)
    };
    if icon_action_button(ui, p, UiIcon::Capture, ws_lbl, None, ws_kind, true).clicked() {
        actions.push(CanvasAction::ToggleWiresharkCable(lid));
    }
    ui.add_space(SP_XS);
    ui.columns(2, |cols| {
        if icon_action_button(&mut cols[0], p, UiIcon::Capture, "Packet Cap", Some(p.info), BtnKind::Ghost, true)
            .on_hover_text("Open built-in Packet Capture viewer")
            .clicked()
        {
            actions.push(CanvasAction::OpenPacketCapture(lid));
        }
        if icon_action_button(&mut cols[1], p, UiIcon::Zap, "Chaos Test", Some(p.warn), BtnKind::Ghost, true)
            .on_hover_text("Inject cut / failover / packet loss chaos on this link")
            .clicked()
        {
            actions.push(CanvasAction::OpenChaosTester(Some(lid)));
        }
    });
    if link.fiber {
        ui.add_space(SP_XS);
        if icon_action_button(
            ui,
            p,
            UiIcon::Fiber,
            "Fiber Properties",
            Some(Color32::from_rgb(0xEA, 0xB3, 0x08)),
            BtnKind::Ghost,
            true,
        )
        .clicked()
        {
            actions.push(CanvasAction::OpenFiberModal(lid));
        }
    }

    ui.add_space(SP_M);
    if icon_action_button(ui, p, UiIcon::Trash, "Delete Cable", None, BtnKind::Danger, true).clicked() {
        actions.push(CanvasAction::DeleteLink(lid));
    }
    ui.add_space(SP_M);
}

// =============================================================================
// Lab summary (nothing selected)
// =============================================================================

fn render_lab_summary(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    c: &InspectorCtx,
    actions: &mut Vec<CanvasAction>,
) {
    let lab = c.lab;
    ui.label(RichText::new(&lab.name).size(16.0).strong().color(p.fg));
    ui.add_space(SP_XS);
    ui.horizontal_wrapped(|ui| {
        if lab.running {
            status_dot_pill(ui, p, "Lab Running", p.accent, true);
        } else {
            status_dot_pill(ui, p, "Lab Stopped", p.fg_dim, false);
        }
        let (mode_lbl, mode_col) = if lab.mode == LabMode::RealQemu {
            ("Real VM", p.violet)
        } else {
            ("Simulation", p.info)
        };
        soft_badge(ui, p, mode_lbl, mode_col);
    });
    ui.add_space(SP_M);

    let (lbl, kind, ic) = if lab.running {
        ("Stop Lab", BtnKind::Danger, UiIcon::Power)
    } else {
        ("Start Lab", BtnKind::Primary, UiIcon::Play)
    };
    if icon_action_button(ui, p, ic, lbl, None, kind, true).clicked() {
        actions.push(CanvasAction::ToggleLabPower);
    }

    // Active IT/NOC Ticket Tracker or Blueprint Mission Guide
    if lab.ticket.is_some() || lab.course.is_some() {
        ui.add_space(SP_M);
        render_ticket_or_course_panel(ui, p, c, actions);
    }

    section_heading(ui, p, "OVERVIEW");
    kv_grid(ui, "insp_lab_overview", |ui| {
        kv_row(ui, p, "Devices", RichText::new(lab.nodes.len().to_string()).monospace().color(p.fg));
        kv_row(ui, p, "Cables", RichText::new(lab.links.len().to_string()).monospace().color(p.fg));
        kv_row(ui, p, "Floors", RichText::new(lab.floor_count().to_string()).monospace().color(p.fg));
        kv_row(
            ui,
            p,
            "Running",
            RichText::new(format!("{} / {}", lab.running_count(), lab.nodes.len())).monospace().color(p.fg),
        );
        kv_row(ui, p, "Total RAM", RichText::new(format!("{} MB", lab.total_ram_mb())).monospace().color(p.fg));
        if lab.mode == LabMode::RealQemu {
            kv_row(ui, p, "QEMU VMs", RichText::new(c.qemu.running_count().to_string()).monospace().color(p.fg));
            kv_row(ui, p, "Docker", RichText::new(c.docker.running_count().to_string()).monospace().color(p.fg));
        }
        if !c.chaos_badges.is_empty() {
            kv_row(
                ui,
                p,
                "Chaos faults",
                RichText::new(c.chaos_badges.len().to_string()).monospace().color(p.readable_accent(p.danger)),
            );
        }
        if !c.active_captures.is_empty() {
            kv_row(
                ui,
                p,
                "Live captures",
                RichText::new(c.active_captures.len().to_string()).monospace().color(p.readable_accent(p.info)),
            );
        }
    });

    section_heading(ui, p, "QUICK ACTIONS");
    if icon_action_button(ui, p, UiIcon::Plus, "Add Device", Some(p.primary), BtnKind::Neutral, true).clicked() {
        actions.push(CanvasAction::OpenAddNodeModal);
    }
    ui.add_space(SP_XS);
    ui.columns(2, |cols| {
        if icon_action_button(&mut cols[0], p, UiIcon::Grid, "VLSM / IPAM", Some(p.info), BtnKind::Ghost, true).clicked() {
            actions.push(CanvasAction::OpenSubnetPlanner);
        }
        if icon_action_button(&mut cols[1], p, UiIcon::Zap, "Chaos Test", Some(p.warn), BtnKind::Ghost, true).clicked() {
            actions.push(CanvasAction::OpenChaosTester(None));
        }
    });
    ui.add_space(SP_XS);
    ui.columns(2, |cols| {
        if icon_action_button(&mut cols[0], p, UiIcon::Gauge, "Traffic iperf3", Some(p.accent), BtnKind::Ghost, true).clicked() {
            actions.push(CanvasAction::OpenTrafficGen(None));
        }
        if icon_action_button(&mut cols[1], p, UiIcon::Save, "Snapshot", Some(p.primary), BtnKind::Ghost, true).clicked() {
            actions.push(CanvasAction::TakeSnapshot);
        }
    });
    ui.add_space(SP_XS);
    ui.columns(2, |cols| {
        if icon_action_button(&mut cols[0], p, UiIcon::Layers, "Add Floor", Some(p.violet), BtnKind::Ghost, true).clicked() {
            actions.push(CanvasAction::AddFloor);
        }
        if icon_action_button(&mut cols[1], p, UiIcon::Cube, "3D View", Some(p.violet), BtnKind::Ghost, true)
            .on_hover_text("Switch to 3D Building Perspective")
            .clicked()
        {
            actions.push(CanvasAction::SetViewMode(crate::ui::view_3d::CanvasViewMode::Mode3D));
        }
    });
    ui.add_space(SP_XS);
    ui.columns(2, |cols| {
        if icon_action_button(&mut cols[0], p, UiIcon::Plus, "Add Zone", Some(p.fg_muted), BtnKind::Ghost, true).clicked() {
            actions.push(CanvasAction::OpenAddZoneModal);
        }
        if icon_action_button(&mut cols[1], p, UiIcon::FileText, "Save Ticket", Some(p.info), BtnKind::Ghost, true)
            .on_hover_text("Package this lab into a custom External YAML Ticket or Blueprint")
            .clicked()
        {
            actions.push(CanvasAction::OpenTicketBuilder);
        }
    });

    ui.add_space(SP_M);
    caption(ui, p, "Click a device/cable to inspect, Shift+Drag to multi-select, or Ctrl+Z to undo.");
}

// =============================================================================
// Multi-Selection Group Inspector
// =============================================================================

fn render_multi_select_inspector(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    c: &InspectorCtx,
    actions: &mut Vec<CanvasAction>,
) {
    let mut ids: Vec<u32> = c
        .selected_nodes
        .iter()
        .copied()
        .filter(|id| c.lab.node(*id).is_some())
        .collect();
    ids.sort_unstable();

    ui.label(
        RichText::new(format!("{} Devices Selected", ids.len()))
            .size(16.0)
            .strong()
            .color(p.fg),
    );
    ui.label(
        RichText::new("Drag any selected node on the canvas to move the whole group together.")
            .size(11.5)
            .color(p.fg_dim),
    );
    ui.add_space(SP_S);

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(5.0, 5.0);
        for &id in &ids {
            if let Some(n) = c.lab.node(id) {
                soft_badge(ui, p, &n.name, p.primary);
            }
        }
    });

    section_heading(ui, p, "GROUP ALIGNMENT");
    ui.columns(2, |cols| {
        if icon_action_button(&mut cols[0], p, UiIcon::AlignRow, "Align Row", Some(p.primary), BtnKind::Neutral, true)
            .on_hover_text("Align all selected devices into one horizontal row")
            .clicked()
        {
            actions.push(CanvasAction::AlignNodes {
                node_ids: ids.clone(),
                horizontal: true,
            });
        }
        if icon_action_button(&mut cols[1], p, UiIcon::AlignCol, "Align Column", Some(p.primary), BtnKind::Neutral, true)
            .on_hover_text("Align all selected devices into one vertical column")
            .clicked()
        {
            actions.push(CanvasAction::AlignNodes {
                node_ids: ids.clone(),
                horizontal: false,
            });
        }
    });

    if c.lab.floor_count() > 1 {
        section_heading(ui, p, "MOVE ALL TO FLOOR");
        ui.horizontal_wrapped(|ui| {
            for fi in 0..c.lab.floor_count() {
                if crate::ui::theme::subtle_button(ui, p, &format!("F{}", fi + 1), false)
                    .on_hover_text(c.lab.floor_label(fi))
                    .clicked()
                {
                    actions.push(CanvasAction::SetNodesFloor {
                        node_ids: ids.clone(),
                        floor: fi,
                    });
                }
            }
        });
    }

    section_heading(ui, p, "GROUP POWER & ACTIONS");
    ui.columns(2, |cols| {
        if icon_action_button(&mut cols[0], p, UiIcon::Play, "Power On All", None, BtnKind::Primary, true).clicked() {
            actions.push(CanvasAction::PowerNodes {
                node_ids: ids.clone(),
                power_on: true,
            });
        }
        if icon_action_button(&mut cols[1], p, UiIcon::Power, "Power Off All", Some(p.danger), BtnKind::Neutral, true).clicked() {
            actions.push(CanvasAction::PowerNodes {
                node_ids: ids.clone(),
                power_on: false,
            });
        }
    });
    ui.add_space(SP_S);
    if icon_action_button(
        ui,
        p,
        UiIcon::Trash,
        &format!("Delete {} Selected Devices", ids.len()),
        None,
        BtnKind::Danger,
        true,
    )
    .clicked()
    {
        actions.push(CanvasAction::DeleteNodes(ids));
    }
}

// =============================================================================
// Active IT/NOC Ticket Tracker & Blueprint Guide
// =============================================================================

fn ticket_priority_color(p: &ThemePalette, pr: TicketPriority) -> Color32 {
    match pr {
        TicketPriority::P1Critical => p.danger,
        TicketPriority::P2High => p.warn,
        TicketPriority::P3Normal => p.info,
    }
}

/// Slim banner shown above a selected device/cable so the engineer can pop open the Floating Ticket Window in 1 click.
fn render_compact_ticket_banner(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    c: &InspectorCtx,
    actions: &mut Vec<CanvasAction>,
) {
    let Some(tkt) = &c.lab.ticket else {
        return;
    };
    let accent = if tkt.resolved {
        p.accent
    } else {
        ticket_priority_color(p, tkt.priority)
    };
    let passed = c.ticket_checks.iter().filter(|r| r.passed).count();
    let total = c.ticket_checks.len();

    egui::Frame::new()
        .fill(p.tint(accent, if p.is_dark() { 28 } else { 18 }))
        .stroke(Stroke::new(1.0_f32, p.tint(accent, if p.is_dark() { 110 } else { 85 })))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(9, 6))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{} · {}", tkt.ticket_id, tkt.priority.code()))
                        .size(11.5)
                        .strong()
                        .color(p.readable_accent(accent)),
                );
                if total > 0 {
                    ui.label(
                        RichText::new(format!("{passed}/{total}"))
                            .monospace()
                            .size(11.5)
                            .color(p.fg_muted),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button("Open Ticket")
                        .on_hover_text("Open the spacious Floating Ticket Window")
                        .clicked()
                    {
                        actions.push(CanvasAction::OpenTicketWindow);
                    }
                    if ui
                        .small_button("Verify")
                        .on_hover_text("Run automated ticket verification")
                        .clicked()
                    {
                        actions.push(CanvasAction::VerifyActiveTicket);
                        actions.push(CanvasAction::OpenTicketWindow);
                    }
                });
            });
        });
    ui.add_space(SP_S);
}

/// Calm, compact Active Ticket / Blueprint summary card inside the right Inspector.
/// Full complaint text, progressive hints, verification details, and Root Cause closure
/// live in the spacious Floating Ticket Window (`src/ticket_window.rs`).
fn render_ticket_or_course_panel(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    c: &InspectorCtx,
    actions: &mut Vec<CanvasAction>,
) {
    let lab = c.lab;
    if let Some(tkt) = &lab.ticket {
        let accent = if tkt.resolved {
            p.accent
        } else {
            ticket_priority_color(p, tkt.priority)
        };
        let passed_cnt = c.ticket_checks.iter().filter(|r| r.passed).count();
        let total_cnt = c.ticket_checks.len();

        egui::Frame::new()
            .fill(p.surface)
            .stroke(Stroke::new(1.2_f32, p.tint(accent, if p.is_dark() { 125 } else { 95 })))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(5.0, 4.0);
                    soft_badge(ui, p, &tkt.ticket_id, accent);
                    soft_badge(ui, p, tkt.priority.label(), ticket_priority_color(p, tkt.priority));
                    if tkt.resolved {
                        let lbl = match tkt.final_score {
                            Some(sc) => format!("RESOLVED · {sc} ({})", ticket_score_grade(sc)),
                            None => "RESOLVED".to_string(),
                        };
                        status_dot_pill(ui, p, &lbl, p.accent, true);
                    } else {
                        let sla_secs = (tkt.sla_minutes.max(1) as u32) * 60;
                        let elapsed = tkt.elapsed_secs.max(0.0) as u32;
                        let (sla_txt, sla_col) = if elapsed <= sla_secs {
                            let rem = sla_secs - elapsed;
                            (
                                format!("SLA {}", format_duration_mmss(rem)),
                                if rem * 4 <= sla_secs { p.warn } else { p.accent },
                            )
                        } else {
                            ("SLA BREACHED".to_string(), p.danger)
                        };
                        soft_badge(ui, p, &sla_txt, sla_col);
                        if total_cnt > 0 {
                            let all_ok = passed_cnt == total_cnt;
                            soft_badge(
                                ui,
                                p,
                                &format!("{passed_cnt}/{total_cnt} PASS"),
                                if all_ok { p.accent } else { p.danger },
                            );
                        }
                    }
                });
                ui.add_space(SP_XS);
                ui.label(
                    RichText::new(format!("{} · {}", tkt.department, tkt.symptom_tag))
                        .size(12.0)
                        .color(p.fg_muted),
                );
                ui.add_space(SP_S);
                ui.columns(2, |cols| {
                    if action_button(&mut cols[0], p, "Open Ticket", BtnKind::Primary, true).clicked() {
                        actions.push(CanvasAction::OpenTicketWindow);
                    }
                    if action_button(&mut cols[1], p, "Verify Fix", BtnKind::Neutral, true).clicked() {
                        actions.push(CanvasAction::VerifyActiveTicket);
                        actions.push(CanvasAction::OpenTicketWindow);
                    }
                });
            });
    } else if let Some(course) = &lab.course {
        egui::Frame::new()
            .fill(p.surface)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(5.0, 4.0);
                    soft_badge(ui, p, &course.code, p.primary);
                    soft_badge(ui, p, &course.level, p.info);
                });
                ui.add_space(SP_XS);
                ui.label(RichText::new(&course.title).size(12.5).strong().color(p.fg));
                ui.add_space(SP_S);
                if action_button(ui, p, "Open Blueprint Guide", BtnKind::Neutral, true).clicked() {
                    actions.push(CanvasAction::OpenTicketWindow);
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_engine_classifies_all_runtime_modes_accurately() {
        let mut printer = Node::new(1, "PRN1".to_string(), NodeKind::Printer, 0.0, 0.0, 1);
        // Simulation mode always reports Simulation regardless of flags
        assert_eq!(NodeEngine::of(&printer, LabMode::Simulation), NodeEngine::Simulation);

        // Built-in office engine by default in RealQemu mode
        assert_eq!(NodeEngine::of(&printer, LabMode::RealQemu), NodeEngine::BuiltInOffice);
        assert!(NodeEngine::BuiltInOffice.has_power());

        // Real QEMU VM mode for hybrid office device when a VM image is attached
        printer.vm_image_path = Some("/tmp/ubuntu-printer.qcow2".to_string());
        assert_eq!(NodeEngine::of(&printer, LabMode::RealQemu), NodeEngine::RealQemu);

        // Docker container mode takes precedence when docker_image is configured
        printer.vm_image_path = None;
        printer.docker_image = Some("labing/printer:latest".to_string());
        assert_eq!(NodeEngine::of(&printer, LabMode::RealQemu), NodeEngine::Docker);

        // Optical PON devices
        let olt = Node::new(2, "OLT1".to_string(), NodeKind::Olt, 0.0, 0.0, 4);
        assert_eq!(NodeEngine::of(&olt, LabMode::RealQemu), NodeEngine::OpticalPon);

        // Virtual L2 fabric hub/internet
        let hub = Node::new(3, "HUB1".to_string(), NodeKind::Hub, 0.0, 0.0, 8);
        assert_eq!(NodeEngine::of(&hub, LabMode::RealQemu), NodeEngine::VirtualFabric);
        assert!(!NodeEngine::VirtualFabric.has_power());
    }

    use crate::ui::test_support::run_frames;


    fn lab(mode: LabMode) -> (Lab, u32, u32, u32) {
        let mut lab = Lab::empty("i".into(), "Inspector".into(), String::new());
        lab.mode = mode;
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 0., 0., 4, 256, 1);
        let r2 = lab.add_node("R2".into(), NodeKind::Router, 300., 0., 4, 256, 1);
        let srv = lab.add_node("SRV1".into(), NodeKind::Server, 600., 0., 1, 128, 1);
        lab.node_mut(srv).unwrap().docker_image = Some("labing/server:latest".into());
        let a = lab.free_ports(r1)[0].clone();
        let b = lab.free_ports(r2)[0].clone();
        let link = lab.add_link(r1, a, r2, b).expect("link");
        (lab, r1, srv, link)
    }

    #[test]
    fn network_summary_counts_cabled_ports() {
        let (lab, r1, _, _) = lab(LabMode::Simulation);
        let n = lab.node(r1).unwrap();
        assert_eq!(network_summary(&lab, n), "4 ports · 1 cabled");
        let single = lab.node(3).unwrap();
        assert_eq!(network_summary(&lab, single), "1 port · 0 cabled");
    }

    #[test]
    fn inspector_renders_every_selection_kind_at_any_size() {
        let p = ThemePalette::for_mode(ThemeMode::Night);
        let qemu = QemuRuntimeManager::new();
        let docker = DockerRuntimeManager::new(std::env::temp_dir().join("labing-inspector-test"));
        let captures = HashSet::new();
        let badges = HashMap::new();
        for mode in [LabMode::Simulation, LabMode::RealQemu] {
            let (lab, r1, srv, link) = lab(mode);
            let none = HashSet::new();
            let pair: HashSet<u32> = [r1, srv].into_iter().collect();
            let cases: [(&str, Option<u32>, &HashSet<u32>, Option<u32>); 5] = [
                ("lab summary", None, &none, None),
                ("router", Some(r1), &none, None),
                ("docker server", Some(srv), &none, None),
                ("cable", None, &none, Some(link)),
                ("multi-select", Some(r1), &pair, None),
            ];
            for (name, node, many, cable) in cases {
                for (w, h) in [(720.0, 520.0), (1280.0, 800.0), (2560.0, 1440.0)] {
                    for open_start in [true, false] {
                        let mut open = open_start;
                        let mut actions = Vec::new();
                        let ictx = InspectorCtx {
                            lab: &lab,
                            qemu: &qemu,
                            docker: &docker,
                            active_captures: &captures,
                            chaos_badges: &badges,
                            ticket_checks: &[],
                            selected_node: node,
                            selected_nodes: many,
                            selected_link: cable,
                        };
                        run_frames(w, h, 3, |ctx| {
                            render_inspector_panel(ctx, &p, &ictx, &mut open, &mut actions);
                        });
                        assert_eq!(open, open_start, "{name} must not change visibility by itself ({mode:?} {w}x{h})");
                    }
                }
            }
        }
    }
}
