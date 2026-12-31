//! Shared 2D & 3D Canvas Keyboard Shortcuts, Click Handlers, Port Picker & Right-Click Context Menus.

use super::drawing::draw_device_symbol_with_tag;
use super::{CanvasAction, CanvasContextMenu, CanvasTool, CanvasViewState};
use crate::domain::model::{Lab, LabMode, NodeKind, NodeState};
use crate::infra::pcap_capture::CaptureTarget;
use crate::infra::qemu_engine::QemuRuntimeManager;
use crate::ui::pro_tools::ProToolsUiState;
use crate::ui::theme::ThemePalette;
use crate::ui::ui_kit::{icon_menu_item, UiIcon};
use crate::ui::view_3d::CanvasViewMode;
use egui::{Color32, CornerRadius, Pos2, Sense, Stroke, Vec2};
use std::collections::HashSet;

/// Shared keyboard shortcuts for both 2D and 3D topology canvases.
pub(crate) fn handle_canvas_shortcuts(
    ui: &egui::Ui,
    lab: &Lab,
    view: &mut CanvasViewState,
    pro: &mut ProToolsUiState,
    actions: &mut Vec<CanvasAction>,
) {
    // Cancel active tool & clear multi-select on Escape
    if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
        view.tool = CanvasTool::Select;
        view.context_menu = None;
        view.marquee_start = None;
        view.selected_nodes.clear();
        view.selected_node = None;
        view.selected_link = None;
        pro.rf_wall_tool_active = false;
        pro.rf_wall_start_world = None;
    }

    // Power-user canvas shortcuts (only when no text box has keyboard focus)
    if !ui.ctx().wants_keyboard_input() {
        let (k_fit, k_reset_zoom, k_connect, k_insp, k_del, k_undo, k_redo, k_sel_all) =
            ui.input(|i| {
                let no_mods = !i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.command;
                let ctrl = i.modifiers.ctrl || i.modifiers.command;
                (
                    no_mods && i.key_pressed(egui::Key::F),
                    no_mods && i.key_pressed(egui::Key::Num0),
                    no_mods && i.key_pressed(egui::Key::C),
                    no_mods && i.key_pressed(egui::Key::I),
                    i.key_pressed(egui::Key::Delete) || i.key_pressed(egui::Key::Backspace),
                    ctrl && !i.modifiers.shift && i.key_pressed(egui::Key::Z),
                    ctrl && (i.key_pressed(egui::Key::Y)
                        || (i.modifiers.shift && i.key_pressed(egui::Key::Z))),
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
            view.request_fit();
        }
        if k_reset_zoom {
            if view.view_mode == CanvasViewMode::Mode3D {
                view.cam_3d.zoom = 0.72;
            } else {
                view.zoom = 1.0;
            }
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
}

/// Shared primary-click handler across 2D & 3D canvases (`Select`, `BoxSelect`, `Connect`, `Ping`, `Trace`).
pub(crate) fn handle_canvas_primary_click(
    lab: &Lab,
    view: &mut CanvasViewState,
    hovered_node_id: Option<u32>,
    hovered_link_id: Option<u32>,
    shift_held: bool,
    actions: &mut Vec<CanvasAction>,
) {
    view.context_menu = None;
    match &mut view.tool {
        CanvasTool::Select | CanvasTool::BoxSelect => {
            if let Some(nid) = hovered_node_id {
                if shift_held {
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
        CanvasTool::Connect {
            first,
            picking_port_for,
        } => {
            if let Some(nid) = hovered_node_id {
                if let Some((a_id, _)) = first.as_ref() {
                    if *a_id == nid {
                        *picking_port_for = None;
                        actions.push(CanvasAction::ShowToast(
                            "Pick a different destination device (Esc cancels)".to_string(),
                        ));
                    } else {
                        let free = lab.free_ports(nid);
                        if free.is_empty() {
                            actions.push(CanvasAction::ShowToast(
                                "No free ports on that device.".to_string(),
                            ));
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
                        actions.push(CanvasAction::ShowToast(
                            "No free ports on that device.".to_string(),
                        ));
                    } else if free.len() == 1 {
                        *first = Some((nid, free[0].clone()));
                        *picking_port_for = None;
                    } else {
                        *picking_port_for = Some(nid);
                    }
                }
            } else {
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

/// Shared right-click handler across 2D & 3D canvases for Node, Link, and Zone context menus.
pub(crate) fn handle_canvas_secondary_click(
    view: &mut CanvasViewState,
    pos: Pos2,
    hovered_node_id: Option<u32>,
    hovered_link_id: Option<u32>,
    hovered_zone_id: Option<u32>,
) {
    if let Some(nid) = hovered_node_id {
        if !view.selected_nodes.contains(&nid) {
            view.selected_nodes.clear();
            view.selected_nodes.insert(nid);
        }
        view.selected_node = Some(nid);
        view.selected_link = None;
        view.context_menu = Some(CanvasContextMenu::Node { node_id: nid, pos });
    } else if let Some(lid) = hovered_link_id {
        view.selected_nodes.clear();
        view.selected_link = Some(lid);
        view.selected_node = None;
        view.context_menu = Some(CanvasContextMenu::Link { link_id: lid, pos });
    } else if let Some(zid) = hovered_zone_id {
        view.context_menu = Some(CanvasContextMenu::Zone { zone_id: zid, pos });
    } else {
        view.context_menu = None;
    }
}

/// Shared active-tool HUD banner text for both 2D and 3D canvases.
pub(crate) fn active_canvas_tool_banner(
    lab: &Lab,
    view: &CanvasViewState,
    pro: &ProToolsUiState,
) -> Option<String> {
    if pro.rf_wall_tool_active {
        return Some(format!(
            "RF Wall mode ({}): click start & end points on floor (Esc to cancel)",
            pro.rf_wall_material.label()
        ));
    }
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
        CanvasTool::BoxSelect => Some(
            "Box Select mode: drag a rectangle around devices to select & move them together (Esc to cancel)"
                .to_string(),
        ),
        CanvasTool::Connect { first: None, .. } => {
            Some("Connect mode: click the first device to cable (Esc to cancel)".to_string())
        }
        CanvasTool::Connect {
            first: Some((nid, port)),
            ..
        } => {
            let name = lab.node(*nid).map(|n| n.name.as_str()).unwrap_or("?");
            Some(format!(
                "Connecting from {name}:{port} — click the second device (Esc to cancel)"
            ))
        }
        CanvasTool::Ping { source: None } => Some("Ping mode: click the source device".to_string()),
        CanvasTool::Ping { source: Some(nid) } => {
            let name = lab.node(*nid).map(|n| n.name.as_str()).unwrap_or("?");
            Some(format!("Ping from {name} — click the target device"))
        }
        CanvasTool::Trace { source: None } => {
            Some("Traceroute mode: click the source device".to_string())
        }
        CanvasTool::Trace { source: Some(nid) } => {
            let name = lab.node(*nid).map(|n| n.name.as_str()).unwrap_or("?");
            Some(format!("Trace from {name} — click the target device"))
        }
    }
}

/// Shared Connect-mode port picker popup and right-click Node/Link/Zone context menus for both 2D and 3D views.
pub(crate) fn render_canvas_port_picker_and_context_menus(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &Lab,
    view: &mut CanvasViewState,
    active_captures: &HashSet<CaptureTarget>,
    port_picker_anchor: Option<Pos2>,
    actions: &mut Vec<CanvasAction>,
) {
    let is_real_vm = lab.mode == LabMode::RealQemu;
    // 11. Port picker popup for Connect mode
    let mut picked_port_event: Option<(u32, String)> = None;
    if let (
        CanvasTool::Connect {
            picking_port_for: Some(target_nid),
            ..
        },
        Some(screen_pos),
    ) = (&view.tool, port_picker_anchor)
    {
        let target_nid = *target_nid;
        if let Some(node) = lab.node(target_nid) {
            let free = lab.free_ports(target_nid);
            let sr = ctx.screen_rect();
            let clamped = Pos2::new(
                screen_pos
                    .x
                    .clamp(sr.min.x + 8.0, (sr.max.x - 160.0).max(sr.min.x + 8.0)),
                screen_pos
                    .y
                    .clamp(sr.min.y + 8.0, (sr.max.y - 220.0).max(sr.min.y + 8.0)),
            );
            egui::Area::new(egui::Id::new("port_picker_popup"))
                .fixed_pos(clamped)
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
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
        if let CanvasTool::Connect {
            first,
            picking_port_for,
        } = &mut view.tool
        {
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
        let screen_r = ctx.screen_rect();
        let clamp_menu = |pos: Pos2, est_w: f32, est_h: f32| -> Pos2 {
            Pos2::new(
                pos.x.clamp(
                    screen_r.min.x + 8.0,
                    (screen_r.max.x - est_w - 8.0).max(screen_r.min.x + 8.0),
                ),
                pos.y.clamp(
                    screen_r.min.y + 8.0,
                    (screen_r.max.y - est_h - 8.0).max(screen_r.min.y + 8.0),
                ),
            )
        };
        match ctx_menu {
            CanvasContextMenu::Node { node_id, pos } => {
                if let Some(node) = lab.node(node_id) {
                    let menu_pos = clamp_menu(pos, 255.0, 380.0);
                    egui::Area::new(egui::Id::new("node_context_menu"))
                        .fixed_pos(menu_pos)
                        .order(egui::Order::Foreground)
                        .show(ctx, |ui| {
                            egui::Frame::new()
                                .fill(p.bg_elev)
                                .stroke(Stroke::new(1.0_f32, p.border_strong))
                                .corner_radius(CornerRadius::same(9))
                                .inner_margin(egui::Margin::same(6))
                                .show(ui, |ui| {
                                    ui.set_min_width(235.0);
                                    ui.horizontal(|ui| {
                                        let (ir, _) = ui.allocate_exact_size(
                                            Vec2::new(22.0, 18.0),
                                            Sense::hover(),
                                        );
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
                                            egui::RichText::new(format!(
                                                "{} · {}",
                                                node.name,
                                                node.kind.label()
                                            ))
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
                                        let is_desktop_pc =
                                            QemuRuntimeManager::is_desktop_node(node);
                                        if is_office {
                                            if ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Monitor,
                                                "Open Device Panel",
                                                false,
                                            ) {
                                                actions.push(CanvasAction::OpenOfficePanel(node_id));
                                                close_menu = true;
                                            }
                                            if ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Key,
                                                "Login & Access Info…",
                                                false,
                                            ) {
                                                actions.push(CanvasAction::ShowLoginInfo(node_id));
                                                close_menu = true;
                                            }
                                        } else if is_fiber {
                                            if node.kind.has_console()
                                                && ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Terminal,
                                                    "Open OLT / ONU Console",
                                                    false,
                                                )
                                            {
                                                actions.push(CanvasAction::OpenConsole(node_id));
                                                close_menu = true;
                                            }
                                        } else if is_docker {
                                            if node.state == NodeState::Running {
                                                if ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Terminal,
                                                    "In-App Console (Tab)",
                                                    false,
                                                ) {
                                                    actions.push(CanvasAction::OpenRealConsole(
                                                        node_id,
                                                    ));
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Ssh,
                                                    "Pop-Out Docker Shell",
                                                    false,
                                                ) {
                                                    actions.push(CanvasAction::OpenNativeTerminal {
                                                        node_id,
                                                        ssh: false,
                                                    });
                                                    close_menu = true;
                                                }
                                            } else if ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Play,
                                                "Start & Open Shell",
                                                false,
                                            ) {
                                                actions.push(CanvasAction::BootAndOpenTerminal(
                                                    node_id,
                                                ));
                                                close_menu = true;
                                            }
                                            if ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Sliders,
                                                "Configure IP & ZTP…",
                                                false,
                                            ) {
                                                actions.push(CanvasAction::OpenQuickConfig(node_id));
                                                close_menu = true;
                                            }
                                            if node.state == NodeState::Running
                                                && ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Zap,
                                                    "Push ZTP Config Now",
                                                    false,
                                                )
                                            {
                                                actions.push(CanvasAction::PushZtpNow(node_id));
                                                close_menu = true;
                                            }
                                            if ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Key,
                                                "Login & Access Info…",
                                                false,
                                            ) {
                                                actions.push(CanvasAction::ShowLoginInfo(node_id));
                                                close_menu = true;
                                            }
                                        } else if is_vm {
                                            if node.state == NodeState::Running {
                                                if is_desktop_pc
                                                    && ctx_menu_item(
                                                        ui,
                                                        p,
                                                        UiIcon::Monitor,
                                                        "Open Desktop",
                                                        false,
                                                    )
                                                {
                                                    actions
                                                        .push(CanvasAction::OpenDesktop(node_id));
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Terminal,
                                                    "In-App Serial Console (Tab)",
                                                    false,
                                                ) {
                                                    actions.push(CanvasAction::OpenRealConsole(
                                                        node_id,
                                                    ));
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Terminal,
                                                    "Pop-Out Terminal",
                                                    false,
                                                ) {
                                                    actions.push(CanvasAction::OpenNativeTerminal {
                                                        node_id,
                                                        ssh: false,
                                                    });
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Ssh,
                                                    "Open SSH",
                                                    false,
                                                ) {
                                                    actions.push(CanvasAction::OpenNativeTerminal {
                                                        node_id,
                                                        ssh: true,
                                                    });
                                                    close_menu = true;
                                                }
                                            } else {
                                                if is_desktop_pc
                                                    && ctx_menu_item(
                                                        ui,
                                                        p,
                                                        UiIcon::Monitor,
                                                        "Start & Open Desktop",
                                                        false,
                                                    )
                                                {
                                                    actions.push(CanvasAction::BootAndOpenDesktop(
                                                        node_id,
                                                    ));
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Play,
                                                    "Start & Open Terminal",
                                                    false,
                                                ) {
                                                    actions.push(CanvasAction::BootAndOpenTerminal(
                                                        node_id,
                                                    ));
                                                    close_menu = true;
                                                }
                                            }
                                            if ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Sliders,
                                                "Configure IP & ZTP…",
                                                false,
                                            ) {
                                                actions.push(CanvasAction::OpenQuickConfig(node_id));
                                                close_menu = true;
                                            }
                                            if node.state == NodeState::Running
                                                && ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Zap,
                                                    "Push ZTP Config Now",
                                                    false,
                                                )
                                            {
                                                actions.push(CanvasAction::PushZtpNow(node_id));
                                                close_menu = true;
                                            }
                                            if ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Key,
                                                "Login & Access Info…",
                                                false,
                                            ) {
                                                actions.push(CanvasAction::ShowLoginInfo(node_id));
                                                close_menu = true;
                                            }
                                        } else if ctx_menu_item(
                                            ui,
                                            p,
                                            UiIcon::Info,
                                            "Device Info…",
                                            false,
                                        ) {
                                            actions.push(CanvasAction::ShowLoginInfo(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, UiIcon::Edit, "Rename…", false) {
                                            actions.push(CanvasAction::OpenRenameNode(node_id));
                                            close_menu = true;
                                        }
                                        if !matches!(node.kind, NodeKind::Hub | NodeKind::Internet)
                                            && !node.kind.is_fiber_device()
                                            && ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Cpu,
                                                "Change Engine / Image…",
                                                false,
                                            )
                                        {
                                            actions.push(CanvasAction::OpenEditEngine(node_id));
                                            close_menu = true;
                                        }
                                        if node.kind == NodeKind::Switch
                                            && node.vm_image_path.is_none()
                                            && ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Layers,
                                                "Configure VLAN / Ports…",
                                                false,
                                            )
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
                                                UiIcon::Power
                                            } else {
                                                UiIcon::Play
                                            };
                                            if ctx_menu_item(ui, p, pwr_icon, pwr_lbl, false) {
                                                actions
                                                    .push(CanvasAction::NodePowerToggle(node_id));
                                                close_menu = true;
                                            }
                                        } else if is_docker {
                                            ui.separator();
                                            if node.state == NodeState::Running {
                                                if ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Refresh,
                                                    "Restart Container",
                                                    false,
                                                ) {
                                                    actions.push(CanvasAction::NodeReboot(node_id));
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Power,
                                                    "Stop Container",
                                                    true,
                                                ) {
                                                    actions.push(CanvasAction::NodePowerToggle(
                                                        node_id,
                                                    ));
                                                    close_menu = true;
                                                }
                                            } else if ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Play,
                                                "Start Container",
                                                false,
                                            ) {
                                                actions
                                                    .push(CanvasAction::NodePowerToggle(node_id));
                                                close_menu = true;
                                            }
                                            if ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Wipe,
                                                "Reset Storage",
                                                false,
                                            ) {
                                                actions.push(CanvasAction::NodeWipe(node_id));
                                                close_menu = true;
                                            }
                                        } else if is_vm {
                                            ui.separator();
                                            if node.state == NodeState::Running {
                                                if ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Power,
                                                    "Shut Down",
                                                    false,
                                                ) {
                                                    actions.push(
                                                        CanvasAction::NodeGracefulShutdown(node_id),
                                                    );
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Refresh,
                                                    "Restart",
                                                    false,
                                                ) {
                                                    actions.push(CanvasAction::NodeReboot(node_id));
                                                    close_menu = true;
                                                }
                                                if ctx_menu_item(
                                                    ui,
                                                    p,
                                                    UiIcon::Power,
                                                    "Force Power Off",
                                                    true,
                                                ) {
                                                    actions.push(CanvasAction::NodePowerToggle(
                                                        node_id,
                                                    ));
                                                    close_menu = true;
                                                }
                                            } else if ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Play,
                                                "Start VM",
                                                false,
                                            ) {
                                                actions
                                                    .push(CanvasAction::NodePowerToggle(node_id));
                                                close_menu = true;
                                            }
                                            if ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Wipe,
                                                "Reset Disk",
                                                false,
                                            ) {
                                                actions.push(CanvasAction::NodeWipe(node_id));
                                                close_menu = true;
                                            }
                                        }
                                    } else {
                                        if node.kind == NodeKind::Proxmox
                                            && ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Monitor,
                                                "Open Proxmox UI (:8006)",
                                                false,
                                            )
                                        {
                                            actions.push(CanvasAction::OpenProxmoxPanel(node_id));
                                            close_menu = true;
                                        }
                                        if node.kind.is_office_device()
                                            && ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Monitor,
                                                "Open Device Panel",
                                                false,
                                            )
                                        {
                                            actions.push(CanvasAction::OpenOfficePanel(node_id));
                                            close_menu = true;
                                        }
                                        if node.kind == NodeKind::Pc
                                            && ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Monitor,
                                                "Open Desktop",
                                                false,
                                            )
                                        {
                                            actions.push(CanvasAction::OpenDesktop(node_id));
                                            close_menu = true;
                                        }
                                        if node.kind.has_console()
                                            && ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Terminal,
                                                "Open Console",
                                                false,
                                            )
                                        {
                                            actions.push(CanvasAction::OpenConsole(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(
                                            ui,
                                            p,
                                            UiIcon::Key,
                                            "Login & Access Info…",
                                            false,
                                        ) {
                                            actions.push(CanvasAction::ShowLoginInfo(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(
                                            ui,
                                            p,
                                            UiIcon::Route,
                                            "Routes & Addresses",
                                            false,
                                        ) {
                                            actions.push(CanvasAction::InspectNode(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(
                                            ui,
                                            p,
                                            UiIcon::Sliders,
                                            "Configure IP / OSPF…",
                                            false,
                                        ) {
                                            actions.push(CanvasAction::OpenQuickConfig(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, UiIcon::Edit, "Rename…", false) {
                                            actions.push(CanvasAction::OpenRenameNode(node_id));
                                            close_menu = true;
                                        }
                                        if !matches!(node.kind, NodeKind::Hub | NodeKind::Internet)
                                            && !node.kind.is_fiber_device()
                                            && ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Cpu,
                                                "Change Engine / Image…",
                                                false,
                                            )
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
                                            UiIcon::Power
                                        } else {
                                            UiIcon::Play
                                        };
                                        if ctx_menu_item(ui, p, pwr_icon, pwr_lbl, false) {
                                            actions.push(CanvasAction::NodePowerToggle(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(ui, p, UiIcon::Refresh, "Restart", false) {
                                            actions.push(CanvasAction::NodeReboot(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(
                                            ui,
                                            p,
                                            UiIcon::Wipe,
                                            "Reset Config",
                                            false,
                                        ) {
                                            actions.push(CanvasAction::NodeWipe(node_id));
                                            close_menu = true;
                                        }
                                    }
                                    ui.separator();
                                    // SILAB Pro contextual actions (Wi-Fi RF, FTTH PON, Pentest Nmap)
                                    if node.kind.is_fiber_device() {
                                        if ctx_menu_item(
                                            ui,
                                            p,
                                            UiIcon::Fiber,
                                            "PON Optical Status…",
                                            false,
                                        ) {
                                            actions.push(CanvasAction::OpenPonStatus(node_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(
                                            ui,
                                            p,
                                            UiIcon::Fiber,
                                            "OTDR Optical Trace…",
                                            false,
                                        ) {
                                            actions.push(CanvasAction::OpenPonOtdr(
                                                if node.kind == NodeKind::Onu {
                                                    Some(node_id)
                                                } else {
                                                    None
                                                },
                                            ));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(
                                            ui,
                                            p,
                                            UiIcon::Sliders,
                                            "PON Settings…",
                                            false,
                                        ) {
                                            actions.push(CanvasAction::OpenPonSettings(node_id));
                                            close_menu = true;
                                        }
                                        ui.separator();
                                    }
                                    if matches!(
                                        node.kind,
                                        NodeKind::WifiAp | NodeKind::Pc | NodeKind::Router
                                    ) {
                                        if node.kind == NodeKind::WifiAp {
                                            let cap_on = active_captures
                                                .contains(&CaptureTarget::WifiAp(node_id));
                                            let ws_lbl = if cap_on {
                                                "Stop WiFi Wireshark Capture"
                                            } else {
                                                "Capture WiFi in Wireshark (802.11)"
                                            };
                                            if ctx_menu_item(ui, p, UiIcon::Wifi, ws_lbl, cap_on) {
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
                                                    UiIcon::Capture,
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
                                            if ctx_menu_item(
                                                ui,
                                                p,
                                                UiIcon::Wifi,
                                                "RF Heatmap & Walls…",
                                                false,
                                            ) {
                                                actions.push(CanvasAction::OpenRfWorld);
                                                close_menu = true;
                                            }
                                        }
                                        if ctx_menu_item(
                                            ui,
                                            p,
                                            UiIcon::Sliders,
                                            "Antenna & RF Power…",
                                            false,
                                        ) {
                                            actions.push(CanvasAction::OpenRfAntenna(node_id));
                                            close_menu = true;
                                        }
                                    }
                                    if !node.kind.is_l2_transparent()
                                        && node.kind != NodeKind::Internet
                                        && ctx_menu_item(
                                            ui,
                                            p,
                                            UiIcon::Radar,
                                            "Nmap Security Scanner…",
                                            false,
                                        )
                                    {
                                        actions.push(CanvasAction::OpenNmap(Some(node_id)));
                                        close_menu = true;
                                    }
                                    ui.separator();
                                    if ctx_menu_item(ui, p, UiIcon::Trash, "Delete Device", true) {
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
                        .show(ctx, |ui| {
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
                                    let toggle_txt = if link.up {
                                        "Unplug Cable"
                                    } else {
                                        "Plug In Cable"
                                    };
                                    if ctx_menu_item(ui, p, UiIcon::Cable, toggle_txt, false) {
                                        actions.push(CanvasAction::ToggleLinkUp(link_id));
                                        close_menu = true;
                                    }
                                    if ctx_menu_item(
                                        ui,
                                        p,
                                        UiIcon::Sliders,
                                        "Link Quality (Delay / Loss)…",
                                        false,
                                    ) {
                                        actions.push(CanvasAction::OpenLinkImpairment(link_id));
                                        close_menu = true;
                                    }
                                    if ctx_menu_item(
                                        ui,
                                        p,
                                        UiIcon::Zap,
                                        "Chaos / Failover Test…",
                                        false,
                                    ) {
                                        actions
                                            .push(CanvasAction::OpenChaosTester(Some(link_id)));
                                        close_menu = true;
                                    }
                                    if link.fiber {
                                        if ctx_menu_item(
                                            ui,
                                            p,
                                            UiIcon::Fiber,
                                            "Fiber Properties (km / bends)…",
                                            false,
                                        ) {
                                            actions.push(CanvasAction::OpenFiberModal(link_id));
                                            close_menu = true;
                                        }
                                        if ctx_menu_item(
                                            ui,
                                            p,
                                            UiIcon::Fiber,
                                            "OTDR Optical Trace…",
                                            false,
                                        ) {
                                            actions.push(CanvasAction::OpenPonOtdr(None));
                                            close_menu = true;
                                        }
                                    }
                                    let ws_on =
                                        active_captures.contains(&CaptureTarget::Cable(link_id));
                                    let ws_txt = if ws_on {
                                        "Stop Wireshark Capture"
                                    } else {
                                        "Start Wireshark Capture"
                                    };
                                    if ctx_menu_item(ui, p, UiIcon::Capture, ws_txt, ws_on) {
                                        actions.push(CanvasAction::ToggleWiresharkCable(link_id));
                                        close_menu = true;
                                    }
                                    if ctx_menu_item(
                                        ui,
                                        p,
                                        UiIcon::Capture,
                                        "Packet Capture (Built-in)",
                                        false,
                                    ) {
                                        actions.push(CanvasAction::OpenPacketCapture(link_id));
                                        close_menu = true;
                                    }
                                    ui.separator();
                                    if ctx_menu_item(ui, p, UiIcon::Trash, "Delete Cable", true) {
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
                        .show(ctx, |ui| {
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
                                    if ctx_menu_item(ui, p, UiIcon::Edit, "Edit Zone…", false) {
                                        actions.push(CanvasAction::OpenEditZoneModal(zone_id));
                                        close_menu = true;
                                    }
                                    if ctx_menu_item(ui, p, UiIcon::Trash, "Delete Zone", true) {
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

fn ctx_menu_item(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    icon: UiIcon,
    label: &str,
    is_danger: bool,
) -> bool {
    let icon_col = match icon {
        UiIcon::Monitor | UiIcon::Cpu | UiIcon::Refresh | UiIcon::Wifi => p.violet,
        UiIcon::Terminal | UiIcon::Play | UiIcon::Gauge => p.accent,
        UiIcon::Ssh | UiIcon::Info | UiIcon::Route | UiIcon::Download | UiIcon::Server => p.info,
        UiIcon::Key | UiIcon::Zap | UiIcon::Radar => p.warn,
        UiIcon::Fiber => Color32::from_rgb(0xEA, 0xB3, 0x08),
        UiIcon::Sliders | UiIcon::Capture | UiIcon::Layers | UiIcon::Save => p.primary,
        _ => p.fg_dim,
    };
    icon_menu_item(ui, p, icon, icon_col, label, is_danger)
}
