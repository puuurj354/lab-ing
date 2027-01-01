//! Interactive 2D Topology Canvas Renderer & Hit-Testing Engine.

use super::drawing::{
    dist_to_segment, draw_canvas_zone, draw_dashed_line, draw_grid, draw_node, draw_pill_label,
    draw_port_caption, draw_quadratic_curve, draw_rf_heatmap_layer, draw_rf_walk_links,
    infer_link_subnet, link_endpoints_screen, node_center_screen, node_exit_distance,
    node_screen_rect, zone_screen_rect,
};
use super::menus::{
    active_canvas_tool_banner, handle_canvas_primary_click, handle_canvas_secondary_click,
    handle_canvas_shortcuts, render_canvas_port_picker_and_context_menus,
};
use super::{CanvasAction, CanvasTool, CanvasViewState};
use crate::domain::model::{
    AddressIssue, IssueSeverity, Lab, LabMode, NodeKind, NodeState, RfWall, NODE_W,
};
use crate::domain::sim::{compute_routing_summary, is_link_operational};
use crate::infra::office_engine::{ActivityTone, OfficeCanvasActivity};
use crate::infra::pcap_capture::CaptureTarget;
use crate::infra::qemu_engine::QemuRuntimeManager;
use crate::ui::pro_tools::{rf_wall_color, ProToolsUiState};
use crate::ui::theme::{primary_button, ThemePalette};
use egui::{Color32, CornerRadius, FontId, Pos2, Rect, Sense, Stroke, Vec2};
use std::collections::{HashMap, HashSet};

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

    if view.needs_fit || view.fit_settle_frames > 0 {
        if view.fit_to_lab(lab, rect.size()) {
            view.needs_fit = false;
            if view.fit_settle_frames > 0 {
                view.fit_settle_frames -= 1;
                if view.fit_settle_frames > 0 {
                    ui.ctx().request_repaint();
                }
            }
        } else {
            ui.ctx().request_repaint();
        }
    }

    if let Some(id) = view.focus_node.take() {
        if let Some(n) = lab.node(id) {
            if view.active_floor.is_some_and(|f| f != n.floor) {
                view.active_floor = Some(n.floor);
            }
            view.cancel_auto_fit();
            let center = Vec2::new(n.x + super::NODE_W * 0.5, n.y + super::NODE_H * 0.5);
            view.pan = rect.size() * 0.5 - center * view.zoom;
        }
    }

    handle_canvas_shortcuts(ui, lab, view, pro, actions);

    // Zoom with scroll wheel centered on pointer
    if response.hovered() {
        let scroll = ui.input(|i| i.smooth_scroll_delta.y);
        if scroll.abs() > 0.5 {
            if let Some(pointer) = ui.input(|i| i.pointer.hover_pos()) {
                view.cancel_auto_fit();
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
        let pair = if l.a_node < l.b_node {
            (l.a_node, l.b_node)
        } else {
            (l.b_node, l.a_node)
        };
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
            if nrect.contains(pos) {
                Some(n.id)
            } else {
                None
            }
        })
    });

    // Hit-test links if no node hovered
    let hovered_link_id = if hovered_node_id.is_none() {
        pointer_pos.and_then(|pos| {
            if !rect.contains(pos) {
                return None;
            }
            lab.links.iter().find_map(|l| {
                let (p1, p2) = link_endpoints_screen(
                    lab,
                    l,
                    origin,
                    view,
                    *link_offsets.get(&l.id).unwrap_or(&0.0),
                )?;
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
                if handle.contains(pos) {
                    Some(z.id)
                } else {
                    None
                }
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
                let hdr = Rect::from_min_max(
                    zr.min,
                    Pos2::new(zr.max.x, zr.min.y + (26.0 * view.zoom).max(20.0)),
                );
                if hdr.contains(pos) {
                    Some(z.id)
                } else {
                    None
                }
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
            view.cancel_auto_fit();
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
                        actions.push(CanvasAction::OpenNativeTerminal {
                            node_id: nid,
                            ssh: false,
                        });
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
        handle_canvas_primary_click(
            lab,
            view,
            hovered_node_id,
            hovered_link_id,
            shift_held,
            actions,
        );
    }

    if secondary_clicked {
        if let Some(pos) = pointer_pos {
            handle_canvas_secondary_click(
                view,
                pos,
                hovered_node_id,
                hovered_link_id,
                hovered_zone_header,
            );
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
            draw_pill_label(
                &painter,
                mid,
                &lbl,
                col,
                p.surface,
                (9.0 * view.zoom * ls).clamp(8.0, 17.0),
            );
        }
    }
    if pro.rf_wall_tool_active {
        if let (Some(start_w), Some(cur_s)) = (pro.rf_wall_start_world, pointer_pos) {
            let a = view.world_to_screen(origin, start_w);
            painter.line_segment(
                [a, cur_s],
                Stroke::new(3.0_f32, rf_wall_color(pro.rf_wall_material)),
            );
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

        let util = link.utilization_ratio();
        let heatmap_col = if link.live_drops_total > 0 || util >= 0.85 {
            p.danger
        } else if util >= 0.55 {
            p.warn
        } else if util >= 0.15 || link.traffic_kbps >= 100.0 {
            p.info
        } else if link.traffic_kbps >= 0.5 {
            p.accent
        } else {
            p.blend(p.border_strong, p.info, 0.35)
        };

        let base_color = if !link.up {
            p.danger
        } else if let Some(iss) = issue {
            match iss.severity {
                IssueSeverity::Error => p.danger,
                IssueSeverity::Warning => p.warn,
            }
        } else if is_highlighted {
            p.accent
        } else if view.insights.traffic_heatmap && operational {
            heatmap_col
        } else if link.fiber {
            Color32::from_rgb(0xEA, 0xB3, 0x08)
        } else if link.impairment.is_impaired() {
            p.warn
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
            (2.2 + util.min(1.0) * 2.2).clamp(2.2, 4.4)
        } else {
            2.0_f32
        };

        if !link.up || link.impairment.is_impaired() {
            draw_dashed_line(&painter, p1, p2, 8.0, 5.0, Stroke::new(width, base_color));
        } else {
            painter.line_segment([p1, p2], Stroke::new(width, base_color));
        }

        // Animated traffic flow packets along operational links (speed & radius scale with real L2Fabric kbps!)
        if view.show.traffic_flow && operational {
            let dir_vec = p2 - p1;
            let len = dir_vec.length();
            if len > 40.0 {
                let rate_boost = (link.traffic_kbps / 5000.0).clamp(0.0, 0.85);
                let speed = if is_highlighted {
                    0.55 + rate_boost * 0.5
                } else if link.traffic_kbps >= 1.0 {
                    0.28 + rate_boost
                } else {
                    0.20
                };
                let phase = ((time_s as f32 * speed) + (link.id as f32 * 0.37)).fract();
                let dot_pos = p1 + dir_vec * phase;
                let dot_col = if is_highlighted {
                    p.accent
                } else if view.insights.traffic_heatmap && link.traffic_kbps >= 0.5 {
                    heatmap_col
                } else {
                    p.primary
                };
                let dot_r = if is_highlighted {
                    4.2
                } else if link.traffic_kbps >= 500.0 {
                    3.8
                } else {
                    2.8
                };
                painter.circle_filled(dot_pos, dot_r, dot_col);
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
            draw_pill_label(
                &painter,
                mid + Vec2::new(0.0, 14.0 * ls.min(1.3)),
                &txt,
                p.warn,
                p.surface,
                (9.8 * ls).clamp(8.5, 18.0),
            );
        }

        let ls = view.label_scale.clamp(0.80, 1.80);

        // Address issue indicator badge
        if let Some(iss) = issue {
            if link.up {
                let col = if iss.severity == IssueSeverity::Error {
                    p.danger
                } else {
                    p.warn
                };
                draw_pill_label(
                    &painter,
                    mid + Vec2::new(0.0, 13.0 * ls.min(1.3)),
                    "! Check IP",
                    col,
                    p.surface,
                    (9.5 * ls).clamp(8.5, 17.0),
                );
            }
        }

        // Live Wireshark capture indicator pill right on the cable midpoint (GNS3-style!)
        let is_ws_captured = active_captures.contains(&CaptureTarget::Cable(link.id));
        if is_ws_captured {
            let pulse = ((time_s * 2.4).sin() as f32 * 0.5 + 0.5).clamp(0.0, 1.0);
            let pill_col = p.blend(p.info, p.accent, pulse);
            draw_pill_label(
                &painter,
                mid - Vec2::new(0.0, 14.0 * ls.min(1.3)),
                "WIRESHARK",
                pill_col,
                p.surface,
                (9.2 * ls).clamp(8.5, 16.5),
            );
        }

        // Active Chaos countdown badge right on affected cable
        let chaos_badge = chaos_badges.get(&link.id);
        if let Some(lbl) = chaos_badge {
            let pulse = ((time_s * 3.0).sin() as f32 * 0.5 + 0.5).clamp(0.0, 1.0);
            let col = p.blend(p.danger, p.warn, pulse);
            let y_off = if is_ws_captured { 26.0 } else { 15.0 } * ls.min(1.3);
            draw_pill_label(
                &painter,
                mid + Vec2::new(0.0, y_off),
                lbl,
                col,
                p.surface,
                (9.2 * ls).clamp(8.5, 16.5),
            );
        }

        // Live L2Fabric / TrafficGen throughput badge on active cables
        let show_rate_badge = link.up
            && !is_ws_captured
            && chaos_badge.is_none()
            && (link.traffic_kbps >= 1.0
                || (view.insights.traffic_heatmap
                    && (link.traffic_kbps >= 0.5 || link.live_drops_total > 0)));
        if show_rate_badge {
            let rate_txt = link.format_rate_label();
            let rate_col = p.readable_accent(heatmap_col);
            draw_pill_label(
                &painter,
                mid - Vec2::new(0.0, 14.0 * ls.min(1.3)),
                &rate_txt,
                rate_col,
                p.surface,
                (9.2 * ls).clamp(8.5, 16.5),
            );
        }

        // Inter-floor riser badge on 2D cables connecting two different floors
        if let (Some(na), Some(nb)) = (lab.node(link.a_node), lab.node(link.b_node)) {
            if na.floor != nb.floor && link.up && !is_ws_captured && chaos_badge.is_none() && !show_rate_badge {
                let rtag = format!("F{} <-> F{}", na.floor + 1, nb.floor + 1);
                draw_pill_label(
                    &painter,
                    mid - Vec2::new(0.0, 13.0 * ls.min(1.3)),
                    &rtag,
                    p.readable_accent(p.violet),
                    p.surface,
                    (9.2 * ls).clamp(8.5, 16.5),
                );
            }
        }

        // Subnet label at midpoint
        if view.show.subnets
            && link.up
            && !link.impairment.is_impaired()
            && issue.is_none()
            && !is_ws_captured
            && chaos_badge.is_none()
        {
            if let Some(subnet) = infer_link_subnet(lab, link) {
                draw_pill_label(
                    &painter,
                    mid,
                    &subnet,
                    p.fg_dim,
                    p.canvas_bg,
                    (9.8 * view.zoom.clamp(0.85, 1.15) * ls).clamp(8.5, 18.5),
                );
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
            draw_pill_label(
                &painter,
                label_pos,
                &label,
                arc_col,
                p.surface,
                (9.4 * ls).clamp(8.5, 17.5),
            );
        }
    }

    // 5. Rubber-band cable preview when connecting
    if let CanvasTool::Connect {
        first: Some((a_id, _)),
        ..
    } = &view.tool
    {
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
        let is_selected =
            view.selected_node == Some(node.id) || view.selected_nodes.contains(&node.id);
        let is_hovered = hovered_node_id == Some(node.id);
        let is_tool_src = matches!(
            &view.tool,
            CanvasTool::Ping { source: Some(id) } | CanvasTool::Trace { source: Some(id) } if *id == node.id
        ) || matches!(
            &view.tool,
            CanvasTool::Connect { first: Some((id, _)), .. } if *id == node.id
        );
        let activity = if active_captures.contains(&CaptureTarget::WifiAp(node.id)) {
            Some(&wifi_cap_act)
        } else {
            activities.get(&node.id)
        };
        draw_node(
            &painter,
            node,
            origin,
            view,
            p,
            is_selected,
            is_hovered,
            is_tool_src,
            is_real_vm,
            activity,
            time_s,
        );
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
    if let Some(banner) = active_canvas_tool_banner(lab, view, pro) {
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
    let dev_word = if lab.nodes.len() == 1 {
        "device"
    } else {
        "devices"
    };
    let lnk_word = if lab.links.len() == 1 {
        "cable"
    } else {
        "cables"
    };
    let legend_text = format!(
        "{} {dev_word} · {} {lnk_word} · F Fit · C Connect · I Inspector · Del Remove",
        lab.nodes.len(),
        lab.links.len()
    );
    let lgalley = painter.layout_no_wrap(legend_text, FontId::proportional(11.0), p.fg_dim);
    let lrect = Rect::from_min_size(
        Pos2::new(
            legend_pos.x - lgalley.size().x - 18.0,
            legend_pos.y - lgalley.size().y - 8.0,
        ),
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

    // 11 & 12. Port picker popup + Right-Click Context Menus (shared with 3D View!)
    let port_anchor = match &view.tool {
        CanvasTool::Connect {
            picking_port_for: Some(target_nid),
            ..
        } => lab
            .node(*target_nid)
            .map(|n| node_center_screen(n, origin, view) + Vec2::new(24.0, -10.0)),
        _ => None,
    };
    render_canvas_port_picker_and_context_menus(
        ui.ctx(),
        p,
        lab,
        view,
        active_captures,
        port_anchor,
        actions,
    );
}
