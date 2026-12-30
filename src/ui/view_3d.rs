//! Interactive 3D Multi-Floor Isometric Building Topology Renderer.
//!
//! Renders stacked translucent architectural floor slabs, 3D room zones, extruded RF obstacle
//! walls, 3D hardware chassis blocks, Wi-Fi RF rings, same-floor cables, and vertical inter-floor
//! riser shafts using pure `egui::Painter` vector geometry at 60 FPS with zero GPU dependencies.

use crate::ui::canvas::{zone_accent_color, CanvasAction, CanvasViewState, NODE_H, NODE_W};
use crate::domain::model::*;
use crate::infra::pcap_capture::CaptureTarget;
use crate::ui::pro_tools::rf_wall_color;
use crate::infra::qemu_engine::QemuRuntimeManager;
use crate::domain::sim::is_link_operational;
use crate::ui::theme::{subtle_button, ThemePalette};
use egui::{Align2, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Shape, Stroke, Vec2};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanvasViewMode {
    Mode2D,
    Mode3D,
}

/// Interactive 3D orbital camera state for the multi-floor building view.
#[derive(Debug, Clone)]
pub struct Camera3DState {
    pub yaw_deg: f32,
    pub pitch_deg: f32,
    pub zoom: f32,
    pub pan: Vec2,
    pub floor_gap: f32,
    pub exploded: bool,
}

impl Default for Camera3DState {
    fn default() -> Self {
        Self {
            yaw_deg: -34.0,
            pitch_deg: 34.0,
            zoom: 0.72,
            pan: Vec2::ZERO,
            floor_gap: 190.0,
            exploded: false,
        }
    }
}

impl Camera3DState {
    pub fn effective_floor_gap(&self) -> f32 {
        if self.exploded {
            self.floor_gap * 1.6
        } else {
            self.floor_gap
        }
    }

    pub fn set_iso(&mut self) {
        self.yaw_deg = -34.0;
        self.pitch_deg = 34.0;
        self.pan = Vec2::ZERO;
    }

    pub fn set_front(&mut self) {
        self.yaw_deg = 0.0;
        self.pitch_deg = 18.0;
        self.pan = Vec2::ZERO;
    }

    pub fn set_side(&mut self) {
        self.yaw_deg = -88.0;
        self.pitch_deg = 20.0;
        self.pan = Vec2::ZERO;
    }

    pub fn set_top(&mut self) {
        self.yaw_deg = 0.0;
        self.pitch_deg = 78.0;
        self.pan = Vec2::ZERO;
    }
}

/// Pure 3D orthographic-isometric projection helper (unit-testable).
#[derive(Debug, Clone, Copy)]
pub struct Projector3D {
    pub origin_world: [f32; 3],
    pub screen_center: Pos2,
    pub pan: Vec2,
    pub zoom: f32,
    pub cos_yaw: f32,
    pub sin_yaw: f32,
    pub cos_pitch: f32,
    pub sin_pitch: f32,
}

impl Projector3D {
    pub fn new(cam: &Camera3DState, origin_world: [f32; 3], screen_center: Pos2) -> Self {
        let yaw = cam.yaw_deg.to_radians();
        let pitch = cam.pitch_deg.clamp(12.0, 82.0).to_radians();
        Self {
            origin_world,
            screen_center,
            pan: cam.pan,
            zoom: cam.zoom.clamp(0.25, 2.4),
            cos_yaw: yaw.cos(),
            sin_yaw: yaw.sin(),
            cos_pitch: pitch.cos(),
            sin_pitch: pitch.sin(),
        }
    }

    /// Projects a 3D world point `(x, y, z)` into `(screen_pos, depth)` where larger `depth` is closer to viewer.
    pub fn project(&self, x: f32, y: f32, z: f32) -> (Pos2, f32) {
        let dx = x - self.origin_world[0];
        let dy = y - self.origin_world[1];
        let dz = z - self.origin_world[2];

        let rx = dx * self.cos_yaw - dy * self.sin_yaw;
        let ry = dx * self.sin_yaw + dy * self.cos_yaw;

        let sx = self.screen_center.x + self.pan.x + rx * self.zoom;
        let sy = self.screen_center.y + self.pan.y + (ry * self.sin_pitch - dz * self.cos_pitch) * self.zoom;
        let depth = ry * self.cos_pitch + dz * self.sin_pitch;
        (Pos2::new(sx, sy), depth)
    }
}

/// Computes the padded XY footprint bounding box shared by all floor slabs of the building.
pub fn compute_building_footprint(lab: &Lab) -> (f32, f32, f32, f32) {
    let mut min_x = f32::MAX;
    let mut min_y = f32::MAX;
    let mut max_x = f32::MIN;
    let mut max_y = f32::MIN;

    for n in &lab.nodes {
        min_x = min_x.min(n.x);
        min_y = min_y.min(n.y);
        max_x = max_x.max(n.x + NODE_W);
        max_y = max_y.max(n.y + NODE_H);
    }
    for z in &lab.zones {
        min_x = min_x.min(z.x);
        min_y = min_y.min(z.y);
        max_x = max_x.max(z.x + z.w);
        max_y = max_y.max(z.y + z.h);
    }
    for w in &lab.rf_cfg.walls {
        min_x = min_x.min(w.x1.min(w.x2));
        min_y = min_y.min(w.y1.min(w.y2));
        max_x = max_x.max(w.x1.max(w.x2));
        max_y = max_y.max(w.y1.max(w.y2));
    }

    if min_x == f32::MAX {
        return (0.0, 0.0, 860.0, 520.0);
    }
    let pad = 95.0;
    let x0 = min_x - pad;
    let y0 = min_y - pad;
    let x1 = (max_x + pad).max(x0 + 520.0);
    let y1 = (max_y + pad).max(y0 + 360.0);
    (x0, y0, x1, y1)
}

fn node_box_dimensions(kind: NodeKind) -> (f32, f32, f32) {
    // (half_w, half_d, height)
    match kind {
        NodeKind::Server | NodeKind::Nas | NodeKind::Olt => (36.0, 26.0, 48.0),
        NodeKind::Proxmox => (38.0, 28.0, 50.0),
        NodeKind::Router | NodeKind::Firewall => (36.0, 24.0, 26.0),
        NodeKind::Switch | NodeKind::Hub => (42.0, 22.0, 20.0),
        NodeKind::WifiAp => (28.0, 28.0, 14.0),
        NodeKind::Pc | NodeKind::Printer => (30.0, 26.0, 32.0),
        NodeKind::IpCamera | NodeKind::IpPhone | NodeKind::Fingerprint | NodeKind::Onu | NodeKind::Splitter => {
            (24.0, 20.0, 24.0)
        }
        NodeKind::Internet => (34.0, 34.0, 28.0),
    }
}

fn node_accent_color(kind: NodeKind, p: &ThemePalette) -> Color32 {
    match kind {
        NodeKind::Router | NodeKind::Firewall => p.primary,
        NodeKind::Switch | NodeKind::Hub => p.info,
        NodeKind::WifiAp => p.violet,
        NodeKind::Server | NodeKind::Nas => p.accent,
        NodeKind::Proxmox => Color32::from_rgb(0xE5, 0x70, 0x00),
        NodeKind::Olt | NodeKind::Onu | NodeKind::Splitter => Color32::from_rgb(0xEA, 0xB3, 0x08),
        NodeKind::Printer | NodeKind::IpCamera | NodeKind::IpPhone | NodeKind::Fingerprint => p.warn,
        NodeKind::Pc => p.primary,
        NodeKind::Internet => p.info,
    }
}

fn scale_rgb(c: Color32, factor: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(
        ((c.r() as f32) * factor).clamp(0.0, 255.0) as u8,
        ((c.g() as f32) * factor).clamp(0.0, 255.0) as u8,
        ((c.b() as f32) * factor).clamp(0.0, 255.0) as u8,
        c.a(),
    )
}

fn dist_to_seg(pt: Pos2, a: Pos2, b: Pos2) -> f32 {
    let ab = b - a;
    let len_sq = ab.length_sq();
    if len_sq < 1e-4 {
        return (pt - a).length();
    }
    let t = ((pt - a).dot(ab) / len_sq).clamp(0.0, 1.0);
    (pt - (a + ab * t)).length()
}

/// Renders the interactive 3D Multi-Floor Building Topology View.
#[allow(clippy::too_many_arguments)]
pub fn render_topology_3d_canvas(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &Lab,
    view: &mut CanvasViewState,
    active_captures: &HashSet<CaptureTarget>,
    chaos_badges: &HashMap<u32, String>,
    time_s: f64,
    actions: &mut Vec<CanvasAction>,
) {
    let available = ui.available_size();
    let (rect, response) = ui.allocate_exact_size(available, Sense::click_and_drag());

    // Keyboard shortcuts shared with 2D mode
    if !ui.ctx().wants_keyboard_input() {
        let (k_fit, k_insp, k_del, k_esc) = ui.input(|i| {
            let no_mods = !i.modifiers.ctrl && !i.modifiers.alt && !i.modifiers.command;
            (
                no_mods && i.key_pressed(egui::Key::F),
                no_mods && i.key_pressed(egui::Key::I),
                i.key_pressed(egui::Key::Delete) || i.key_pressed(egui::Key::Backspace),
                i.key_pressed(egui::Key::Escape),
            )
        });
        if k_fit {
            view.cam_3d.set_iso();
            view.cam_3d.zoom = 0.72;
        }
        if k_insp {
            actions.push(CanvasAction::ToggleInspector);
        }
        if k_del {
            if let Some(nid) = view.selected_node {
                actions.push(CanvasAction::DeleteNode(nid));
            } else if let Some(lid) = view.selected_link {
                actions.push(CanvasAction::DeleteLink(lid));
            }
        }
        if k_esc {
            view.selected_node = None;
            view.selected_link = None;
        }
    }

    // Orbit (left-drag), Pan (right/middle drag), and Zoom (scroll wheel)
    if response.dragged_by(egui::PointerButton::Primary) {
        let d = response.drag_delta();
        view.cam_3d.yaw_deg = (view.cam_3d.yaw_deg + d.x * 0.42).rem_euclid(360.0);
        if view.cam_3d.yaw_deg > 180.0 {
            view.cam_3d.yaw_deg -= 360.0;
        }
        view.cam_3d.pitch_deg = (view.cam_3d.pitch_deg + d.y * 0.35).clamp(14.0, 80.0);
    } else if response.dragged_by(egui::PointerButton::Secondary)
        || response.dragged_by(egui::PointerButton::Middle)
    {
        view.cam_3d.pan += response.drag_delta();
    }

    if response.hovered() {
        let scroll = ui.input(|i| i.smooth_scroll_delta.y);
        if scroll.abs() > 0.5 {
            let factor = if scroll > 0.0 { 1.08 } else { 0.92 };
            view.cam_3d.zoom = (view.cam_3d.zoom * factor).clamp(0.28, 2.2);
        }
    }

    let (x0, y0, x1, y1) = compute_building_footprint(lab);
    let floor_count = lab.floor_count();
    let floor_gap = view.cam_3d.effective_floor_gap();
    let center_z = ((floor_count.saturating_sub(1) as f32) * floor_gap) * 0.5;
    let proj = Projector3D::new(
        &view.cam_3d,
        [(x0 + x1) * 0.5, (y0 + y1) * 0.5, center_z],
        rect.center() + Vec2::new(0.0, 12.0),
    );

    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, p.canvas_bg);

    // Subtle radial architectural studio grid in background
    let bg_grid = p.tint(p.grid_line, if p.is_dark() { 80 } else { 110 });
    let step = 44.0_f32;
    let mut gx = rect.min.x;
    while gx < rect.max.x {
        painter.line_segment([Pos2::new(gx, rect.min.y), Pos2::new(gx, rect.max.y)], Stroke::new(0.6_f32, bg_grid));
        gx += step;
    }
    let mut gy = rect.min.y;
    while gy < rect.max.y {
        painter.line_segment([Pos2::new(rect.min.x, gy), Pos2::new(rect.max.x, gy)], Stroke::new(0.6_f32, bg_grid));
        gy += step;
    }

    // Track projected screen hitboxes for click / double-click selection
    let mut node_hitboxes: Vec<(u32, Rect, f32)> = Vec::new();
    let mut link_segments: Vec<(u32, Pos2, Pos2)> = Vec::new();

    // 1. Render Floors Bottom-to-Top (Painter's Algorithm)
    for f_idx in 0..floor_count {
        let z = (f_idx as f32) * floor_gap;
        let is_focused = view.active_floor.is_none() || view.active_floor == Some(f_idx);
        let alpha_scale = if is_focused { 1.0_f32 } else { 0.28_f32 };

        draw_floor_slab(&painter, &proj, p, lab, f_idx, x0, y0, x1, y1, z, alpha_scale);

        // Zones on this floor
        for zone in lab.zones.iter().filter(|zn| zn.floor == f_idx) {
            draw_3d_zone(&painter, &proj, p, zone, z + 1.5, alpha_scale);
        }

        // RF Obstacle walls extruded vertically on this floor
        if lab.rf_cfg.enabled || !lab.rf_cfg.walls.is_empty() {
            for wall in lab.rf_cfg.walls.iter().filter(|w| w.floor == f_idx) {
                draw_3d_rf_wall(&painter, &proj, wall, z, alpha_scale);
            }
        }

        // Same-floor cables
        for link in &lab.links {
            let (Some(na), Some(nb)) = (lab.node(link.a_node), lab.node(link.b_node)) else {
                continue;
            };
            if na.floor != f_idx || nb.floor != f_idx {
                continue;
            }
            let ax = na.x + NODE_W * 0.5;
            let ay = na.y + NODE_H * 0.5;
            let bx = nb.x + NODE_W * 0.5;
            let by = nb.y + NODE_H * 0.5;
            let (pa, _) = proj.project(ax, ay, z + 8.0);
            let (pb, _) = proj.project(bx, by, z + 8.0);
            draw_3d_cable_segment(
                &painter,
                p,
                lab,
                link,
                pa,
                pb,
                view,
                active_captures,
                chaos_badges,
                time_s,
                alpha_scale,
                None,
            );
            if is_focused {
                link_segments.push((link.id, pa, pb));
            }
        }

        // Devices on this floor sorted back-to-front by camera depth
        let mut floor_nodes: Vec<(&Node, f32)> = lab
            .nodes
            .iter()
            .filter(|n| n.floor == f_idx)
            .map(|n| {
                let (_, d) = proj.project(n.x + NODE_W * 0.5, n.y + NODE_H * 0.5, z);
                (n, d)
            })
            .collect();
        floor_nodes.sort_by(|a, b| a.1.total_cmp(&b.1));

        for (node, depth) in floor_nodes {
            let hit = draw_3d_node(&painter, &proj, p, node, z, view, time_s, alpha_scale);
            if is_focused {
                node_hitboxes.push((node.id, hit, depth));
            }
        }
    }

    // 2. Render Inter-Floor Vertical Riser Shafts cleanly connecting different floors!
    for link in &lab.links {
        let (Some(na), Some(nb)) = (lab.node(link.a_node), lab.node(link.b_node)) else {
            continue;
        };
        if na.floor == nb.floor {
            continue;
        }
        let za = (na.floor as f32) * floor_gap + 14.0;
        let zb = (nb.floor as f32) * floor_gap + 14.0;
        let ax = na.x + NODE_W * 0.5;
        let ay = na.y + NODE_H * 0.5;
        let bx = nb.x + NODE_W * 0.5;
        let by = nb.y + NODE_H * 0.5;

        // Route via a clean architectural vertical riser column at midpoint XY
        let mx = (ax + bx) * 0.5;
        let my = (ay + by) * 0.5;
        let (pa, _) = proj.project(ax, ay, za);
        let (p_shaft_a, _) = proj.project(mx, my, za);
        let (p_shaft_b, _) = proj.project(mx, my, zb);
        let (pb, _) = proj.project(bx, by, zb);

        let riser_tag = format!("F{} <-> F{}", na.floor + 1, nb.floor + 1);
        draw_3d_cable_segment(&painter, p, lab, link, pa, p_shaft_a, view, active_captures, chaos_badges, time_s, 1.0, None);
        draw_3d_cable_segment(
            &painter,
            p,
            lab,
            link,
            p_shaft_a,
            p_shaft_b,
            view,
            active_captures,
            chaos_badges,
            time_s,
            1.0,
            Some(&riser_tag),
        );
        draw_3d_cable_segment(&painter, p, lab, link, p_shaft_b, pb, view, active_captures, chaos_badges, time_s, 1.0, None);

        // Glowing floor-penetration rings where the riser pierces each floor slab
        let lo = na.floor.min(nb.floor);
        let hi = na.floor.max(nb.floor);
        let ring_col = if !link.up {
            p.danger
        } else if link.fiber {
            Color32::from_rgb(0xEA, 0xB3, 0x08)
        } else {
            p.readable_accent(p.info)
        };
        for fl in lo..=hi {
            let (rp, _) = proj.project(mx, my, (fl as f32) * floor_gap + 1.5);
            painter.circle_stroke(rp, (5.5 * proj.zoom).clamp(3.0, 7.5), Stroke::new(1.5_f32, ring_col));
        }

        link_segments.push((link.id, pa, p_shaft_a));
        link_segments.push((link.id, p_shaft_a, p_shaft_b));
        link_segments.push((link.id, p_shaft_b, pb));
    }

    // 3. Handle 3D Click & Double-Click Selection
    let pointer_pos = ui.input(|i| i.pointer.hover_pos());
    let prev_sel = (view.selected_node, view.selected_link);
    if response.double_clicked() {
        if let Some(pos) = pointer_pos {
            if let Some(nid) = hit_test_3d_node(&node_hitboxes, pos) {
                if let Some(n) = lab.node(nid) {
                    let is_real = lab.mode == LabMode::RealQemu;
                    if n.is_builtin_office() {
                        actions.push(CanvasAction::OpenOfficePanel(nid));
                    } else if n.kind.is_fiber_device() {
                        actions.push(CanvasAction::OpenPonStatus(nid));
                    } else if is_real && (QemuRuntimeManager::is_vm_node(n) || n.is_docker_node()) {
                        if QemuRuntimeManager::is_desktop_node(n) {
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
        }
    } else if response.clicked() {
        if let Some(pos) = pointer_pos {
            if let Some(nid) = hit_test_3d_node(&node_hitboxes, pos) {
                view.selected_node = Some(nid);
                view.selected_link = None;
            } else if let Some(lid) = link_segments
                .iter()
                .find(|(_, a, b)| dist_to_seg(pos, *a, *b) <= 8.0)
                .map(|(id, _, _)| *id)
            {
                view.selected_link = Some(lid);
                view.selected_node = None;
            } else {
                view.selected_node = None;
                view.selected_link = None;
            }
        }
    }
    if (view.selected_node, view.selected_link) != prev_sel {
        ui.ctx().request_repaint();
    }

    // 4. Floating 3D Camera Controls HUD (top-left inside canvas)
    egui::Area::new(egui::Id::new("labing_3d_cam_hud"))
        .fixed_pos(rect.min + Vec2::new(14.0, 14.0))
        .order(egui::Order::Middle)
        .show(ui.ctx(), |ui| {
            egui::Frame::new()
                .fill(p.tint(p.bg_elev, 238))
                .stroke(Stroke::new(1.0_f32, p.border_strong))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(egui::Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;
                        ui.label(
                            egui::RichText::new("3D VIEW")
                                .size(10.0)
                                .strong()
                                .color(p.readable_accent(p.violet)),
                        );
                        if subtle_button(ui, p, "Iso", false).clicked() {
                            view.cam_3d.set_iso();
                        }
                        if subtle_button(ui, p, "Front", false).clicked() {
                            view.cam_3d.set_front();
                        }
                        if subtle_button(ui, p, "Side", false).clicked() {
                            view.cam_3d.set_side();
                        }
                        if subtle_button(ui, p, "Top", false).clicked() {
                            view.cam_3d.set_top();
                        }
                        if subtle_button(ui, p, "Explode", view.cam_3d.exploded)
                            .on_hover_text("Expand spacing between floors to inspect vertical riser cables")
                            .clicked()
                        {
                            view.cam_3d.exploded = !view.cam_3d.exploded;
                        }
                    });
                });
        });

    // 5. Compass Rose (top-right inside 3D canvas)
    draw_3d_compass(&painter, Pos2::new(rect.max.x - 36.0, rect.min.y + 36.0), view.cam_3d.yaw_deg, p);

    // 6. Bottom-right 3D Controls & Building Status Pill
    let legend_text = format!(
        "{} floor(s) · {} devices · Drag Left: Orbit 360° · Drag Right: Pan · Scroll: Zoom",
        floor_count,
        lab.nodes.len()
    );
    let lgalley = painter.layout_no_wrap(legend_text, FontId::proportional(11.0), p.fg_dim);
    let lrect = Rect::from_min_size(
        Pos2::new(rect.max.x - lgalley.size().x - 32.0, rect.max.y - lgalley.size().y - 22.0),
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
}

fn hit_test_3d_node(hitboxes: &[(u32, Rect, f32)], pos: Pos2) -> Option<u32> {
    // Pick the front-most (highest depth) matching hitbox
    hitboxes
        .iter()
        .filter(|(_, r, _)| r.contains(pos))
        .max_by(|a, b| a.2.total_cmp(&b.2))
        .map(|(id, _, _)| *id)
}

#[allow(clippy::too_many_arguments)]
fn draw_floor_slab(
    painter: &egui::Painter,
    proj: &Projector3D,
    p: &ThemePalette,
    lab: &Lab,
    floor_idx: u8,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    z: f32,
    alpha_scale: f32,
) {
    let thick = 11.0_f32;
    let corners_top = [
        proj.project(x0, y0, z).0,
        proj.project(x1, y0, z).0,
        proj.project(x1, y1, z).0,
        proj.project(x0, y1, z).0,
    ];
    let corners_bot = [
        proj.project(x0, y0, z - thick).0,
        proj.project(x1, y0, z - thick).0,
        proj.project(x1, y1, z - thick).0,
        proj.project(x0, y1, z - thick).0,
    ];

    let deck_alpha = ((if p.is_dark() { 155.0 } else { 195.0 }) * alpha_scale) as u8;
    let edge_alpha = ((if p.is_dark() { 205.0 } else { 220.0 }) * alpha_scale) as u8;
    let deck_col = Color32::from_rgba_unmultiplied(p.surface.r(), p.surface.g(), p.surface.b(), deck_alpha);
    let side_a = Color32::from_rgba_unmultiplied(p.border_strong.r(), p.border_strong.g(), p.border_strong.b(), edge_alpha);
    let side_b = scale_rgb(side_a, 0.78);
    let stroke_col = Color32::from_rgba_unmultiplied(
        p.primary.r(),
        p.primary.g(),
        p.primary.b(),
        ((if p.is_dark() { 110.0 } else { 95.0 }) * alpha_scale) as u8,
    );

    // Draw extruded side thickness faces on front-facing edges
    let world_edges = [
        ((x0, y0), (x1, y0), 0usize, 1usize),
        ((x1, y0), (x1, y1), 1, 2),
        ((x1, y1), (x0, y1), 2, 3),
        ((x0, y1), (x0, y0), 3, 0),
    ];
    for (ei, &((ax, ay), (bx, by), i0, i1)) in world_edges.iter().enumerate() {
        let mid_x = (ax + bx) * 0.5;
        let mid_y = (ay + by) * 0.5;
        let (_, d_mid) = proj.project(mid_x, mid_y, z);
        let (_, d_ctr) = proj.project((x0 + x1) * 0.5, (y0 + y1) * 0.5, z);
        if d_mid >= d_ctr - 1.0 {
            let quad = vec![corners_top[i0], corners_top[i1], corners_bot[i1], corners_bot[i0]];
            painter.add(Shape::convex_polygon(
                quad,
                if ei % 2 == 0 { side_a } else { side_b },
                Stroke::new(0.7_f32, stroke_col),
            ));
        }
    }

    // Top deck polygon
    painter.add(Shape::convex_polygon(
        corners_top.to_vec(),
        deck_col,
        Stroke::new(1.3_f32, stroke_col),
    ));

    // Projected architectural grid lines on top deck
    let gcol = Color32::from_rgba_unmultiplied(
        p.grid_line.r(),
        p.grid_line.g(),
        p.grid_line.b(),
        ((if p.is_dark() { 125.0 } else { 145.0 }) * alpha_scale) as u8,
    );
    let gstep = 100.0_f32;
    let mut gx = (x0 / gstep).ceil() * gstep;
    while gx < x1 {
        let (p1, _) = proj.project(gx, y0, z + 0.5);
        let (p2, _) = proj.project(gx, y1, z + 0.5);
        painter.line_segment([p1, p2], Stroke::new(0.7_f32, gcol));
        gx += gstep;
    }
    let mut gy = (y0 / gstep).ceil() * gstep;
    while gy < y1 {
        let (p1, _) = proj.project(x0, gy, z + 0.5);
        let (p2, _) = proj.project(x1, gy, z + 0.5);
        painter.line_segment([p1, p2], Stroke::new(0.7_f32, gcol));
        gy += gstep;
    }

    // Floor badge at the front-most corner of the slab
    let dev_cnt = lab.nodes.iter().filter(|n| n.floor == floor_idx).count();
    let label = format!("F{} · {} ({dev_cnt})", floor_idx + 1, lab.floor_label(floor_idx));
    let (badge_pt, _) = proj.project(x0 + 18.0, y1 - 14.0, z + 2.0);
    let fg = p.readable_accent(p.primary);
    let galley = painter.layout_no_wrap(label, FontId::proportional(10.5), fg);
    let brect = Rect::from_min_size(badge_pt - Vec2::new(4.0, galley.size().y * 0.5 + 3.0), galley.size() + Vec2::new(12.0, 6.0));
    painter.rect(
        brect,
        CornerRadius::same(5),
        Color32::from_rgba_unmultiplied(p.bg_elev.r(), p.bg_elev.g(), p.bg_elev.b(), (225.0 * alpha_scale) as u8),
        Stroke::new(1.0_f32, stroke_col),
        egui::StrokeKind::Inside,
    );
    painter.galley(brect.min + Vec2::new(6.0, 3.0), galley, fg);
}

fn draw_3d_zone(
    painter: &egui::Painter,
    proj: &Projector3D,
    p: &ThemePalette,
    zone: &CanvasZone,
    z: f32,
    alpha_scale: f32,
) {
    let accent = zone_accent_color(zone.color_idx, p);
    let pts = vec![
        proj.project(zone.x, zone.y, z).0,
        proj.project(zone.x + zone.w, zone.y, z).0,
        proj.project(zone.x + zone.w, zone.y + zone.h, z).0,
        proj.project(zone.x, zone.y + zone.h, z).0,
    ];
    let fill = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), (34.0 * alpha_scale) as u8);
    let stroke = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), (135.0 * alpha_scale) as u8);
    painter.add(Shape::convex_polygon(pts, fill, Stroke::new(1.1_f32, stroke)));
    let (lbl_pos, _) = proj.project(zone.x + 12.0, zone.y + 14.0, z + 2.0);
    painter.text(
        lbl_pos,
        Align2::LEFT_TOP,
        &zone.label,
        FontId::proportional((10.0 * proj.zoom).clamp(8.0, 12.0)),
        p.readable_accent(accent),
    );
}

fn draw_3d_rf_wall(painter: &egui::Painter, proj: &Projector3D, wall: &RfWall, z: f32, alpha_scale: f32) {
    let h = 64.0_f32;
    let col = rf_wall_color(wall.material);
    let quad = vec![
        proj.project(wall.x1, wall.y1, z).0,
        proj.project(wall.x2, wall.y2, z).0,
        proj.project(wall.x2, wall.y2, z + h).0,
        proj.project(wall.x1, wall.y1, z + h).0,
    ];
    let fill = Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), (110.0 * alpha_scale) as u8);
    let border = Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), (215.0 * alpha_scale) as u8);
    painter.add(Shape::convex_polygon(quad, fill, Stroke::new(1.4_f32, border)));
}

#[allow(clippy::too_many_arguments)]
fn draw_3d_node(
    painter: &egui::Painter,
    proj: &Projector3D,
    p: &ThemePalette,
    node: &Node,
    z_floor: f32,
    view: &CanvasViewState,
    time_s: f64,
    alpha_scale: f32,
) -> Rect {
    let cx = node.x + NODE_W * 0.5;
    let cy = node.y + NODE_H * 0.5;
    let (hw, hd, bh) = node_box_dimensions(node.kind);
    let selected = view.selected_node == Some(node.id);
    let accent = node_accent_color(node.kind, p);
    let alpha = (240.0 * alpha_scale) as u8;

    // Ground drop shadow on floor slab
    let sh_pts = vec![
        proj.project(cx - hw - 4.0, cy - hd - 4.0, z_floor + 1.0).0,
        proj.project(cx + hw + 4.0, cy - hd - 4.0, z_floor + 1.0).0,
        proj.project(cx + hw + 4.0, cy + hd + 4.0, z_floor + 1.0).0,
        proj.project(cx - hw - 4.0, cy + hd + 4.0, z_floor + 1.0).0,
    ];
    painter.add(Shape::convex_polygon(
        sh_pts,
        Color32::from_rgba_unmultiplied(0, 0, 0, ((if p.is_dark() { 95.0 } else { 42.0 }) * alpha_scale) as u8),
        Stroke::NONE,
    ));

    // Wi-Fi AP 3D animated elliptical coverage rings projected on the floor plane
    if node.kind == NodeKind::WifiAp && node.state == NodeState::Running && view.show.wifi_waves {
        let pulse = (time_s as f32 * 0.65).fract();
        for ring in 0..3 {
            let frac = (ring as f32 / 3.0 + pulse * 0.33).fract();
            let rad = 52.0 + frac * 110.0;
            let ralpha = ((1.0 - frac) * 72.0 * alpha_scale) as u8;
            let mut ring_pts = Vec::with_capacity(25);
            for step in 0..=24 {
                let ang = (step as f32 / 24.0) * std::f32::consts::TAU;
                ring_pts.push(proj.project(cx + ang.cos() * rad, cy + ang.sin() * rad, z_floor + 2.0).0);
            }
            painter.add(Shape::line(
                ring_pts,
                Stroke::new(1.3_f32, Color32::from_rgba_unmultiplied(p.violet.r(), p.violet.g(), p.violet.b(), ralpha)),
            ));
        }
    }

    let z_base = if node.kind == NodeKind::WifiAp { z_floor + 10.0 } else { z_floor + 2.0 };
    let z_top = z_base + bh;

    let bot = [
        proj.project(cx - hw, cy - hd, z_base).0,
        proj.project(cx + hw, cy - hd, z_base).0,
        proj.project(cx + hw, cy + hd, z_base).0,
        proj.project(cx - hw, cy + hd, z_base).0,
    ];
    let top = [
        proj.project(cx - hw, cy - hd, z_top).0,
        proj.project(cx + hw, cy - hd, z_top).0,
        proj.project(cx + hw, cy + hd, z_top).0,
        proj.project(cx - hw, cy + hd, z_top).0,
    ];

    let base_surface = if p.is_dark() {
        Color32::from_rgba_unmultiplied(30, 41, 59, alpha)
    } else {
        Color32::from_rgba_unmultiplied(241, 245, 249, alpha)
    };
    let top_col = if selected {
        p.blend(base_surface, accent, 0.34)
    } else {
        p.blend(base_surface, accent, 0.16)
    };
    let face_light = scale_rgb(top_col, if p.is_dark() { 0.80 } else { 0.88 });
    let face_dark = scale_rgb(top_col, if p.is_dark() { 0.62 } else { 0.78 });
    let edge_stroke = Stroke::new(
        if selected { 2.0_f32 } else { 1.0_f32 },
        if selected {
            p.readable_accent(accent)
        } else {
            Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), (180.0 * alpha_scale) as u8)
        },
    );

    // Draw visible side faces based on face center depth vs box center depth
    let (_, ctr_depth) = proj.project(cx, cy, (z_base + z_top) * 0.5);
    let side_specs = [
        ((cx, cy - hd), 0usize, 1usize, face_light),
        ((cx + hw, cy), 1, 2, face_dark),
        ((cx, cy + hd), 2, 3, face_light),
        ((cx - hw, cy), 3, 0, face_dark),
    ];
    for &((mx, my), i0, i1, fcol) in &side_specs {
        let (_, fd) = proj.project(mx, my, (z_base + z_top) * 0.5);
        if fd >= ctr_depth - 0.5 {
            let quad = vec![top[i0], top[i1], bot[i1], bot[i0]];
            painter.add(Shape::convex_polygon(quad, fcol, edge_stroke));
        }
    }

    // Top face
    painter.add(Shape::convex_polygon(top.to_vec(), top_col, edge_stroke));

    // Live LED status indicator on top corner + category tag
    let (top_ctr, _) = proj.project(cx, cy, z_top + 1.0);
    let led_col = match node.state {
        NodeState::Running => p.accent,
        NodeState::Booting => p.warn,
        NodeState::Fault => p.danger,
        NodeState::Stopped => p.fg_dim,
    };
    let (led_pt, _) = proj.project(cx + hw * 0.55, cy - hd * 0.5, z_top + 1.0);
    painter.circle_filled(led_pt, (3.6 * proj.zoom).clamp(2.2, 4.8), led_col);

    // Short hardware kind monogram on top face
    let mono = match node.kind {
        NodeKind::Router => "RTR",
        NodeKind::Switch => "SW",
        NodeKind::Firewall => "FW",
        NodeKind::WifiAp => "AP",
        NodeKind::Server => "SRV",
        NodeKind::Proxmox => "PVE",
        NodeKind::Pc => "PC",
        NodeKind::Printer => "PRN",
        NodeKind::Nas => "NAS",
        NodeKind::IpCamera => "CAM",
        NodeKind::IpPhone => "VOIP",
        NodeKind::Fingerprint => "BIO",
        NodeKind::Olt => "OLT",
        NodeKind::Onu => "ONU",
        NodeKind::Splitter => "SPL",
        NodeKind::Hub => "HUB",
        NodeKind::Internet => "WAN",
    };
    let ls = view.label_scale.clamp(0.80, 1.80);
    painter.text(
        top_ctr,
        Align2::CENTER_CENTER,
        mono,
        FontId::monospace((9.5 * proj.zoom * ls).clamp(8.0, 16.0)),
        p.readable_accent(accent),
    );

    // Floating Name (+ optional IP) label directly above the 3D device
    let label_anchor = Pos2::new(
        top_ctr.x,
        top.iter().map(|pt| pt.y).fold(f32::MAX, f32::min) - (10.0 * ls).clamp(9.0, 18.0),
    );
    let lbl = if view.show.ipv4 {
        if let Some(ip) = node.first_ip() {
            format!("{} · {ip}", node.name)
        } else {
            node.name.clone()
        }
    } else {
        node.name.clone()
    };
    let lgalley = painter.layout_no_wrap(
        lbl,
        FontId::proportional((10.8 * proj.zoom * ls).clamp(9.0, 19.0)),
        p.fg,
    );
    let lrect = Rect::from_center_size(label_anchor, lgalley.size() + Vec2::new(10.0, 4.0));
    painter.rect(
        lrect,
        CornerRadius::same(5),
        Color32::from_rgba_unmultiplied(p.bg_elev.r(), p.bg_elev.g(), p.bg_elev.b(), (225.0 * alpha_scale) as u8),
        Stroke::new(
            if selected { 1.3_f32 } else { 0.8_f32 },
            if selected { p.primary } else { p.border },
        ),
        egui::StrokeKind::Inside,
    );
    painter.galley(lrect.min + Vec2::new(5.0, 2.0), lgalley, p.fg);

    // Bounding hitbox of the projected 3D box + label
    let mut min_x = lrect.min.x;
    let mut min_y = lrect.min.y;
    let mut max_x = lrect.max.x;
    let mut max_y = lrect.max.y;
    for pt in top.iter().chain(bot.iter()) {
        min_x = min_x.min(pt.x);
        min_y = min_y.min(pt.y);
        max_x = max_x.max(pt.x);
        max_y = max_y.max(pt.y);
    }
    Rect::from_min_max(Pos2::new(min_x - 3.0, min_y - 3.0), Pos2::new(max_x + 3.0, max_y + 3.0))
}

#[allow(clippy::too_many_arguments)]
fn draw_3d_cable_segment(
    painter: &egui::Painter,
    p: &ThemePalette,
    lab: &Lab,
    link: &Link,
    pa: Pos2,
    pb: Pos2,
    view: &CanvasViewState,
    active_captures: &HashSet<CaptureTarget>,
    chaos_badges: &HashMap<u32, String>,
    time_s: f64,
    alpha_scale: f32,
    mid_tag: Option<&str>,
) {
    let selected = view.selected_link == Some(link.id);
    let highlighted = view.highlighted_links.contains(&link.id);
    let operational = is_link_operational(lab, link);
    let is_ws = active_captures.contains(&CaptureTarget::Cable(link.id));
    let has_chaos = chaos_badges.contains_key(&link.id);

    let raw_col = if !link.up || has_chaos {
        p.danger
    } else if is_ws {
        p.info
    } else if highlighted {
        p.accent
    } else if link.fiber {
        Color32::from_rgb(0xEA, 0xB3, 0x08)
    } else if link.impairment.is_impaired() {
        p.warn
    } else if selected {
        p.primary
    } else {
        p.readable_accent(p.primary)
    };
    let col = Color32::from_rgba_unmultiplied(raw_col.r(), raw_col.g(), raw_col.b(), (225.0 * alpha_scale) as u8);
    let width = if highlighted || selected { 3.0_f32 } else { 2.0_f32 };

    if !link.up {
        // Dashed red line for cut/unplugged cables
        let d = pb - pa;
        let len = d.length();
        if len > 2.0 {
            let dir = d / len;
            let mut pos = 0.0;
            while pos < len {
                let end = (pos + 7.0).min(len);
                painter.line_segment([pa + dir * pos, pa + dir * end], Stroke::new(width, col));
                pos += 12.0;
            }
        }
    } else {
        painter.line_segment([pa, pb], Stroke::new(width, col));
    }

    if view.show.traffic_flow && operational && (pb - pa).length() > 18.0 {
        let speed = if highlighted || link.traffic_kbps > 500.0 { 0.65 } else { 0.25 };
        let phase = ((time_s as f32 * speed) + (link.id as f32 * 0.37)).fract();
        let dot = pa + (pb - pa) * phase;
        painter.circle_filled(dot, if highlighted { 4.0 } else { 2.8 }, p.readable_accent(p.accent));
    }

    if let Some(tag) = mid_tag {
        let mid = Pos2::new((pa.x + pb.x) * 0.5, (pa.y + pb.y) * 0.5);
        let fg = p.readable_accent(p.info);
        let galley = painter.layout_no_wrap(tag.to_string(), FontId::monospace(9.0), fg);
        let brect = Rect::from_center_size(mid, galley.size() + Vec2::new(10.0, 4.0));
        painter.rect(
            brect,
            CornerRadius::same(4),
            p.bg_elev,
            Stroke::new(1.0_f32, col),
            egui::StrokeKind::Inside,
        );
        painter.galley(brect.min + Vec2::new(5.0, 2.0), galley, fg);
    }
}

fn draw_3d_compass(painter: &egui::Painter, center: Pos2, yaw_deg: f32, p: &ThemePalette) {
    let r = 20.0_f32;
    painter.circle_filled(center, r, p.tint(p.bg_elev, 225));
    painter.circle_stroke(center, r, Stroke::new(1.0_f32, p.border_strong));
    let rad = yaw_deg.to_radians();
    let nx = center.x + rad.sin() * (r - 6.0);
    let ny = center.y - rad.cos() * (r - 6.0);
    let sx = center.x - rad.sin() * (r - 8.0);
    let sy = center.y + rad.cos() * (r - 8.0);
    painter.line_segment([center, Pos2::new(nx, ny)], Stroke::new(2.0_f32, p.danger));
    painter.line_segment([center, Pos2::new(sx, sy)], Stroke::new(1.4_f32, p.fg_dim));
    painter.text(
        Pos2::new(nx, ny),
        Align2::CENTER_CENTER,
        "N",
        FontId::monospace(8.5),
        p.readable_accent(p.danger),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projector_elevates_higher_floors_upward_on_screen() {
        let cam = Camera3DState::default();
        let proj = Projector3D::new(&cam, [0.0, 0.0, 0.0], Pos2::new(500.0, 400.0));
        let (f1, _) = proj.project(100.0, 100.0, 0.0);
        let (f2, _) = proj.project(100.0, 100.0, cam.effective_floor_gap());
        assert!(f2.y < f1.y, "Floor 2 ({}) must project higher on screen than Floor 1 ({})", f2.y, f1.y);
    }

    #[test]
    fn lab_multi_floor_crud_and_inter_floor_rf_attenuation() {
        let mut lab = Lab::empty("bldg-1".into(), "Office Tower".into(), String::new());
        assert_eq!(lab.floor_count(), 1);
        let f2 = lab.add_floor(Some("Floor 2 — Engineering".into())).expect("add floor 2");
        assert_eq!(f2, 1);
        assert_eq!(lab.floor_count(), 2);

        let ap = lab.add_node("AP1".into(), NodeKind::WifiAp, 100.0, 100.0, 2, 128, 1);
        let pc = lab.add_node("PC1".into(), NodeKind::Pc, 120.0, 100.0, 1, 128, 1);
        lab.node_mut(ap).unwrap().rf.radio_enabled = true;
        lab.node_mut(pc).unwrap().rf.radio_enabled = true;
        let lid = lab.add_link(ap, "ether1".into(), pc, "eth1".into()).unwrap();

        let same_floor = crate::ui::pro_tools::effective_link_physics(&lab, lab.link(lid).unwrap());
        lab.node_mut(pc).unwrap().floor = f2;
        let cross_floor = crate::ui::pro_tools::effective_link_physics(&lab, lab.link(lid).unwrap());

        assert!(
            cross_floor.rf_budget.as_ref().unwrap().dbm < same_floor.rf_budget.as_ref().unwrap().dbm - 12.0,
            "Moving client to Floor 2 should incur concrete floor slab attenuation"
        );

        // Removing top floor safely moves PC1 down to Floor 1 instead of orphaning it!
        let removed = lab.remove_top_floor().expect("remove floor 2");
        assert_eq!(removed, "Floor 2 — Engineering");
        assert_eq!(lab.floor_count(), 1);
        assert_eq!(lab.node(pc).unwrap().floor, 0);
    }
}
