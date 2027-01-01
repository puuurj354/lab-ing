//! Vector Device Symbols, Zones, RF Heatmap Cache, Cables, and 2D Canvas Drawing Primitives.

use super::{CanvasViewState, GLOBE_R};
use crate::domain::model::{
    CanvasZone, Lab, Link, Node, NodeKind, NodeState, RfNodeConfig, NODE_H, NODE_W,
};
use crate::domain::sim::Ipv4Cidr;
use crate::infra::office_engine::{ActivityTone, OfficeCanvasActivity};
use crate::ui::pro_tools::{compute_rf_signal_between_floors, rf_signal_color, rf_tone_solid};
use crate::ui::theme::ThemePalette;
use egui::{Align2, Color32, CornerRadius, FontId, Pos2, Rect, Shape, Stroke, Vec2};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

pub(super) fn node_screen_rect(node: &Node, origin: Pos2, view: &CanvasViewState) -> Rect {
    if node.kind == NodeKind::Internet {
        let center = node_center_screen(node, origin, view);
        let r = GLOBE_R * view.zoom;
        Rect::from_center_size(center, Vec2::splat(r * 2.15))
    } else {
        let min = view.world_to_screen(origin, Pos2::new(node.x, node.y));
        Rect::from_min_size(min, Vec2::new(NODE_W * view.zoom, NODE_H * view.zoom))
    }
}

pub(super) fn node_center_screen(node: &Node, origin: Pos2, view: &CanvasViewState) -> Pos2 {
    view.world_to_screen(
        origin,
        Pos2::new(node.x + NODE_W * 0.5, node.y + NODE_H * 0.5),
    )
}

pub(super) fn node_exit_distance(node: &Node, dir: Vec2, zoom: f32) -> f32 {
    if node.kind == NodeKind::Internet {
        return GLOBE_R * zoom;
    }
    let hw = NODE_W * 0.5 * zoom;
    let hh = NODE_H * 0.5 * zoom;
    let tx = if dir.x.abs() > 1e-4 {
        hw / dir.x.abs()
    } else {
        f32::MAX
    };
    let ty = if dir.y.abs() > 1e-4 {
        hh / dir.y.abs()
    } else {
        f32::MAX
    };
    tx.min(ty)
}

pub(super) fn link_endpoints_screen(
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

pub(super) fn infer_link_subnet(lab: &Lab, link: &Link) -> Option<String> {
    let na = lab.node(link.a_node)?;
    let nb = lab.node(link.b_node)?;
    if let Some(c) = na
        .interface(&link.a_port)
        .and_then(|i| i.ip_cidr.as_deref())
        .and_then(Ipv4Cidr::parse)
    {
        return Some(c.network_string());
    }
    if let Some(c) = nb
        .interface(&link.b_port)
        .and_then(|i| i.ip_cidr.as_deref())
        .and_then(Ipv4Cidr::parse)
    {
        return Some(c.network_string());
    }
    None
}

pub(super) fn draw_port_caption(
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
        draw_pill_label(
            painter,
            pos + Vec2::new(0.0, -half_step),
            port_name,
            p.fg_dim,
            p.canvas_bg,
            fs,
        );
    }
    if view.show.ipv4 {
        if let Some(ip) = iface.and_then(|i| i.ip_cidr.as_deref()) {
            draw_pill_label(
                painter,
                pos + Vec2::new(0.0, half_step),
                ip,
                p.primary,
                p.canvas_bg,
                (fs * 0.96).clamp(8.0, 19.0),
            );
        }
    }
    if view.insights.vlan_tags {
        if let Some(vid) = iface.and_then(|i| i.vlan_id) {
            let tag = format!(
                "{}{}",
                if iface.map(|i| i.vlan_tagged).unwrap_or(false) {
                    "T"
                } else {
                    "U"
                },
                vid
            );
            draw_pill_label(
                painter,
                pos + Vec2::new(0.0, half_step * 2.7),
                &tag,
                p.violet,
                p.surface,
                (fs * 0.90).clamp(8.0, 17.5),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_node(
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
        painter.circle_stroke(
            center,
            r,
            Stroke::new(if selected || hovered { 2.2_f32 } else { 1.5_f32 }, stroke_col),
        );

        // Globe icon lines inside circle
        let gr = r * 0.56;
        let g_stroke = Stroke::new(1.5 * z.clamp(0.75, 1.3), p.info);
        painter.circle_stroke(center, gr, g_stroke);
        painter.line_segment(
            [center - Vec2::new(gr, 0.0), center + Vec2::new(gr, 0.0)],
            g_stroke,
        );
        painter.line_segment(
            [center - Vec2::new(0.0, gr), center + Vec2::new(0.0, gr)],
            g_stroke,
        );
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
    let booting = view.booting_nodes.contains(&node.id);
    let dot_col = match node.state {
        NodeState::Running if booting => p.warn,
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
    let is_l2_fabric =
        node.kind.is_l2_transparent() && !node.kind.is_fiber_device() && node.vm_image_path.is_none();
    let is_office = node.is_builtin_office();
    let is_docker = node.is_docker_node();
    let is_fiber = node.kind.is_fiber_device();
    if view.show.cpu_ram {
        let sub = if is_real_vm {
            if is_l2_fabric {
                "Virtual Switch".to_string()
            } else if is_fiber {
                match node.kind {
                    NodeKind::Splitter => format!(
                        "Splitter {} (-{:.1} dB)",
                        node.pon.splitter_ratio,
                        node.pon.splitter_loss_db()
                    ),
                    NodeKind::Olt => format!("GPON OLT · {:+.1} dBm", node.pon.tx_power_dbm),
                    _ => format!(
                        "ONU · {}",
                        if node.pon.power_adapter_on {
                            node.state.label()
                        } else {
                            "Power Off"
                        }
                    ),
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
            } else if node.state == NodeState::Running && view.booting_nodes.contains(&node.id) {
                format!("QEMU booting… · :{}", node.management_port())
            } else if node.state == NodeState::Running {
                format!(
                    "QEMU {}M · :{}",
                    node.mem_used_mb.max(node.ram_mb / 2),
                    node.management_port()
                )
            } else {
                node.vm_image_label
                    .clone()
                    .unwrap_or_else(|| "Stopped · QEMU".to_string())
            }
        } else if node.state == NodeState::Running {
            if is_office {
                node.first_ip()
                    .unwrap_or_else(|| node.kind.label().to_string())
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
        draw_pill_label(
            painter,
            tag_pos,
            &act.label,
            act_col,
            p.surface,
            (7.6 * z).clamp(6.8, 9.5),
        );
    } else if is_real_vm && is_fiber {
        let tag_pos = Pos2::new(rect.max.x - 19.0 * z, rect.min.y + 11.0 * z);
        let col = if node.state == NodeState::Running {
            Color32::from_rgb(0xEA, 0xB3, 0x08)
        } else {
            p.fg_dim
        };
        draw_pill_label(
            painter,
            tag_pos,
            "PON",
            col,
            p.surface,
            (7.8 * z).clamp(7.0, 9.5),
        );
    } else if is_real_vm && is_office {
        let tag_pos = Pos2::new(rect.max.x - 20.0 * z, rect.min.y + 11.0 * z);
        let col = if node.state == NodeState::Running {
            p.accent
        } else {
            p.info
        };
        draw_pill_label(
            painter,
            tag_pos,
            "LIVE",
            col,
            p.surface,
            (7.8 * z).clamp(7.0, 9.5),
        );
    } else if is_real_vm && is_docker {
        let tag_pos = Pos2::new(rect.max.x - 26.0 * z, rect.min.y + 11.0 * z);
        let col = if node.state == NodeState::Running {
            p.accent
        } else {
            p.info
        };
        draw_pill_label(
            painter,
            tag_pos,
            "DOCKER",
            col,
            p.surface,
            (7.4 * z).clamp(6.8, 9.2),
        );
    } else if is_real_vm && !is_l2_fabric {
        let tag_pos = Pos2::new(rect.max.x - 22.0 * z, rect.min.y + 11.0 * z);
        let col = if node.state == NodeState::Running {
            p.accent
        } else {
            p.violet
        };
        draw_pill_label(
            painter,
            tag_pos,
            "QEMU",
            col,
            p.surface,
            (7.8 * z).clamp(7.0, 9.5),
        );
    } else if node.ospf_enabled && node.state == NodeState::Running {
        let tag_pos = Pos2::new(rect.max.x - 22.0 * z, rect.min.y + 11.0 * z);
        draw_pill_label(
            painter,
            tag_pos,
            "OSPF",
            p.violet,
            p.surface,
            (8.0 * z).clamp(7.0, 10.0),
        );
    }
}

pub fn zone_accent_color(color_idx: u8, p: &ThemePalette) -> Color32 {
    match color_idx % 6 {
        0 => p.primary,                           // Server Room (Blue)
        1 => p.accent,                            // Finance / Ops (Emerald)
        2 => p.warn,                              // Lobby / Reception (Amber)
        3 => p.violet,                            // Staff / VoIP (Violet)
        4 => p.info,                              // Security / CCTV (Cyan)
        _ => Color32::from_rgb(0xE1, 0x1D, 0x48), // DMZ / Restricted (Rose)
    }
}

pub(super) fn zone_screen_rect(zone: &CanvasZone, origin: Pos2, view: &CanvasViewState) -> Rect {
    let min = view.world_to_screen(origin, Pos2::new(zone.x, zone.y));
    let max = view.world_to_screen(origin, Pos2::new(zone.x + zone.w, zone.y + zone.h));
    Rect::from_min_max(min, max)
}

pub(super) fn draw_canvas_zone(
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
        [
            Pos2::new(zr.max.x - g, zr.max.y - 3.0),
            Pos2::new(zr.max.x - 3.0, zr.max.y - g),
        ],
        Stroke::new(1.2_f32, border),
    );
    painter.line_segment(
        [
            Pos2::new(zr.max.x - g * 0.55, zr.max.y - 3.0),
            Pos2::new(zr.max.x - 3.0, zr.max.y - g * 0.55),
        ],
        Stroke::new(1.2_f32, border),
    );
}

pub fn draw_device_symbol(painter: &egui::Painter, kind: NodeKind, r: Rect, p: &ThemePalette) {
    draw_device_symbol_with_tag(painter, kind, r, p, None);
}

pub(super) fn draw_device_symbol_with_tag(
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
            painter.rect_stroke(
                top,
                CornerRadius::same((w * 0.22) as u8),
                Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 140)),
                egui::StrokeKind::Inside,
            );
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
            painter.rect_stroke(
                body,
                CornerRadius::same(4),
                Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 130)),
                egui::StrokeKind::Inside,
            );
            let ws = Stroke::new(1.5_f32, Color32::WHITE);
            painter.line_segment(
                [
                    Pos2::new(body.min.x + w * 0.14, c.y - h * 0.08),
                    Pos2::new(body.max.x - w * 0.14, c.y - h * 0.08),
                ],
                ws,
            );
            painter.line_segment(
                [
                    Pos2::new(body.min.x + w * 0.14, c.y + h * 0.08),
                    Pos2::new(body.max.x - w * 0.14, c.y + h * 0.08),
                ],
                ws,
            );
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
                painter.circle_filled(
                    Pos2::new(x, body.center().y),
                    2.1,
                    Color32::from_rgb(0x34, 0xD3, 0x99),
                );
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
            painter.rect_filled(
                screen,
                CornerRadius::same(2),
                Color32::from_rgba_unmultiplied(255, 255, 255, 220),
            );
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
            painter.rect_filled(
                top_paper,
                CornerRadius::same(2),
                Color32::from_rgb(0xE2, 0xE8, 0xF0),
            );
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
                [
                    Pos2::new(out_paper.min.x + 3.0, out_paper.center().y),
                    Pos2::new(out_paper.max.x - 3.0, out_paper.center().y),
                ],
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
                painter.rect_filled(
                    bay,
                    CornerRadius::same(2),
                    p.blend(col, Color32::BLACK, 0.35),
                );
                painter.circle_filled(
                    Pos2::new(bay.center().x, bay.min.y + 4.0),
                    1.5,
                    Color32::from_rgb(0x86, 0xEF, 0xAC),
                );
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
            painter.circle_filled(
                Pos2::new(cam_body.min.x + 5.5, cam_body.min.y + 5.5),
                2.1,
                p.danger,
            );
            painter.line_segment(
                [
                    Pos2::new(cam_body.center().x, cam_body.max.y),
                    Pos2::new(cam_body.center().x, r.max.y - h * 0.10),
                ],
                Stroke::new(2.0_f32, col),
            );
            painter.line_segment(
                [
                    Pos2::new(cam_body.center().x - w * 0.14, r.max.y - h * 0.10),
                    Pos2::new(cam_body.center().x + w * 0.14, r.max.y - h * 0.10),
                ],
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
            painter.rect_filled(
                handset,
                CornerRadius::same(3),
                p.blend(col, Color32::BLACK, 0.30),
            );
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
            painter.circle_stroke(
                sc,
                (w * 0.06).min(3.0),
                Stroke::new(1.2_f32, Color32::from_rgb(0xA7, 0xF3, 0xD0)),
            );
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
                painter.circle_filled(
                    Pos2::new(rack.max.x - 5.5, y),
                    1.8,
                    Color32::from_rgb(0x86, 0xEF, 0xAC),
                );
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
            painter.rect_stroke(
                chassis,
                CornerRadius::same(5),
                Stroke::new(1.5_f32, pve_orange),
                egui::StrokeKind::Inside,
            );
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
            painter.line_segment(
                [
                    Pos2::new(cx - dx * 0.55, cy - dy * 1.15),
                    Pos2::new(cx, cy - dy * 0.45),
                ],
                wst,
            );
            painter.line_segment(
                [
                    Pos2::new(cx, cy - dy * 0.45),
                    Pos2::new(cx + dx * 0.55, cy - dy * 1.15),
                ],
                wst,
            );
            painter.line_segment(
                [
                    Pos2::new(cx - dx * 0.55, cy + dy * 1.15),
                    Pos2::new(cx, cy + dy * 0.45),
                ],
                wst,
            );
            painter.line_segment(
                [
                    Pos2::new(cx, cy + dy * 0.45),
                    Pos2::new(cx + dx * 0.55, cy + dy * 1.15),
                ],
                wst,
            );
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
            painter.line_segment(
                [Pos2::new(c.x - w * 0.15, y1), Pos2::new(c.x - w * 0.15, y2)],
                ws,
            );
            painter.line_segment(
                [Pos2::new(c.x + w * 0.15, y1), Pos2::new(c.x + w * 0.15, y2)],
                ws,
            );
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
                    let a = -std::f32::consts::FRAC_PI_4 * 3.0
                        + (i as f32 / 8.0) * std::f32::consts::FRAC_PI_2;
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

pub(super) fn draw_rf_heatmap_layer(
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
            let matches_sel = lab
                .rf_cfg
                .heatmap_node_id
                .map(|id| id == n.id)
                .unwrap_or(true);
            is_running && is_radio && matches_sel
        })
        .map(|n| {
            (
                Pos2::new(n.x + NODE_W * 0.5, n.y + NODE_H * 0.5),
                &n.rf,
                n.floor,
            )
        })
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
                let world_pt =
                    view.screen_to_world(origin, Pos2::new(sx + step * 0.5, sy + step * 0.5));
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

pub(super) fn draw_rf_walk_links(
    painter: &egui::Painter,
    origin: Pos2,
    view: &CanvasViewState,
    lab: &Lab,
    p: &ThemePalette,
) {
    if !lab.rf_cfg.enabled {
        return;
    }
    let radios: Vec<&Node> = lab
        .nodes
        .iter()
        .filter(|n| {
            n.state == NodeState::Running && (n.kind == NodeKind::WifiAp || n.rf.radio_enabled)
        })
        .collect();

    if radios.len() < 2 {
        return;
    }

    for i in 0..radios.len() {
        for j in (i + 1)..radios.len() {
            let a = radios[i];
            let b = radios[j];
            if a.kind == NodeKind::Pc && b.kind == NodeKind::Pc {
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
            draw_pill_label(
                painter,
                mid,
                &txt,
                col,
                p.surface,
                (9.2 * view.zoom * ls).clamp(8.0, 17.5),
            );
        }
    }
}

pub(super) fn draw_grid(painter: &egui::Painter, rect: Rect, view: &CanvasViewState, col: Color32) {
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

pub(super) fn draw_dashed_line(
    painter: &egui::Painter,
    a: Pos2,
    b: Pos2,
    dash: f32,
    gap: f32,
    stroke: Stroke,
) {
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

pub(super) fn draw_quadratic_curve(
    painter: &egui::Painter,
    p0: Pos2,
    p1: Pos2,
    p2: Pos2,
    stroke: Stroke,
    dashed: bool,
) {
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

pub(super) fn draw_pill_label(
    painter: &egui::Painter,
    center: Pos2,
    text: &str,
    fg: Color32,
    bg: Color32,
    font_size: f32,
) {
    let galley = painter.layout_no_wrap(text.to_string(), FontId::monospace(font_size), fg);
    let pad = Vec2::new(5.0, 1.5);
    let r = Rect::from_center_size(center, galley.size() + pad * 2.0);
    painter.rect_filled(
        r,
        CornerRadius::same(4),
        Color32::from_rgba_unmultiplied(bg.r(), bg.g(), bg.b(), 230),
    );
    painter.galley(r.min + pad, galley, fg);
}

pub(super) fn dist_to_segment(pt: Pos2, a: Pos2, b: Pos2) -> f32 {
    let ab = b - a;
    let len_sq = ab.length_sq();
    if len_sq < 0.001 {
        return pt.distance(a);
    }
    let t = ((pt - a).dot(ab) / len_sq).clamp(0.0, 1.0);
    let proj = a + ab * t;
    pt.distance(proj)
}
