//! Wi-Fi & RF Radio World UI window and `egui::Pos2` visual color helpers.

use super::{pro_segmented_tabs, ProToolsUiState, RfPanelTab};
use crate::domain::model::{
    Lab, Node, NodeKind, RfAntennaType, RfBand, RfLabConfig, RfNodeConfig, RfWallMaterial, NODE_H,
    NODE_W,
};
use crate::domain::physics::rf::{compute_rf_signal_between_floors_xy, RfLinkBudget};
use crate::ui::theme::{danger_button, soft_badge, subtle_button, ThemePalette};
use crate::ui::ui_kit::{notice_banner, section_card, status_dot_pill};
use egui::{Color32, Pos2, RichText};

pub fn rf_wall_color(mat: RfWallMaterial) -> Color32 {
    match mat {
        RfWallMaterial::Drywall => Color32::from_rgb(0x94, 0xA3, 0xB8),
        RfWallMaterial::Glass => Color32::from_rgb(0x38, 0xBD, 0xF8),
        RfWallMaterial::Wood => Color32::from_rgb(0xB4, 0x53, 0x09),
        RfWallMaterial::Brick => Color32::from_rgb(0xDC, 0x26, 0x26),
        RfWallMaterial::Concrete => Color32::from_rgb(0x6B, 0x72, 0x80),
        RfWallMaterial::Metal => Color32::from_rgb(0xE2, 0xE8, 0xF0),
        RfWallMaterial::Foliage => Color32::from_rgb(0x16, 0xA3, 0x4A),
    }
}

pub fn rf_signal_color(dbm: f32) -> Color32 {
    if dbm >= -58.0 {
        Color32::from_rgba_unmultiplied(0x22, 0xC5, 0x5E, 92) // Excellent green
    } else if dbm >= -67.0 {
        Color32::from_rgba_unmultiplied(0x84, 0xCC, 0x16, 78) // Good lime
    } else if dbm >= -76.0 {
        Color32::from_rgba_unmultiplied(0xEA, 0xB3, 0x08, 66) // Fair yellow
    } else if dbm >= -85.0 {
        Color32::from_rgba_unmultiplied(0xF9, 0x73, 0x16, 54) // Weak orange
    } else if dbm >= -92.0 {
        Color32::from_rgba_unmultiplied(0xEF, 0x44, 0x44, 40) // Edge red
    } else {
        Color32::TRANSPARENT
    }
}

pub fn rf_tone_solid(dbm: f32, p: &ThemePalette) -> Color32 {
    if dbm >= -67.0 {
        p.accent
    } else if dbm >= -80.0 {
        p.warn
    } else {
        p.danger
    }
}

/// Ergonomic `egui::Pos2` UI wrapper around headless `domain::physics::rf::compute_rf_signal_between_floors_xy`.
pub fn compute_rf_signal_between_floors(
    rf_cfg: &RfLabConfig,
    tx_pos: Pos2,
    tx_rf: &RfNodeConfig,
    tx_floor: u8,
    rx_pos: Pos2,
    rx_rf: Option<&RfNodeConfig>,
    rx_floor: u8,
) -> RfLinkBudget {
    compute_rf_signal_between_floors_xy(
        rf_cfg,
        (tx_pos.x, tx_pos.y),
        tx_rf,
        tx_floor,
        (rx_pos.x, rx_pos.y),
        rx_rf,
        rx_floor,
    )
}

pub(super) fn render_rf_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    pro: &mut ProToolsUiState,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    if !pro.rf_window_open {
        return;
    }
    let mut open = pro.rf_window_open;
    let radio_nodes: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::WifiAp || n.rf.radio_enabled)
        .map(|n| (n.id, n.name.clone()))
        .collect();
    let all_wireless_candidates: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| !n.kind.is_fiber_device() && n.kind != NodeKind::Internet)
        .map(|n| (n.id, n.name.clone()))
        .collect();

    egui::Window::new("RF Radio World — Wi-Fi & Antenna")
        .id(egui::Id::new("pro_rf_world_win"))
        .open(&mut open)
        .collapsible(false)
        .default_size([460.0, 440.0])
        .min_size([400.0, 340.0])
        .resizable(true)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                soft_badge(ui, p, "WI-FI RF MODEL", p.primary);
                status_dot_pill(
                    ui,
                    p,
                    if lab.rf_cfg.enabled { "Active" } else { "Standby" },
                    if lab.rf_cfg.enabled { p.accent } else { p.fg_dim },
                    lab.rf_cfg.enabled,
                );
                ui.label(
                    RichText::new("Live 3D path-loss & wall shaping (affects Real VM bandwidth)")
                        .size(11.0)
                        .color(p.fg_muted),
                );
            });
            ui.add_space(6.0);
            pro_segmented_tabs(
                ui,
                p,
                &mut pro.rf_tab,
                p.primary,
                &[
                    (RfPanelTab::World, "Coverage & Walls"),
                    (RfPanelTab::Antenna, "Antenna & TX Power"),
                ],
            );
            ui.add_space(8.0);

            egui::ScrollArea::vertical()
                .id_salt("pro_rf_scroll")
                .show(ui, |ui| match pro.rf_tab {
                    RfPanelTab::World => {
                        section_card(ui, p, "PROPAGATION & HEATMAP", None, |ui| {
                            if ui
                                .checkbox(
                                    &mut lab.rf_cfg.enabled,
                                    "Enable RF Radio World (live dBm & MCS on drag)",
                                )
                                .changed()
                            {
                                *workspace_dirty = true;
                            }
                            if ui
                                .checkbox(
                                    &mut lab.rf_cfg.show_heatmap,
                                    "Show live Wi-Fi Coverage Heatmap on canvas",
                                )
                                .changed()
                            {
                                if lab.rf_cfg.show_heatmap {
                                    lab.rf_cfg.enabled = true;
                                }
                                *workspace_dirty = true;
                            }
                            ui.add_space(4.0);
                            egui::Grid::new("rf_cfg_grid").spacing([12.0, 6.0]).show(ui, |ui| {
                                ui.label("Heatmap AP:");
                                let cur_ap = lab
                                    .rf_cfg
                                    .heatmap_node_id
                                    .and_then(|id| {
                                        radio_nodes
                                            .iter()
                                            .find(|(nid, _)| *nid == id)
                                            .map(|(_, s)| s.clone())
                                    })
                                    .unwrap_or_else(|| "All Wireless APs".to_string());
                                egui::ComboBox::from_id_salt("rf_heat_ap")
                                    .selected_text(cur_ap)
                                    .width(210.0)
                                    .show_ui(ui, |ui| {
                                        if ui
                                            .selectable_value(
                                                &mut lab.rf_cfg.heatmap_node_id,
                                                None,
                                                "All Wireless APs",
                                            )
                                            .changed()
                                        {
                                            *workspace_dirty = true;
                                        }
                                        for (nid, nm) in &radio_nodes {
                                            if ui
                                                .selectable_value(
                                                    &mut lab.rf_cfg.heatmap_node_id,
                                                    Some(*nid),
                                                    nm,
                                                )
                                                .changed()
                                            {
                                                *workspace_dirty = true;
                                            }
                                        }
                                    });
                                ui.end_row();

                                ui.label("Environment:");
                                let env_lbl = if lab.rf_cfg.path_loss_exp <= 2.2 {
                                    "Free Space (n=2.0)"
                                } else if lab.rf_cfg.path_loss_exp <= 2.8 {
                                    "Open Office (n=2.7)"
                                } else if lab.rf_cfg.path_loss_exp <= 3.2 {
                                    "Standard Office (n=3.0)"
                                } else {
                                    "Dense Walls (n=3.5)"
                                };
                                egui::ComboBox::from_id_salt("rf_env_sel")
                                    .selected_text(env_lbl)
                                    .width(210.0)
                                    .show_ui(ui, |ui| {
                                        for (val, lbl) in [
                                            (2.0_f32, "Free Space (n=2.0)"),
                                            (2.7_f32, "Open Office (n=2.7)"),
                                            (3.0_f32, "Standard Office (n=3.0)"),
                                            (3.5_f32, "Dense Walls (n=3.5)"),
                                        ] {
                                            if ui
                                                .selectable_value(
                                                    &mut lab.rf_cfg.path_loss_exp,
                                                    val,
                                                    lbl,
                                                )
                                                .changed()
                                            {
                                                *workspace_dirty = true;
                                            }
                                        }
                                    });
                                ui.end_row();

                                ui.label("Canvas Scale:");
                                if ui
                                    .add(
                                        egui::Slider::new(
                                            &mut lab.rf_cfg.scale_m_per_100px,
                                            0.5..=10.0,
                                        )
                                        .suffix(" m / 100px"),
                                    )
                                    .changed()
                                {
                                    *workspace_dirty = true;
                                }
                                ui.end_row();
                            });
                        });

                        ui.add_space(8.0);
                        section_card(ui, p, "RF OBSTACLE WALLS", None, |ui| {
                            let active_band = lab
                                .rf_cfg
                                .heatmap_node_id
                                .and_then(|id| lab.node(id))
                                .map(|n| n.rf.band)
                                .unwrap_or(lab.rf_cfg.band);
                            ui.horizontal(|ui| {
                                ui.label("Material:");
                                egui::ComboBox::from_id_salt("rf_wall_mat")
                                    .selected_text(format!(
                                        "{} (-{:.0} dB @ {})",
                                        pro.rf_wall_material.label(),
                                        pro.rf_wall_material.loss_db(active_band),
                                        active_band.label()
                                    ))
                                    .width(220.0)
                                    .show_ui(ui, |ui| {
                                        for &m in RfWallMaterial::ALL {
                                            ui.selectable_value(
                                                &mut pro.rf_wall_material,
                                                m,
                                                format!(
                                                    "{} (-{:.0} dB @ {})",
                                                    m.label(),
                                                    m.loss_db(active_band),
                                                    active_band.label()
                                                ),
                                            );
                                        }
                                    });
                            });
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                if subtle_button(
                                    ui,
                                    p,
                                    if pro.rf_wall_tool_active {
                                        "Drawing Wall… (Click 2 pts)"
                                    } else {
                                        "+ Draw RF Wall"
                                    },
                                    pro.rf_wall_tool_active,
                                )
                                .clicked()
                                {
                                    pro.rf_wall_tool_active = !pro.rf_wall_tool_active;
                                    pro.rf_wall_start_world = None;
                                    if pro.rf_wall_tool_active {
                                        lab.rf_cfg.enabled = true;
                                        *toast = Some(
                                            "Click start & end points on the canvas to place an RF wall (Esc cancels)"
                                                .to_string(),
                                        );
                                    }
                                }
                                if !lab.rf_cfg.walls.is_empty()
                                    && danger_button(
                                        ui,
                                        p,
                                        &format!("Clear Walls ({})", lab.rf_cfg.walls.len()),
                                    )
                                    .clicked()
                                {
                                    lab.rf_cfg.walls.clear();
                                    *workspace_dirty = true;
                                }
                            });
                        });
                    }
                    RfPanelTab::Antenna => {
                        if pro.rf_selected_node_id.is_none()
                            || pro
                                .rf_selected_node_id
                                .and_then(|id| lab.node(id))
                                .is_none()
                        {
                            pro.rf_selected_node_id = radio_nodes
                                .first()
                                .or_else(|| all_wireless_candidates.first())
                                .map(|(id, _)| *id);
                        }
                        let Some(nid) = pro.rf_selected_node_id else {
                            notice_banner(
                                ui,
                                p,
                                "Add a Wi-Fi AP or device to the topology to configure antenna & TX power.",
                                p.info,
                            );
                            return;
                        };
                        let sel_name = lab
                            .node(nid)
                            .map(|n| n.name.clone())
                            .unwrap_or_else(|| "Select device".to_string());

                        ui.horizontal(|ui| {
                            ui.label("Device:");
                            egui::ComboBox::from_id_salt("rf_ant_node_sel")
                                .selected_text(sel_name)
                                .width(220.0)
                                .show_ui(ui, |ui| {
                                    for (id, nm) in &all_wireless_candidates {
                                        ui.selectable_value(
                                            &mut pro.rf_selected_node_id,
                                            Some(*id),
                                            nm,
                                        );
                                    }
                                });
                        });
                        ui.add_space(6.0);

                        section_card(ui, p, "RADIO & ANTENNA PARAMETERS", None, |ui| {
                            if let Some(n) = lab.node_mut(nid) {
                                egui::Grid::new("rf_ant_grid")
                                    .spacing([12.0, 7.0])
                                    .show(ui, |ui| {
                                        ui.label("Wireless Radio:");
                                        if ui
                                            .checkbox(
                                                &mut n.rf.radio_enabled,
                                                "Enable Wi-Fi radio on this device",
                                            )
                                            .changed()
                                        {
                                            *workspace_dirty = true;
                                        }
                                        ui.end_row();

                                        ui.label("Frequency Band:");
                                        egui::ComboBox::from_id_salt(("rf_band", nid))
                                            .selected_text(n.rf.band.label())
                                            .show_ui(ui, |ui| {
                                                for b in [RfBand::Band24, RfBand::Band5, RfBand::Band6]
                                                {
                                                    if ui
                                                        .selectable_value(&mut n.rf.band, b, b.label())
                                                        .changed()
                                                    {
                                                        *workspace_dirty = true;
                                                    }
                                                }
                                            });
                                        ui.end_row();

                                        ui.label("Antenna Pattern:");
                                        egui::ComboBox::from_id_salt(("rf_ant_type", nid))
                                            .selected_text(n.rf.antenna.label())
                                            .show_ui(ui, |ui| {
                                                for &at in RfAntennaType::ALL {
                                                    if ui
                                                        .selectable_value(
                                                            &mut n.rf.antenna,
                                                            at,
                                                            at.label(),
                                                        )
                                                        .clicked()
                                                    {
                                                        n.rf.gain_dbi = at.default_gain_dbi();
                                                        n.rf.beamwidth_deg = at.default_beamwidth();
                                                        *workspace_dirty = true;
                                                    }
                                                }
                                            });
                                        ui.end_row();

                                        ui.label("TX Power (dBm):");
                                        if ui
                                            .add(
                                                egui::Slider::new(
                                                    &mut n.rf.tx_power_dbm,
                                                    5.0..=30.0,
                                                )
                                                .suffix(" dBm"),
                                            )
                                            .changed()
                                        {
                                            *workspace_dirty = true;
                                        }
                                        ui.end_row();

                                        ui.label("Antenna Gain:");
                                        if ui
                                            .add(
                                                egui::Slider::new(&mut n.rf.gain_dbi, 0.0..=28.0)
                                                    .suffix(" dBi"),
                                            )
                                            .changed()
                                        {
                                            *workspace_dirty = true;
                                        }
                                        ui.end_row();

                                        if n.rf.antenna != RfAntennaType::Omni {
                                            ui.label("Aim Azimuth:");
                                            if ui
                                                .add(
                                                    egui::Slider::new(
                                                        &mut n.rf.azimuth_deg,
                                                        0.0..=359.0,
                                                    )
                                                    .suffix("°"),
                                                )
                                                .changed()
                                            {
                                                *workspace_dirty = true;
                                            }
                                            ui.end_row();
                                        }
                                    });
                            }
                        });

                        ui.add_space(8.0);
                        section_card(ui, p, "LIVE LINK BUDGET TO PEER RADIOS", None, |ui| {
                            if let Some(me) = lab.node(nid) {
                                let my_pos = Pos2::new(me.x + NODE_W * 0.5, me.y + NODE_H * 0.5);
                                let peers: Vec<&Node> = lab
                                    .nodes
                                    .iter()
                                    .filter(|o| {
                                        o.id != nid
                                            && (o.rf.radio_enabled || o.kind == NodeKind::WifiAp)
                                    })
                                    .collect();
                                if peers.is_empty() {
                                    ui.label(
                                        RichText::new("No other wireless devices in this lab yet.")
                                            .size(11.5)
                                            .color(p.fg_dim),
                                    );
                                } else {
                                    egui::Grid::new("rf_budget_grid")
                                        .striped(true)
                                        .spacing([10.0, 4.0])
                                        .show(ui, |ui| {
                                            for h in
                                                ["Peer", "Dist", "Walls", "Rx Signal", "Est. Rate"]
                                            {
                                                ui.label(
                                                    RichText::new(h)
                                                        .size(10.5)
                                                        .strong()
                                                        .color(p.fg_dim),
                                                );
                                            }
                                            ui.end_row();
                                            for other in peers {
                                                let op = Pos2::new(
                                                    other.x + NODE_W * 0.5,
                                                    other.y + NODE_H * 0.5,
                                                );
                                                let b = compute_rf_signal_between_floors(
                                                    &lab.rf_cfg,
                                                    my_pos,
                                                    &me.rf,
                                                    me.floor,
                                                    op,
                                                    Some(&other.rf),
                                                    other.floor,
                                                );
                                                ui.label(&other.name);
                                                ui.label(format!("{:.1} m", b.distance_m));
                                                ui.label(format!(
                                                    "{} (-{:.0} dB)",
                                                    b.walls_crossed, b.wall_loss_db
                                                ));
                                                let col = if b.in_range {
                                                    rf_tone_solid(b.dbm, p)
                                                } else {
                                                    p.fg_dim
                                                };
                                                ui.label(
                                                    RichText::new(format!("{:.0} dBm", b.dbm))
                                                        .monospace()
                                                        .strong()
                                                        .color(col),
                                                )
                                                .on_hover_text(format!(
                                                    "Path Loss: {:.1} dB · Tx/Rx Gain: {:.1}/{:.1} dBi · SNR: {:.1} dB",
                                                    b.path_loss_db,
                                                    b.tx_gain_db,
                                                    b.rx_gain_db,
                                                    b.snr_db
                                                ));
                                                ui.label(
                                                    b.mcs_label.unwrap_or_else(|| {
                                                        "Out of range".to_string()
                                                    }),
                                                );
                                                ui.end_row();
                                            }
                                        });
                                }
                            }
                        });
                    }
                });
        });
    pro.rf_window_open = open;
}
