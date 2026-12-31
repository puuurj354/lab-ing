//! FTTH / GPON Optical Lab UI window, ONU OMCI Provisioning tab, OTDR backscatter plot, and Fiber Link modal.

use super::{pro_segmented_tabs, PonPanelTab, ProToolsUiState};
use crate::domain::model::{Lab, NodeKind, PonOltVendor, PonOnuMode, PonOnuProvision};
use crate::domain::physics::pon::{compute_pon_paths_for_lab, fiber_slope_db_per_km, PonOpticalPath};
use crate::ui::theme::{danger_button, primary_button, soft_badge, subtle_button, ThemePalette};
use crate::ui::ui_kit::{notice_banner, section_card, status_dot_pill};
use egui::{Align2, Color32, CornerRadius, FontId, Pos2, Rect, RichText, Sense, Shape, Stroke, Vec2};

pub(super) fn render_pon_lab_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    pro: &mut ProToolsUiState,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    if !pro.pon_window_open {
        return;
    }
    let mut open = pro.pon_window_open;
    let pon_accent = Color32::from_rgb(0xEA, 0xB3, 0x08);
    let fiber_nodes: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| n.kind.is_fiber_device())
        .map(|n| (n.id, format!("{} ({})", n.name, n.kind.label())))
        .collect();

    if pro.pon_selected_node_id.is_none()
        || pro.pon_selected_node_id.and_then(|id| lab.node(id)).is_none()
    {
        pro.pon_selected_node_id = fiber_nodes.first().map(|(id, _)| *id);
    }

    egui::Window::new("FTTH / GPON Optical Lab")
        .id(egui::Id::new("pro_pon_lab_win"))
        .open(&mut open)
        .collapsible(false)
        .default_size([640.0, 480.0])
        .min_size([520.0, 360.0])
        .resizable(true)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                soft_badge(ui, p, "FTTH / GPON", pon_accent);
                if let Some(nid) = pro.pon_selected_node_id {
                    if let Some(n) = lab.node(nid) {
                        ui.label(
                            RichText::new(format!("{} · SN {}", n.name, n.pon.serial_number))
                                .monospace()
                                .size(11.5)
                                .color(p.fg_muted),
                        );
                    }
                }
            });
            ui.add_space(6.0);
            pro_segmented_tabs(
                ui,
                p,
                &mut pro.pon_tab,
                pon_accent,
                &[
                    (PonPanelTab::Status, "Optical Status"),
                    (PonPanelTab::Provisioning, "ONU & VLAN Provisioning"),
                    (PonPanelTab::Settings, "Device Config"),
                    (PonPanelTab::Otdr, "OTDR & VFL"),
                ],
            );
            ui.add_space(8.0);

            egui::ScrollArea::vertical()
                .id_salt("pro_pon_scroll")
                .show(ui, |ui| match pro.pon_tab {
                    PonPanelTab::Status => render_pon_status_tab(ui, p, lab, pro),
                    PonPanelTab::Provisioning => {
                        render_pon_provisioning_tab(ui, p, lab, pro, workspace_dirty, toast)
                    }
                    PonPanelTab::Settings => render_pon_settings_tab(
                        ui,
                        p,
                        lab,
                        pro,
                        &fiber_nodes,
                        workspace_dirty,
                        toast,
                    ),
                    PonPanelTab::Otdr => render_pon_otdr_tab(ui, p, lab, pro),
                });
        });
    pro.pon_window_open = open;
}

fn render_pon_status_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &Lab,
    pro: &mut ProToolsUiState,
) {
    let paths = compute_pon_paths_for_lab(lab, 1490);
    if let Some(nid) = pro.pon_selected_node_id {
        if let Some(node) = lab.node(nid) {
            if node.kind == NodeKind::Splitter {
                ui.label(
                    RichText::new(format!(
                        "Passive Optical Splitter {} · Insertion Loss: -{:.1} dB",
                        node.pon.splitter_ratio,
                        node.pon.splitter_loss_db()
                    ))
                    .size(12.5)
                    .strong(),
                );
                ui.add_space(6.0);
            }
        }
    }

    if paths.is_empty() {
        notice_banner(
            ui,
            p,
            "No OLT -> ONU optical path connected yet. Cable FTTH OLT -> Splitter -> FTTH ONU using Connect.",
            p.warn,
        );
        return;
    }

    section_card(ui, p, "ACTIVE GPON OPTICAL PATHS", None, |ui| {
        let mut jump_otdr: Option<u32> = None;
        egui::Grid::new("pon_status_tbl")
            .striped(true)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                for h in [
                    "OLT -> ONU",
                    "State",
                    "VLAN / Rate",
                    "ONU Rx",
                    "Loss",
                    "Dist",
                    "OTDR",
                ] {
                    ui.label(RichText::new(h).size(10.5).strong().color(p.fg_dim));
                }
                ui.end_row();
                for pt in &paths {
                    ui.label(format!("{} -> {}", pt.olt_name, pt.onu_name));
                    let st_col = if pt.data_plane_up && pt.state_label.starts_with("Online") {
                        p.accent
                    } else if pt.state_label.starts_with("Marginal") || !pt.authorized {
                        p.warn
                    } else {
                        p.danger
                    };
                    status_dot_pill(ui, p, &pt.state_label, st_col, pt.data_plane_up);
                    let vlan_txt = match pt.service_vlan {
                        Some(v) => format!("VLAN {v} · {}M", pt.rate_limit_mbps),
                        None => format!("Untagged · {}M", pt.rate_limit_mbps),
                    };
                    ui.label(
                        RichText::new(vlan_txt)
                            .monospace()
                            .size(11.0)
                            .color(p.readable_accent(p.info)),
                    );
                    ui.label(
                        RichText::new(
                            pt.onu_rx_dbm
                                .map(|v| format!("{v:.1} dBm"))
                                .unwrap_or_else(|| "LOS".into()),
                        )
                        .monospace()
                        .color(st_col),
                    );
                    ui.label(RichText::new(format!("-{:.1} dB", pt.downstream_loss_db)).monospace());
                    ui.label(format!("{:.0} m", pt.total_km * 1000.0));
                    if subtle_button(ui, p, "Trace", false).clicked() {
                        jump_otdr = Some(pt.onu_id);
                    }
                    ui.end_row();
                }
            });
        if let Some(onu_id) = jump_otdr {
            pro.pon_otdr_onu_id = Some(onu_id);
            pro.pon_tab = PonPanelTab::Otdr;
        }
    });
}

fn render_pon_provisioning_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    pro: &mut ProToolsUiState,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    let olts: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Olt)
        .map(|n| (n.id, n.name.clone()))
        .collect();
    if olts.is_empty() {
        notice_banner(
            ui,
            p,
            "Add an FTTH OLT to the topology to provision ONUs and Service VLANs.",
            p.info,
        );
        return;
    }
    if pro.pon_prov_olt_id.is_none()
        || !olts.iter().any(|(id, _)| Some(*id) == pro.pon_prov_olt_id)
    {
        pro.pon_prov_olt_id = pro
            .pon_selected_node_id
            .filter(|id| olts.iter().any(|(oid, _)| oid == id))
            .or_else(|| Some(olts[0].0));
    }
    let Some(olt_id) = pro.pon_prov_olt_id else {
        return;
    };
    let olt_name = olts
        .iter()
        .find(|(id, _)| *id == olt_id)
        .map(|(_, s)| s.clone())
        .unwrap_or_else(|| "OLT".to_string());

    // OLT Header Controls: Vendor + Strict OMCI Authorization
    section_card(ui, p, "OLT GPON CONTROLLER & DATA-PLANE POLICY", None, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("OLT:");
            egui::ComboBox::from_id_salt("pon_prov_olt_sel")
                .selected_text(&olt_name)
                .width(120.0)
                .show_ui(ui, |ui| {
                    for (id, nm) in &olts {
                        ui.selectable_value(&mut pro.pon_prov_olt_id, Some(*id), nm);
                    }
                });

            if let Some(olt) = lab.node_mut(olt_id) {
                ui.label("Vendor:");
                egui::ComboBox::from_id_salt(("pon_vendor_sel", olt_id))
                    .selected_text(olt.pon.vendor_profile.short_label())
                    .width(95.0)
                    .show_ui(ui, |ui| {
                        for &v in PonOltVendor::ALL {
                            if ui
                                .selectable_value(&mut olt.pon.vendor_profile, v, v.label())
                                .changed()
                            {
                                *workspace_dirty = true;
                            }
                        }
                    });

                if ui
                    .checkbox(&mut olt.pon.enforce_provisioning, "Strict ONU Auth (OMCI)")
                    .on_hover_text("When enabled, unregistered ONUs cannot pass Real QEMU PPPoE / VLAN / L2 traffic until authorized below")
                    .changed()
                {
                    *workspace_dirty = true;
                    *toast = Some(if olt.pon.enforce_provisioning {
                        format!("{olt_name}: Strict GPON OMCI authorization enabled")
                    } else {
                        format!("{olt_name}: Open GPON bridge mode enabled")
                    });
                }
            }
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new("Real QEMU PPPoE/VLAN: Cable MikroTik CHR (BNG) <-> OLT <-> Splitter <-> ONU <-> Client. Authorizing an ONU with VLAN 100 tags untagged client PPPoE frames with 802.1Q VID 100 upstream and strips VID 100 downstream.")
                .size(11.0)
                .color(p.fg_dim),
        );
    });

    ui.add_space(8.0);

    // Discovered ONUs (Autofind)
    let paths = compute_pon_paths_for_lab(lab, 1490);
    let olt_paths: Vec<PonOpticalPath> = paths
        .into_iter()
        .filter(|pt| pt.olt_id == olt_id)
        .collect();
    let mut authorize_req: Option<(String, String)> = None;

    section_card(ui, p, "AUTOFIND ONUS (OPTICALLY DISCOVERED)", None, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("Default VLAN:");
            ui.add(
                egui::TextEdit::singleline(&mut pro.pon_prov_vlan_input)
                    .hint_text("100 (or blank)")
                    .desired_width(64.0),
            );
            ui.label("Speed Cap:");
            egui::ComboBox::from_id_salt("pon_prov_rate_sel")
                .selected_text(format!("{} Mbps", pro.pon_prov_rate_mbps))
                .width(96.0)
                .show_ui(ui, |ui| {
                    for r in [20u32, 50, 100, 300, 500, 1000] {
                        ui.selectable_value(&mut pro.pon_prov_rate_mbps, r, format!("{r} Mbps"));
                    }
                });
            ui.checkbox(&mut pro.pon_prov_tagged_lan, "Trunk LAN")
                .on_hover_text("Unchecked = Access/Bridge VLAN (tags untagged client PPPoE frames); Checked = keep 802.1Q tag on client port");
        });
        ui.add_space(6.0);

        if olt_paths.is_empty() {
            ui.label(
                RichText::new("No ONUs connected on this OLT's PON ports yet.")
                    .size(11.5)
                    .color(p.fg_dim),
            );
        } else {
            egui::Grid::new(("pon_autofind_grid", olt_id))
                .striped(true)
                .spacing([10.0, 5.0])
                .show(ui, |ui| {
                    for h in ["ONU", "Serial Number", "Rx Power", "Auth", "Action"] {
                        ui.label(RichText::new(h).size(10.5).strong().color(p.fg_dim));
                    }
                    ui.end_row();
                    for pt in &olt_paths {
                        ui.label(RichText::new(&pt.onu_name).strong().size(11.5));
                        ui.label(RichText::new(&pt.onu_sn).monospace().size(11.0));
                        let rx_s = pt
                            .onu_rx_dbm
                            .map(|v| format!("{v:+.1} dBm"))
                            .unwrap_or_else(|| "LOS".into());
                        ui.label(RichText::new(rx_s).monospace().size(11.0));
                        let registered = lab
                            .node(olt_id)
                            .and_then(|o| o.pon.find_provision_by_sn(&pt.onu_sn))
                            .is_some();
                        if registered {
                            status_dot_pill(ui, p, "Provisioned", p.accent, true);
                            ui.label(RichText::new("Active").size(11.0).color(p.fg_dim));
                        } else {
                            status_dot_pill(ui, p, "Unregistered", p.warn, false);
                            if primary_button(ui, p, "+ Authorize").clicked() {
                                authorize_req = Some((pt.onu_sn.clone(), pt.onu_name.clone()));
                            }
                        }
                        ui.end_row();
                    }
                });
        }
    });

    if let Some((sn, desc)) = authorize_req {
        let parsed_vlan = if pro.pon_prov_vlan_input.trim().is_empty() {
            None
        } else {
            match pro.pon_prov_vlan_input.trim().parse::<u16>() {
                Ok(v) if (1..=4094).contains(&v) => Some(v),
                _ => {
                    *toast = Some(
                        "Invalid Service VLAN (use 1..4094 or leave empty for untagged)".to_string(),
                    );
                    return;
                }
            }
        };
        if let Some(olt) = lab.node_mut(olt_id) {
            let ont_id = olt.pon.next_ont_id();
            let rate = pro.pon_prov_rate_mbps.max(1);
            olt.pon.provisioned_onus.push(PonOnuProvision {
                ont_id,
                serial_number: sn.clone(),
                description: desc,
                service_vlan: parsed_vlan,
                vlan_tagged_lan: pro.pon_prov_tagged_lan,
                line_profile: format!("{rate}M-FTTH"),
                rate_limit_mbps: rate,
                enabled: true,
            });
            *workspace_dirty = true;
            *toast = Some(format!(
                "Authorized ONT {ont_id} ({sn}) · {} · {rate} Mbps",
                parsed_vlan
                    .map(|v| format!("VLAN {v}"))
                    .unwrap_or_else(|| "Untagged".into())
            ));
        }
    }

    ui.add_space(8.0);

    // Provisioned Service-Ports table
    section_card(
        ui,
        p,
        "PROVISIONED SERVICE-PORTS (ONU -> VLAN -> BNG)",
        None,
        |ui| {
            let provs: Vec<PonOnuProvision> = lab
                .node(olt_id)
                .map(|o| o.pon.provisioned_onus.clone())
                .unwrap_or_default();
            if provs.is_empty() {
                ui.label(
                    RichText::new("No ONUs provisioned yet. Click '+ Authorize' above or run 'ont add <sn> vlan 100' in the OLT console.")
                        .size(11.5)
                        .color(p.fg_dim),
                );
                return;
            }
            let mut toggle_idx: Option<usize> = None;
            let mut remove_idx: Option<usize> = None;
            let mut cycle_vlan_idx: Option<(usize, Option<u16>)> = None;
            let mut cycle_rate_idx: Option<(usize, u32)> = None;

            egui::Grid::new(("pon_prov_tbl", olt_id))
                .striped(true)
                .spacing([10.0, 5.0])
                .show(ui, |ui| {
                    for h in [
                        "ONT",
                        "Serial Number",
                        "Service VLAN",
                        "LAN Mode",
                        "Rate",
                        "Actions",
                    ] {
                        ui.label(RichText::new(h).size(10.5).strong().color(p.fg_dim));
                    }
                    ui.end_row();
                    for (idx, pr) in provs.iter().enumerate() {
                        ui.label(
                            RichText::new(format!("0/1/{}", pr.ont_id))
                                .monospace()
                                .strong()
                                .size(11.0),
                        );
                        ui.label(RichText::new(&pr.serial_number).monospace().size(11.0));
                        let mut cur_v = pr.service_vlan;
                        egui::ComboBox::from_id_salt(("pon_row_vlan", olt_id, pr.ont_id))
                            .selected_text(
                                cur_v
                                    .map(|v| format!("VLAN {v}"))
                                    .unwrap_or_else(|| "Untagged".into()),
                            )
                            .width(86.0)
                            .show_ui(ui, |ui| {
                                for cand in [
                                    None,
                                    Some(10),
                                    Some(20),
                                    Some(100),
                                    Some(200),
                                    Some(300),
                                    Some(400),
                                ] {
                                    let lbl = cand
                                        .map(|v| format!("VLAN {v}"))
                                        .unwrap_or_else(|| "Untagged".into());
                                    if ui.selectable_value(&mut cur_v, cand, lbl).changed() {
                                        cycle_vlan_idx = Some((idx, cur_v));
                                    }
                                }
                            });
                        ui.label(
                            RichText::new(if pr.vlan_tagged_lan {
                                "Trunk"
                            } else {
                                "Access (Untag)"
                            })
                            .size(11.0)
                            .color(p.fg_muted),
                        );
                        let mut cur_r = pr.rate_limit_mbps;
                        egui::ComboBox::from_id_salt(("pon_row_rate", olt_id, pr.ont_id))
                            .selected_text(format!("{cur_r}M"))
                            .width(66.0)
                            .show_ui(ui, |ui| {
                                for r in [10u32, 20, 50, 100, 300, 1000] {
                                    if ui.selectable_value(&mut cur_r, r, format!("{r}M")).changed()
                                    {
                                        cycle_rate_idx = Some((idx, cur_r));
                                    }
                                }
                            });
                        ui.horizontal(|ui| {
                            let lbl = if pr.enabled { "Suspend" } else { "Enable" };
                            if subtle_button(ui, p, lbl, pr.enabled).clicked() {
                                toggle_idx = Some(idx);
                            }
                            if danger_button(ui, p, "Del").clicked() {
                                remove_idx = Some(idx);
                            }
                        });
                        ui.end_row();
                    }
                });

            if let Some((idx, v)) = cycle_vlan_idx {
                if let Some(olt) = lab.node_mut(olt_id) {
                    if let Some(pr) = olt.pon.provisioned_onus.get_mut(idx) {
                        pr.service_vlan = v;
                        *workspace_dirty = true;
                    }
                }
            }
            if let Some((idx, r)) = cycle_rate_idx {
                if let Some(olt) = lab.node_mut(olt_id) {
                    if let Some(pr) = olt.pon.provisioned_onus.get_mut(idx) {
                        pr.rate_limit_mbps = r;
                        pr.line_profile = format!("{r}M-FTTH");
                        *workspace_dirty = true;
                    }
                }
            }
            if let Some(idx) = toggle_idx {
                if let Some(olt) = lab.node_mut(olt_id) {
                    if let Some(pr) = olt.pon.provisioned_onus.get_mut(idx) {
                        pr.enabled = !pr.enabled;
                        *workspace_dirty = true;
                        *toast = Some(format!(
                            "ONT {} ({}) {}",
                            pr.ont_id,
                            pr.serial_number,
                            if pr.enabled { "enabled" } else { "suspended" }
                        ));
                    }
                }
            }
            if let Some(idx) = remove_idx {
                if let Some(olt) = lab.node_mut(olt_id) {
                    if idx < olt.pon.provisioned_onus.len() {
                        let rem = olt.pon.provisioned_onus.remove(idx);
                        *workspace_dirty = true;
                        *toast = Some(format!("Removed ONT {} ({})", rem.ont_id, rem.serial_number));
                    }
                }
            }
        },
    );
}

fn render_pon_settings_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    pro: &mut ProToolsUiState,
    fiber_nodes: &[(u32, String)],
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    let Some(nid) = pro.pon_selected_node_id else {
        notice_banner(
            ui,
            p,
            "Add an FTTH OLT, Splitter, or ONU to configure optical parameters.",
            p.info,
        );
        return;
    };
    let sel_label = fiber_nodes
        .iter()
        .find(|(id, _)| *id == nid)
        .map(|(_, l)| l.clone())
        .unwrap_or_else(|| "Select fiber device".to_string());

    ui.horizontal(|ui| {
        ui.label("Optical Device:");
        egui::ComboBox::from_id_salt("pon_cfg_node_sel")
            .selected_text(sel_label)
            .width(240.0)
            .show_ui(ui, |ui| {
                for (id, lbl) in fiber_nodes {
                    ui.selectable_value(&mut pro.pon_selected_node_id, Some(*id), lbl);
                }
            });
    });
    ui.add_space(6.0);

    section_card(ui, p, "OPTICAL TRANSCEIVER & AUTH", None, |ui| {
        if let Some(n) = lab.node_mut(nid) {
            egui::Grid::new("pon_set_grid")
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    if n.kind == NodeKind::Splitter {
                        ui.label("Splitter Ratio:");
                        egui::ComboBox::from_id_salt("pon_spl_ratio")
                            .selected_text(format!(
                                "{} (-{:.1} dB)",
                                n.pon.splitter_ratio,
                                n.pon.splitter_loss_db()
                            ))
                            .show_ui(ui, |ui| {
                                for r in ["1:2", "1:4", "1:8", "1:16", "1:32", "1:64"] {
                                    if ui
                                        .selectable_value(
                                            &mut n.pon.splitter_ratio,
                                            r.to_string(),
                                            r,
                                        )
                                        .changed()
                                    {
                                        *workspace_dirty = true;
                                    }
                                }
                            });
                        ui.end_row();
                    } else {
                        ui.label("Optical TX Power:");
                        if ui
                            .add(
                                egui::Slider::new(&mut n.pon.tx_power_dbm, -2.0..=9.0)
                                    .suffix(" dBm"),
                            )
                            .changed()
                        {
                            *workspace_dirty = true;
                        }
                        ui.end_row();

                        ui.label("Serial Number (SN):");
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut n.pon.serial_number)
                                    .desired_width(190.0),
                            )
                            .changed()
                        {
                            *workspace_dirty = true;
                        }
                        ui.end_row();

                        ui.label("LOID / Auth:");
                        if ui
                            .add(egui::TextEdit::singleline(&mut n.pon.loid).desired_width(190.0))
                            .changed()
                        {
                            *workspace_dirty = true;
                        }
                        ui.end_row();

                        if n.kind == NodeKind::Onu {
                            ui.label("ONU Mode:");
                            egui::ComboBox::from_id_salt(("pon_onu_mode", nid))
                                .selected_text(n.pon.onu_mode.label())
                                .width(230.0)
                                .show_ui(ui, |ui| {
                                    for m in [PonOnuMode::Bridge, PonOnuMode::RouterPppoe] {
                                        if ui
                                            .selectable_value(&mut n.pon.onu_mode, m, m.label())
                                            .changed()
                                        {
                                            *workspace_dirty = true;
                                        }
                                    }
                                });
                            ui.end_row();

                            ui.label("Power Adapter:");
                            if ui
                                .checkbox(
                                    &mut n.pon.power_adapter_on,
                                    "Plugged in (uncheck to simulate Dying Gasp)",
                                )
                                .changed()
                            {
                                *workspace_dirty = true;
                                *toast = Some(if n.pon.power_adapter_on {
                                    format!("{} power adapter plugged in", n.name)
                                } else {
                                    format!("{} sent Dying Gasp (power lost)", n.name)
                                });
                            }
                            ui.end_row();
                        }
                    }
                });
        }
    });
}

fn render_pon_otdr_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &Lab,
    pro: &mut ProToolsUiState,
) {
    let paths = compute_pon_paths_for_lab(lab, pro.pon_otdr_wavelength);
    ui.horizontal_wrapped(|ui| {
        ui.label("Target ONU:");
        if pro.pon_otdr_onu_id.is_none() {
            pro.pon_otdr_onu_id = paths.first().map(|pt| pt.onu_id);
        }
        let cur_onu = pro
            .pon_otdr_onu_id
            .and_then(|id| {
                paths
                    .iter()
                    .find(|pt| pt.onu_id == id)
                    .map(|pt| format!("{} -> {}", pt.olt_name, pt.onu_name))
            })
            .unwrap_or_else(|| "No PON path".to_string());
        egui::ComboBox::from_id_salt("otdr_onu_sel")
            .selected_text(cur_onu)
            .width(180.0)
            .show_ui(ui, |ui| {
                for pt in &paths {
                    ui.selectable_value(
                        &mut pro.pon_otdr_onu_id,
                        Some(pt.onu_id),
                        format!("{} -> {}", pt.olt_name, pt.onu_name),
                    );
                }
            });

        ui.label("Wavelength:");
        egui::ComboBox::from_id_salt("otdr_wl_sel")
            .selected_text(format!("{} nm", pro.pon_otdr_wavelength))
            .width(95.0)
            .show_ui(ui, |ui| {
                for wl in [1310u16, 1490, 1550, 1625, 1650] {
                    ui.selectable_value(&mut pro.pon_otdr_wavelength, wl, format!("{wl} nm"));
                }
            });

        ui.label("Pulse:");
        egui::ComboBox::from_id_salt("otdr_pw_sel")
            .selected_text(format!("{} ns", pro.pon_otdr_pulse_ns))
            .width(85.0)
            .show_ui(ui, |ui| {
                for pw in [10u16, 30, 100, 300, 1000] {
                    ui.selectable_value(&mut pro.pon_otdr_pulse_ns, pw, format!("{pw} ns"));
                }
            });
    });
    ui.add_space(6.0);

    let Some(path) = pro
        .pon_otdr_onu_id
        .and_then(|id| paths.iter().find(|pt| pt.onu_id == id))
        .or_else(|| paths.first())
    else {
        notice_banner(
            ui,
            p,
            "Connect an FTTH OLT -> Splitter -> FTTH ONU with fiber cables to run an OTDR trace.",
            p.warn,
        );
        return;
    };

    // Graphical OTDR Backscatter Trace Plot (dB vs Distance km)
    let plot_size = Vec2::new(ui.available_width().max(400.0), 205.0);
    let (rect, _) = ui.allocate_exact_size(plot_size, Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(8), Color32::from_rgb(0x09, 0x11, 0x1E));
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, p.border_strong),
        egui::StrokeKind::Inside,
    );

    let max_km = (path.total_km * 1.15).max(1.0);
    let max_db = 42.0_f32;
    let pad_l = 44.0_f32;
    let pad_b = 24.0_f32;
    let pad_t = 16.0_f32;
    let pad_r = 16.0_f32;
    let inner = Rect::from_min_max(
        Pos2::new(rect.min.x + pad_l, rect.min.y + pad_t),
        Pos2::new(rect.max.x - pad_r, rect.max.y - pad_b),
    );

    for i in 0..=4 {
        let frac = i as f32 / 4.0;
        let y = inner.min.y + inner.height() * frac;
        painter.line_segment(
            [Pos2::new(inner.min.x, y), Pos2::new(inner.max.x, y)],
            Stroke::new(0.8_f32, Color32::from_rgba_unmultiplied(148, 163, 184, 35)),
        );
        painter.text(
            Pos2::new(inner.min.x - 4.0, y),
            Align2::RIGHT_CENTER,
            format!("{:.0}dB", -frac * max_db),
            FontId::monospace(9.0),
            p.fg_dim,
        );
    }
    for i in 0..=4 {
        let frac = i as f32 / 4.0;
        let x = inner.min.x + inner.width() * frac;
        painter.line_segment(
            [Pos2::new(x, inner.min.y), Pos2::new(x, inner.max.y)],
            Stroke::new(0.8_f32, Color32::from_rgba_unmultiplied(148, 163, 184, 35)),
        );
        painter.text(
            Pos2::new(x, inner.max.y + 12.0),
            Align2::CENTER_CENTER,
            format!("{:.2}km", frac * max_km),
            FontId::monospace(9.0),
            p.fg_dim,
        );
    }

    let mut pts = Vec::with_capacity(145);
    let slope = fiber_slope_db_per_km(pro.pon_otdr_wavelength);
    let dead_zone_m = (pro.pon_otdr_pulse_ns as f32 * 0.12).clamp(1.2, 120.0);
    let spike_half_km = (dead_zone_m / 1000.0).max(max_km * 0.008);
    let dyn_range_db = match pro.pon_otdr_pulse_ns {
        0..=15 => 28.0_f32,
        16..=50 => 32.0_f32,
        51..=150 => 36.0_f32,
        151..=400 => 39.0_f32,
        _ => 42.0_f32,
    };
    let end_km = path.cut_at_km.unwrap_or(path.total_km);
    for s in 0..=140 {
        let d = (s as f32 / 140.0) * max_km;
        let noise = ((s as f32 * 13.7).sin() * 1.1) + ((s as f32 * 29.3).cos() * 0.4);
        let mut level_db = if d > end_km + spike_half_km {
            -dyn_range_db + noise
        } else {
            let mut loss = d * slope;
            for ev in &path.events {
                if d >= ev.distance_km
                    && ev.distance_km <= end_km
                    && !ev.label.contains("FIBER BREAK")
                {
                    loss += ev.loss_db;
                }
            }
            let mut v = -(loss.min(dyn_range_db));
            for ev in &path.events {
                if ev.reflection_db > 0.0 && (d - ev.distance_km).abs() <= spike_half_km {
                    v = (v + ev.reflection_db).min(0.0);
                }
            }
            v
        };
        level_db = level_db.clamp(-max_db, 0.0);
        let x = inner.min.x + (d / max_km) * inner.width();
        let y = inner.min.y + (-level_db / max_db) * inner.height();
        pts.push(Pos2::new(x, y));
    }
    painter.add(Shape::line(
        pts,
        Stroke::new(1.8_f32, Color32::from_rgb(0x38, 0xBD, 0xF8)),
    ));

    for ev in &path.events {
        if ev.distance_km > max_km {
            continue;
        }
        let x = inner.min.x + (ev.distance_km / max_km) * inner.width();
        let col = if ev.is_fault { p.danger } else { p.warn };
        painter.line_segment(
            [Pos2::new(x, inner.min.y), Pos2::new(x, inner.max.y)],
            Stroke::new(1.0_f32, p.tint(col, 110)),
        );
    }

    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        soft_badge(
            ui,
            p,
            &format!("Status: {}", path.state_label),
            if path.cut_at_km.is_some() {
                p.danger
            } else {
                p.accent
            },
        );
        soft_badge(
            ui,
            p,
            &format!(
                "{}nm Loss: -{:.1} dB · Dead Zone: {:.0}m · Range: {:.0} dB",
                path.otdr_wavelength_nm, path.otdr_loss_db, dead_zone_m, dyn_range_db
            ),
            p.info,
        );
        let vfl = if let Some(ckm) = path.cut_at_km {
            format!("VFL Red Laser Glow: FIBER BREAK at {:.0} m", ckm * 1000.0)
        } else {
            format!(
                "VFL Red Laser: Visible cleanly at {} ({:.0} m)",
                path.onu_name,
                path.total_km * 1000.0
            )
        };
        ui.label(
            RichText::new(vfl)
                .strong()
                .color(if path.cut_at_km.is_some() { p.danger } else { p.info }),
        );
    });

    ui.add_space(6.0);
    egui::Grid::new("otdr_events_tbl")
        .striped(true)
        .spacing([12.0, 4.0])
        .show(ui, |ui| {
            for h in ["Distance", "Event", "Loss", "Reflection"] {
                ui.label(RichText::new(h).size(10.5).strong().color(p.fg_dim));
            }
            ui.end_row();
            for ev in &path.events {
                ui.label(RichText::new(format!("{:.0} m", ev.distance_km * 1000.0)).monospace());
                ui.label(RichText::new(&ev.label).color(if ev.is_fault { p.danger } else { p.fg }));
                ui.label(RichText::new(format!("-{:.2} dB", ev.loss_db)).monospace());
                ui.label(if ev.reflection_db > 0.0 {
                    format!("+{:.1} dB", ev.reflection_db)
                } else {
                    "—".to_string()
                });
                ui.end_row();
            }
        });
}

pub(super) fn render_fiber_link_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    pro: &mut ProToolsUiState,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    let Some(lid) = pro.fiber_modal_link_id else {
        return;
    };
    let mut open = true;
    let mut open_otdr = false;

    egui::Window::new("Optical Fiber Cable Properties")
        .id(egui::Id::new(("pro_fiber_modal", lid)))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(370.0);
            if let Some(link) = lab.link_mut(lid) {
                egui::Grid::new("fiber_cfg_grid")
                    .spacing([12.0, 8.0])
                    .show(ui, |ui| {
                        ui.label("Fiber Length (km):");
                        if ui
                            .add(
                                egui::DragValue::new(&mut link.fiber_cfg.length_km)
                                    .range(0.05..=40.0)
                                    .speed(0.1),
                            )
                            .changed()
                        {
                            *workspace_dirty = true;
                        }
                        ui.end_row();

                        ui.label("Connector Pairs (0.3 dB):");
                        if ui
                            .add(
                                egui::DragValue::new(&mut link.fiber_cfg.connectors).range(0..=10),
                            )
                            .changed()
                        {
                            *workspace_dirty = true;
                        }
                        ui.end_row();

                        ui.label("Fusion Splices (0.05 dB):");
                        if ui
                            .add(egui::DragValue::new(&mut link.fiber_cfg.splices).range(0..=20))
                            .changed()
                        {
                            *workspace_dirty = true;
                        }
                        ui.end_row();

                        ui.label("Tight Macro-bends:");
                        if ui
                            .add(
                                egui::DragValue::new(&mut link.fiber_cfg.tight_bends).range(0..=10),
                            )
                            .changed()
                        {
                            *workspace_dirty = true;
                        }
                        ui.end_row();
                    });

                ui.add_space(6.0);
                if ui
                    .checkbox(
                        &mut link.fiber_cfg.bend_insensitive_g657,
                        "Bend-insensitive drop cable (G.657.A2)",
                    )
                    .changed()
                {
                    *workspace_dirty = true;
                }
                if ui
                    .checkbox(
                        &mut link.fiber_cfg.dirty_connector,
                        "Dirty connector (+1.8 dB loss + OTDR reflection spike)",
                    )
                    .changed()
                {
                    *workspace_dirty = true;
                }

                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!(
                        "Estimated Cable Loss: -{:.2} dB @ 1310 nm  |  -{:.2} dB @ 1550 nm",
                        link.fiber_cfg.total_loss_db(1310),
                        link.fiber_cfg.total_loss_db(1550)
                    ))
                    .monospace()
                    .size(11.5)
                    .color(p.readable_accent(p.info)),
                );

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if primary_button(ui, p, "Open OTDR Trace").clicked() {
                        open_otdr = true;
                    }
                    if link.up {
                        if danger_button(ui, p, "Cut Fiber").clicked() {
                            link.up = false;
                            *workspace_dirty = true;
                            *toast =
                                Some("Simulated fiber cut (LOS) — inspect with OTDR!".to_string());
                        }
                    } else if primary_button(ui, p, "Repair Fiber").clicked() {
                        link.up = true;
                        *workspace_dirty = true;
                        *toast = Some("Fiber spliced & repaired".to_string());
                    }
                });
            }
        });

    if open_otdr {
        pro.open_pon_otdr(None);
        open = false;
    }
    if !open {
        pro.fiber_modal_link_id = None;
    }
}
