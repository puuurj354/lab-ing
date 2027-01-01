//! Empty-workspace welcome card and My Labs manager page.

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

#[allow(clippy::too_many_arguments)]
pub fn render_empty_workspace_card(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    title: &str,
    subtitle: &str,
    preferred_mode: LabMode,
    create_with_mode: &mut Option<LabMode>,
    open_labs_page: &mut bool,
    has_other_labs: bool,
) {
    let avail = ui.available_size();
    let card_w = 520.0_f32.min((avail.x - 32.0).max(300.0));
    let top_pad = ((avail.y - 290.0) * 0.40).max(28.0);
    ui.add_space(top_pad);
    ui.vertical_centered(|ui| {
        ui.allocate_ui(egui::vec2(card_w, 270.0), |ui| {
            egui::Frame::new()
                .fill(p.surface)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(28))
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        let (ir, _) = ui.allocate_exact_size(egui::vec2(54.0, 54.0), egui::Sense::hover());
                        let accent = if preferred_mode == LabMode::RealQemu { p.violet } else { p.primary };
                        ui.painter().circle_filled(ir.center(), 27.0, p.tint(accent, if p.is_dark() { 38 } else { 24 }));
                        ui.painter().circle_stroke(ir.center(), 27.0, Stroke::new(1.2_f32, p.tint(accent, 95)));
                        let c = ir.center();
                        let stroke_col = p.readable_accent(accent);
                        let s = Stroke::new(1.8_f32, stroke_col);
                        let t = c + egui::vec2(0.0, -9.0);
                        let bl = c + egui::vec2(-10.0, 8.0);
                        let br = c + egui::vec2(10.0, 8.0);
                        ui.painter().line_segment([t, bl], s);
                        ui.painter().line_segment([t, br], s);
                        ui.painter().line_segment([bl, br], s);
                        for pt in [t, bl, br] {
                            ui.painter().circle_filled(pt, 3.6, stroke_col);
                        }

                        ui.add_space(SP_L);
                        ui.label(RichText::new(title).size(18.5).strong().color(p.fg));
                        ui.add_space(6.0);
                        ui.label(RichText::new(subtitle).size(12.5).color(p.fg_dim));
                        ui.add_space(20.0);

                        ui.columns(2, |cols| {
                            if action_button(&mut cols[0], p, "+ New Simulation Lab", BtnKind::Primary, true).clicked() {
                                *create_with_mode = Some(LabMode::Simulation);
                            }
                            let vm_btn = egui::Button::new(
                                RichText::new("+ New Real VM Lab")
                                    .color(Color32::WHITE)
                                    .strong()
                                    .size(12.5),
                            )
                            .fill(p.violet)
                            .stroke(Stroke::new(1.0_f32, p.violet))
                            .corner_radius(CornerRadius::same(7))
                            .min_size(egui::vec2(cols[1].available_width(), 28.0));
                            if cols[1].add(vm_btn).clicked() {
                                *create_with_mode = Some(LabMode::RealQemu);
                            }
                        });

                        if has_other_labs {
                            ui.add_space(SP_S);
                            if action_button(ui, p, "Open Existing Lab from My Labs", BtnKind::Ghost, true).clicked() {
                                *open_labs_page = true;
                            }
                        }
                    });
                });
        });
    });
}

/// Renders the Labs Manager page (clean per-account list; empty state when no labs exist yet).
#[allow(clippy::too_many_arguments)]
pub fn render_labs_page(
    ui: &mut egui::Ui,
    blocker: Option<&str>,
    p: &ThemePalette,
    saved_labs: &mut Vec<Lab>,
    active_lab_idx: &mut Option<usize>,
    labs_state: &mut LabsPageState,
    new_lab_modal: &mut NewLabModalState,
    yaml_modal: &mut YamlModalState,
    go_topology: &mut bool,
    lab_context_changed: &mut bool,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    let total_labs = saved_labs.len();
    let sim_count = saved_labs.iter().filter(|l| l.mode == LabMode::Simulation).count();
    let vm_count = saved_labs.iter().filter(|l| l.mode == LabMode::RealQemu).count();
    let opened_name = active_lab_idx
        .and_then(|i| saved_labs.get(i))
        .map(|l| l.name.clone())
        .unwrap_or_else(|| "None".to_string());

    page_scroll_container(ui, "labs_page_scroll", |ui| {
        page_header(
            ui,
            p,
            "My Labs",
            "Create, organize, duplicate, and import/export your Simulation and Real VM topologies.",
            |ui| {
                if primary_button(ui, p, "+ New Lab").clicked() {
                    new_lab_modal.open = true;
                    new_lab_modal.name.clear();
                    new_lab_modal.description.clear();
                }
                if action_button(ui, p, "Import YAML", BtnKind::Neutral, false).clicked() {
                    yaml_modal.open = true;
                    yaml_modal.title = "Import Lab (.yaml)".to_string();
                    yaml_modal.is_import = true;
                    yaml_modal.text.clear();
                    yaml_modal.error = None;
                }
            },
        );

        ui.columns(4, |cols| {
            stat_tile(&mut cols[0], p, "SAVED LABS", &total_labs.to_string(), Some("In this account"), p.primary);
            stat_tile(&mut cols[1], p, "OPENED LAB", &opened_name, Some("Active workspace"), p.accent);
            stat_tile(&mut cols[2], p, "SIMULATION", &sim_count.to_string(), Some("Instant engine"), p.info);
            stat_tile(&mut cols[3], p, "REAL VM (QEMU)", &vm_count.to_string(), Some("QEMU / Docker labs"), p.violet);
        });
        ui.add_space(SP_M);

        // Active opened lab hero card
        if let Some(active) = active_lab_idx.and_then(|i| saved_labs.get(i)) {
            let accent = if active.mode == LabMode::RealQemu { p.violet } else { p.primary };
            egui::Frame::new()
                .fill(p.surface)
                .stroke(Stroke::new(1.2_f32, p.tint(accent, if p.is_dark() { 120 } else { 95 })))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(16))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("ACTIVE WORKSPACE").size(10.0).strong().color(p.readable_accent(accent)));
                                if active.running {
                                    status_dot_pill(ui, p, "Running", p.accent, true);
                                } else {
                                    status_dot_pill(ui, p, "Stopped", p.fg_dim, false);
                                }
                                match active.mode {
                                    LabMode::RealQemu => soft_badge(ui, p, "Real VM (QEMU)", p.violet),
                                    LabMode::Simulation => soft_badge(ui, p, "Simulation", p.info),
                                }
                            });
                            ui.add_space(SP_XS);
                            ui.label(RichText::new(&active.name).size(17.0).strong().color(p.fg));
                            if !active.description.is_empty() {
                                ui.label(RichText::new(&active.description).size(12.0).color(p.fg_dim));
                            }
                            ui.add_space(SP_XS);
                            ui.label(
                                RichText::new(format!(
                                    "{} device(s) · {} cable(s) · {} MB RAM",
                                    active.nodes.len(),
                                    active.links.len(),
                                    active.total_ram_mb()
                                ))
                                .monospace()
                                .size(11.5)
                                .color(p.fg_muted),
                            );
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if primary_button(ui, p, "Open Topology").clicked() {
                                *go_topology = true;
                            }
                            if action_button(ui, p, "Export YAML", BtnKind::Neutral, false).clicked() {
                                yaml_modal.open = true;
                                yaml_modal.title = format!("Export YAML — {}", active.name);
                                yaml_modal.is_import = false;
                                yaml_modal.text =
                                    serde_yaml::to_string(active).unwrap_or_else(|e| format!("# Error: {e}"));
                                yaml_modal.error = None;
                            }
                        });
                    });
                });
            ui.add_space(SP_M);
        }

        page_section_card(
            ui,
            p,
            "All Labs",
            Some("Switch between labs, clone an existing topology, or clean up old projects."),
            |ui| {
                soft_badge(ui, p, &format!("{total_labs} total"), p.primary);
            },
            |ui| {
                if saved_labs.is_empty() {
                    empty_hint(
                        ui,
                        p,
                        "No labs created in this account yet",
                        "Create a Simulation lab for instant routing practice or a Real VM (QEMU / Docker) lab for real OS images.",
                    );
                    ui.columns(2, |cols| {
                        if action_button(&mut cols[0], p, "+ New Simulation Lab", BtnKind::Primary, true).clicked() {
                            new_lab_modal.open = true;
                            new_lab_modal.mode = LabMode::Simulation;
                            new_lab_modal.name.clear();
                            new_lab_modal.description.clear();
                        }
                        if action_button(&mut cols[1], p, "+ New Real VM (QEMU) Lab", BtnKind::Neutral, true).clicked() {
                            new_lab_modal.open = true;
                            new_lab_modal.mode = LabMode::RealQemu;
                            new_lab_modal.name.clear();
                            new_lab_modal.description.clear();
                        }
                    });
                    return;
                }

                ui.horizontal_wrapped(|ui| {
                    segmented_tabs(
                        ui,
                        p,
                        &mut labs_state.filter,
                        &[
                            (LabsFilter::All, "All"),
                            (LabsFilter::Simulation, "Simulation"),
                            (LabsFilter::RealQemu, "Real VM"),
                        ],
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut labs_state.search)
                                .hint_text("Search labs...")
                                .desired_width(210.0),
                        );
                    });
                });
                ui.add_space(SP_M);

                let q = labs_state.search.trim().to_lowercase();
                let filtered_indices: Vec<usize> = saved_labs
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| {
                        let mode_ok = match labs_state.filter {
                            LabsFilter::All => true,
                            LabsFilter::Simulation => l.mode == LabMode::Simulation,
                            LabsFilter::RealQemu => l.mode == LabMode::RealQemu,
                        };
                        let text_ok = q.is_empty()
                            || l.name.to_lowercase().contains(&q)
                            || l.description.to_lowercase().contains(&q);
                        mode_ok && text_ok
                    })
                    .map(|(i, _)| i)
                    .collect();

                if filtered_indices.is_empty() {
                    empty_hint(
                        ui,
                        p,
                        "No matching labs",
                        "Try clearing the search query or switching the mode filter back to All.",
                    );
                    return;
                }

                let mut switch_to: Option<usize> = None;
                let mut duplicate_idx: Option<usize> = None;
                let mut delete_idx: Option<usize> = None;

                egui::Grid::new("labs_table").striped(true).spacing([20.0, 9.0]).show(ui, |ui| {
                    table_header_row(ui, p, &["Lab Name", "Mode", "Status", "Topology", "RAM", "Actions"]);
                    for &i in &filtered_indices {
                        let l = &saved_labs[i];
                        let is_active = *active_lab_idx == Some(i);
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&l.name).strong().color(p.fg));
                                if is_active {
                                    soft_badge(ui, p, "Opened", p.primary);
                                }
                            });
                            if !l.description.is_empty() {
                                ui.label(RichText::new(&l.description).size(11.0).color(p.fg_dim));
                            }
                        });
                        match l.mode {
                            LabMode::RealQemu => soft_badge(ui, p, "Real VM", p.violet),
                            LabMode::Simulation => soft_badge(ui, p, "Simulation", p.info),
                        }
                        if l.running {
                            status_dot_pill(ui, p, "Running", p.accent, true);
                        } else {
                            status_dot_pill(ui, p, "Stopped", p.fg_dim, false);
                        }
                        ui.label(
                            RichText::new(format!("{} dev · {} cables", l.nodes.len(), l.links.len()))
                                .monospace()
                                .size(11.5)
                                .color(p.fg_muted),
                        );
                        ui.label(RichText::new(format!("{} MB", l.total_ram_mb())).monospace().size(11.5));
                        ui.horizontal(|ui| {
                            if action_button(
                                ui,
                                p,
                                if is_active { "Resume" } else { "Open" },
                                if is_active { BtnKind::Primary } else { BtnKind::Neutral },
                                false,
                            )
                            .clicked()
                            {
                                switch_to = Some(i);
                            }
                            if action_button(ui, p, "Duplicate", BtnKind::Ghost, false).clicked() {
                                duplicate_idx = Some(i);
                            }
                            let confirming = labs_state.confirm_delete_id.as_deref() == Some(l.id.as_str());
                            if confirming {
                                if danger_button(ui, p, "Confirm?").clicked() {
                                    delete_idx = Some(i);
                                    labs_state.confirm_delete_id = None;
                                }
                                if action_button(ui, p, "Cancel", BtnKind::Ghost, false).clicked() {
                                    labs_state.confirm_delete_id = None;
                                }
                            } else if action_button(ui, p, "Delete", BtnKind::Danger, false).clicked() {
                                labs_state.confirm_delete_id = Some(l.id.clone());
                            }
                        });
                        ui.end_row();
                    }
                });

                if let Some(reason) = blocker {
                    if switch_to.is_some_and(|i| Some(i) != *active_lab_idx)
                        || delete_idx.is_some_and(|i| Some(i) == *active_lab_idx)
                    {
                        *toast = Some(reason.to_string());
                        return;
                    }
                }
                if let Some(idx) = switch_to {
                    if *active_lab_idx != Some(idx) {
                        *lab_context_changed = true;
                    }
                    *active_lab_idx = Some(idx);
                    *go_topology = true;
                    *workspace_dirty = true;
                    *toast = Some(format!("Opened '{}'", saved_labs[idx].name));
                }
                if let Some(idx) = duplicate_idx {
                    let mut copy = saved_labs[idx].clone();
                    copy.id = unique_lab_id(saved_labs, &format!("{}-copy", copy.id));
                    copy.name = format!("{} (Copy)", copy.name);
                    copy.origin = LabOriginKind::Custom;
                    if copy.mode == LabMode::RealQemu {
                        copy.stop_all();
                    }
                    saved_labs.push(copy);
                    *workspace_dirty = true;
                    *toast = Some("Lab duplicated".to_string());
                }
                if let Some(idx) = delete_idx {
                    let deleted_active = *active_lab_idx == Some(idx);
                    let removed = saved_labs.remove(idx);
                    if saved_labs.is_empty() {
                        *active_lab_idx = None;
                    } else if let Some(cur) = *active_lab_idx {
                        if cur == idx {
                            *active_lab_idx = Some(idx.min(saved_labs.len() - 1));
                        } else if cur > idx {
                            *active_lab_idx = Some(cur - 1);
                        }
                    }
                    if deleted_active {
                        *lab_context_changed = true;
                    }
                    *workspace_dirty = true;
                    *toast = Some(format!("Deleted lab '{}'", removed.name));
                }
            },
        );
    });
}
