//! Profile, Snapshots & Restore Points, and Appearance/System Settings pages.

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

/// Renders the Profile & Account Management page (modeled on SILAB's profile.html + multi-account support).
#[allow(clippy::too_many_arguments)]
pub fn render_profile_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    user: &AccountRecord,
    store: &mut AccountStore,
    labs_count: usize,
    snaps_count: usize,
    state: &mut ProfilePageState,
    sign_out_requested: &mut bool,
    toast: &mut Option<String>,
) {
    let ws_dir = store.account_dir(&user.username).display().to_string();
    page_scroll_container(ui, "profile_page_scroll", |ui| {
        page_header(
            ui,
            p,
            "Account & Profile",
            "Manage your local workspace credentials and isolated user accounts on this laptop.",
            |ui| {
                if action_button(ui, p, "Sign Out / Switch Account", BtnKind::Danger, false).clicked() {
                    *sign_out_requested = true;
                }
            },
        );

        if let Some((ok, msg)) = &state.feedback {
            notice_banner(ui, p, msg, if *ok { p.accent } else { p.danger });
            ui.add_space(SP_M);
        }

        ui.columns(2, |cols| {
            // Left: Account Info card
            page_section_card(
                &mut cols[0],
                p,
                "Account Information",
                Some("Active local session and isolated data directory."),
                |_| {},
                |ui| {
                    ui.horizontal(|ui| {
                        let (av, _) = ui.allocate_exact_size(egui::vec2(48.0, 48.0), egui::Sense::hover());
                        ui.painter().circle_filled(av.center(), 24.0, p.primary);
                        let initial = user
                            .display_name
                            .chars()
                            .next()
                            .unwrap_or('U')
                            .to_uppercase()
                            .to_string();
                        ui.painter().text(
                            av.center(),
                            Align2::CENTER_CENTER,
                            initial,
                            egui::FontId::proportional(20.0),
                            Color32::WHITE,
                        );
                        ui.add_space(SP_S);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&user.display_name).size(16.0).strong().color(p.fg));
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("@{}", user.username)).monospace().color(p.fg_dim));
                                soft_badge(ui, p, &user.role, p.primary);
                            });
                        });
                    });

                    ui.add_space(SP_M);
                    kv_grid(ui, "prof_meta_kv", |ui| {
                        kv_row(ui, p, "Saved Labs", RichText::new(format!("{labs_count} lab(s)")).strong().color(p.fg));
                        kv_row(
                            ui,
                            p,
                            "Snapshots",
                            RichText::new(format!("{snaps_count} checkpoint(s)")).strong().color(p.fg),
                        );
                    });

                    ui.add_space(SP_S);
                    ui.label(RichText::new("WORKSPACE FOLDER").size(10.0).strong().color(p.fg_dim));
                    ui.add_space(SP_XS);
                    if copy_chip(ui, p, &ws_dir, p.info) {
                        *toast = Some("Copied workspace path".to_string());
                    }
                },
            );

            // Right: Change Password card
            page_section_card(
                &mut cols[1],
                p,
                "Change Password",
                Some("Update the local password for the signed-in account."),
                |_| {},
                |ui| {
                    ui.label(RichText::new("Current password").size(12.0).color(p.fg_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.current_pw)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(SP_S);
                    ui.label(RichText::new("New password (min 4 chars)").size(12.0).color(p.fg_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_pw)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(SP_S);
                    ui.label(RichText::new("Confirm new password").size(12.0).color(p.fg_muted));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.confirm_pw)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(SP_M);
                    if action_button(ui, p, "Save New Password", BtnKind::Primary, true).clicked() {
                        if state.new_pw != state.confirm_pw {
                            state.feedback = Some((false, "New password confirmation does not match.".to_string()));
                        } else {
                            match store.change_password(&user.username, &state.current_pw, &state.new_pw) {
                                Ok(()) => {
                                    state.current_pw.clear();
                                    state.new_pw.clear();
                                    state.confirm_pw.clear();
                                    state.feedback = Some((true, "Password updated successfully.".to_string()));
                                    *toast = Some("Password updated".to_string());
                                }
                                Err(e) => state.feedback = Some((false, e)),
                            }
                        }
                    }
                },
            );
        });

        ui.add_space(SP_M);

        // Local Accounts Directory Card
        page_section_card(
            ui,
            p,
            "Accounts on this Laptop",
            Some("Every account starts with a clean empty workspace and keeps its own private labs, snapshots, and QEMU overlays."),
            |_| {},
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_acc_user)
                            .hint_text("Username (e.g. student1)")
                            .desired_width(175.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_acc_display)
                            .hint_text("Display name")
                            .desired_width(180.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut state.new_acc_pw)
                            .password(true)
                            .hint_text("Password (4+ chars)")
                            .desired_width(165.0),
                    );
                    if primary_button(ui, p, "+ Create Account").clicked() {
                        match store.create_account_with_options(
                            &state.new_acc_user,
                            &state.new_acc_display,
                            &state.new_acc_pw,
                            false,
                        ) {
                            Ok(rec) => {
                                state.new_acc_user.clear();
                                state.new_acc_display.clear();
                                state.new_acc_pw.clear();
                                state.feedback = Some((
                                    true,
                                    format!("Created account '@{}' with a clean empty workspace.", rec.username),
                                ));
                                *toast = Some(format!("Account '{}' created", rec.username));
                            }
                            Err(e) => state.feedback = Some((false, e)),
                        }
                    }
                });

                ui.add_space(SP_M);
                let accounts_snap = store.registry.accounts.clone();
                let mut to_delete: Option<String> = None;
                egui::Grid::new("accts_tbl").striped(true).spacing([22.0, 8.0]).show(ui, |ui| {
                    table_header_row(ui, p, &["Username", "Display Name", "Role", "Saved Labs", "Action"]);
                    for acc in &accounts_snap {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&acc.username).monospace().strong().color(p.fg));
                            if acc.username == user.username {
                                status_dot_pill(ui, p, "Current", p.accent, true);
                            }
                        });
                        ui.label(RichText::new(&acc.display_name).color(p.fg_muted));
                        soft_badge(ui, p, &acc.role, p.primary);
                        ui.label(RichText::new(format!("{} lab(s)", store.account_lab_count(&acc.username))).monospace());
                        if acc.username != "admin" && acc.username != user.username {
                            let confirming = state.confirm_delete_user.as_deref() == Some(acc.username.as_str());
                            ui.horizontal(|ui| {
                                if confirming {
                                    if danger_button(ui, p, "Confirm?").clicked() {
                                        to_delete = Some(acc.username.clone());
                                        state.confirm_delete_user = None;
                                    }
                                    if action_button(ui, p, "Cancel", BtnKind::Ghost, false).clicked() {
                                        state.confirm_delete_user = None;
                                    }
                                } else if action_button(ui, p, "Delete", BtnKind::Danger, false).clicked() {
                                    state.confirm_delete_user = Some(acc.username.clone());
                                }
                            });
                        } else {
                            ui.label(RichText::new("—").color(p.fg_dim));
                        }
                        ui.end_row();
                    }
                });
                if let Some(del_u) = to_delete {
                    match store.delete_account(&del_u) {
                        Ok(()) => {
                            state.feedback = Some((true, format!("Removed account '@{del_u}'.")));
                            *toast = Some(format!("Deleted account '{del_u}'"));
                        }
                        Err(e) => state.feedback = Some((false, e)),
                    }
                }
            },
        );
    });
}

/// Renders the Snapshots & Backup page.
#[allow(clippy::too_many_arguments)]
pub fn render_snapshots_page(
    ui: &mut egui::Ui,
    blocker: Option<&str>,
    p: &ThemePalette,
    active_lab: Option<&mut Lab>,
    snapshots: &mut Vec<LabSnapshot>,
    take_snap_now: &mut bool,
    restored_snapshot: &mut bool,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    let has_active_lab = active_lab.is_some();
    let active_lab_name = active_lab
        .as_deref()
        .map(|l| l.name.clone())
        .unwrap_or_else(|| "None".to_string());
    let latest_ts = snapshots
        .last()
        .map(|s| s.timestamp.clone())
        .unwrap_or_else(|| "—".to_string());

    page_scroll_container(ui, "snapshots_page_scroll", |ui| {
        page_header(
            ui,
            p,
            "Snapshots & Restore Points",
            "Save complete checkpoints of nodes, cables, IP addresses, and routing — revert anytime with one click.",
            |ui| {
                if has_active_lab && primary_button(ui, p, "+ Take Snapshot").clicked() {
                    *take_snap_now = true;
                }
            },
        );

        ui.columns(3, |cols| {
            stat_tile(
                &mut cols[0],
                p,
                "SAVED CHECKPOINTS",
                &snapshots.len().to_string(),
                Some("Stored in this account"),
                p.primary,
            );
            stat_tile(
                &mut cols[1],
                p,
                "ACTIVE LAB",
                &active_lab_name,
                Some(if has_active_lab { "Ready to snapshot or restore" } else { "Open a lab first" }),
                if has_active_lab { p.accent } else { p.fg_dim },
            );
            stat_tile(
                &mut cols[2],
                p,
                "LATEST CHECKPOINT",
                &latest_ts,
                Some("Most recent backup"),
                p.info,
            );
        });
        ui.add_space(SP_M);

        page_section_card(
            ui,
            p,
            "Restore Points",
            Some("Restoring replaces the active lab topology with the selected checkpoint."),
            |_| {},
            |ui| {
                if snapshots.is_empty() {
                    empty_hint(
                        ui,
                        p,
                        "No snapshots saved yet",
                        "Open a lab and click 'Save Checkpoint Snapshot' under Tools (or '+ Take Snapshot' above) to save a restore point.",
                    );
                } else {
                    let confirm_mem_id = egui::Id::new("snap_confirm_del_id");
                    let mut confirming_snap: Option<u32> = ui.ctx().data_mut(|d| d.get_temp(confirm_mem_id));
                    let mut restore_idx: Option<usize> = None;
                    let mut delete_idx: Option<usize> = None;
                    egui::Grid::new("snap_tbl").striped(true).spacing([20.0, 9.0]).show(ui, |ui| {
                        table_header_row(ui, p, &["ID", "Checkpoint Name", "Mode", "Saved At", "Topology", "Actions"]);
                        for (i, s) in snapshots.iter().enumerate() {
                            ui.label(RichText::new(format!("#{}", s.id)).monospace().color(p.fg_dim));
                            ui.label(RichText::new(&s.name).strong().color(p.fg));
                            match s.lab_state.mode {
                                LabMode::RealQemu => soft_badge(ui, p, "Real VM", p.violet),
                                LabMode::Simulation => soft_badge(ui, p, "Simulation", p.info),
                            }
                            ui.label(RichText::new(&s.timestamp).monospace().size(11.5).color(p.fg_muted));
                            ui.label(
                                RichText::new(format!(
                                    "{} dev · {} cables",
                                    s.lab_state.nodes.len(),
                                    s.lab_state.links.len()
                                ))
                                .monospace()
                                .size(11.5),
                            );
                            ui.horizontal(|ui| {
                                if has_active_lab && primary_button(ui, p, "Restore").clicked() {
                                    restore_idx = Some(i);
                                }
                                if confirming_snap == Some(s.id) {
                                    if danger_button(ui, p, "Confirm?").clicked() {
                                        delete_idx = Some(i);
                                        confirming_snap = None;
                                    }
                                    if action_button(ui, p, "Cancel", BtnKind::Ghost, false).clicked() {
                                        confirming_snap = None;
                                    }
                                } else if action_button(ui, p, "Delete", BtnKind::Danger, false).clicked() {
                                    confirming_snap = Some(s.id);
                                }
                            });
                            ui.end_row();
                        }
                    });
                    ui.ctx().data_mut(|d| {
                        if let Some(id) = confirming_snap {
                            d.insert_temp(confirm_mem_id, id);
                        } else {
                            d.remove_temp::<u32>(confirm_mem_id);
                        }
                    });
                    if let (Some(i), Some(lab)) = (restore_idx, active_lab) {
                        if let Some(reason) = blocker {
                            *toast = Some(reason.to_string());
                            return;
                        }
                        if lab.id != snapshots[i].lab_state.id {
                            *toast = Some("Open the original lab to restore this snapshot.".into());
                            return;
                        }
                        *lab = snapshots[i].lab_state.clone();
                        if lab.mode == LabMode::RealQemu {
                            lab.stop_all();
                        }
                        *restored_snapshot = true;
                        *workspace_dirty = true;
                        *toast = Some(format!("Restored snapshot '{}'", snapshots[i].name));
                    }
                    if let Some(i) = delete_idx {
                        let s = snapshots.remove(i);
                        *workspace_dirty = true;
                        *toast = Some(format!("Removed snapshot '{}'", s.name));
                    }
                }
            },
        );
    });
}

/// Renders the Settings page.
#[allow(clippy::too_many_arguments)]
pub fn render_settings_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    theme_mode: &mut ThemeMode,
    ui_scale: &mut f32,
    canvas_label_scale: &mut f32,
    grid_snap: &mut bool,
    show_flags: &mut CanvasShowFlags,
    qemu: &QemuRuntimeManager,
    docker: &DockerRuntimeManager,
    toast: &mut Option<String>,
) {
    let data_dir_str = qemu.host.data_dir.display().to_string();
    let term_name = qemu.host.detected_terminal.as_deref().unwrap_or("Not detected");
    let vnc_name = qemu.host.detected_vnc_viewer.as_deref().unwrap_or("Not detected");

    page_scroll_container(ui, "settings_page_scroll", |ui| {
        page_header(
            ui,
            p,
            "Settings",
            "Customize theme appearance, default canvas overlays, and verify host tool integrations.",
            |_| {},
        );

        ui.columns(2, |cols| {
            // Left column: Appearance + Canvas Defaults
            page_section_card(
                &mut cols[0],
                p,
                "Appearance",
                Some("Choose a color theme tuned for comfortable contrast."),
                |_| {},
                |ui| {
                    ui.columns(2, |tcols| {
                        for (idx, (mode, title, desc, bg_sw, surf_sw, acc_sw)) in [
                            (
                                ThemeMode::Day,
                                "Day Mode",
                                "Crisp slate & daylight surface",
                                Color32::from_rgb(0xF8, 0xFA, 0xFC),
                                Color32::from_rgb(0xFF, 0xFF, 0xFF),
                                Color32::from_rgb(0x25, 0x63, 0xEB),
                            ),
                            (
                                ThemeMode::Night,
                                "Night Mode",
                                "Deep low-glare studio dark",
                                Color32::from_rgb(0x0B, 0x0F, 0x19),
                                Color32::from_rgb(0x16, 0x1E, 0x2E),
                                Color32::from_rgb(0x3B, 0x82, 0xF6),
                            ),
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            let selected = *theme_mode == mode;
                            let border_col = if selected { p.primary } else { p.border_strong };
                            let resp = egui::Frame::new()
                                .fill(if selected {
                                    p.tint(p.primary, if p.is_dark() { 36 } else { 20 })
                                } else {
                                    p.bg_elev_2
                                })
                                .stroke(Stroke::new(if selected { 1.6_f32 } else { 1.0_f32 }, border_col))
                                .corner_radius(CornerRadius::same(9))
                                .inner_margin(Margin::same(11))
                                .show(&mut tcols[idx], |ui| {
                                    ui.set_min_width(ui.available_width());
                                    // Mini swatch bar
                                    ui.horizontal(|ui| {
                                        for sw in [bg_sw, surf_sw, acc_sw] {
                                            let (r, _) = ui.allocate_exact_size(egui::vec2(18.0, 12.0), egui::Sense::hover());
                                            ui.painter().rect_filled(r, CornerRadius::same(3), sw);
                                            ui.painter().rect_stroke(
                                                r,
                                                CornerRadius::same(3),
                                                Stroke::new(0.8_f32, p.border_strong),
                                                egui::StrokeKind::Inside,
                                            );
                                        }
                                        if selected {
                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                soft_badge(ui, p, "Active", p.primary);
                                            });
                                        }
                                    });
                                    ui.add_space(SP_S);
                                    ui.label(RichText::new(title).strong().size(13.0).color(p.fg));
                                    ui.label(RichText::new(desc).size(11.0).color(p.fg_dim));
                                })
                                .response
                                .interact(egui::Sense::click());
                            if resp.clicked() {
                                *theme_mode = mode;
                            }
                        }
                    });
                },
            );

            cols[0].add_space(SP_M);

            let mut reset_fonts = false;
            page_section_card(
                &mut cols[0],
                p,
                "Typography & Font Size",
                Some("Enlarge UI / Inspector text and topology cable, port & IP labels for better clarity."),
                |ui| {
                    if action_button(ui, p, "Reset", BtnKind::Ghost, false).clicked() {
                        reset_fonts = true;
                    }
                },
                |ui| {
                    ui.label(RichText::new("QUICK PRESETS").size(10.0).strong().color(p.fg_dim));
                    ui.add_space(SP_XS);
                    ui.horizontal_wrapped(|ui| {
                        for (lbl, u_sc, c_sc) in [
                            ("Compact (95%)", 0.95_f32, 0.95_f32),
                            ("Standard (100%)", 1.00_f32, 1.15_f32),
                            ("Comfortable (110%)", 1.10_f32, 1.30_f32),
                            ("Large (120%)", 1.20_f32, 1.45_f32),
                            ("XL (130%)", 1.30_f32, 1.60_f32),
                        ] {
                            let active = (*ui_scale - u_sc).abs() < 0.025 && (*canvas_label_scale - c_sc).abs() < 0.05;
                            if subtle_button(ui, p, lbl, active).clicked() {
                                *ui_scale = u_sc;
                                *canvas_label_scale = c_sc;
                            }
                        }
                    });
                    ui.add_space(SP_M);

                    egui::Grid::new("settings_font_grid")
                        .num_columns(2)
                        .spacing([14.0, 8.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("UI & Inspector Scale:").size(12.0).color(p.fg));
                            ui.add(
                                egui::Slider::new(ui_scale, 0.85..=1.40)
                                    .step_by(0.05)
                                    .custom_formatter(|v, _| format!("{:.0}%", v * 100.0)),
                            );
                            ui.end_row();

                            ui.label(RichText::new("Cable & Canvas Labels:").size(12.0).color(p.fg));
                            ui.add(
                                egui::Slider::new(canvas_label_scale, 0.80..=1.80)
                                    .step_by(0.05)
                                    .custom_formatter(|v, _| format!("{:.0}%", v * 100.0)),
                            );
                            ui.end_row();
                        });
                    ui.add_space(SP_XS);
                    ui.label(
                        RichText::new("Tip: You can also use A- / A+ in the topbar, Ctrl +/- shortcuts, or Aa in the Canvas toolbar.")
                            .size(11.0)
                            .color(p.fg_dim),
                    );
                },
            );
            if reset_fonts {
                *ui_scale = 1.0;
                *canvas_label_scale = 1.15;
                *toast = Some("Font & label sizes reset to defaults".to_string());
            }

            cols[0].add_space(SP_M);

            page_section_card(
                &mut cols[0],
                p,
                "Canvas Defaults",
                Some("Control which labels and animations appear on the topology canvas."),
                |_| {},
                |ui| {
                    ui.checkbox(grid_snap, "Snap dragged devices and zones to grid");
                    ui.add_space(SP_XS);
                    ui.checkbox(&mut show_flags.ports, "Show port names (ether1, eth0, ...)") ;
                    ui.checkbox(&mut show_flags.ipv4, "Show IPv4 addresses on ports");
                    ui.checkbox(&mut show_flags.subnets, "Show inferred link subnets");
                    ui.checkbox(&mut show_flags.cpu_ram, "Show CPU / RAM telemetry badges");
                    ui.checkbox(&mut show_flags.traffic_flow, "Animate traffic flow pulses on active links");
                    ui.checkbox(&mut show_flags.wifi_waves, "Animate Wi-Fi RF coverage waves");
                },
            );

            // Right column: Laptop Integrations
            page_section_card(
                &mut cols[1],
                p,
                "Laptop Integrations",
                Some("Automatically detected tools used for Real VM and Docker labs."),
                |_| {},
                |ui| {
                    kv_grid(ui, "settings_integrations_kv", |ui| {
                        kv_row(
                            ui,
                            p,
                            "QEMU Acceleration",
                            RichText::new(qemu.host.accel_label())
                                .monospace()
                                .strong()
                                .color(p.readable_accent(if qemu.host.kvm_available { p.accent } else { p.warn })),
                        );
                        kv_row(ui, p, "QEMU Version", RichText::new(&qemu.host.qemu_version).size(12.0).color(p.fg));
                        kv_row(
                            ui,
                            p,
                            "Docker Engine",
                            RichText::new(&docker.host.version_label)
                                .size(12.0)
                                .color(p.readable_accent(if docker.host.daemon_ready { p.accent } else { p.danger })),
                        );
                        kv_row(ui, p, "Terminal Emulator", RichText::new(term_name).monospace().color(p.fg));
                        kv_row(ui, p, "Default Shell", RichText::new(&qemu.host.detected_shell).monospace().color(p.fg));
                        kv_row(ui, p, "Desktop Viewer", RichText::new(vnc_name).monospace().color(p.fg));
                    });

                    ui.add_space(SP_M);
                    ui.label(RichText::new("APP DATA DIRECTORY").size(10.0).strong().color(p.fg_dim));
                    ui.add_space(SP_XS);
                    if copy_chip(ui, p, &data_dir_str, p.info) {
                        *toast = Some("Copied app data directory path".to_string());
                    }
                },
            );
        });
    });
}
