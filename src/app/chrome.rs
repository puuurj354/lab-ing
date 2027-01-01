//! Authentication screen, sidebar navigation, topbar controls, footer, and screenshot lifecycle.

#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::domain::catalog_data::try_build_catalog_lab;
#[allow(unused_imports)]
use crate::domain::model::*;
#[allow(unused_imports)]
use crate::domain::sim::{
    compute_routing_summary, evaluate_lab_checks, generate_capture_frames, simulate_ping,
    simulate_traceroute,
};
#[allow(unused_imports)]
use crate::infra::accounts::{AccountRecord, AccountStore, AccountWorkspace};
#[allow(unused_imports)]
use crate::infra::docker_engine::{default_docker_profile_for, DockerLogSlot, DockerRuntimeManager};
#[allow(unused_imports)]
use crate::infra::office_engine::{wall_clock_date_hms, OfficeDeviceManager};
#[allow(unused_imports)]
use crate::infra::pcap_capture::{CaptureEncapsulation, CaptureTarget, WiresharkManager};
#[allow(unused_imports)]
use crate::infra::qemu_engine::{
    build_office_vm_provision_script, compute_guest_port_mapping, infer_kind_from_filename,
    is_proxmox_node, node_has_host_port_forwards, AsyncFilePicker, FilePickResult,
    FilePickerContext, QemuRuntimeManager,
};
#[allow(unused_imports)]
use crate::ui::canvas::{
    render_topology_canvas, render_topology_toolbar, zone_accent_color, CanvasAction,
    CanvasViewState,
};
#[allow(unused_imports)]
use crate::ui::catalog_pack::{
    render_catalog_yaml_modal, render_ticket_builder_modal, CatalogYamlModalState,
    ExternalCatalogStore, TicketBuilderState,
};
#[allow(unused_imports)]
use crate::ui::catalog_page::{render_catalog_page, CatalogPageAction, CatalogPageState};
#[allow(unused_imports)]
use crate::ui::inspector::{render_inspector_panel, InspectorCtx};
#[allow(unused_imports)]
use crate::ui::net_tools::{
    render_chaos_failover_window, render_subnet_planner_window, ChaosFailoverState,
    SubnetPlannerState,
};
#[allow(unused_imports)]
use crate::ui::office_panel::{render_office_device_panels, OfficePanelUiState};
#[allow(unused_imports)]
use crate::ui::pages::*;
#[allow(unused_imports)]
use crate::ui::pro_tools::{render_pro_tool_windows, ProToolsUiState};
#[allow(unused_imports)]
use crate::ui::proxmox_panel::{render_proxmox_panels, ProxmoxPanelState};
#[allow(unused_imports)]
use crate::ui::sim_advanced_ui::{
    render_net_services_window, render_packet_flow_window, NetServicesTab, NetServicesWindowState,
    PacketFlowTab, PacketFlowWindowState,
};
#[allow(unused_imports)]
use crate::ui::theme::{apply_theme, badge, primary_button, subtle_button, ThemeMode, ThemePalette};
#[allow(unused_imports)]
use crate::ui::ticket_window::{render_ticket_window, TicketWindowState, TicketWindowTab};
#[allow(unused_imports)]
use crate::ui::traffic_gen::{render_traffic_gen_window, TrafficGenState, TrafficTab};
#[allow(unused_imports)]
use crate::ui::ui_kit::{notice_banner, segmented_tabs, status_dot_pill};
#[allow(unused_imports)]
use crate::ui::view_3d::{render_topology_3d_canvas, CanvasViewMode};
#[allow(unused_imports)]
use egui::{Align2, Color32, CornerRadius, Margin, Pos2, Rect, RichText, Stroke, Vec2};
#[allow(unused_imports)]
use std::collections::HashMap;
#[allow(unused_imports)]
use std::path::PathBuf;

impl LabingApp {

    pub(super) fn handle_screenshot_lifecycle(&mut self, ctx: &egui::Context) {
        let Some(target_path) = self.screenshot_path.clone() else {
            return;
        };

        ctx.request_repaint();
        ctx.request_repaint_after(std::time::Duration::from_millis(16));
        self.screenshot_frames = self.screenshot_frames.saturating_add(1);

        let captured = ctx.input(|i| {
            i.events.iter().find_map(|ev| {
                if let egui::Event::Screenshot { image, .. } = ev {
                    Some(image.clone())
                } else {
                    None
                }
            })
        });

        if let Some(color_img) = captured {
            if !self.screenshot_saved {
                let w = color_img.width() as u32;
                let h = color_img.height() as u32;
                let rgba: Vec<u8> = color_img.as_raw().to_vec();
                if let Some(parent) = target_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                }
                match image::save_buffer(&target_path, &rgba, w, h, image::ColorType::Rgba8) {
                    Ok(()) => {
                        eprintln!(
                            "Lab-ing: saved screenshot {} ({}x{}) at frame {}",
                            target_path.display(),
                            w,
                            h,
                            self.screenshot_frames
                        );
                        self.screenshot_saved = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    Err(err) => {
                        eprintln!("Lab-ing: failed to save screenshot: {err}");
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
            return;
        }

        if (!self.screenshot_requested && self.screenshot_frames >= 115)
            || (self.screenshot_requested && self.screenshot_frames == 145)
        {
            self.screenshot_requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
        }

        if self.screenshot_frames >= 240 && !self.screenshot_saved {
            eprintln!("Lab-ing: screenshot event timed out after 240 frames");
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    /// Sleek centered Sign In / Create Account screen inspired by SILAB's login shell.
    pub(super) fn render_auth_screen(&mut self, ctx: &egui::Context) {
        let p = ThemePalette::for_mode(ThemeMode::Night);
        // Apply Night theme once when entering the Login screen rather than every frame
        if !self.auth_theme_applied {
            apply_theme(ctx, ThemeMode::Night);
            self.auth_theme_applied = true;
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(Color32::from_rgb(0x06, 0x0A, 0x14)).inner_margin(Margin::ZERO))
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                let painter = ui.painter();

                // Soft multi-layered radial aurora glow orbs
                for (center, max_r, rgb) in [
                    (Pos2::new(rect.max.x - 140.0, rect.min.y + 90.0), 340.0_f32, (37u8, 99u8, 235u8)),
                    (Pos2::new(rect.min.x + 150.0, rect.max.y - 90.0), 320.0_f32, (16u8, 185u8, 129u8)),
                    (Pos2::new(rect.center().x - 220.0, rect.center().y - 30.0), 250.0_f32, (124u8, 58u8, 237u8)),
                ] {
                    for step in (1..=8).rev() {
                        let frac = step as f32 / 8.0;
                        let r = max_r * frac;
                        let alpha = ((1.0 - frac * 0.72) * 11.0).round() as u8;
                        painter.circle_filled(
                            center,
                            r,
                            Color32::from_rgba_unmultiplied(rgb.0, rgb.1, rgb.2, alpha),
                        );
                    }
                }

                // Subtle architectural grid lines
                let g_stroke = Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 6));
                let mut gx = rect.min.x;
                while gx < rect.max.x {
                    painter.line_segment([Pos2::new(gx, rect.min.y), Pos2::new(gx, rect.max.y)], g_stroke);
                    gx += 48.0;
                }
                let mut gy = rect.min.y;
                while gy < rect.max.y {
                    painter.line_segment([Pos2::new(rect.min.x, gy), Pos2::new(rect.max.x, gy)], g_stroke);
                    gy += 48.0;
                }

                let card_w = 420.0_f32;
                let top_pad = ((rect.height() - 470.0) * 0.45).max(32.0);
                ui.add_space(top_pad);

                let mut signed_in_rec: Option<AccountRecord> = None;

                ui.vertical_centered(|ui| {
                    ui.allocate_ui(Vec2::new(card_w, 460.0), |ui| {
                        egui::Frame::new()
                            .fill(Color32::from_rgb(0x0E, 0x15, 0x26))
                            .stroke(Stroke::new(1.2_f32, Color32::from_rgba_unmultiplied(59, 130, 246, 85)))
                            .corner_radius(CornerRadius::same(16))
                            .inner_margin(Margin::same(28))
                            .show(ui, |ui| {
                                ui.vertical_centered(|ui| {
                                    let (lr, _) = ui.allocate_exact_size(Vec2::splat(48.0), egui::Sense::hover());
                                    draw_labing_logo(ui.painter(), lr, &p);
                                    ui.add_space(10.0);
                                    ui.label(RichText::new("Lab-ing").size(22.0).strong().color(p.fg));
                                    ui.label(
                                        RichText::new("Interactive Network & QEMU Laboratory")
                                            .size(12.5)
                                            .color(p.fg_muted),
                                    );
                                });

                                ui.add_space(16.0);

                                // Left-aligned form content inside the card
                                ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                                    // Mode tabs: Sign In | Create Account
                                    egui::Frame::new()
                                        .fill(Color32::from_rgb(0x16, 0x1F, 0x33))
                                        .corner_radius(CornerRadius::same(9))
                                        .inner_margin(Margin::same(3))
                                        .show(ui, |ui| {
                                            ui.columns(2, |cols| {
                                                let s_act = self.auth_ui.tab == AuthTab::SignIn;
                                                let b1 = egui::Button::new(
                                                    RichText::new("Sign In")
                                                        .strong()
                                                        .color(if s_act { Color32::WHITE } else { p.fg_muted }),
                                                )
                                                .fill(if s_act { p.primary } else { Color32::TRANSPARENT })
                                                .stroke(Stroke::NONE)
                                                .corner_radius(CornerRadius::same(7))
                                                .min_size(Vec2::new(cols[0].available_width(), 30.0));
                                                if cols[0].add(b1).clicked() {
                                                    self.auth_ui.tab = AuthTab::SignIn;
                                                    self.auth_ui.error = None;
                                                }

                                                let c_act = self.auth_ui.tab == AuthTab::CreateAccount;
                                                let b2 = egui::Button::new(
                                                    RichText::new("Create Account")
                                                        .strong()
                                                        .color(if c_act { Color32::WHITE } else { p.fg_muted }),
                                                )
                                                .fill(if c_act { p.primary } else { Color32::TRANSPARENT })
                                                .stroke(Stroke::NONE)
                                                .corner_radius(CornerRadius::same(7))
                                                .min_size(Vec2::new(cols[1].available_width(), 30.0));
                                                if cols[1].add(b2).clicked() {
                                                    self.auth_ui.tab = AuthTab::CreateAccount;
                                                    self.auth_ui.username.clear();
                                                    self.auth_ui.password.clear();
                                                    self.auth_ui.confirm_password.clear();
                                                    self.auth_ui.error = None;
                                                }
                                            });
                                        });

                                    ui.add_space(14.0);

                                    // Quick account selector chips on Sign In tab
                                    if self.auth_ui.tab == AuthTab::SignIn
                                        && !self.account_store.registry.accounts.is_empty()
                                    {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(RichText::new("Accounts:").size(11.5).color(p.fg_dim));
                                            for acc in &self.account_store.registry.accounts {
                                                let sel =
                                                    self.auth_ui.username.eq_ignore_ascii_case(&acc.username);
                                                if subtle_button(ui, &p, &acc.username, sel).clicked() {
                                                    self.auth_ui.username = acc.username.clone();
                                                    self.auth_ui.error = None;
                                                }
                                            }
                                        });
                                        ui.add_space(10.0);
                                    }

                                    ui.label(RichText::new("Username").size(12.0).strong().color(p.fg_muted));
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.auth_ui.username)
                                            .margin(Margin::symmetric(10, 7))
                                            .hint_text("e.g. admin or purnama")
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.add_space(10.0);

                                    if self.auth_ui.tab == AuthTab::CreateAccount {
                                        ui.label(
                                            RichText::new("Display Name (optional)")
                                                .size(12.0)
                                                .strong()
                                                .color(p.fg_muted),
                                        );
                                        ui.add(
                                            egui::TextEdit::singleline(&mut self.auth_ui.display_name)
                                                .margin(Margin::symmetric(10, 7))
                                                .hint_text("e.g. Purnama Lab")
                                                .desired_width(f32::INFINITY),
                                        );
                                        ui.add_space(10.0);
                                    }

                                    ui.label(RichText::new("Password").size(12.0).strong().color(p.fg_muted));
                                    let pw_resp = ui.add(
                                        egui::TextEdit::singleline(&mut self.auth_ui.password)
                                            .password(true)
                                            .margin(Margin::symmetric(10, 7))
                                            .hint_text(if self.auth_ui.tab == AuthTab::SignIn {
                                                "Enter password (default admin: admin)"
                                            } else {
                                                "Minimum 4 characters"
                                            })
                                            .desired_width(f32::INFINITY),
                                    );
                                    let mut enter_submit = pw_resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter));

                                    if self.auth_ui.tab == AuthTab::CreateAccount {
                                        ui.add_space(10.0);
                                        ui.label(
                                            RichText::new("Confirm Password")
                                                .size(12.0)
                                                .strong()
                                                .color(p.fg_muted),
                                        );
                                        let confirm_resp = ui.add(
                                            egui::TextEdit::singleline(&mut self.auth_ui.confirm_password)
                                                .password(true)
                                                .margin(Margin::symmetric(10, 7))
                                                .desired_width(f32::INFINITY),
                                        );
                                        if confirm_resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                        {
                                            enter_submit = true;
                                        }
                                    }

                                    if let Some(err) = &self.auth_ui.error {
                                        ui.add_space(8.0);
                                        notice_banner(ui, &p, err, p.danger);
                                    }

                                    ui.add_space(16.0);
                                    let submit_lbl = if self.auth_ui.tab == AuthTab::SignIn {
                                        "Sign In to My Workspace"
                                    } else {
                                        "Create Account & Start Clean Lab"
                                    };
                                    let submit_btn = egui::Button::new(
                                        RichText::new(submit_lbl).size(13.5).strong().color(Color32::WHITE),
                                    )
                                    .fill(p.primary)
                                    .stroke(Stroke::new(1.0_f32, p.primary_hov))
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(ui.available_width(), 38.0));

                                    if ui.add(submit_btn).clicked() || enter_submit {
                                        match self.auth_ui.tab {
                                            AuthTab::SignIn => {
                                                match self.account_store.authenticate(
                                                    &self.auth_ui.username,
                                                    &self.auth_ui.password,
                                                ) {
                                                    Ok(rec) => signed_in_rec = Some(rec),
                                                    Err(e) => self.auth_ui.error = Some(e),
                                                }
                                            }
                                            AuthTab::CreateAccount => {
                                                if self.auth_ui.password != self.auth_ui.confirm_password {
                                                    self.auth_ui.error =
                                                        Some("Passwords do not match.".to_string());
                                                } else {
                                                    match self.account_store.create_account(
                                                        &self.auth_ui.username,
                                                        &self.auth_ui.display_name,
                                                        &self.auth_ui.password,
                                                    ) {
                                                        Ok(rec) => signed_in_rec = Some(rec),
                                                        Err(e) => self.auth_ui.error = Some(e),
                                                    }
                                                }
                                            }
                                        }
                                    }
                                });

                                ui.add_space(12.0);
                                ui.vertical_centered(|ui| {
                                    ui.label(
                                        RichText::new("Each account keeps its own private labs, progress, and QEMU overlays.")
                                            .size(11.0)
                                            .color(p.fg_dim),
                                    );
                                    if self.auth_ui.tab == AuthTab::SignIn {
                                        ui.label(
                                            RichText::new("Default owner account: admin / admin")
                                                .size(11.0)
                                                .color(p.fg_dim),
                                        );
                                    }
                                });
                            });
                    });
                });

                if let Some(rec) = signed_in_rec {
                    self.enter_account(rec, ctx);
                }
            });
    }

    pub(super) fn render_sidebar(&mut self, ctx: &egui::Context, p: &ThemePalette) {
        let width = if self.sidebar_collapsed { 60.0 } else { 232.0 };

        egui::SidePanel::left("labing_sidebar")
            .exact_width(width)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(p.bg_elev)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::symmetric(10, 12)),
            )
            .show(ctx, |ui| {
                // Brand Header
                ui.horizontal(|ui| {
                    let (logo_r, _) = ui.allocate_exact_size(Vec2::splat(34.0), egui::Sense::hover());
                    draw_labing_logo(ui.painter(), logo_r, p);
                    if !self.sidebar_collapsed {
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Lab-ing").size(16.5).strong().color(p.fg));
                            ui.label(RichText::new("Interactive Network Lab").size(10.5).color(p.fg_dim));
                        });
                    }
                });

                ui.add_space(12.0);
                if !self.sidebar_collapsed {
                    let hint = if cfg!(target_os = "macos") { "Search…    Cmd K" } else { "Search…    Ctrl K" };
                    let search = egui::Button::new(RichText::new(hint).size(12.0).color(p.fg_dim))
                        .fill(p.bg_elev_2)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .corner_radius(CornerRadius::same(8))
                        .min_size(Vec2::new(ui.available_width(), 30.0));
                    if ui.add(search).on_hover_text("Find devices and run commands").clicked() {
                        self.command_palette.toggle();
                    }
                    ui.add_space(10.0);
                }
                ui.separator();
                ui.add_space(8.0);

                // Section: LAB
                if !self.sidebar_collapsed {
                    ui.label(RichText::new("LAB").size(10.0).strong().color(p.fg_dim));
                    ui.add_space(4.0);
                }
                for (pg, label) in [
                    (Page::Topology, "Topology"),
                    (Page::Catalog, "Catalog & Tickets"),
                    (Page::BulkActions, "Bulk Actions"),
                    (Page::Labs, "My Labs"),
                ] {
                    self.sidebar_nav_item(ui, p, pg, label);
                }

                ui.add_space(14.0);
                if !self.sidebar_collapsed {
                    ui.label(RichText::new("SYSTEM").size(10.0).strong().color(p.fg_dim));
                    ui.add_space(4.0);
                }
                for (pg, label) in [
                    (Page::Runtime, "VM Runtime"),
                    (Page::Images, "Device Images"),
                    (Page::Snapshots, "Snapshots"),
                    (Page::Profile, "Profile"),
                    (Page::Settings, "Settings"),
                ] {
                    self.sidebar_nav_item(ui, p, pg, label);
                }

                if !self.sidebar_collapsed {
                    self.render_device_explorer(ui, p);
                }

                // Bottom footer: collapse toggle & version label
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    let col_lbl = if self.sidebar_collapsed { ">" } else { "< Collapse" };
                    if subtle_button(ui, p, col_lbl, false).clicked() {
                        self.sidebar_collapsed = !self.sidebar_collapsed;
                    }
                    if !self.sidebar_collapsed {
                        ui.add_space(6.0);
                        ui.label(RichText::new("Lab-ing v1.0").size(10.5).color(p.fg_dim));
                    }
                });
            });
    }

    /// Compact device list under the navigation: status at a glance, click to select and jump to a device.
    fn render_device_explorer(&mut self, ui: &mut egui::Ui, p: &ThemePalette) {
        let Some(idx) = self.active_lab_idx else {
            return;
        };
        // Leave room for the collapse button and version label pinned to the bottom.
        let room = ui.available_height() - 64.0;
        if room < 120.0 {
            return;
        }
        let lab = &self.saved_labs[idx];
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("DEVICES").size(10.0).strong().color(p.fg_dim));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let up = lab.running_count();
                ui.label(RichText::new(format!("{up}/{} up", lab.nodes.len())).size(10.0).color(p.fg_dim));
            });
        });
        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::singleline(&mut self.explorer_filter)
                .hint_text("Filter devices…")
                .desired_width(f32::INFINITY),
        );
        ui.add_space(4.0);

        let needle = self.explorer_filter.trim().to_lowercase();
        let mut rows: Vec<&Node> = lab
            .nodes
            .iter()
            .filter(|n| needle.is_empty() || n.name.to_lowercase().contains(&needle))
            .collect();
        rows.sort_by_key(|n| super::palette::natural_name_key(&n.name));

        let booting = self.qemu.booting_node_ids();
        let mut clicked: Option<u32> = None;
        egui::ScrollArea::vertical()
            .id_salt("labing_device_explorer")
            .max_height((room - 64.0).max(60.0))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                if rows.is_empty() {
                    ui.label(RichText::new("No devices").size(11.5).color(p.fg_dim));
                }
                for n in rows {
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), 26.0), egui::Sense::click());
                    let selected = self.canvas_view.selected_node == Some(n.id)
                        || self.canvas_view.selected_nodes.contains(&n.id);
                    if selected {
                        ui.painter().rect_filled(
                            rect,
                            CornerRadius::same(6),
                            p.tint(p.primary, if p.is_dark() { 40 } else { 24 }),
                        );
                    } else if resp.hovered() {
                        ui.painter().rect_filled(rect, CornerRadius::same(6), p.bg_hover);
                    }
                    let dot = match n.state {
                        NodeState::Running if booting.contains(&n.id) => p.warn,
                        NodeState::Running => p.accent,
                        NodeState::Booting => p.warn,
                        NodeState::Fault => p.danger,
                        NodeState::Stopped => p.fg_dim,
                    };
                    ui.painter().circle_filled(rect.left_center() + Vec2::new(11.0, 0.0), 3.4, dot);
                    let clip = ui.painter().with_clip_rect(rect.shrink2(Vec2::new(2.0, 0.0)));
                    clip.text(
                        rect.left_center() + Vec2::new(24.0, 0.0),
                        Align2::LEFT_CENTER,
                        &n.name,
                        egui::FontId::proportional(12.5),
                        if selected { p.fg } else { p.fg_muted },
                    );
                    clip.text(
                        rect.right_center() - Vec2::new(6.0, 0.0),
                        Align2::RIGHT_CENTER,
                        n.kind.label(),
                        egui::FontId::proportional(10.0),
                        p.fg_dim,
                    );
                    if resp.on_hover_text(format!("{} · {} · {}", n.name, n.kind.label(), n.state.label())).clicked() {
                        clicked = Some(n.id);
                    }
                }
            });
        if let Some(id) = clicked {
            let now = ui.ctx().input(|i| i.time);
            self.focus_device(id, now);
        }
    }

    pub(super) fn sidebar_nav_item(&mut self, ui: &mut egui::Ui, p: &ThemePalette, target: Page, label: &str) {
        let active = self.page == target;
        let desired = Vec2::new(ui.available_width(), 35.0);
        let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
        let hovered = resp.hovered();

        let fill = if active {
            p.tint(p.primary, if p.is_dark() { 44 } else { 26 })
        } else if hovered {
            p.bg_hover
        } else {
            Color32::TRANSPARENT
        };
        let stroke = if active {
            Stroke::new(1.0_f32, p.tint(p.primary, 110))
        } else {
            Stroke::NONE
        };
        ui.painter().rect(rect, CornerRadius::same(8), fill, stroke, egui::StrokeKind::Inside);

        if active {
            let pill = Rect::from_min_max(
                Pos2::new(rect.min.x + 2.5, rect.center().y - 8.5),
                Pos2::new(rect.min.x + 5.5, rect.center().y + 8.5),
            );
            ui.painter().rect_filled(pill, CornerRadius::same(2), p.primary);
        }

        let fg = if active {
            p.readable_accent(p.primary)
        } else if hovered {
            p.fg
        } else {
            p.fg_muted
        };
        let icon_center = if self.sidebar_collapsed {
            rect.center()
        } else {
            Pos2::new(rect.min.x + 19.0, rect.center().y)
        };
        draw_nav_icon(ui.painter(), target, icon_center, fg);

        if !self.sidebar_collapsed {
            ui.painter().text(
                Pos2::new(rect.min.x + 36.0, rect.center().y),
                Align2::LEFT_CENTER,
                label,
                egui::FontId::proportional(13.0),
                fg,
            );
        } else {
            resp.clone().on_hover_text(label);
        }

        if resp.clicked() {
            self.page = target;
        }
    }

    pub(super) fn render_topbar(&mut self, ctx: &egui::Context, p: &ThemePalette, now: f64) {
        let mut switch_mode_to: Option<LabMode> = None;
        let mut sign_out_clicked = false;
        let cur_user = self
            .signed_in_user
            .as_ref()
            .map(|u| u.username.clone())
            .unwrap_or_else(|| "admin".to_string());

        egui::TopBottomPanel::top("labing_topbar")
            .exact_height(50.0)
            .frame(
                egui::Frame::new()
                    .fill(p.bg_elev)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::symmetric(16, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let heading = if self.page == Page::Topology {
                        self.active_lab()
                            .map(|l| l.name.clone())
                            .unwrap_or_else(|| "No Lab Open".to_string())
                    } else {
                        self.page.title().to_string()
                    };
                    ui.label(RichText::new(heading).size(15.5).strong().color(p.fg));

                    if self.page == Page::Topology {
                        ui.add_space(10.0);
                        let is_real_vm = self.current_canvas_mode() == LabMode::RealQemu;
                        let accel = self.qemu.host.accel_label();
                        // Canvas Mode Separator
                        egui::Frame::new()
                            .fill(p.bg_elev_2)
                            .stroke(Stroke::new(1.0_f32, p.border_strong))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::same(2))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 2.0;
                                    let sim_btn = egui::Button::new(
                                        RichText::new("Simulation")
                                            .size(11.5)
                                            .strong()
                                            .color(if !is_real_vm { Color32::WHITE } else { p.fg_muted }),
                                    )
                                    .fill(if !is_real_vm { p.primary } else { Color32::TRANSPARENT })
                                    .stroke(Stroke::NONE)
                                    .corner_radius(CornerRadius::same(6));
                                    if ui.add(sim_btn).clicked() && is_real_vm {
                                        switch_mode_to = Some(LabMode::Simulation);
                                    }

                                    let vm_btn = egui::Button::new(
                                        RichText::new(format!("Real VM ({accel})"))
                                            .size(11.5)
                                            .strong()
                                            .color(if is_real_vm { Color32::WHITE } else { p.fg_muted }),
                                    )
                                    .fill(if is_real_vm { p.violet } else { Color32::TRANSPARENT })
                                    .stroke(Stroke::NONE)
                                    .corner_radius(CornerRadius::same(6));
                                    if ui.add(vm_btn).clicked() && !is_real_vm {
                                        switch_mode_to = Some(LabMode::RealQemu);
                                    }
                                });
                            });

                        if let Some(lab) = self.active_lab() {
                            ui.add_space(6.0);
                            if is_real_vm && self.qemu.all_vms_shutting_down() {
                                status_dot_pill(ui, p, "Stopping VMs", p.warn, true);
                            } else if is_real_vm && self.qemu.has_queue() {
                                status_dot_pill(ui, p, &format!("{} queued", self.qemu.queued_count()), p.info, true);
                            } else if lab.running {
                                status_dot_pill(
                                    ui,
                                    p,
                                    &format!("{} · {}/{}", if is_real_vm { "Active" } else { "Simulating" }, lab.running_count(), lab.nodes.len()),
                                    p.accent,
                                    true,
                                );
                            } else {
                                status_dot_pill(ui, p, "Stopped", p.fg_dim, false);
                            }
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if subtle_button(ui, p, "Sign Out", false)
                            .on_hover_text("Sign out and switch account")
                            .clicked()
                        {
                            sign_out_clicked = true;
                        }

                        // Clickable User Pill -> Profile
                        if subtle_button(ui, p, &format!("@{cur_user}"), self.page == Page::Profile)
                            .on_hover_text("Open My Profile & Account Settings")
                            .clicked()
                        {
                            self.page = Page::Profile;
                        }

                        // Theme toggle
                        let theme_lbl = match self.theme {
                            ThemeMode::Day => "Night Mode",
                            ThemeMode::Night => "Day Mode",
                        };
                        if subtle_button(ui, p, theme_lbl, false)
                            .on_hover_text("Switch between Day and Night theme")
                            .clicked()
                        {
                            self.theme = match self.theme {
                                ThemeMode::Day => ThemeMode::Night,
                                ThemeMode::Night => ThemeMode::Day,
                            };
                            self.workspace_dirty = true;
                            apply_theme(ctx, self.theme);
                        }

                        // Quick UI / Inspector Font Scale controls (A- / 100% / A+)
                        egui::Frame::new()
                            .fill(p.bg_elev_2)
                            .stroke(Stroke::new(1.0_f32, p.border_strong))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(3, 2))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 2.0;
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("A+").size(11.0).strong().color(p.fg))
                                                .fill(Color32::TRANSPARENT)
                                                .stroke(Stroke::NONE)
                                                .min_size(Vec2::new(22.0, 22.0)),
                                        )
                                        .on_hover_text("Enlarge UI & Inspector font size (Ctrl +)")
                                        .clicked()
                                    {
                                        self.ui_scale = ((self.ui_scale + 0.05).min(1.40) * 20.0).round() / 20.0;
                                        self.workspace_dirty = true;
                                    }
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(format!("{:.0}%", self.ui_scale * 100.0))
                                                    .monospace()
                                                    .size(10.5)
                                                    .color(p.fg_muted),
                                            )
                                            .fill(Color32::TRANSPARENT)
                                            .stroke(Stroke::NONE)
                                            .min_size(Vec2::new(34.0, 22.0)),
                                        )
                                        .on_hover_text("Reset UI & Inspector zoom to 100% (Ctrl 0)")
                                        .clicked()
                                    {
                                        self.ui_scale = 1.0;
                                        self.workspace_dirty = true;
                                    }
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("A-").size(11.0).strong().color(p.fg))
                                                .fill(Color32::TRANSPARENT)
                                                .stroke(Stroke::NONE)
                                                .min_size(Vec2::new(22.0, 22.0)),
                                        )
                                        .on_hover_text("Shrink UI & Inspector font size (Ctrl -)")
                                        .clicked()
                                    {
                                        self.ui_scale = ((self.ui_scale - 0.05).max(0.85) * 20.0).round() / 20.0;
                                        self.workspace_dirty = true;
                                    }
                                });
                            });

                        if let Some(lab) = self.active_lab() {
                            badge(ui, &format!("RAM {} MB", lab.total_ram_mb()), p.info, p.tint(p.info, 24));
                        }
                    });
                });
            });

        if let Some(m) = switch_mode_to {
            self.switch_canvas_mode(m, now);
        }
        if sign_out_clicked {
            self.sign_out();
        }
    }

    pub(super) fn render_footer(&self, ctx: &egui::Context, p: &ThemePalette) {
        egui::TopBottomPanel::bottom("labing_footer")
            .exact_height(26.0)
            .frame(
                egui::Frame::new()
                    .fill(p.bg_elev)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::symmetric(16, 4)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let uname = self
                        .signed_in_user
                        .as_ref()
                        .map(|u| u.username.as_str())
                        .unwrap_or("guest");
                    ui.label(
                        RichText::new(format!("Lab-ing · Account @{uname} · {}", self.last_saved_label))
                            .size(11.0)
                            .color(p.fg_dim),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let status_line = if let Some(lab) = self.active_lab() {
                            if lab.mode == LabMode::RealQemu {
                                format!(
                                    "Labs: {} · Running VMs: {} · Snapshots: {} · {}",
                                    self.saved_labs.len(),
                                    self.qemu.running_count(),
                                    self.snapshots.len(),
                                    self.qemu.host.accel_label()
                                )
                            } else {
                                let summary = compute_routing_summary(lab);
                                format!(
                                    "Labs: {} · OSPF: {} · Issues: {} · Snapshots: {}",
                                    self.saved_labs.len(),
                                    summary.ospf_adjacencies.len(),
                                    summary.address_issues.len(),
                                    self.snapshots.len()
                                )
                            }
                        } else {
                            format!(
                                "Labs: {} · Snapshots: {} · QEMU: {}",
                                self.saved_labs.len(),
                                self.snapshots.len(),
                                self.qemu.host.accel_label()
                            )
                        };
                        ui.label(RichText::new(status_line).size(11.0).color(p.fg_dim));
                    });
                });
            });
    }
}


/// Custom neutral geometric Lab-ing brand mark.
fn draw_labing_logo(painter: &egui::Painter, rect: Rect, p: &ThemePalette) {
    painter.rect_filled(rect, CornerRadius::same(10), p.primary);
    let c = rect.center();
    let scale = rect.width() / 34.0;
    let top = Pos2::new(c.x, c.y - 8.5 * scale);
    let bl = Pos2::new(c.x - 8.0 * scale, c.y + 6.5 * scale);
    let br = Pos2::new(c.x + 8.0 * scale, c.y + 6.5 * scale);
    let edge = Stroke::new(1.8_f32 * scale, Color32::from_rgba_unmultiplied(255, 255, 255, 215));
    painter.line_segment([top, bl], edge);
    painter.line_segment([top, br], edge);
    painter.line_segment([bl, br], edge);
    for pt in [top, bl, br] {
        painter.circle_filled(pt, 3.3 * scale, Color32::WHITE);
    }
    painter.circle_filled(c + Vec2::new(0.0, 1.5 * scale), 2.1 * scale, p.accent);
}

/// Crisp vector icons for the sidebar navigation.
fn draw_nav_icon(painter: &egui::Painter, page: Page, c: Pos2, col: Color32) {
    let s = Stroke::new(1.5_f32, col);
    match page {
        Page::Topology => {
            let t = c + Vec2::new(0.0, -4.5);
            let bl = c + Vec2::new(-5.0, 4.5);
            let br = c + Vec2::new(5.0, 4.5);
            painter.line_segment([t, bl], s);
            painter.line_segment([t, br], s);
            painter.line_segment([bl, br], s);
            for pt in [t, bl, br] {
                painter.circle_filled(pt, 2.1, col);
            }
        }
        Page::Runtime => {
            for (dx, h) in [(-5.0_f32, 3.0_f32), (0.0, 7.0), (5.0, 5.0)] {
                painter.line_segment([c + Vec2::new(dx, 6.0), c + Vec2::new(dx, -h)], s);
            }
        }
        Page::BulkActions => {
            let pts = vec![
                c + Vec2::new(1.0, -6.0),
                c + Vec2::new(-4.0, 0.5),
                c + Vec2::new(0.5, 0.5),
                c + Vec2::new(-1.0, 6.0),
                c + Vec2::new(4.0, -0.5),
                c + Vec2::new(-0.5, -0.5),
            ];
            painter.add(egui::Shape::line(pts, s));
        }
        Page::Labs => {
            for dy in [-4.0_f32, 0.0, 4.0] {
                painter.line_segment([c + Vec2::new(-5.5, dy), c + Vec2::new(5.5, dy)], s);
            }
        }
        Page::Catalog => {
            // Ticket / Blueprint clipboard icon
            let r = Rect::from_center_size(c + Vec2::new(0.0, 0.8), Vec2::new(10.0, 11.5));
            painter.rect_stroke(r, CornerRadius::same(2), s, egui::StrokeKind::Middle);
            let clip = Rect::from_center_size(c + Vec2::new(0.0, -5.0), Vec2::new(5.0, 2.2));
            painter.rect_filled(clip, CornerRadius::same(1), col);
            painter.line_segment([c + Vec2::new(-2.8, -0.8), c + Vec2::new(2.8, -0.8)], s);
            painter.line_segment([c + Vec2::new(-2.8, 2.4), c + Vec2::new(1.8, 2.4)], s);
        }
        Page::Images => {
            let r = Rect::from_center_size(c, Vec2::new(11.0, 10.0));
            painter.rect_stroke(r, CornerRadius::same(2), s, egui::StrokeKind::Middle);
            painter.line_segment([r.min + Vec2::new(0.0, 4.0), Pos2::new(r.max.x, r.min.y + 4.0)], s);
        }
        Page::Snapshots => {
            painter.circle_stroke(c, 5.5, s);
            painter.line_segment([c, c + Vec2::new(0.0, -3.2)], s);
            painter.line_segment([c, c + Vec2::new(2.8, 1.5)], s);
        }
        Page::Profile => {
            painter.circle_stroke(c + Vec2::new(0.0, -2.8), 2.8, s);
            let pts = vec![
                c + Vec2::new(-5.2, 5.5),
                c + Vec2::new(-3.6, 2.2),
                c + Vec2::new(3.6, 2.2),
                c + Vec2::new(5.2, 5.5),
            ];
            painter.add(egui::Shape::line(pts, s));
        }
        Page::Settings => {
            painter.circle_stroke(c, 5.0, s);
            painter.circle_filled(c, 2.0, col);
        }
    }
}


