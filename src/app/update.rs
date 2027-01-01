//! Main immediate-mode frame update loop (`eframe::App::update`) and active page routing.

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

impl eframe::App for LabingApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = ctx.input(|i| i.time);
        if ctx.input(|i| i.viewport().close_requested()) {
            if let Some(reason) = self.lab_change_blocker() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.set_toast(reason.to_string(), now);
            }
        }

        if let Some(msg) = self.startup_notice.take() {
            // Recovery notices matter more than routine toasts, so keep them visible longer.
            self.toast = Some((msg, now + 12.0));
        }

        // If signed out, render the clean Login / Create Account screen
        if self.signed_in_user.is_none() {
            self.render_auth_screen(ctx);
            self.handle_screenshot_lifecycle(ctx);
            return;
        }

        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::K)) {
            self.command_palette.toggle();
        }

        // Global UI & Inspector font zoom shortcuts (Ctrl +/- / Ctrl 0) and smooth zoom_factor sync
        if !ctx.wants_keyboard_input() {
            let (z_in, z_out, z_reset) = ctx.input(|i| {
                let ctrl = i.modifiers.ctrl || i.modifiers.command;
                (
                    ctrl && (i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals)),
                    ctrl && i.key_pressed(egui::Key::Minus),
                    ctrl && i.key_pressed(egui::Key::Num0),
                )
            });
            if z_in {
                self.ui_scale = ((self.ui_scale + 0.05).min(1.40) * 20.0).round() / 20.0;
                self.workspace_dirty = true;
            } else if z_out {
                self.ui_scale = ((self.ui_scale - 0.05).max(0.85) * 20.0).round() / 20.0;
                self.workspace_dirty = true;
            } else if z_reset {
                self.ui_scale = 1.0;
                self.workspace_dirty = true;
            }
        }
        let target_zoom = self.ui_scale.clamp(0.85, 1.40);
        if (ctx.zoom_factor() - target_zoom).abs() > 1e-3 {
            ctx.set_zoom_factor(target_zoom);
        }

        // Poll native OS file picker dialog
        if let Some((pick_ctx, res)) = self.file_picker.poll() {
            match res {
                FilePickResult::Selected(path) => {
                    let guessed = infer_kind_from_filename(&path);
                    match pick_ctx {
                        FilePickerContext::ImagesPage => {
                            self.custom_img_input.path = path.to_string_lossy().to_string();
                            self.custom_img_input.kind = guessed;
                            self.set_toast(
                                format!(
                                    "Selected '{}' — detected as {}. Click '+ Add Image' to register.",
                                    path.file_name().and_then(|s| s.to_str()).unwrap_or("image"),
                                    guessed.label()
                                ),
                                now,
                            );
                        }
                        FilePickerContext::AddNodeModal => {
                            let target_kind = self.add_node_modal.kind;
                            match self.qemu.host.add_custom_image(&path.to_string_lossy(), target_kind) {
                                Ok(added) => {
                                    self.add_node_modal.selected_image_path =
                                        Some(added.path.to_string_lossy().to_string());
                                    self.add_node_modal.ram_mb = added.recommended_ram_mb;
                                    self.add_node_modal.cpus = added.recommended_cpus;
                                    self.add_node_modal.ports = added.recommended_ports;
                                    self.add_node_modal.use_fabric_switch = false;
                                    self.add_node_modal.engine_mode = DeviceEngineMode::RealQemu;
                                    self.set_toast(format!("Uploaded & selected '{}'", added.label), now);
                                }
                                Err(e) => self.set_toast(e, now),
                            }
                        }
                        FilePickerContext::DockerTarImagesPage => {
                            if let Some(bin) = self.docker.host.docker_bin.clone() {
                                if let Err(e) = self.docker.image_op.start_import_tar(bin, path, None) {
                                    self.set_toast(e, now);
                                }
                            } else {
                                self.set_toast("Docker CLI not found on this machine.".to_string(), now);
                            }
                        }
                        FilePickerContext::DockerTarAddNodeModal => {
                            if let Some(bin) = self.docker.host.docker_bin.clone() {
                                let target_kind = self.add_node_modal.kind;
                                if let Err(e) = self
                                    .docker
                                    .image_op
                                    .start_import_tar(bin, path, Some(target_kind))
                                {
                                    self.set_toast(e, now);
                                }
                            } else {
                                self.set_toast("Docker CLI not found on this machine.".to_string(), now);
                            }
                        }
                        FilePickerContext::EditEngineQemu => {
                            let target_kind = self.edit_engine_modal.kind;
                            match self.qemu.host.add_custom_image(&path.to_string_lossy(), target_kind) {
                                Ok(added) => {
                                    self.edit_engine_modal.selected_image_path =
                                        Some(added.path.to_string_lossy().to_string());
                                    self.edit_engine_modal.ram_mb = added.recommended_ram_mb;
                                    self.edit_engine_modal.cpus = added.recommended_cpus;
                                    self.edit_engine_modal.use_fabric_switch = false;
                                    self.edit_engine_modal.engine_mode = DeviceEngineMode::RealQemu;
                                    self.set_toast(format!("Uploaded & selected '{}'", added.label), now);
                                }
                                Err(e) => self.set_toast(e, now),
                            }
                        }
                        FilePickerContext::EditEngineDockerTar => {
                            if let Some(bin) = self.docker.host.docker_bin.clone() {
                                let target_kind = self.edit_engine_modal.kind;
                                if let Err(e) = self
                                    .docker
                                    .image_op
                                    .start_import_tar(bin, path, Some(target_kind))
                                {
                                    self.set_toast(e, now);
                                }
                            } else {
                                self.set_toast("Docker CLI not found on this machine.".to_string(), now);
                            }
                        }
                        FilePickerContext::AddNodeIso => {
                            self.add_node_modal.qemu_iso_path = path.to_string_lossy().to_string();
                            self.set_toast("Selected Boot ISO for new VM".to_string(), now);
                        }
                        FilePickerContext::EditEngineIso => {
                            self.edit_engine_modal.qemu_iso_path = path.to_string_lossy().to_string();
                            self.set_toast("Selected Boot ISO for VM".to_string(), now);
                        }
                        FilePickerContext::CatalogYamlImport => {
                            match self.external_catalog.import_yaml_file(&path) {
                                Ok(codes) => {
                                    self.catalog_yaml_modal.open = false;
                                    self.set_toast(
                                        format!(
                                            "Imported {} YAML catalog item(s): {}",
                                            codes.len(),
                                            codes.join(", ")
                                        ),
                                        now,
                                    );
                                }
                                Err(e) => {
                                    self.catalog_yaml_modal.error = Some(e.clone());
                                    self.set_toast(e, now);
                                }
                            }
                        }
                    }
                }
                FilePickResult::Cancelled => {}
                FilePickResult::Error(e) => self.set_toast(e, now),
            }
        }
        if self.file_picker.active {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }

        // Poll background Docker image build / pull / tar-import task
        if let Some(op_res) = self.docker.image_op.poll() {
            self.docker.host.refresh();
            if op_res.success {
                if let Some(tag) = op_res.image_tag {
                    self.docker.host.register_custom_image(&tag);
                    if self.add_node_modal.open
                        && op_res.target_kind.map(|k| k == self.add_node_modal.kind).unwrap_or(true)
                    {
                        self.add_node_modal.selected_docker_image = tag.clone();
                        self.add_node_modal.engine_mode = DeviceEngineMode::Docker;
                    }
                    if self.edit_engine_modal.open
                        && op_res.target_kind.map(|k| k == self.edit_engine_modal.kind).unwrap_or(true)
                    {
                        self.edit_engine_modal.selected_docker_image = tag;
                        self.edit_engine_modal.engine_mode = DeviceEngineMode::Docker;
                    }
                }
            }
            self.set_toast(op_res.message, now);
        }
        if self.docker.image_op.active {
            ctx.request_repaint_after(std::time::Duration::from_millis(180));
        }

        // Poll background Real-Mode Auto-Grading result slot
        let finished_real_verify = self
            .real_verify_slot
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        if let Some(rv) = finished_real_verify {
            self.real_verify_running = false;
            if self.active_lab().is_some_and(|l| l.id == rv.lab_id) {
                if rv.close_after_verify {
                    self.finalize_close_active_ticket(rv.results, now);
                } else {
                    let passed = rv.results.iter().filter(|r| r.passed).count();
                    let total = rv.results.len();
                    self.ticket_checks = rv.results;
                    if total == 0 {
                        self.set_toast(
                            "No automated checks configured on this lab.".to_string(),
                            now,
                        );
                    } else if passed == total {
                        self.set_toast(
                            format!("Real-Mode Verification: All {passed}/{total} checks PASSED!"),
                            now,
                        );
                    } else {
                        self.set_toast(
                            format!("Real-Mode Verification: {passed}/{total} passed — see Ticket Window."),
                            now,
                        );
                    }
                }
            }
        }
        if self.real_verify_running {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }

        // Smooth live Helpdesk SLA timer while an unresolved Incident Ticket lab is open
        let sla_dt = if self.last_sla_frame_time > 0.0 {
            (now - self.last_sla_frame_time).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };
        self.last_sla_frame_time = now;
        let mut active_ticket_ticking = false;
        if let Some(idx) = self.active_lab_idx {
            if let Some(tkt) = &mut self.saved_labs[idx].ticket {
                if !tkt.resolved {
                    tkt.elapsed_secs += sla_dt;
                    active_ticket_ticking = true;
                }
            }
        }
        if active_ticket_ticking && (self.ticket_window.open || (self.page == Page::Topology && self.inspector_open)) {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }

        let current_acct = self.signed_in_user.as_ref().map(|u| u.username.clone());
        let p_poll = ThemePalette::for_mode(self.theme);
        if let Some(msg) = self.runtime_page.poll_background_export(
            &mut self.qemu,
            &mut self.saved_labs,
            current_acct.as_deref(),
            &mut self.workspace_dirty,
            p_poll.accent,
            p_poll.danger,
        ) {
            self.set_toast(msg, now);
        }
        if self.qemu.running_count() > 0 || self.qemu.has_queue() || self.runtime_page.export_active() {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }
        // Periodic live simulation tick
        if now - self.last_tick_time >= 0.45 {
            self.last_tick_time = now;
            self.sim_tick = self.sim_tick.wrapping_add(1);
            let tick = self.sim_tick;
            self.wireshark.poll(&self.qemu.fabric);
            if let Some(idx) = self.active_lab_idx {
                let is_real_vm = self.saved_labs[idx].mode == LabMode::RealQemu;
                if self.office_mgr.sync_states_to_lab(&mut self.saved_labs[idx]) {
                    self.workspace_dirty = true;
                }
                if is_real_vm {
                    self.qemu.poll_processes(&mut self.saved_labs[idx]);
                    self.docker.poll_containers(&mut self.saved_labs[idx]);
                    if let Some(msg) = self.qemu.notice.take() { self.set_toast(msg, now); }
                    let mut tg_links: Vec<u32> = Vec::new();
                    if self.traffic_gen.running {
                        tg_links.extend_from_slice(&self.traffic_gen.active_path_links);
                    }
                    if self.traffic_gen.download.active && !self.traffic_gen.download.paused {
                        tg_links.extend_from_slice(&self.traffic_gen.download.active_links);
                    }
                    self.qemu.sample_fabric_telemetry(&mut self.saved_labs[idx], &tg_links);
                    if self.capture_win.open && !self.capture_win.paused {
                        let real_frames = self.qemu.drain_captured_frames();
                        self.capture_win.frames.extend(real_frames);
                        if self.capture_win.frames.len() > 120 {
                            let excess = self.capture_win.frames.len() - 120;
                            self.capture_win.frames.drain(0..excess);
                        }
                    }
                } else {
                    for n in &mut self.saved_labs[idx].nodes {
                        if n.state == NodeState::Running && n.ram_mb > 0 {
                            let jitter = ((tick as f32 * 0.7 + n.id as f32).sin()) * 0.9;
                            let base = if n.kind.is_l3_router() { 4.5 } else { 1.4 };
                            n.cpu_pct = (base + jitter).clamp(0.4, 95.0);
                        }
                    }
                    if self.capture_win.open && !self.capture_win.paused {
                        let new_frames =
                            generate_capture_frames(&self.saved_labs[idx], self.capture_win.link_id, tick);
                        self.capture_win.frames.extend(new_frames);
                        if self.capture_win.frames.len() > 80 {
                            let excess = self.capture_win.frames.len() - 80;
                            self.capture_win.frames.drain(0..excess);
                        }
                    }
                }
            }
        }

        if let Some(idx) = self.active_lab_idx {
            if !self.chaos_failover.active_faults.is_empty() || self.chaos_failover.probe_running {
                let changed = self.chaos_failover.tick(&mut self.saved_labs[idx], now);
                if changed {
                    if self.saved_labs[idx].mode == LabMode::RealQemu {
                        self.qemu.sync_fabric(&self.saved_labs[idx]);
                    }
                    self.workspace_dirty = true;
                }
            }
            if self.saved_labs[idx].mode == LabMode::RealQemu && self.canvas_view.dragging_node.is_some() {
                // Keep L2Fabric wireless RF distance/wall shaping live while dragging a device!
                self.qemu.sync_fabric(&self.saved_labs[idx]);
            }
            if self.traffic_gen.running {
                if let Some(path_links) = self.traffic_gen.tick(
                    &mut self.saved_labs[idx],
                    now,
                    &self.qemu.fabric,
                    self.qemu.fabric_started_at(),
                ) {
                    if self.traffic_gen.highlight_path_on_canvas {
                        self.canvas_view.highlighted_links = path_links;
                    }
                }
            }
            if self.traffic_gen.download.active && !self.traffic_gen.download.paused {
                if let Some(path_links) = self.traffic_gen.tick_download(
                    &mut self.saved_labs[idx],
                    now,
                    &self.qemu.fabric,
                    self.qemu.fabric_started_at(),
                ) {
                    if self.traffic_gen.highlight_path_on_canvas {
                        self.canvas_view.highlighted_links = path_links;
                    }
                }
            }
        }

        let canvas_activities = self
            .active_lab()
            .map(|l| self.office_mgr.canvas_activity_snapshot(l, now))
            .unwrap_or_default();
        let active_captures = self.wireshark.active_targets();
        let chaos_badges = self.chaos_failover.active_fault_badges(now);
        let wireshark_available = self.wireshark.wireshark_bin.is_some();

        if let Some(lab) = self.active_lab() {
            if (self.page == Page::Topology && lab.running && self.canvas_view.show.traffic_flow)
                || (lab.mode == LabMode::RealQemu
                    && (self.qemu.running_count() > 0 || self.docker.running_count() > 0)
                    && (!self.consoles.is_empty()
                        || (self.real_console.open && !self.real_console.tabs.is_empty())
                        || self.page == Page::Topology))
                || canvas_activities.values().any(|a| a.pulsing)
                || !active_captures.is_empty()
                || !chaos_badges.is_empty()
                || self.chaos_failover.probe_running
                || self.traffic_gen.is_busy()
            {
                ctx.request_repaint_after(std::time::Duration::from_millis(60));
            }
        }

        let p = ThemePalette::for_mode(self.theme);

        self.canvas_view.booting_nodes = if self.current_canvas_mode() == LabMode::RealQemu {
            self.qemu.booting_node_ids()
        } else {
            Default::default()
        };

        // Shell layout
        self.render_sidebar(ctx, &p);
        self.render_topbar(ctx, &p, now);
        self.render_footer(ctx, &p);

        let mut canvas_actions = Vec::new();
        let mut go_topology = false;
        let mut take_snap_now = false;
        let mut page_toast: Option<String> = None;
        let mut create_empty_mode: Option<LabMode> = None;
        let mut open_labs_page = false;
        let mut sign_out_req = false;

        // Docked right-hand Inspector on the Topology workspace (rendered before CentralPanel)
        if self.page == Page::Topology {
            if let Some(idx) = self.active_lab_idx {
                let insp_ctx = InspectorCtx {
                    lab: &self.saved_labs[idx],
                    qemu: &self.qemu,
                    docker: &self.docker,
                    active_captures: &active_captures,
                    chaos_badges: &chaos_badges,
                    ticket_checks: &self.ticket_checks,
                    selected_node: self.canvas_view.selected_node,
                    selected_nodes: &self.canvas_view.selected_nodes,
                    selected_link: self.canvas_view.selected_link,
                };
                render_inspector_panel(
                    ctx,
                    &p,
                    &insp_ctx,
                    &mut self.inspector_open,
                    &mut canvas_actions,
                );
            }
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.bg).inner_margin(
                if self.page == Page::Topology && self.active_lab_idx.is_some() {
                    Margin::ZERO
                } else {
                    Margin::same(16)
                },
            ))
            .show(ctx, |ui| match self.page {
                Page::Topology => {
                    if let Some(idx) = self.active_lab_idx {
                        self.saved_labs[idx].ensure_floors();
                        render_topology_toolbar(
                            ui,
                            &p,
                            &self.saved_labs[idx],
                            &mut self.canvas_view,
                            &active_captures,
                            wireshark_available,
                            &mut self.inspector_open,
                            self.ticket_window.open,
                            self.undo_stack.undo.len(),
                            self.undo_stack.redo.len(),
                            &mut canvas_actions,
                        );
                        if self.canvas_view.view_mode == CanvasViewMode::Mode3D {
                            render_topology_3d_canvas(
                                ui,
                                &p,
                                &mut self.saved_labs[idx],
                                &mut self.canvas_view,
                                &mut self.pro,
                                &canvas_activities,
                                &active_captures,
                                &chaos_badges,
                                now,
                                &mut canvas_actions,
                            );
                        } else {
                            render_topology_canvas(
                                ui,
                                &p,
                                &mut self.saved_labs[idx],
                                &mut self.canvas_view,
                                &mut self.pro,
                                &canvas_activities,
                                &active_captures,
                                &chaos_badges,
                                now,
                                &mut canvas_actions,
                            );
                        }
                    } else {
                        let mode = self.preferred_mode;
                        let subtitle = if mode == LabMode::RealQemu {
                            "No Real VM (QEMU) lab is open in this account yet. Create a fresh QEMU lab to boot RouterOS, OpenWrt, Ubuntu, or Firewall images."
                        } else {
                            "Your workspace is clean and ready. Create a new Simulation lab or Real VM (QEMU) lab — all progress is saved automatically to your account."
                        };
                        render_empty_workspace_card(
                            ui,
                            &p,
                            "No lab is open",
                            subtitle,
                            mode,
                            &mut create_empty_mode,
                            &mut open_labs_page,
                            !self.saved_labs.is_empty(),
                        );
                    }
                }
                Page::Runtime => {
                    let acct = self
                        .signed_in_user
                        .as_ref()
                        .map(|u| u.username.clone())
                        .unwrap_or_else(|| "admin".to_string());
                    let active_lab = self.active_lab_idx.map(|i| &mut self.saved_labs[i]);
                    render_runtime_page(
                        ui,
                        &p,
                        active_lab,
                        &acct,
                        &mut self.qemu,
                        &mut self.runtime_page,
                        &mut self.real_console,
                        &mut go_topology,
                        &mut self.workspace_dirty,
                        &mut page_toast,
                    );
                    if let Some(node_id) = self.runtime_page.force_request.take() {
                        self.request_force_off(node_id);
                    }
                }
                Page::BulkActions => {
                    if let Some(idx) = self.active_lab_idx {
                        render_bulk_page(
                            ui,
                            &p,
                            &mut self.saved_labs[idx],
                            &mut self.qemu,
                            &mut self.docker,
                            &mut self.bulk_state,
                            &mut go_topology,
                            &mut self.workspace_dirty,
                            &mut page_toast,
                        );
                    } else {
                        render_empty_workspace_card(
                            ui,
                            &p,
                            "No active lab for Bulk Actions",
                            "Create or open a lab first to run batch addressing, routing deployment, or QEMU VM controls.",
                            self.preferred_mode,
                            &mut create_empty_mode,
                            &mut open_labs_page,
                            !self.saved_labs.is_empty(),
                        );
                    }
                }
                Page::Labs => {
                    let mut lab_context_changed = false;
                    let blocker = self.lab_change_blocker();
                    render_labs_page(
                        ui,
                        blocker,
                        &p,
                        &mut self.saved_labs,
                        &mut self.active_lab_idx,
                        &mut self.labs_state,
                        &mut self.new_lab_modal,
                        &mut self.yaml_modal,
                        &mut go_topology,
                        &mut lab_context_changed,
                        &mut self.workspace_dirty,
                        &mut page_toast,
                    );
                    if lab_context_changed {
                        self.reset_lab_runtime_state(true);
                        if let Some(lab) = self.active_lab() {
                            self.preferred_mode = lab.mode;
                        }
                        self.record_active_lab_for_mode();
                        self.refresh_active_ticket_checks();
                    }
                }
                Page::Catalog => {
                    let has_active_lab = self.active_lab().is_some();
                    if let Some(cat_act) = render_catalog_page(
                        ui,
                        &p,
                        &mut self.catalog_state,
                        &self.completed_tickets,
                        &self.ticket_history,
                        &self.external_catalog,
                        has_active_lab,
                    ) {
                        match cat_act {
                            CatalogPageAction::LaunchItem {
                                catalog_id,
                                prefers_3d,
                                is_ticket,
                                is_custom,
                            } => {
                                if let Some(reason) = self.lab_change_blocker() {
                                    page_toast = Some(reason.to_string());
                                    return;
                                }
                                let built = if is_custom {
                                    self.external_catalog.build_lab(&catalog_id)
                                } else {
                                    try_build_catalog_lab(&catalog_id, false)
                                };
                                if let Some(mut lab) = built {
                                    lab.id = unique_lab_id(&self.saved_labs, &catalog_id);
                                    let lab_title = lab.name.clone();
                                    let initial_checks = if is_ticket {
                                        evaluate_lab_checks(&lab)
                                    } else {
                                        Vec::new()
                                    };
                                    self.record_active_lab_for_mode();
                                    self.reset_lab_runtime_state(true);
                                    self.saved_labs.push(lab);
                                    self.active_lab_idx = Some(self.saved_labs.len() - 1);
                                    self.preferred_mode = LabMode::Simulation;
                                    self.record_active_lab_for_mode();
                                    self.ticket_checks = initial_checks;
                                    self.ticket_window.open = true;
                                    self.ticket_window.maximized = false;
                                    self.ticket_window.tab = TicketWindowTab::Brief;
                                    self.canvas_view.view_mode = if prefers_3d {
                                        CanvasViewMode::Mode3D
                                    } else {
                                        CanvasViewMode::Mode2D
                                    };
                                    self.canvas_view.active_floor = None;
                                    self.canvas_view.request_fit();
                                    self.inspector_open = true;
                                    self.page = Page::Topology;
                                    self.workspace_dirty = true;
                                    page_toast = Some(if is_ticket {
                                        format!("Accepted ticket: {lab_title}")
                                    } else {
                                        format!("Launched blueprint: {lab_title}")
                                    });
                                } else {
                                    page_toast = Some(format!("Catalog template '{catalog_id}' not found."));
                                }
                            }
                            CatalogPageAction::OpenTicketBuilder => {
                                if let Some(lab) = self.active_lab().cloned() {
                                    let next_seq = self.external_catalog.entries.len() + 1;
                                    self.ticket_builder.open_from_lab(&lab, next_seq);
                                }
                            }
                            CatalogPageAction::OpenImportYaml => {
                                self.catalog_yaml_modal = CatalogYamlModalState {
                                    open: true,
                                    is_import: true,
                                    title: "Import External YAML Catalog / Ticket Pack".to_string(),
                                    text: String::new(),
                                    error: None,
                                };
                            }
                            CatalogPageAction::ExportCustomPack => {
                                let author = self
                                    .signed_in_user
                                    .as_ref()
                                    .map(|u| u.display_name.clone())
                                    .unwrap_or_else(|| "Lab-ing User".to_string());
                                match self.external_catalog.export_all_pack_yaml(&author) {
                                    Ok(yaml) => {
                                        self.catalog_yaml_modal = CatalogYamlModalState {
                                            open: true,
                                            is_import: false,
                                            title: "Export All Custom YAML Packs".to_string(),
                                            text: yaml,
                                            error: None,
                                        };
                                    }
                                    Err(e) => page_toast = Some(e),
                                }
                            }
                            CatalogPageAction::ExportCustomEntry(id) => {
                                match self.external_catalog.export_entry_yaml(&id) {
                                    Ok(yaml) => {
                                        self.catalog_yaml_modal = CatalogYamlModalState {
                                            open: true,
                                            is_import: false,
                                            title: format!("Export YAML — {id}"),
                                            text: yaml,
                                            error: None,
                                        };
                                    }
                                    Err(e) => page_toast = Some(e),
                                }
                            }
                            CatalogPageAction::DeleteCustomEntry(id) => {
                                match self.external_catalog.delete_entry(&id) {
                                    Ok(()) => page_toast = Some(format!("Deleted custom catalog '{id}'")),
                                    Err(e) => page_toast = Some(e),
                                }
                            }
                            CatalogPageAction::ReloadExternalCatalog => {
                                self.external_catalog.reload();
                                page_toast = Some(format!(
                                    "Reloaded {} custom YAML pack(s) from {}",
                                    self.external_catalog.entries.len(),
                                    self.external_catalog.catalog_dir.display()
                                ));
                            }
                            CatalogPageAction::ResetTicketProgress => {
                                self.completed_tickets.clear();
                                self.ticket_history.clear();
                                self.workspace_dirty = true;
                                page_toast = Some("Cleared all resolved ticket progress & scorecards.".to_string());
                            }
                        }
                    }
                }
                Page::Images => {
                    render_images_page(
                        ui,
                        &p,
                        &mut self.qemu,
                        &mut self.docker,
                        &mut self.custom_img_input,
                        &mut self.file_picker,
                        &mut page_toast,
                    );
                }
                Page::Snapshots => {
                    let mut restored_snapshot = false;
                    let blocker = self.lab_change_blocker();
                    let active_mut = self.active_lab_idx.and_then(|i| self.saved_labs.get_mut(i));
                    render_snapshots_page(
                        ui,
                        blocker,
                        &p,
                        active_mut,
                        &mut self.snapshots,
                        &mut take_snap_now,
                        &mut restored_snapshot,
                        &mut self.workspace_dirty,
                        &mut page_toast,
                    );
                    if restored_snapshot {
                        self.reset_lab_runtime_state(true);
                        if let Some(m) = self.active_lab().map(|l| l.mode) {
                            self.preferred_mode = m;
                            if m == LabMode::RealQemu {
                                if let Some(lab) = self.active_lab() {
                                    self.qemu.sync_fabric(lab);
                                }
                            }
                        }
                    }
                }
                Page::Profile => {
                    if let Some(u) = self.signed_in_user.clone() {
                        render_profile_page(
                            ui,
                            &p,
                            &u,
                            &mut self.account_store,
                            self.saved_labs.len(),
                            self.snapshots.len(),
                            &mut self.profile_state,
                            &mut sign_out_req,
                            &mut page_toast,
                        );
                    }
                }
                Page::Settings => {
                    let prev_theme = self.theme;
                    let prev_ui_scale = self.ui_scale;
                    let prev_lbl_scale = self.canvas_view.label_scale;
                    render_settings_page(
                        ui,
                        &p,
                        &mut self.theme,
                        &mut self.ui_scale,
                        &mut self.canvas_view.label_scale,
                        &mut self.canvas_view.grid_snap,
                        &mut self.canvas_view.show,
                        &self.qemu,
                        &self.docker,
                        &mut page_toast,
                    );
                    if self.theme != prev_theme {
                        apply_theme(ctx, self.theme);
                        self.workspace_dirty = true;
                    }
                    if (self.ui_scale - prev_ui_scale).abs() > 1e-4
                        || (self.canvas_view.label_scale - prev_lbl_scale).abs() > 1e-4
                    {
                        self.workspace_dirty = true;
                    }
                }
            });

        if sign_out_req {
            self.sign_out();
            self.handle_screenshot_lifecycle(ctx);
            return;
        }
        if let Some(mode) = create_empty_mode {
            self.new_lab_modal.open = true;
            self.new_lab_modal.mode = mode;
            self.new_lab_modal.name.clear();
            self.new_lab_modal.description.clear();
        }
        if open_labs_page {
            self.page = Page::Labs;
        }
        if go_topology {
            self.page = Page::Topology;
            self.canvas_view.request_fit();
        }
        if take_snap_now {
            self.take_snapshot(now);
        }

        self.handle_canvas_actions(canvas_actions, now);

        // Floating windows & modals scoped to the open lab
        if let Some(idx) = self.active_lab_idx {
            let nodes_before = self.saved_labs[idx].nodes.len();
            let mut cons_dirty = false;
            render_console_windows(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.consoles,
                &mut cons_dirty,
            );
            if cons_dirty {
                self.workspace_dirty = true;
                if self.saved_labs[idx].mode == LabMode::RealQemu {
                    self.qemu.sync_fabric(&self.saved_labs[idx]);
                }
            }
            if self.saved_labs[idx].mode == LabMode::RealQemu && self.real_console.open {
                let rc_acts = render_real_console_window(
                    ctx,
                    &p,
                    &self.saved_labs[idx],
                    &self.qemu,
                    &mut self.docker,
                    &mut self.real_console,
                );
                if !rc_acts.is_empty() {
                    let mut mapped: Vec<CanvasAction> = Vec::new();
                    for a in rc_acts {
                        if let RealConsoleAction::SaveLog { node_id, text } = a {
                            self.save_console_log(node_id, text, now);
                            continue;
                        }
                        mapped.push(match a {
                            RealConsoleAction::PopOutTerminal { node_id, ssh } => {
                                CanvasAction::OpenNativeTerminal { node_id, ssh }
                            }
                            RealConsoleAction::PushZtp(nid) => CanvasAction::PushZtpNow(nid),
                            RealConsoleAction::StartNode(nid) => {
                                CanvasAction::NodePowerToggle(nid)
                            }
                            RealConsoleAction::SaveLog { .. } => continue,
                        });
                    }
                    self.handle_canvas_actions(mapped, now);
                }
            }
            let office_panel_res = render_office_device_panels(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.office_mgr,
                &mut self.office_panels,
                now,
                &mut page_toast,
            );
            if office_panel_res.workspace_dirty {
                self.workspace_dirty = true;
            }
            if !self.open_proxmox_panels.is_empty() {
                let pve_res = render_proxmox_panels(
                    ctx,
                    &p,
                    &mut self.saved_labs[idx],
                    &mut self.open_proxmox_panels,
                    &mut self.proxmox_panel_states,
                );
                if pve_res.workspace_dirty {
                    self.workspace_dirty = true;
                }
                if let Some(msg) = pve_res.toast {
                    page_toast = Some(msg);
                }
            }
            if !office_panel_res.power_toggle_ids.is_empty() {
                let pwr_actions: Vec<CanvasAction> = office_panel_res
                    .power_toggle_ids
                    .into_iter()
                    .map(CanvasAction::NodePowerToggle)
                    .collect();
                self.handle_canvas_actions(pwr_actions, now);
            }
            let mut pro_dirty = false;
            render_pro_tool_windows(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.pro,
                &mut pro_dirty,
                &mut page_toast,
            );
            if pro_dirty {
                self.workspace_dirty = true;
                if self.saved_labs[idx].mode == LabMode::RealQemu {
                    self.qemu.sync_fabric(&self.saved_labs[idx]);
                }
            }
            render_subnet_planner_window(
                ctx,
                &p,
                &self.saved_labs[idx],
                &mut self.subnet_planner,
                &mut page_toast,
            );
            if render_chaos_failover_window(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.chaos_failover,
                now,
                &mut page_toast,
            ) {
                if self.saved_labs[idx].mode == LabMode::RealQemu {
                    self.qemu.sync_fabric(&self.saved_labs[idx]);
                }
                self.workspace_dirty = true;
            }
            render_traffic_gen_window(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.traffic_gen,
                now,
                &mut page_toast,
            );
            let (pflow_mut, pflow_links) = render_packet_flow_window(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.packet_flow_win,
                &mut page_toast,
            );
            if pflow_mut {
                self.workspace_dirty = true;
            }
            if let Some(links) = pflow_links {
                self.canvas_view.highlighted_links = links;
            }
            if render_net_services_window(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.net_services_win,
                &mut page_toast,
            ) {
                self.workspace_dirty = true;
            }
            let mut ticket_actions = Vec::new();
            if render_ticket_window(
                ctx,
                &p,
                &self.saved_labs[idx],
                &self.ticket_checks,
                &mut self.ticket_window,
                &mut ticket_actions,
            ) {
                self.workspace_dirty = true;
            }
            if !ticket_actions.is_empty() {
                self.handle_canvas_actions(ticket_actions, now);
            }
            let add_undo_snap = if self.add_node_modal.open {
                Some(self.saved_labs[idx].clone())
            } else {
                None
            };
            render_add_node_modal(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.qemu,
                &mut self.docker,
                &mut self.add_node_modal,
                &mut self.file_picker,
                &mut page_toast,
            );
            if self.saved_labs[idx].nodes.len() > nodes_before {
                if let Some(snap) = add_undo_snap {
                    self.undo_stack.push(snap);
                }
            }
            if let Some(change) = render_edit_engine_modal(
                ctx,
                &p,
                &self.saved_labs[idx],
                &self.qemu,
                &mut self.docker,
                &mut self.edit_engine_modal,
                &mut self.file_picker,
                &mut page_toast,
            ) {
                // Gracefully stop any running runtime for this node before switching engines
                let nid = change.node_id;
                if self.qemu.is_running(nid) {
                    let _ = self.qemu.stop_node(nid, false);
                }
                if self.docker.is_running(nid) {
                    let _ = self.docker.stop_node(nid);
                }
                if self.office_mgr.is_running(nid) {
                    self.office_mgr.stop_device(nid);
                }
                if change.engine_mode != DeviceEngineMode::BuiltIn {
                    self.office_panels.remove(&nid);
                }
                if self.docker_logs_node_id == Some(nid) {
                    self.docker_logs_node_id = None;
                    self.docker_logs_text.clear();
                }

                let mut updated_name = String::new();
                let mut resize_warn: Option<String> = None;
                let links_snap = self.saved_labs[idx].links.clone();
                if let Some(n) = self.saved_labs[idx].node_mut(nid) {
                    updated_name = n.name.clone();
                    n.state = NodeState::Stopped;
                    n.cpu_pct = 0.0;
                    n.mem_used_mb = 0;
                    n.vm_image_path = change.vm_image_path;
                    n.vm_image_label = change.vm_image_label;
                    n.docker_image = change.docker_image;
                    n.os_version = change.os_version;
                    n.ram_mb = change.ram_mb;
                    n.cpus = change.cpus;
                    if let Err(err) = n.resize_ports(change.ports, &links_snap) {
                        resize_warn = Some(err);
                    }
                    n.qemu_nic_model = change.qemu_nic_model;
                    n.qemu_machine = change.qemu_machine;
                    n.qemu_mgmt_mode = Some(change.qemu_mgmt_mode);
                    n.qemu_oob_mgmt = change.qemu_mgmt_mode != QemuMgmtNicMode::Disabled;
                    n.qemu_disk_if = change.qemu_disk_if;
                    n.qemu_cpu_model = change.qemu_cpu_model;
                    n.qemu_display = change.qemu_display;
                    n.qemu_iso_path = change.qemu_iso_path;
                    n.qemu_extra_args = change.qemu_extra_args;
                }
                self.qemu.sync_fabric(&self.saved_labs[idx]);
                let any_rt = self.qemu.running_count() > 0 || self.docker.running_count() > 0;
                self.saved_labs[idx].running =
                    any_rt || self.saved_labs[idx].nodes.iter().any(|n| n.state == NodeState::Running);
                self.workspace_dirty = true;
                let mode_desc = match change.engine_mode {
                    DeviceEngineMode::BuiltIn => "Built-in Engine (0 MB)",
                    DeviceEngineMode::Docker => "Docker (Light)",
                    DeviceEngineMode::RealQemu => "Real QEMU VM",
                };
                page_toast = Some(match resize_warn {
                    Some(w) => format!("Updated '{updated_name}' ({mode_desc}). Note: {w}"),
                    None => format!("Updated '{updated_name}' to {mode_desc} (cables preserved)"),
                });
            }
            if self.saved_labs[idx].nodes.len() > nodes_before {
                let target_floor = self.canvas_view.active_floor.unwrap_or(0);
                for n in &mut self.saved_labs[idx].nodes[nodes_before..] {
                    n.floor = target_floor;
                }
                self.workspace_dirty = true;
            } else if self.saved_labs[idx].nodes.len() != nodes_before {
                self.workspace_dirty = true;
            }
            let impair_was_open = self.impair_modal.open;
            let impair_snap = if impair_was_open {
                Some(self.saved_labs[idx].clone())
            } else {
                None
            };
            let toast_before_impair = page_toast.is_some();
            render_impair_modal(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.impair_modal,
                &mut page_toast,
            );
            if impair_was_open && !self.impair_modal.open {
                if !toast_before_impair && page_toast.is_some() {
                    if let Some(s) = impair_snap {
                        self.undo_stack.push(s);
                    }
                }
                self.workspace_dirty = true;
                if self.saved_labs[idx].mode == LabMode::RealQemu {
                    self.qemu.sync_fabric(&self.saved_labs[idx]);
                }
            }
            let qcfg_was_open = self.quick_cfg_modal.open;
            let qcfg_snap = if qcfg_was_open {
                Some(self.saved_labs[idx].clone())
            } else {
                None
            };
            let toast_before_qcfg = page_toast.is_some();
            render_quick_config_modal(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.quick_cfg_modal,
                &mut page_toast,
            );
            if qcfg_was_open && !self.quick_cfg_modal.open {
                if !toast_before_qcfg && page_toast.is_some() {
                    if let Some(s) = qcfg_snap {
                        self.undo_stack.push(s);
                    }
                }
                self.workspace_dirty = true;
                if self.saved_labs[idx].mode == LabMode::RealQemu {
                    self.qemu.sync_fabric(&self.saved_labs[idx]);
                }
            }
            let cap_ws_active = self
                .wireshark
                .is_capturing(CaptureTarget::Cable(self.capture_win.link_id));
            let cap_actions = render_capture_window(
                ctx,
                &p,
                &self.saved_labs[idx],
                &mut self.capture_win,
                cap_ws_active,
            );
            if cap_actions.clear_raw {
                self.qemu.clear_raw_captured_packets();
            }
            let mut late_cap_actions = Vec::new();
            if let Some(lid) = cap_actions.toggle_wireshark {
                late_cap_actions.push(CanvasAction::ToggleWiresharkCable(lid));
            }
            if let Some(lid) = cap_actions.export_pcap {
                late_cap_actions.push(CanvasAction::ExportCapturePcap(lid));
            }
            if !late_cap_actions.is_empty() {
                self.handle_canvas_actions(late_cap_actions, now);
            }
            render_sim_desktop_popup(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.office_mgr,
                &mut self.sim_desktop,
                &mut self.workspace_dirty,
            );
        }

        // Global External YAML Catalog Builder & Import/Export Modals
        let active_lab_snap = self.active_lab().cloned();
        render_ticket_builder_modal(
            ctx,
            &p,
            active_lab_snap.as_ref(),
            &mut self.ticket_builder,
            &mut self.external_catalog,
            &mut page_toast,
        );
        render_catalog_yaml_modal(
            ctx,
            &p,
            &mut self.catalog_yaml_modal,
            &mut self.external_catalog,
            &mut self.file_picker,
            &mut page_toast,
        );

        if let Some(t) = page_toast {
            self.set_toast(t, now);
        }

        self.render_auxiliary_popups(ctx, &p, now);
        self.render_command_palette_overlay(ctx, &p, now);

        if self.workspace_dirty {
            // Coalesce bursts of edits (e.g. dragging) into at most one disk write per second.
            if now - self.last_persist_time >= 1.0 {
                self.last_persist_time = now;
                self.persist_active_workspace();
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(500));
            }
        }

        self.handle_screenshot_lifecycle(ctx);
    }
}
