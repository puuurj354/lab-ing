//! VM Runtime page: QEMU boot queue, guest lifecycle controls, host memory admission,
//! persistent hardware profiles, offline disk snapshots, and background disk export/clone.

use crate::domain::model::{HardwareProfile, Lab, LabMode, Node, NodeState};
use crate::infra::qemu_engine::{host_memory_available_mb, DiskExportJob, QemuRuntimeManager};
use crate::ui::real_console::RealConsoleDrawerState;
use crate::ui::theme::{card_frame, soft_badge, ThemePalette};
use crate::ui::ui_kit::{
    action_button, empty_hint, icon_action_button, notice_banner, page_header,
    page_scroll_container, page_section_card, stat_tile, status_dot_pill, BtnKind, UiIcon,
    SP_M, SP_S, SP_XS,
};
use egui::{Color32, RichText};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};

/// Background `qemu-img convert` job running off the UI thread so the GUI never freezes.
/// Only one export runs at a time to keep host disk I/O predictable.
pub struct DiskExportTask {
    pub account: String,
    pub lab_id: String,
    pub src: Node,
    pub clone_node: bool,
    pub job: DiskExportJob,
    rx: Receiver<Result<PathBuf, String>>,
}

#[derive(Default)]
pub struct RuntimePageState {
    disk_panel_node: Option<u32>,
    snapshot_name: String,
    snapshots: Vec<String>,
    confirm_snapshot_op: Option<(u32, String, String)>,
    confirm_force_stop_all: bool,
    pub force_request: Option<u32>,
    profile_name: String,
    selected_profile: Option<String>,
    event_filter: String,
    pub message: Option<(String, Color32)>,
    active_export: Option<DiskExportTask>,
}

impl RuntimePageState {
    pub fn export_active(&self) -> bool {
        self.active_export.is_some()
    }

    /// Resets transient UI selections (e.g. on lab switch) while preserving any in-flight
    /// background disk export so its `disk_jobs` reservation and `.part` cleanup always finish cleanly.
    pub fn reset_ui_only(&mut self) {
        self.disk_panel_node = None;
        self.snapshot_name.clear();
        self.snapshots.clear();
        self.confirm_snapshot_op = None;
        self.confirm_force_stop_all = false;
        self.force_request = None;
        self.event_filter.clear();
        self.message = None;
    }

    /// Launches a non-blocking `qemu-img convert` disk export on a background worker thread.
    /// When `clone_node` is true, finishing the export creates a disconnected clone node on the canvas.
    pub fn start_background_export(
        &mut self,
        qemu: &mut QemuRuntimeManager,
        account: &str,
        lab_id: &str,
        src: Node,
        clone_node: bool,
    ) -> Result<String, String> {
        if self.active_export.is_some() {
            return Err("Another disk export is already running in the background.".to_string());
        }
        let job = qemu.prepare_disk_export(lab_id, &src)?;
        let (tx, rx) = mpsc::channel();
        let worker = job.clone();
        std::thread::spawn(move || {
            let _ = tx.send(worker.run());
        });
        let action_lbl = if clone_node {
            format!("Cloning disk of '{}' in the background…", src.name)
        } else {
            format!("Exporting '{}' disk as reusable base image in the background…", src.name)
        };
        self.active_export = Some(DiskExportTask {
            account: account.to_string(),
            lab_id: lab_id.to_string(),
            src,
            clone_node,
            job,
            rx,
        });
        Ok(action_lbl)
    }

    /// Polls any in-flight background disk export. Call every frame so completion lands
    /// even if the user navigates away from the VM Runtime page or switches labs.
    pub fn poll_background_export(
        &mut self,
        qemu: &mut QemuRuntimeManager,
        saved_labs: &mut [Lab],
        current_account: Option<&str>,
        workspace_dirty: &mut bool,
        accent_ok: Color32,
        accent_err: Color32,
    ) -> Option<String> {
        let task = self.active_export.as_ref()?;
        let result = match task.rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => {
                Err("Disk export worker stopped unexpectedly".to_string())
            }
        };
        let task = self.active_export.take()?;
        let same_account = current_account == Some(task.account.as_str());
        let (msg, col) = match qemu.finish_disk_export(&task.job, result) {
            Ok(img) if task.clone_node => {
                if same_account {
                    match saved_labs.iter_mut().find(|l| l.id == task.lab_id) {
                        Some(lab) => {
                            let src = &task.src;
                            let new_id = lab.add_node(
                                format!("{}-clone", src.name),
                                src.kind,
                                src.x + 80.0,
                                src.y + 80.0,
                                src.interfaces.len(),
                                src.ram_mb,
                                src.cpus,
                            );
                            if let Some(n) = lab.node_mut(new_id) {
                                HardwareProfile::from_node("clone", src).apply_to(n);
                                n.vm_image_path = Some(img.path.to_string_lossy().into_owned());
                                n.vm_image_label = Some(img.label);
                                n.state = NodeState::Stopped;
                                n.cpu_pct = 0.0;
                                n.mem_used_mb = 0;
                                n.boot_progress = 0.0;
                            }
                            *workspace_dirty = true;
                            (
                                format!("Created disconnected clone #{new_id} of {}", src.name),
                                accent_ok,
                            )
                        }
                        None => (
                            format!("Saved disk as image '{}'; its lab is no longer open", img.label),
                            accent_ok,
                        ),
                    }
                } else {
                    (
                        format!("Saved exported disk as image '{}'", img.label),
                        accent_ok,
                    )
                }
            }
            Ok(img) => (
                format!(
                    "Saved reusable base image '{}' ({} MB) — ready in Device Images",
                    img.label, img.size_mb
                ),
                accent_ok,
            ),
            Err(e) => (format!("Disk export failed: {e}"), accent_err),
        };
        qemu.record(task.src.id, msg.clone());
        self.message = Some((msg.clone(), col));
        Some(msg)
    }
}

/// Renders the VM Runtime management page for Real QEMU labs.
#[allow(clippy::too_many_arguments)]
pub fn render_runtime_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: Option<&mut Lab>,
    account: &str,
    qemu: &mut QemuRuntimeManager,
    state: &mut RuntimePageState,
    real_console: &mut RealConsoleDrawerState,
    go_topology: &mut bool,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    let accel_col = if qemu.host.kvm_available { p.accent } else { p.warn };

    page_scroll_container(ui, "runtime_page_scroll", |ui| {
        page_header(
            ui,
            p,
            "VM Runtime",
            "Manage QEMU boot sequencing, guest power states, host memory admission, hardware profiles, and offline disks.",
            |ui| {
                if action_button(ui, p, "< Back to Topology", BtnKind::Neutral, false).clicked() {
                    *go_topology = true;
                }
                soft_badge(ui, p, qemu.host.accel_label(), accel_col);
            },
        );

        let Some(lab) = lab.filter(|l| l.mode == LabMode::RealQemu) else {
            empty_hint(
                ui,
                p,
                "No Real QEMU Lab Open",
                "Open a Real QEMU lab to manage virtual machine lifecycle, boot ordering, hardware profiles, and offline disk snapshots.",
            );
            return;
        };

        let vm_nodes: Vec<(u32, String)> = lab
            .nodes
            .iter()
            .filter(|n| QemuRuntimeManager::is_vm_node(n))
            .map(|n| (n.id, n.name.clone()))
            .collect();

        let running_cnt = qemu.running_count();
        if running_cnt == 0 {
            state.confirm_force_stop_all = false;
        }
        let rss_total: u64 = qemu
            .running_node_ids()
            .iter()
            .filter_map(|id| qemu.vm_info(*id))
            .map(|v| v.rss_mb as u64)
            .sum();
        let queued_cnt = vm_nodes.iter().filter(|(id, _)| qemu.queued(*id)).count();
        let host_free = host_memory_available_mb()
            .map(|m| format!("{m} MiB"))
            .unwrap_or_else(|| "N/A".to_string());

        ui.columns(4, |cols| {
            stat_tile(
                &mut cols[0],
                p,
                "ACTIVE VMS",
                &format!("{running_cnt} / {}", vm_nodes.len()),
                Some("Running QEMU processes"),
                if running_cnt > 0 { p.accent } else { p.fg_muted },
            );
            stat_tile(
                &mut cols[1],
                p,
                "RESIDENT RAM",
                &format!("{rss_total} MiB"),
                Some("Actual host RSS used"),
                p.info,
            );
            stat_tile(
                &mut cols[2],
                p,
                "BOOT QUEUE",
                &queued_cnt.to_string(),
                Some(&format!("{}s stagger delay", qemu.boot_delay)),
                if queued_cnt > 0 { p.violet } else { p.fg_muted },
            );
            stat_tile(
                &mut cols[3],
                p,
                "HOST FREE RAM",
                &host_free,
                Some(&format!("{} MiB reserve kept", qemu.memory_reserve_mb)),
                p.primary,
            );
        });
        ui.add_space(SP_M);

        // ---- Fleet Controls & Admission Policy ----
        page_section_card(
            ui,
            p,
            "Fleet Controls & Admission Policy",
            Some("Boot order waits for the dependency's QEMU process by default; enable guest readiness to wait for its login prompt instead. VMs are admitted only when RAM fits in free host memory."),
            |_| {},
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    if icon_action_button(
                        ui,
                        p,
                        UiIcon::Play,
                        "Queue Stopped VMs",
                        None,
                        BtnKind::Primary,
                        false,
                    )
                    .clicked()
                    {
                        let snap = lab.clone();
                        let mut queued = 0usize;
                        for (id, _) in &vm_nodes {
                            if let Some(n) = snap.node(*id) {
                                if qemu.schedule(&snap, n) {
                                    queued += 1;
                                }
                            }
                        }
                        lab.running |= qemu.has_queue();
                        let msg = format!("Queued {queued} stopped VM(s) for staggered boot");
                        state.message = Some((msg.clone(), p.info));
                        *toast = Some(msg);
                    }
                    if qemu.has_queue()
                        && action_button(ui, p, "Cancel Queue", BtnKind::Neutral, false).clicked()
                    {
                        qemu.cancel_queue();
                        state.message = Some(("Cancelled pending VM boot queue".to_string(), p.info));
                    }
                    if running_cnt > 0
                        && icon_action_button(
                            ui,
                            p,
                            UiIcon::Power,
                            "Shut Down VMs (ACPI)",
                            Some(p.warn),
                            BtnKind::Neutral,
                            false,
                        )
                        .clicked()
                    {
                        qemu.shutdown_all();
                        state.confirm_force_stop_all = false;
                        let msg = "Graceful ACPI shutdown requested for all running VMs".to_string();
                        state.message = Some((msg.clone(), p.info));
                        *toast = Some(msg);
                    }
                    if running_cnt > 0
                        && icon_action_button(
                            ui,
                            p,
                            UiIcon::Power,
                            "Force Stop All",
                            None,
                            BtnKind::Danger,
                            false,
                        )
                        .clicked()
                    {
                        state.confirm_force_stop_all = true;
                    }
                });

                if state.confirm_force_stop_all && running_cnt > 0 {
                    ui.add_space(SP_S);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new("Force-killing QEMU processes skips guest disk flush. Continue?")
                                .size(12.0)
                                .strong()
                                .color(p.readable_accent(p.danger)),
                        );
                        if action_button(ui, p, "Confirm Force Stop", BtnKind::Danger, false).clicked() {
                            qemu.stop_all();
                            for (id, _) in &vm_nodes {
                                if qemu.is_running(*id) { continue; }
                                if let Some(n) = lab.node_mut(*id) {
                                    n.state = NodeState::Stopped;
                                    n.cpu_pct = 0.0;
                                    n.mem_used_mb = 0;
                                }
                            }
                            lab.running = lab.nodes.iter().any(|n| n.state == NodeState::Running);
                            state.confirm_force_stop_all = false;
                            let msg = if qemu.running_count() == 0 {
                                "Force-stopped all QEMU VMs".to_string()
                            } else {
                                format!("Failed to stop {} VM(s)", qemu.running_count())
                            };
                            state.message = Some((msg.clone(), p.warn));
                            *toast = Some(msg);
                        }
                        if action_button(ui, p, "Cancel", BtnKind::Ghost, false).clicked() {
                            state.confirm_force_stop_all = false;
                        }
                    });
                }

                ui.add_space(SP_S);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Boot delay").size(12.0).color(p.fg_muted));
                    ui.add(egui::DragValue::new(&mut qemu.boot_delay).range(1..=60).suffix(" s"));
                    ui.add_space(SP_S);
                    ui.checkbox(&mut qemu.wait_for_guest_ready, "Wait for guest ready")
                        .on_hover_text(
                            "Start VMs that depend on another VM (Boot after) only once its serial console shows a login or shell prompt. \
                             Guests without a recognizable prompt are treated as ready after the timeout.",
                        );
                    ui.add_space(SP_S);
                    ui.label(RichText::new("Shutdown timeout").size(12.0).color(p.fg_muted));
                    ui.add(
                        egui::DragValue::new(&mut qemu.shutdown_seconds)
                            .range(5..=300)
                            .suffix(" s"),
                    );
                    ui.add_space(SP_S);
                    ui.label(RichText::new("Host memory reserve").size(12.0).color(p.fg_muted));
                    ui.add(
                        egui::DragValue::new(&mut qemu.memory_reserve_mb)
                            .range(128..=65536)
                            .suffix(" MiB"),
                    );
                });
            },
        );

        if let Some(task) = state.active_export.as_ref() {
            ui.add_space(SP_S);
            card_frame(p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    let verb = if task.clone_node { "Cloning" } else { "Exporting" };
                    ui.label(
                        RichText::new(format!(
                            "{verb} disk of '{}' in the background — you can continue working normally…",
                            task.src.name
                        ))
                        .size(12.5)
                        .color(p.fg),
                    );
                });
            });
        }

        if let Some((ref msg, col)) = state.message {
            ui.add_space(SP_S);
            notice_banner(ui, p, msg, col);
        }

        ui.add_space(SP_M);

        // ---- Per-VM Lifecycle Cards ----
        if vm_nodes.is_empty() {
            empty_hint(
                ui,
                p,
                "No QEMU VMs in This Lab",
                "Add a router, firewall, server, or desktop VM on the Topology canvas to manage it here.",
            );
        }

        let exporting = state.export_active();
        for (id, name) in &vm_nodes {
            let id = *id;
            ui.push_id(id, |ui| {
                card_frame(p).show(ui, |ui| {
                    let Some(node) = lab.node(id).cloned() else {
                        return;
                    };
                    let info = qemu.vm_info(id).cloned();
                    let idle = info.is_none() && !qemu.queued(id);
                    let disk_busy = qemu.disk_job_active(id);
                    let ready = if qemu.is_running(id) {
                        Ok(())
                    } else {
                        qemu.preflight(&node)
                    };

                    // Header Row: Name + Status Pill + Hardware Summary + Actions
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(name).size(14.0).strong().color(p.fg));
                        let (status_lbl, status_col, lit) = match &info {
                            Some(v) if v.state == "running" => match qemu.guest_status(id).map(|g| g.state) {
                                Some(crate::infra::qemu_engine::GuestReadiness::Booting) => ("BOOTING", p.warn, true),
                                Some(crate::infra::qemu_engine::GuestReadiness::Ready) => ("READY", p.accent, true),
                                _ => ("QEMU RUNNING", p.accent, true),
                            },
                            Some(v) if v.state == "paused" => ("PAUSED", p.warn, true),
                            Some(v) if v.state == "Stopping" => ("STOPPING", p.warn, true),
                            Some(v) if v.state == "Shutdown timeout" => ("SHUTDOWN TIMEOUT", p.danger, true),
                            Some(v) => (v.state.as_str(), p.info, true),
                            None if disk_busy => ("DISK BUSY", p.violet, true),
                            None if qemu.queued(id) => ("QUEUED", p.info, true),
                            None => ("STOPPED", p.fg_muted, false),
                        };
                        status_dot_pill(ui, p, status_lbl, status_col, lit);
                        ui.label(
                            RichText::new(format!("{} vCPU · {} MiB", node.cpus, node.ram_mb))
                                .size(11.5)
                                .color(p.fg_dim),
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if let Some(v) = &info {
                                let paused = v.state == "paused";
                                if action_button(ui, p, "Force Off", BtnKind::Danger, false).clicked() {
                                    state.force_request = Some(id);
                                }
                                let stopping = qemu.is_shutting_down(id);
                                ui.add_enabled_ui(!stopping, |ui| {
                                    if action_button(
                                        ui,
                                        p,
                                        if stopping { "Stopping…" } else { "Shut Down" },
                                        BtnKind::Neutral,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        let msg = qemu.stop_node(id, true);
                                        state.message = Some((format!("{name}: {msg}"), p.info));
                                    }
                                });
                                if action_button(ui, p, "Reset", BtnKind::Neutral, false).clicked() {
                                    match qemu.reset_node(id) {
                                        Ok(m) => state.message = Some((format!("{name}: {m}"), p.info)),
                                        Err(e) => state.message = Some((format!("{name}: {e}"), p.danger)),
                                    }
                                }
                                if action_button(
                                    ui,
                                    p,
                                    if paused { "Resume" } else { "Pause" },
                                    BtnKind::Neutral,
                                    false,
                                )
                                .clicked()
                                {
                                    match qemu.pause(id, !paused) {
                                        Ok(()) => {
                                            state.message = Some((
                                                format!(
                                                    "{name}: {} queued",
                                                    if paused { "Resume" } else { "Pause" }
                                                ),
                                                p.info,
                                            ));
                                        }
                                        Err(e) => state.message = Some((e, p.danger)),
                                    }
                                }
                                if action_button(ui, p, "Console", BtnKind::Primary, false).clicked() {
                                    real_console.open_tab(id);
                                }
                            } else if idle {
                                ui.add_enabled_ui(ready.is_ok() && !disk_busy, |ui| {
                                    if action_button(ui, p, "Queue Boot", BtnKind::Primary, false)
                                        .clicked() && qemu.schedule(lab, &node)
                                    {
                                        lab.running = true;
                                        state.message =
                                            Some((format!("Queued {name} for boot"), p.info));
                                    }
                                });
                            }
                        });
                    });

                    // Running VM Telemetry
                    if let Some(v) = info {
                        ui.add_space(SP_XS);
                        ui.label(
                            RichText::new(format!(
                                "PID {}   ·   CPU {:.1}%   ·   RSS {} MiB   ·   Read {:.1} MiB   ·   Written {:.1} MiB   ·   Uptime {}s",
                                v.pid,
                                v.telemetry.cpu,
                                v.rss_mb,
                                v.telemetry.read_mb,
                                v.telemetry.write_mb,
                                v.started_at.elapsed().as_secs()
                            ))
                            .monospace()
                            .size(11.5)
                            .color(p.fg_muted),
                        );
                        ui.label(
                            RichText::new(format!(
                                "Serial :{}   ·   Proxy :{}   ·   VNC {}",
                                v.console_port,
                                v.proxy_port,
                                v.vnc_port.map(|vp| format!(":{vp}")).unwrap_or_else(|| "off".to_string())
                            ))
                            .size(11.5)
                            .color(p.fg_dim),
                        );
                        return;
                    }

                    if !idle {
                        return;
                    }

                    ui.add_space(SP_XS);
                    match &ready {
                        Ok(()) => {
                            ui.label(
                                RichText::new("Preflight OK: QEMU binaries and disk image paths are available.")
                                    .size(11.5)
                                    .color(p.fg_dim),
                            );
                        }
                        Err(e) => {
                            ui.label(
                                RichText::new(format!("Preflight blocked: {e}"))
                                    .size(12.0)
                                    .strong()
                                    .color(p.readable_accent(p.warn)),
                            );
                        }
                    }

                    // Boot dependency selector with cycle prevention
                    ui.add_space(SP_XS);
                    let mut after = node.boot_after;
                    ui.horizontal_wrapped(|ui| {
                        let current = vm_nodes
                            .iter()
                            .find(|(i, _)| Some(*i) == after)
                            .map(|(_, n)| n.as_str());
                        egui::ComboBox::from_id_salt(("boot_after", id))
                            .selected_text(current.unwrap_or("None (boot immediately)"))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut after, None, "None (boot immediately)");
                                for (cand_id, cand_name) in vm_nodes.iter().filter(|(i, _)| *i != id) {
                                    let cyclic = lab.boot_after_creates_cycle(id, *cand_id);
                                    ui.add_enabled_ui(!cyclic, |ui| {
                                        let label = if cyclic {
                                            format!("{cand_name} (would cycle)")
                                        } else {
                                            cand_name.clone()
                                        };
                                        ui.selectable_value(&mut after, Some(*cand_id), label);
                                    });
                                }
                            });
                        ui.label(RichText::new("Boot after dependency").size(11.5).color(p.fg_dim));
                    });
                    if after != node.boot_after {
                        if let Some(n) = lab.node_mut(id) {
                            n.boot_after = after;
                            *workspace_dirty = true;
                        }
                    }
                    if let Some(dep) = node.boot_after {
                        if lab.boot_after_creates_cycle(id, dep) {
                            ui.label(
                                RichText::new("Warning: boot dependency forms a cycle and will be blocked at launch.")
                                    .size(11.5)
                                    .color(p.readable_accent(p.danger)),
                            );
                        }
                    }

                    // Persistent Host Hardware Profile Library
                    ui.add_space(SP_XS);
                    ui.horizontal_wrapped(|ui| {
                        let selected = state.selected_profile.clone();
                        egui::ComboBox::from_id_salt(("hw_profile", id))
                            .selected_text(selected.as_deref().unwrap_or("Hardware profile"))
                            .show_ui(ui, |ui| {
                                if qemu.profiles.is_empty() {
                                    ui.label(RichText::new("No saved profiles yet").color(p.fg_dim));
                                }
                                for hp in &qemu.profiles {
                                    ui.selectable_value(
                                        &mut state.selected_profile,
                                        Some(hp.name.clone()),
                                        format!("{}  ·  {} vCPU  ·  {} MiB", hp.name, hp.cpus, hp.ram_mb),
                                    );
                                }
                            });
                        let chosen = state
                            .selected_profile
                            .as_ref()
                            .and_then(|n| qemu.profiles.iter().find(|hp| &hp.name == n))
                            .cloned();
                        ui.add_enabled_ui(chosen.is_some(), |ui| {
                            if action_button(ui, p, "Apply", BtnKind::Neutral, false).clicked() {
                                if let (Some(hp), Some(n)) = (chosen.as_ref(), lab.node_mut(id)) {
                                    hp.apply_to(n);
                                    *workspace_dirty = true;
                                    state.message = Some((
                                        format!("Applied profile '{}' to {name}", hp.name),
                                        p.accent,
                                    ));
                                }
                            }
                            if action_button(ui, p, "Delete", BtnKind::Ghost, false).clicked() {
                                if let Some(hp) = &chosen {
                                    state.message = match qemu.delete_hardware_profile(&hp.name) {
                                        Ok(()) => Some((format!("Deleted profile '{}'", hp.name), p.info)),
                                        Err(e) => Some((e, p.danger)),
                                    };
                                    state.selected_profile = None;
                                }
                            }
                        });
                        ui.add(
                            egui::TextEdit::singleline(&mut state.profile_name)
                                .hint_text("New profile name")
                                .desired_width(145.0),
                        );
                        if action_button(ui, p, "Save Hardware", BtnKind::Neutral, false).clicked() {
                            let hp = HardwareProfile::from_node(&state.profile_name, &node);
                            state.message = match qemu.save_hardware_profile(hp) {
                                Ok(()) => {
                                    let saved_name = state.profile_name.trim().to_string();
                                    state.selected_profile = Some(saved_name.clone());
                                    Some((format!("Saved hardware profile '{saved_name}'"), p.accent))
                                }
                                Err(e) => Some((e, p.danger)),
                            };
                        }
                    });

                    // Offline Overlay Disk Management (Snapshots & Background Clone)
                    if !qemu.has_node_overlay_disk(&lab.id, id) {
                        return;
                    }
                    ui.add_space(SP_S);
                    ui.horizontal_wrapped(|ui| {
                        ui.add_enabled_ui(!disk_busy, |ui| {
                            if action_button(ui, p, "Disk Snapshots", BtnKind::Neutral, false).clicked() {
                                if state.disk_panel_node == Some(id) {
                                    state.disk_panel_node = None;
                                    state.confirm_snapshot_op = None;
                                } else {
                                    state.disk_panel_node = Some(id);
                                    state.confirm_snapshot_op = None;
                                    state.snapshot_name.clear();
                                    state.snapshots = match qemu.disk_snapshot(&lab.id, id, "List", "") {
                                        Ok(list) => list,
                                        Err(e) => {
                                            state.message = Some((e, p.danger));
                                            Vec::new()
                                        }
                                    };
                                }
                            }
                        });
                        ui.add_enabled_ui(!exporting && !disk_busy, |ui| {
                            if action_button(ui, p, "Clone Disk to New VM", BtnKind::Neutral, false)
                                .clicked()
                            {
                                match state.start_background_export(qemu, account, &lab.id, node.clone(), true) {
                                    Ok(msg) => {
                                        state.message = Some((msg.clone(), p.info));
                                        *toast = Some(msg);
                                    }
                                    Err(e) => state.message = Some((e, p.danger)),
                                }
                            }
                        });
                    });

                    if state.disk_panel_node != Some(id) {
                        return;
                    }
                    ui.add_space(SP_XS);
                    ui.label(
                        RichText::new(
                            "Offline system disk snapshots only. Restoring replaces the current overlay disk state; wiping the disk removes its snapshots.",
                        )
                        .size(11.5)
                        .color(p.fg_dim),
                    );
                    let mut op: Option<String> = None;
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.snapshot_name)
                                .hint_text("snapshot_name")
                                .desired_width(160.0),
                        );
                        if action_button(ui, p, "Create", BtnKind::Primary, false).clicked() {
                            op = Some("Create".to_string());
                        }
                        for snap_name in &state.snapshots {
                            ui.selectable_value(&mut state.snapshot_name, snap_name.clone(), snap_name);
                        }
                        if state.snapshots.contains(&state.snapshot_name) {
                            if action_button(ui, p, "Restore", BtnKind::Neutral, false).clicked() {
                                state.confirm_snapshot_op =
                                    Some((id, "Restore".to_string(), state.snapshot_name.clone()));
                            }
                            if action_button(ui, p, "Delete", BtnKind::Danger, false).clicked() {
                                state.confirm_snapshot_op =
                                    Some((id, "Delete".to_string(), state.snapshot_name.clone()));
                            }
                        }
                    });
                    if let Some((nid, act, sname)) = state.confirm_snapshot_op.clone() {
                        if nid == id && sname == state.snapshot_name {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!("{act} snapshot '{sname}'? This cannot be undone."))
                                        .size(12.0)
                                        .strong()
                                        .color(p.readable_accent(p.warn)),
                                );
                                if action_button(ui, p, "Confirm", BtnKind::Danger, false).clicked() {
                                    op = Some(act);
                                }
                                if action_button(ui, p, "Cancel", BtnKind::Ghost, false).clicked() {
                                    state.confirm_snapshot_op = None;
                                }
                            });
                        }
                    }
                    if let Some(act) = op {
                        state.confirm_snapshot_op = None;
                        match qemu.disk_snapshot(&lab.id, id, &act, &state.snapshot_name) {
                            Ok(list) => {
                                state.snapshots = list;
                                let msg = format!("{name}: {act} '{}' complete", state.snapshot_name);
                                qemu.record(id, msg.clone());
                                state.message = Some((msg, p.accent));
                            }
                            Err(e) => state.message = Some((e, p.danger)),
                        }
                    }
                });
            });
            ui.add_space(SP_S);
        }

        // ---- Runtime Events Log ----
        ui.add_space(SP_XS);
        let has_events = !qemu.events.is_empty();
        let mut clear_events = false;
        page_section_card(
            ui,
            p,
            "Runtime Events",
            Some("Chronological QEMU monitor, boot queue, shutdown, and disk export events."),
            |ui| {
                if has_events
                    && action_button(ui, p, "Clear Log", BtnKind::Ghost, false).clicked()
                {
                    clear_events = true;
                }
            },
            |ui| {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.event_filter)
                            .hint_text("Filter by VM #id or message…")
                            .desired_width(240.0),
                    );
                    if !state.event_filter.is_empty() && ui.small_button("×").clicked() {
                        state.event_filter.clear();
                    }
                });
                ui.add_space(SP_S);
                let query = state.event_filter.to_lowercase();
                let mut shown = 0usize;
                egui::ScrollArea::vertical()
                    .id_salt("runtime_events_scroll")
                    .max_height(220.0)
                    .show(ui, |ui| {
                        for line in qemu
                            .events
                            .iter()
                            .rev()
                            .filter(|s| query.is_empty() || s.to_lowercase().contains(&query))
                        {
                            shown += 1;
                            let col = if line.contains("failed")
                                || line.contains("Crashed")
                                || line.contains("blocked")
                                || line.contains("timed out")
                            {
                                p.readable_accent(p.danger)
                            } else {
                                p.fg_muted
                            };
                            ui.label(RichText::new(line).monospace().size(11.5).color(col));
                        }
                        if shown == 0 {
                            ui.label(
                                RichText::new(if qemu.events.is_empty() {
                                    "No runtime events recorded yet."
                                } else {
                                    "No runtime events match the current filter."
                                })
                                .size(12.0)
                                .color(p.fg_dim),
                            );
                        }
                    });
            },
        );
        if clear_events {
            qemu.events.clear();
        }
    });
}
