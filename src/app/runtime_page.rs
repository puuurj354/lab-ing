use super::*;
use crate::infra::qemu_engine::{host_memory_available_mb, DiskExportJob};
use crate::ui::theme::{card_frame, soft_badge};
use std::sync::mpsc::{self, Receiver, TryRecvError};

/// A disk export running on a worker thread. Only one runs at a time to keep host disk I/O predictable.
struct CloneJob {
    lab_id: String,
    src: Node,
    job: DiskExportJob,
    rx: Receiver<Result<PathBuf, String>>,
}

#[derive(Default)]
pub(super) struct RuntimePage {
    disk: Option<u32>,
    name: String,
    snapshots: Vec<String>,
    confirm: Option<(u32, String, String)>,
    profile_name: String,
    selected_profile: Option<String>,
    filter: String,
    message: String,
    clone: Option<CloneJob>,
}

impl RuntimePage {
    pub(super) fn clone_active(&self) -> bool {
        self.clone.is_some()
    }
}

impl LabingApp {
    /// Finishes a background disk clone. Runs every frame so the result lands even if the page is closed.
    pub(super) fn poll_clone_job(&mut self) {
        let Some(c) = self.runtime_page.clone.as_ref() else {
            return;
        };
        let result = match c.rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("Disk export worker stopped unexpectedly".to_string()),
        };
        let Some(c) = self.runtime_page.clone.take() else {
            return;
        };
        let message = match self.qemu.finish_disk_export(&c.job, result) {
            Ok(img) => match self.saved_labs.iter_mut().find(|l| l.id == c.lab_id) {
                Some(lab) => {
                    let src = &c.src;
                    let new = lab.add_node(
                        format!("{}-clone", src.name),
                        src.kind,
                        src.x + 80.0,
                        src.y + 80.0,
                        src.interfaces.len(),
                        src.ram_mb,
                        src.cpus,
                    );
                    if let Some(n) = lab.node_mut(new) {
                        HardwareProfile::from_node("clone", src).apply_to(n);
                        n.vm_image_path = Some(img.path.to_string_lossy().into_owned());
                        n.vm_image_label = Some(img.label);
                        n.state = NodeState::Stopped;
                        n.cpu_pct = 0.0;
                        n.mem_used_mb = 0;
                        n.boot_progress = 0.0;
                    }
                    self.workspace_dirty = true;
                    format!("Created disconnected clone #{new} of {}", src.name)
                }
                None => format!("Saved disk as image '{}'; its lab is no longer open", img.label),
            },
            Err(e) => format!("Disk clone failed: {e}"),
        };
        self.qemu.record(c.src.id, message.clone());
        self.runtime_page.message = message;
    }

    pub(super) fn render_runtime(&mut self, ui: &mut egui::Ui, p: &ThemePalette) {
        ui.horizontal(|ui| {
            ui.heading("VM Runtime");
            soft_badge(ui, p, self.qemu.host.accel_label(), p.accent);
        });
        let Some(idx) = self
            .active_lab_idx
            .filter(|&i| self.saved_labs[i].mode == LabMode::RealQemu)
        else {
            ui.label("Open a Real QEMU lab to manage virtual machines.");
            return;
        };
        let lab = &mut self.saved_labs[idx];
        let q = &mut self.qemu;
        let page = &mut self.runtime_page;
        let console = &mut self.real_console;
        let dirty = &mut self.workspace_dirty;
        let nodes: Vec<_> = lab
            .nodes
            .iter()
            .filter(|n| QemuRuntimeManager::is_vm_node(n))
            .map(|n| (n.id, n.name.clone()))
            .collect();
        let cloning = page.clone.is_some();

        egui::ScrollArea::vertical().show(ui, |ui| {
            let rss: u64 = q.running_node_ids().iter().filter_map(|id| q.vm_info(*id)).map(|v| v.rss_mb as u64).sum();
            let queued = nodes.iter().filter(|(id, _)| q.queued(*id)).count();
            let host = host_memory_available_mb().map(|m| format!("      ·      host free {m} MiB")).unwrap_or_default();
            ui.label(
                RichText::new(format!(
                    "{} active   /   {} VMs      ·      {rss} MiB resident      ·      {queued} queued{host}",
                    q.running_count(),
                    nodes.len(),
                ))
                .color(p.fg_muted),
            );
            ui.add_space(10.0);
            card_frame(p).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if primary_button(ui, p, "Queue stopped VMs").clicked() {
                        for (id, _) in &nodes {
                            if let Some(n) = lab.node(*id) {
                                q.schedule(lab, n);
                            }
                        }
                        lab.running |= q.has_queue();
                    }
                    if q.has_queue() && ui.button("Cancel queue").clicked() {
                        q.cancel_queue();
                    }
                    if ui.button("Shut down VMs").clicked() {
                        q.shutdown_all();
                    }
                    ui.label("Boot delay");
                    ui.add(egui::DragValue::new(&mut q.boot_delay).range(1..=60).suffix(" s"));
                    ui.label("Shutdown timeout");
                    ui.add(egui::DragValue::new(&mut q.shutdown_seconds).range(5..=300).suffix(" s"));
                    ui.label("Host memory reserve");
                    ui.add(egui::DragValue::new(&mut q.memory_reserve_mb).range(128..=65536).suffix(" MiB"));
                });
                ui.small(
                    "Boot order uses QEMU execution state, not guest OS readiness. A shutdown timeout leaves the VM \
                     powered on. A VM is refused when its RAM would not fit in free host memory.",
                );
            });
            if let Some(job) = page.clone.as_ref() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(format!("Cloning disk of {} in the background...", job.src.name));
                });
            }
            if !page.message.is_empty() {
                ui.label(RichText::new(&page.message).color(p.info));
            }

            for (id, name) in &nodes {
                let id = *id;
                ui.add_space(8.0);
                ui.push_id(id, |ui| {
                    card_frame(p).show(ui, |ui| {
                        let Some(node) = lab.node(id).cloned() else {
                            return;
                        };
                        let info = q.vm_info(id).cloned();
                        let idle = info.is_none() && !q.queued(id);
                        let disk_busy = q.disk_job_active(id);
                        let ready = if q.is_running(id) { Ok(()) } else { q.preflight(&node) };
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(name);
                            let status = match &info {
                                Some(v) => v.state.as_str(),
                                None if disk_busy => "Disk busy",
                                None if q.queued(id) => "Queued",
                                None => "Stopped",
                            };
                            soft_badge(ui, p, status, if status == "running" { p.accent } else { p.fg_muted });
                            ui.small(format!("{} vCPU   ·   {} MiB", node.cpus, node.ram_mb));
                            if let Some(v) = &info {
                                let paused = v.state == "paused";
                                if ui.button(if paused { "Resume" } else { "Pause" }).clicked() {
                                    page.message = q.pause(id, !paused).err().unwrap_or("Command queued".into());
                                }
                                if ui.button("Console").clicked() {
                                    console.open_tab(id);
                                }
                                if ui.button("Shut down").clicked() {
                                    page.message = q.stop_node(id, true);
                                }
                            } else if idle
                                && ui
                                    .add_enabled(ready.is_ok() && !disk_busy, egui::Button::new("Queue boot"))
                                    .clicked()
                            {
                                q.schedule(lab, &node);
                            }
                        });
                        if let Some(v) = info {
                            ui.monospace(format!(
                                "PID {}    CPU {:.1}%    RSS {} MiB    Read {:.1} MiB    Written {:.1} MiB    Uptime {}s",
                                v.pid,
                                v.telemetry.cpu,
                                v.rss_mb,
                                v.telemetry.read_mb,
                                v.telemetry.write_mb,
                                v.started_at.elapsed().as_secs()
                            ));
                            ui.small(format!(
                                "Serial :{}   ·   Proxy :{}   ·   VNC {}",
                                v.console_port,
                                v.proxy_port,
                                v.vnc_port.map(|p| p.to_string()).unwrap_or("off".into())
                            ));
                            return;
                        }
                        if !idle {
                            return;
                        }
                        match &ready {
                            Ok(()) => {
                                ui.small("Preflight: binaries and image paths available");
                            }
                            Err(e) => {
                                ui.colored_label(p.warn, e);
                            }
                        }

                        let mut after = node.boot_after;
                        ui.horizontal_wrapped(|ui| {
                            let current = nodes.iter().find(|(i, _)| Some(*i) == after).map(|(_, n)| n.as_str());
                            egui::ComboBox::from_label("Boot after")
                                .selected_text(current.unwrap_or("None"))
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut after, None, "None");
                                    for (i, n) in nodes.iter().filter(|(i, _)| *i != id) {
                                        ui.selectable_value(&mut after, Some(*i), n);
                                    }
                                });
                        });
                        if after != node.boot_after {
                            if let Some(n) = lab.node_mut(id) {
                                n.boot_after = after;
                                *dirty = true;
                            }
                        }

                        // Hardware profile library (stored on the host, shared by all labs).
                        ui.horizontal_wrapped(|ui| {
                            let selected = page.selected_profile.clone();
                            egui::ComboBox::from_id_salt("hw_profile")
                                .selected_text(selected.as_deref().unwrap_or("Hardware profile"))
                                .show_ui(ui, |ui| {
                                    for hp in &q.profiles {
                                        ui.selectable_value(
                                            &mut page.selected_profile,
                                            Some(hp.name.clone()),
                                            format!("{}  ·  {} vCPU  ·  {} MiB", hp.name, hp.cpus, hp.ram_mb),
                                        );
                                    }
                                });
                            let chosen = page
                                .selected_profile
                                .as_ref()
                                .and_then(|n| q.profiles.iter().find(|hp| &hp.name == n))
                                .cloned();
                            if ui.add_enabled(chosen.is_some(), egui::Button::new("Apply")).clicked() {
                                if let (Some(hp), Some(n)) = (chosen.as_ref(), lab.node_mut(id)) {
                                    hp.apply_to(n);
                                    *dirty = true;
                                    page.message = format!("Applied profile '{}' to {name}", hp.name);
                                }
                            }
                            if ui.add_enabled(chosen.is_some(), egui::Button::new("Delete profile")).clicked() {
                                if let Some(hp) = &chosen {
                                    page.message = match q.delete_hardware_profile(&hp.name) {
                                        Ok(()) => format!("Deleted profile '{}'", hp.name),
                                        Err(e) => e,
                                    };
                                    page.selected_profile = None;
                                }
                            }
                            ui.add(
                                egui::TextEdit::singleline(&mut page.profile_name)
                                    .hint_text("New profile name")
                                    .desired_width(150.0),
                            );
                            if ui.button("Save current hardware").clicked() {
                                let hp = HardwareProfile::from_node(&page.profile_name, &node);
                                page.message = match q.save_hardware_profile(hp) {
                                    Ok(()) => {
                                        page.selected_profile = Some(page.profile_name.trim().to_string());
                                        format!("Saved profile '{}'", page.profile_name.trim())
                                    }
                                    Err(e) => e,
                                };
                            }
                        });

                        if !q.has_node_overlay_disk(&lab.id, id) {
                            return;
                        }
                        ui.horizontal(|ui| {
                            if ui.add_enabled(!disk_busy, egui::Button::new("Disk snapshots")).clicked() {
                                page.disk = Some(id);
                                page.confirm = None;
                                page.name.clear();
                                page.snapshots = match q.disk_snapshot(&lab.id, id, "List", "") {
                                    Ok(list) => list,
                                    Err(e) => {
                                        page.message = e;
                                        Vec::new()
                                    }
                                };
                            }
                            if ui
                                .add_enabled(!cloning && !disk_busy, egui::Button::new("Clone system disk to new VM"))
                                .clicked()
                            {
                                let src = node.clone();
                                match q.prepare_disk_export(&lab.id, &src) {
                                    Ok(job) => {
                                        let (tx, rx) = mpsc::channel();
                                        let worker = job.clone();
                                        std::thread::spawn(move || {
                                            let _ = tx.send(worker.run());
                                        });
                                        page.message = format!("Cloning disk of {name} in the background");
                                        page.clone = Some(CloneJob { lab_id: lab.id.clone(), src, job, rx });
                                    }
                                    Err(e) => page.message = e,
                                }
                            }
                        });
                        if page.disk != Some(id) {
                            return;
                        }
                        ui.small(
                            "Offline system disk only. Restoring replaces the current disk state. \
                             Wiping the disk also removes its snapshots.",
                        );
                        let mut op: Option<String> = None;
                        ui.horizontal_wrapped(|ui| {
                            ui.text_edit_singleline(&mut page.name);
                            if ui.button("Create").clicked() {
                                op = Some("Create".into());
                            }
                            for n in &page.snapshots {
                                ui.selectable_value(&mut page.name, n.clone(), n);
                            }
                            if page.snapshots.contains(&page.name) {
                                for a in ["Restore", "Delete"] {
                                    if ui.button(a).clicked() {
                                        page.confirm = Some((id, a.into(), page.name.clone()));
                                    }
                                }
                            }
                        });
                        if let Some((nid, a, n)) = page.confirm.clone() {
                            if nid == id && n == page.name {
                                ui.horizontal(|ui| {
                                    ui.colored_label(p.warn, format!("{a} {n}? This cannot be undone."));
                                    if ui.button("Confirm").clicked() {
                                        op = Some(a);
                                    }
                                    if ui.button("Cancel").clicked() {
                                        page.confirm = None;
                                    }
                                });
                            }
                        }
                        if let Some(a) = op {
                            page.confirm = None;
                            match q.disk_snapshot(&lab.id, id, &a, &page.name) {
                                Ok(list) => {
                                    page.snapshots = list;
                                    page.message = format!("{name}: {a} {} complete", page.name);
                                    q.record(id, page.message.clone());
                                }
                                Err(e) => page.message = e,
                            }
                        }
                    });
                });
            }

            ui.add_space(14.0);
            ui.horizontal(|ui| {
                ui.strong("Runtime events");
                ui.add(egui::TextEdit::singleline(&mut page.filter).hint_text("Filter by ID or message"));
            });
            let query = page.filter.to_lowercase();
            for line in q.events.iter().rev().filter(|s| s.to_lowercase().contains(&query)) {
                ui.monospace(line);
            }
        });
    }
}
