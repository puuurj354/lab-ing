//! Interactive Proxmox VE 8.3 Web UI (`:8006`) Simulator Panel for Simulation Mode.
//!
//! Gives simulated `NodeKind::Proxmox` hypervisor nodes a realistic Datacenter / Node admin panel:
//! - Summary metrics (vCPU, RAM, Storage, Running Guests)
//! - KVM VM & LXC Container lifecycle (`Create`, `Start`, `Stop`, `Edit Network/VLAN`, `Delete`, `Ping from Guest`)
//! - Linux Bridge manager (`vmbr0`, `vmbr1`, physical NIC binding, VLAN-aware toggle, auto-sync with `eno1`)
//! - Storage pools (`local`, `local-lvm`, optional `local-zfs`)
//! - Integrated root shell (`qm`, `pct`, `pvesm`, `brctl`, `pvesh`, `pveversion`)

use crate::domain::model::{
    Lab, NodeKind, NodeState, ProxmoxBridge, ProxmoxGuest, ProxmoxGuestKind, ProxmoxNodeConfig,
    ProxmoxStoragePool,
};
use crate::domain::sim::{
    execute_console_command, parse_ipv4, simulate_proxmox_guest_ping, sync_proxmox_eno1_from_vmbr0,
    Ipv4Cidr,
};
use crate::ui::theme::{danger_button, primary_button, soft_badge, subtle_button, ThemePalette};
use crate::ui::ui_kit::{section_card, status_dot_pill};
use egui::{Color32, CornerRadius, Margin, Rect, RichText, Sense, Stroke, Vec2};
use std::collections::HashMap;

const PVE_ORANGE: Color32 = Color32::from_rgb(0xE5, 0x70, 0x00);

#[derive(Debug, Default)]
pub struct ProxmoxPanelResult {
    pub workspace_dirty: bool,
    pub toast: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxmoxPanelTab {
    Guests,
    Network,
    Storage,
    Shell,
}

#[derive(Debug, Clone)]
pub struct ProxmoxPanelState {
    pub tab: ProxmoxPanelTab,
    // Create VM/LXC form
    pub create_open: bool,
    pub new_kind: ProxmoxGuestKind,
    pub new_name: String,
    pub new_template: String,
    pub new_cpus: u8,
    pub new_ram_mb: u32,
    pub new_disk_gb: u32,
    pub new_bridge: String,
    pub new_vlan: String,
    pub new_ip: String,
    pub new_gw: String,
    // Inline edit guest
    pub editing_vmid: Option<u32>,
    pub edit_ip: String,
    pub edit_gw: String,
    pub edit_bridge: String,
    pub edit_vlan: String,
    pub edit_cpus: u8,
    pub edit_ram_mb: u32,
    // Guest ping tester
    pub ping_vmid: Option<u32>,
    pub ping_target: String,
    pub ping_output: Vec<String>,
    // Network bridge draft (bridge name -> (ports, ip, gw))
    pub new_bridge_port: String,
    pub new_bridge_comment: String,
    pub bridge_ip_drafts: HashMap<String, (String, String)>,
    // Integrated root shell
    pub shell_input: String,
    pub shell_lines: Vec<String>,
}

impl Default for ProxmoxPanelState {
    fn default() -> Self {
        Self {
            tab: ProxmoxPanelTab::Guests,
            create_open: false,
            new_kind: ProxmoxGuestKind::QemuVm,
            new_name: "web-srv-01".to_string(),
            new_template: "Ubuntu 24.04".to_string(),
            new_cpus: 2,
            new_ram_mb: 1024,
            new_disk_gb: 20,
            new_bridge: "vmbr0".to_string(),
            new_vlan: String::new(),
            new_ip: String::new(),
            new_gw: String::new(),
            editing_vmid: None,
            edit_ip: String::new(),
            edit_gw: String::new(),
            edit_bridge: "vmbr0".to_string(),
            edit_vlan: String::new(),
            edit_cpus: 1,
            edit_ram_mb: 512,
            ping_vmid: None,
            ping_target: "8.8.8.8".to_string(),
            ping_output: Vec::new(),
            new_bridge_port: "eno2".to_string(),
            new_bridge_comment: "VM / DMZ Bridge".to_string(),
            bridge_ip_drafts: HashMap::new(),
            shell_input: String::new(),
            shell_lines: vec![
                "Proxmox VE 8.3 root shell — type 'help', 'qm list', 'pct list', 'brctl show', or 'pvesm status'.".to_string(),
            ],
        }
    }
}

fn capacity_bar(ui: &mut egui::Ui, p: &ThemePalette, fraction: f32, fill_color: Color32) {
    let frac = fraction.clamp(0.0, 1.0);
    let width = ui.available_width().max(80.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 8.0), Sense::hover());
    let painter = ui.painter();
    let track = if p.is_dark() {
        Color32::from_rgb(0x1E, 0x29, 0x3B)
    } else {
        Color32::from_rgb(0xCB, 0xD5, 0xE1)
    };
    painter.rect_filled(rect, CornerRadius::same(4), track);
    if frac > 0.005 {
        let filled = Rect::from_min_size(
            rect.min,
            Vec2::new((rect.width() * frac).max(6.0), rect.height()),
        );
        painter.rect_filled(filled, CornerRadius::same(4), fill_color);
    }
}

fn tab_bar(ui: &mut egui::Ui, p: &ThemePalette, current: &mut ProxmoxPanelTab, guest_count: usize, bridge_count: usize) {
    let tabs = [
        (ProxmoxPanelTab::Guests, format!("VMs & LXC ({guest_count})")),
        (ProxmoxPanelTab::Network, format!("Network ({bridge_count} vmbr)")),
        (ProxmoxPanelTab::Storage, "Storage".to_string()),
        (ProxmoxPanelTab::Shell, "Shell (qm / pct)".to_string()),
    ];
    egui::Frame::new()
        .fill(p.bg_elev_2)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (tab, label) in tabs {
                    let active = *current == tab;
                    let (fill, stroke, text_col) = if active {
                        (PVE_ORANGE, Stroke::new(1.0_f32, PVE_ORANGE), Color32::WHITE)
                    } else {
                        (Color32::TRANSPARENT, Stroke::NONE, p.fg_muted)
                    };
                    let btn = egui::Button::new(RichText::new(label).size(12.0).strong().color(text_col))
                        .fill(fill)
                        .stroke(stroke)
                        .corner_radius(CornerRadius::same(6));
                    if ui.add(btn).clicked() {
                        *current = tab;
                    }
                }
            });
        });
}

/// Renders all currently open floating Proxmox VE Web UI (`:8006`) windows.
pub fn render_proxmox_panels(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    open_ids: &mut Vec<u32>,
    ui_states: &mut HashMap<u32, ProxmoxPanelState>,
) -> ProxmoxPanelResult {
    let mut res = ProxmoxPanelResult::default();
    let ids_snapshot = open_ids.clone();
    let mut closed = Vec::new();

    for nid in ids_snapshot {
        let Some(node_snap) = lab.node(nid).cloned() else {
            closed.push(nid);
            continue;
        };
        if node_snap.kind != NodeKind::Proxmox {
            closed.push(nid);
            continue;
        }
        let st = ui_states.entry(nid).or_default();
        let mut is_open = true;
        let title = format!("Proxmox VE (:8006) — {}", node_snap.name);

        egui::Window::new(title)
            .id(egui::Id::new(("proxmox_sim_panel", nid)))
            .open(&mut is_open)
            .default_size([720.0, 560.0])
            .min_size([560.0, 420.0])
            .resizable(true)
            .frame(
                egui::Frame::window(&ctx.style())
                    .fill(p.bg_elev)
                    .stroke(Stroke::new(1.0_f32, p.border_strong))
                    .corner_radius(CornerRadius::same(12)),
            )
            .show(ctx, |ui| {
                render_proxmox_body(ui, p, lab, nid, st, &mut res);
            });

        if !is_open {
            closed.push(nid);
        }
    }

    if !closed.is_empty() {
        open_ids.retain(|id| !closed.contains(id));
    }
    res
}

fn render_proxmox_body(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    node_id: u32,
    st: &mut ProxmoxPanelState,
    res: &mut ProxmoxPanelResult,
) {
    let Some(node_snap) = lab.node(node_id).cloned() else {
        return;
    };
    let is_running = node_snap.state == NodeState::Running;
    let mgmt_ip = node_snap.first_ip().unwrap_or_else(|| "unassigned".to_string());
    let used_ram = node_snap.proxmox.used_ram_mb();
    let alloc_vcpu = node_snap.proxmox.allocated_vcpus();
    let running_guests = node_snap.proxmox.running_guest_count();
    let total_guests = node_snap.proxmox.guests.len();

    // Top status strip
    ui.horizontal_wrapped(|ui| {
        status_dot_pill(
            ui,
            p,
            if is_running { "ONLINE" } else { "POWERED OFF" },
            if is_running { p.accent } else { p.fg_dim },
            is_running,
        );
        soft_badge(ui, p, &format!("https://{mgmt_ip}:8006"), PVE_ORANGE);
        soft_badge(ui, p, &node_snap.os_version, p.info);
        soft_badge(
            ui,
            p,
            &format!("{running_guests}/{total_guests} Guests Active"),
            if running_guests > 0 { p.accent } else { p.fg_muted },
        );
        soft_badge(
            ui,
            p,
            &format!("RAM {used_ram}/{} MB", node_snap.ram_mb),
            if used_ram > node_snap.ram_mb { p.danger } else { p.primary },
        );
        soft_badge(ui, p, &format!("vCPU {alloc_vcpu}/{}", node_snap.cpus), p.violet);
    });

    ui.add_space(6.0);
    tab_bar(
        ui,
        p,
        &mut st.tab,
        total_guests,
        node_snap.proxmox.bridges.len(),
    );
    ui.add_space(8.0);

    if !is_running {
        egui::Frame::new()
            .fill(p.warn.gamma_multiply(0.14))
            .stroke(Stroke::new(1.0_f32, p.warn))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("Hypervisor node is powered off. Click 'Start Lab' or Power On to boot Proxmox VE and reach guests.")
                        .size(11.5)
                        .color(p.readable_accent(p.warn)),
                );
            });
        ui.add_space(6.0);
    }

    egui::ScrollArea::vertical()
        .id_salt(("pve_panel_scroll", node_id))
        .show(ui, |ui| match st.tab {
            ProxmoxPanelTab::Guests => render_guests_tab(ui, p, lab, node_id, st, res),
            ProxmoxPanelTab::Network => render_network_tab(ui, p, lab, node_id, st, res),
            ProxmoxPanelTab::Storage => render_storage_tab(ui, p, lab, node_id, res),
            ProxmoxPanelTab::Shell => render_shell_tab(ui, p, lab, node_id, st, res),
        });
}

fn render_guests_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    node_id: u32,
    st: &mut ProxmoxPanelState,
    res: &mut ProxmoxPanelResult,
) {
    let Some(node_snap) = lab.node(node_id).cloned() else {
        return;
    };
    let bridge_names: Vec<String> = node_snap.proxmox.bridges.iter().map(|b| b.name.clone()).collect();

    // Host resource meters
    section_card(ui, p, "NODE RESOURCES", None, |ui| {
        ui.columns(2, |cols| {
            let ram_frac = (node_snap.proxmox.used_ram_mb() as f32) / (node_snap.ram_mb.max(1) as f32);
            cols[0].label(
                RichText::new(format!(
                    "Memory: {} / {} MB ({:.0}%)",
                    node_snap.proxmox.used_ram_mb(),
                    node_snap.ram_mb,
                    (ram_frac * 100.0).min(100.0)
                ))
                .size(11.5)
                .color(p.fg),
            );
            capacity_bar(
                &mut cols[0],
                p,
                ram_frac,
                if ram_frac > 0.9 { p.danger } else { p.primary },
            );

            let cpu_frac = (node_snap.proxmox.allocated_vcpus() as f32) / (node_snap.cpus.max(1) as f32);
            cols[1].label(
                RichText::new(format!(
                    "vCPUs Allocated: {} / {} cores",
                    node_snap.proxmox.allocated_vcpus(),
                    node_snap.cpus
                ))
                .size(11.5)
                .color(p.fg),
            );
            capacity_bar(
                &mut cols[1],
                p,
                cpu_frac,
                if cpu_frac > 1.0 { p.warn } else { PVE_ORANGE },
            );
        });
    });
    ui.add_space(8.0);

    // VM / LXC inventory table
    section_card(ui, p, "VIRTUAL MACHINES & LXC CONTAINERS", None, |ui| {
        ui.horizontal(|ui| {
            let toggle_lbl = if st.create_open { "Cancel Create" } else { "+ Create VM / LXC" };
            if primary_button(ui, p, toggle_lbl).clicked() {
                st.create_open = !st.create_open;
                if st.create_open && st.new_gw.is_empty() {
                    if let Some(gw) = &node_snap.default_gateway {
                        st.new_gw = gw.clone();
                    }
                }
            }
            ui.label(
                RichText::new("Running guests with an IP on a bridged vmbr are directly pingable from routers & PCs.")
                    .size(11.0)
                    .color(p.fg_dim),
            );
        });

        if st.create_open {
            ui.add_space(6.0);
            render_create_guest_form(ui, p, lab, node_id, &bridge_names, st, res);
        }

        ui.add_space(8.0);
        let mut toggle_vmid: Option<u32> = None;
        let mut delete_vmid: Option<u32> = None;
        let mut start_edit: Option<ProxmoxGuest> = None;

        if node_snap.proxmox.guests.is_empty() {
            ui.label(
                RichText::new("No VMs or LXC containers yet. Click '+ Create VM / LXC' above.")
                    .size(11.5)
                    .color(p.fg_dim),
            );
        } else {
            egui::Grid::new(("pve_guests_grid", node_id))
                .striped(true)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    for hdr in ["VMID", "Name", "Type", "Specs", "Network", "IPv4", "Actions"] {
                        ui.label(RichText::new(hdr).size(10.5).strong().color(p.fg_dim));
                    }
                    ui.end_row();
                    for g in &node_snap.proxmox.guests {
                        ui.horizontal(|ui| {
                            let dot = if g.running { p.accent } else { p.fg_dim };
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                            ui.painter().circle_filled(r.center(), 3.8, dot);
                            ui.label(RichText::new(g.vmid.to_string()).monospace().strong().size(11.5));
                        });
                        ui.label(RichText::new(&g.name).strong().size(11.5).color(p.fg));
                        soft_badge(
                            ui,
                            p,
                            g.kind.short_badge(),
                            if g.kind == ProxmoxGuestKind::QemuVm { PVE_ORANGE } else { p.info },
                        );
                        ui.label(
                            RichText::new(format!("{}c · {}M · {}G", g.cpus, g.ram_mb, g.disk_gb))
                                .monospace()
                                .size(11.0)
                                .color(p.fg_muted),
                        );
                        let net_lbl = match g.vlan_tag {
                            Some(vid) => format!("{} (VLAN {vid})", g.bridge),
                            None => g.bridge.clone(),
                        };
                        ui.label(RichText::new(net_lbl).monospace().size(11.0).color(p.fg));
                        ui.label(
                            RichText::new(g.ip_cidr.as_deref().unwrap_or("unassigned"))
                                .monospace()
                                .size(11.0)
                                .color(if g.ip_cidr.is_some() { p.readable_accent(p.accent) } else { p.fg_dim }),
                        );
                        ui.horizontal(|ui| {
                            let pwr_lbl = if g.running { "Stop" } else { "Start" };
                            if subtle_button(ui, p, pwr_lbl, g.running).clicked() {
                                toggle_vmid = Some(g.vmid);
                            }
                            if subtle_button(ui, p, "Edit", st.editing_vmid == Some(g.vmid)).clicked() {
                                start_edit = Some(g.clone());
                            }
                            if !g.running && danger_button(ui, p, "Del").clicked() {
                                delete_vmid = Some(g.vmid);
                            }
                        });
                        ui.end_row();
                    }
                });
        }

        if let Some(vmid) = toggle_vmid {
            if let Some(n) = lab.node_mut(node_id) {
                if let Some(g) = n.proxmox.guest_mut(vmid) {
                    g.running = !g.running;
                    let state_str = if g.running { "started" } else { "stopped" };
                    let msg = format!("{} {} ({}) {}", g.kind.label(), g.vmid, g.name, state_str);
                    n.mem_used_mb = n.proxmox.used_ram_mb().min(n.ram_mb);
                    n.logs.push(format!("pve: {msg}"));
                    res.toast = Some(msg);
                    res.workspace_dirty = true;
                }
            }
        }
        if let Some(vmid) = delete_vmid {
            if let Some(n) = lab.node_mut(node_id) {
                n.proxmox.guests.retain(|g| g.vmid != vmid);
                if st.editing_vmid == Some(vmid) {
                    st.editing_vmid = None;
                }
                n.logs.push(format!("pve: destroyed VMID {vmid}"));
                res.toast = Some(format!("Destroyed guest VMID {vmid}"));
                res.workspace_dirty = true;
            }
        }
        if let Some(g) = start_edit {
            if st.editing_vmid == Some(g.vmid) {
                st.editing_vmid = None;
            } else {
                st.editing_vmid = Some(g.vmid);
                st.edit_ip = g.ip_cidr.unwrap_or_default();
                st.edit_gw = g.gateway.unwrap_or_default();
                st.edit_bridge = g.bridge;
                st.edit_vlan = g.vlan_tag.map(|v| v.to_string()).unwrap_or_default();
                st.edit_cpus = g.cpus;
                st.edit_ram_mb = g.ram_mb;
            }
        }

        if let Some(evmid) = st.editing_vmid {
            ui.add_space(8.0);
            render_edit_guest_form(ui, p, lab, node_id, evmid, &bridge_names, st, res);
        }
    });

    ui.add_space(8.0);

    // Ping from Guest section
    section_card(ui, p, "GUEST NETWORK TEST (PING FROM INSIDE VM / LXC)", None, |ui| {
        let running_list: Vec<(u32, String)> = node_snap
            .proxmox
            .guests
            .iter()
            .filter(|g| g.running)
            .map(|g| (g.vmid, format!("{} {} ({})", g.kind.short_badge(), g.vmid, g.name)))
            .collect();
        if running_list.is_empty() {
            ui.label(
                RichText::new("Start a VM or LXC container with an IP address to test outbound connectivity.")
                    .size(11.5)
                    .color(p.fg_dim),
            );
            return;
        }
        if st.ping_vmid.is_none() || !running_list.iter().any(|(id, _)| Some(*id) == st.ping_vmid) {
            st.ping_vmid = Some(running_list[0].0);
        }
        let sel_label = running_list
            .iter()
            .find(|(id, _)| Some(*id) == st.ping_vmid)
            .map(|(_, l)| l.clone())
            .unwrap_or_else(|| "Select guest".to_string());

        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt(("pve_ping_src", node_id))
                .selected_text(sel_label)
                .width(175.0)
                .show_ui(ui, |ui| {
                    for (id, lbl) in &running_list {
                        ui.selectable_value(&mut st.ping_vmid, Some(*id), lbl);
                    }
                });
            ui.label("->");
            ui.add(
                egui::TextEdit::singleline(&mut st.ping_target)
                    .hint_text("IP, node, or VM name")
                    .desired_width(170.0),
            );
            if primary_button(ui, p, "Ping from Guest").clicked() {
                if let Some(vmid) = st.ping_vmid {
                    match simulate_proxmox_guest_ping(lab, node_id, vmid, &st.ping_target) {
                        Ok(pr) => st.ping_output = pr.lines,
                        Err(e) => st.ping_output = vec![format!("Error: {e}")],
                    }
                }
            }
        });
        if !st.ping_output.is_empty() {
            ui.add_space(4.0);
            egui::Frame::new()
                .fill(p.term_bg)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    for line in &st.ping_output {
                        ui.label(RichText::new(line).monospace().size(11.0).color(p.term_fg));
                    }
                });
        }
    });
}

fn render_create_guest_form(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    node_id: u32,
    bridge_names: &[String],
    st: &mut ProxmoxPanelState,
    res: &mut ProxmoxPanelResult,
) {
    egui::Frame::new()
        .fill(p.bg_elev_2)
        .stroke(Stroke::new(1.0_f32, p.border_strong))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("Type:");
                if subtle_button(ui, p, "KVM VM", st.new_kind == ProxmoxGuestKind::QemuVm).clicked() {
                    st.new_kind = ProxmoxGuestKind::QemuVm;
                    st.new_template = "Ubuntu 24.04".to_string();
                    st.new_ram_mb = 1024;
                    st.new_disk_gb = 20;
                }
                if subtle_button(ui, p, "LXC Container", st.new_kind == ProxmoxGuestKind::LxcContainer).clicked() {
                    st.new_kind = ProxmoxGuestKind::LxcContainer;
                    st.new_template = "Alpine 3.20".to_string();
                    st.new_ram_mb = 256;
                    st.new_disk_gb = 8;
                }
                ui.label("Name:");
                ui.add(egui::TextEdit::singleline(&mut st.new_name).desired_width(130.0));
                ui.label("OS:");
                egui::ComboBox::from_id_salt(("pve_new_os", node_id))
                    .selected_text(&st.new_template)
                    .width(120.0)
                    .show_ui(ui, |ui| {
                        for tpl in ["Ubuntu 24.04", "Debian 12", "Alpine 3.20", "Rocky Linux 9", "Windows Server"] {
                            ui.selectable_value(&mut st.new_template, tpl.to_string(), tpl);
                        }
                    });
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("vCPU:");
                ui.add(egui::DragValue::new(&mut st.new_cpus).range(1..=16));
                ui.label("RAM (MB):");
                ui.add(egui::DragValue::new(&mut st.new_ram_mb).range(64..=16384).speed(64));
                ui.label("Disk (GB):");
                ui.add(egui::DragValue::new(&mut st.new_disk_gb).range(2..=512));
                ui.label("Bridge:");
                egui::ComboBox::from_id_salt(("pve_new_br", node_id))
                    .selected_text(&st.new_bridge)
                    .width(85.0)
                    .show_ui(ui, |ui| {
                        for b in bridge_names {
                            ui.selectable_value(&mut st.new_bridge, b.clone(), b);
                        }
                    });
                ui.label("VLAN:");
                ui.add(egui::TextEdit::singleline(&mut st.new_vlan).hint_text("opt").desired_width(48.0));
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("IPv4/CIDR:");
                ui.add(egui::TextEdit::singleline(&mut st.new_ip).hint_text("192.168.10.105/24").desired_width(145.0));
                ui.label("Gateway:");
                ui.add(egui::TextEdit::singleline(&mut st.new_gw).hint_text("192.168.10.1").desired_width(120.0));
                if primary_button(ui, p, "Create Guest").clicked() {
                    let name = st.new_name.trim();
                    if name.is_empty() {
                        res.toast = Some("Enter a guest name.".to_string());
                        return;
                    }
                    let ip_opt = if st.new_ip.trim().is_empty() {
                        None
                    } else if Ipv4Cidr::parse(&st.new_ip).is_some() {
                        Some(st.new_ip.trim().to_string())
                    } else {
                        res.toast = Some(format!("Invalid IPv4/CIDR '{}'.", st.new_ip));
                        return;
                    };
                    let gw_opt = if st.new_gw.trim().is_empty() {
                        None
                    } else if parse_ipv4(&st.new_gw).is_some() {
                        Some(st.new_gw.trim().to_string())
                    } else {
                        res.toast = Some(format!("Invalid Gateway '{}'.", st.new_gw));
                        return;
                    };
                    let vlan_opt = if st.new_vlan.trim().is_empty() {
                        None
                    } else if let Ok(v) = st.new_vlan.trim().parse::<u16>() {
                        if (1..=4094).contains(&v) {
                            Some(v)
                        } else {
                            res.toast = Some("VLAN tag must be 1..4094.".to_string());
                            return;
                        }
                    } else {
                        res.toast = Some("Invalid VLAN tag.".to_string());
                        return;
                    };
                    if let Some(n) = lab.node_mut(node_id) {
                        let vmid = n.proxmox.next_vmid();
                        let mac = ProxmoxNodeConfig::generate_mac(n.id, vmid);
                        n.proxmox.guests.push(ProxmoxGuest {
                            vmid,
                            name: name.to_string(),
                            kind: st.new_kind,
                            os_template: st.new_template.clone(),
                            running: false,
                            cpus: st.new_cpus,
                            ram_mb: st.new_ram_mb,
                            disk_gb: st.new_disk_gb,
                            bridge: st.new_bridge.clone(),
                            vlan_tag: vlan_opt,
                            ip_cidr: ip_opt,
                            gateway: gw_opt,
                            mac,
                            storage: "local-lvm".to_string(),
                        });
                        n.logs.push(format!("pve: created {} {vmid} ({name})", st.new_kind.short_badge()));
                        res.toast = Some(format!("Created {} {vmid} ({name})", st.new_kind.label()));
                        res.workspace_dirty = true;
                        st.create_open = false;
                        st.new_name = format!("guest-{}", vmid + 1);
                    }
                }
            });
        });
}

#[allow(clippy::too_many_arguments)]
fn render_edit_guest_form(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    node_id: u32,
    vmid: u32,
    bridge_names: &[String],
    st: &mut ProxmoxPanelState,
    res: &mut ProxmoxPanelResult,
) {
    egui::Frame::new()
        .fill(p.bg_elev_2)
        .stroke(Stroke::new(1.0_f32, PVE_ORANGE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(8))
        .show(ui, |ui| {
            ui.label(RichText::new(format!("Editing Guest VMID {vmid}")).strong().size(11.5).color(PVE_ORANGE));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("IPv4/CIDR:");
                ui.add(egui::TextEdit::singleline(&mut st.edit_ip).hint_text("192.168.10.100/24").desired_width(140.0));
                ui.label("GW:");
                ui.add(egui::TextEdit::singleline(&mut st.edit_gw).hint_text("192.168.10.1").desired_width(110.0));
                ui.label("Bridge:");
                egui::ComboBox::from_id_salt(("pve_edit_br", node_id, vmid))
                    .selected_text(&st.edit_bridge)
                    .width(80.0)
                    .show_ui(ui, |ui| {
                        for b in bridge_names {
                            ui.selectable_value(&mut st.edit_bridge, b.clone(), b);
                        }
                    });
                ui.label("VLAN:");
                ui.add(egui::TextEdit::singleline(&mut st.edit_vlan).hint_text("none").desired_width(48.0));
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("vCPU:");
                ui.add(egui::DragValue::new(&mut st.edit_cpus).range(1..=16));
                ui.label("RAM (MB):");
                ui.add(egui::DragValue::new(&mut st.edit_ram_mb).range(64..=16384).speed(64));
                if primary_button(ui, p, "Save Guest").clicked() {
                    let ip_opt = if st.edit_ip.trim().is_empty() {
                        None
                    } else if Ipv4Cidr::parse(&st.edit_ip).is_some() {
                        Some(st.edit_ip.trim().to_string())
                    } else {
                        res.toast = Some(format!("Invalid IPv4/CIDR '{}'.", st.edit_ip));
                        return;
                    };
                    let gw_opt = if st.edit_gw.trim().is_empty() {
                        None
                    } else if parse_ipv4(&st.edit_gw).is_some() {
                        Some(st.edit_gw.trim().to_string())
                    } else {
                        res.toast = Some(format!("Invalid Gateway '{}'.", st.edit_gw));
                        return;
                    };
                    let vlan_opt = if st.edit_vlan.trim().is_empty() {
                        None
                    } else if let Ok(v) = st.edit_vlan.trim().parse::<u16>() {
                        if (1..=4094).contains(&v) {
                            Some(v)
                        } else {
                            res.toast = Some("VLAN tag must be 1..4094.".to_string());
                            return;
                        }
                    } else {
                        res.toast = Some("Invalid VLAN tag.".to_string());
                        return;
                    };
                    if let Some(n) = lab.node_mut(node_id) {
                        if let Some(g) = n.proxmox.guest_mut(vmid) {
                            g.ip_cidr = ip_opt;
                            g.gateway = gw_opt;
                            g.bridge = st.edit_bridge.clone();
                            g.vlan_tag = vlan_opt;
                            g.cpus = st.edit_cpus;
                            g.ram_mb = st.edit_ram_mb;
                        }
                        n.mem_used_mb = n.proxmox.used_ram_mb().min(n.ram_mb);
                        res.toast = Some(format!("Updated guest VMID {vmid}"));
                        res.workspace_dirty = true;
                        st.editing_vmid = None;
                    }
                }
                if subtle_button(ui, p, "Cancel", false).clicked() {
                    st.editing_vmid = None;
                }
            });
        });
}

fn render_network_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    node_id: u32,
    st: &mut ProxmoxPanelState,
    res: &mut ProxmoxPanelResult,
) {
    let Some(node_snap) = lab.node(node_id).cloned() else {
        return;
    };
    let phys_ports: Vec<String> = node_snap.interfaces.iter().map(|i| i.name.clone()).collect();

    section_card(ui, p, "LINUX BRIDGES (vmbr)", None, |ui| {
        let mut del_br: Option<String> = None;
        let mut save_br: Option<(String, String, String, String, bool)> = None;

        for br in &node_snap.proxmox.bridges {
            let entry = st
                .bridge_ip_drafts
                .entry(br.name.clone())
                .or_insert_with(|| {
                    (
                        br.ip_cidr.clone().unwrap_or_default(),
                        br.gateway.clone().unwrap_or_default(),
                    )
                });
            let mut port_sel = br.bridge_ports.clone();
            let mut vlan_aw = br.vlan_aware;

            egui::Frame::new()
                .fill(p.bg_elev_2)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(7))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        soft_badge(ui, p, &br.name, PVE_ORANGE);
                        ui.label("Bridge Port:");
                        egui::ComboBox::from_id_salt(("pve_br_port", node_id, &br.name))
                            .selected_text(if port_sel.is_empty() { "(internal only)" } else { &port_sel })
                            .width(105.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut port_sel, String::new(), "(internal only)");
                                for pn in &phys_ports {
                                    ui.selectable_value(&mut port_sel, pn.clone(), pn);
                                }
                            });
                        ui.checkbox(&mut vlan_aw, "VLAN Aware");
                        if br.name != "vmbr0" && danger_button(ui, p, "Remove").clicked() {
                            del_br = Some(br.name.clone());
                        }
                    });
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label("CIDR:");
                        ui.add(
                            egui::TextEdit::singleline(&mut entry.0)
                                .hint_text("192.168.10.50/24")
                                .desired_width(145.0),
                        );
                        ui.label("Gateway:");
                        ui.add(
                            egui::TextEdit::singleline(&mut entry.1)
                                .hint_text("192.168.10.1")
                                .desired_width(120.0),
                        );
                        if primary_button(ui, p, "Apply").clicked()
                            || port_sel != br.bridge_ports
                            || vlan_aw != br.vlan_aware
                        {
                            save_br = Some((
                                br.name.clone(),
                                port_sel.clone(),
                                entry.0.clone(),
                                entry.1.clone(),
                                vlan_aw,
                            ));
                        }
                    });
                });
            ui.add_space(4.0);
        }

        if let Some((bname, bport, bip, bgw, bvlan)) = save_br {
            let ip_opt = if bip.trim().is_empty() {
                None
            } else if Ipv4Cidr::parse(&bip).is_some() {
                Some(bip.trim().to_string())
            } else {
                res.toast = Some(format!("Invalid bridge CIDR '{bip}'."));
                return;
            };
            let gw_opt = if bgw.trim().is_empty() {
                None
            } else if parse_ipv4(&bgw).is_some() {
                Some(bgw.trim().to_string())
            } else {
                res.toast = Some(format!("Invalid gateway '{bgw}'."));
                return;
            };
            if let Some(n) = lab.node_mut(node_id) {
                if let Some(b) = n.proxmox.bridges.iter_mut().find(|x| x.name == bname) {
                    b.bridge_ports = bport;
                    b.ip_cidr = ip_opt;
                    b.gateway = gw_opt;
                    b.vlan_aware = bvlan;
                }
                if bname == "vmbr0" {
                    sync_proxmox_eno1_from_vmbr0(n);
                }
                res.toast = Some(format!("Updated {bname}"));
                res.workspace_dirty = true;
            }
        }
        if let Some(bname) = del_br {
            if let Some(n) = lab.node_mut(node_id) {
                n.proxmox.bridges.retain(|b| b.name != bname);
                res.toast = Some(format!("Removed bridge {bname}"));
                res.workspace_dirty = true;
            }
        }

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            let next_idx = node_snap.proxmox.bridges.len();
            let next_name = format!("vmbr{next_idx}");
            ui.label(format!("New Bridge ({next_name}):"));
            egui::ComboBox::from_id_salt(("pve_add_br_port", node_id))
                .selected_text(if st.new_bridge_port.is_empty() {
                    "(internal only)"
                } else {
                    &st.new_bridge_port
                })
                .width(105.0)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut st.new_bridge_port, String::new(), "(internal only)");
                    for pn in &phys_ports {
                        ui.selectable_value(&mut st.new_bridge_port, pn.clone(), pn);
                    }
                });
            ui.add(
                egui::TextEdit::singleline(&mut st.new_bridge_comment)
                    .hint_text("Comment")
                    .desired_width(130.0),
            );
            if subtle_button(ui, p, &format!("+ Add {next_name}"), false).clicked() {
                if let Some(n) = lab.node_mut(node_id) {
                    n.proxmox.bridges.push(ProxmoxBridge {
                        name: next_name.clone(),
                        bridge_ports: st.new_bridge_port.clone(),
                        vlan_aware: true,
                        ip_cidr: None,
                        gateway: None,
                        comment: st.new_bridge_comment.clone(),
                    });
                    res.toast = Some(format!("Added bridge {next_name}"));
                    res.workspace_dirty = true;
                }
            }
        });
    });

    ui.add_space(8.0);
    section_card(ui, p, "PHYSICAL NETWORK INTERFACES", None, |ui| {
        egui::Grid::new(("pve_phys_nics", node_id))
            .striped(true)
            .spacing([14.0, 5.0])
            .show(ui, |ui| {
                for h in ["NIC", "Status", "MAC", "IPv4 / CIDR"] {
                    ui.label(RichText::new(h).size(10.5).strong().color(p.fg_dim));
                }
                ui.end_row();
                for iface in &node_snap.interfaces {
                    ui.label(RichText::new(&iface.name).monospace().strong().size(11.5));
                    status_dot_pill(
                        ui,
                        p,
                        if iface.enabled { "UP" } else { "DOWN" },
                        if iface.enabled { p.accent } else { p.danger },
                        iface.enabled,
                    );
                    ui.label(RichText::new(&iface.mac).monospace().size(11.0).color(p.fg_muted));
                    ui.label(
                        RichText::new(iface.ip_cidr.as_deref().unwrap_or("-"))
                            .monospace()
                            .size(11.0),
                    );
                    ui.end_row();
                }
            });
    });
}

fn render_storage_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    node_id: u32,
    res: &mut ProxmoxPanelResult,
) {
    let Some(node_snap) = lab.node(node_id).cloned() else {
        return;
    };
    section_card(ui, p, "STORAGE POOLS", None, |ui| {
        for pool in &node_snap.proxmox.storages {
            let used = node_snap.proxmox.storage_used_gb(&pool.name).min(pool.total_gb);
            let frac = (used as f32) / (pool.total_gb.max(1) as f32);
            ui.horizontal(|ui| {
                ui.label(RichText::new(&pool.name).monospace().strong().size(12.0));
                soft_badge(ui, p, &pool.kind, p.info);
                ui.label(RichText::new(&pool.content).size(11.0).color(p.fg_dim));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("{used} / {} GB ({:.0}%)", pool.total_gb, frac * 100.0))
                            .monospace()
                            .size(11.5),
                    );
                });
            });
            capacity_bar(ui, p, frac, if frac > 0.85 { p.danger } else { p.accent });
            ui.add_space(8.0);
        }
        let has_zfs = node_snap.proxmox.storages.iter().any(|s| s.name == "local-zfs");
        if !has_zfs && subtle_button(ui, p, "+ Provision local-zfs (512 GB)", false).clicked() {
            if let Some(n) = lab.node_mut(node_id) {
                n.proxmox.storages.push(ProxmoxStoragePool {
                    name: "local-zfs".to_string(),
                    kind: "zfspool".to_string(),
                    total_gb: 512,
                    base_used_gb: 2,
                    content: "images,rootdir".to_string(),
                });
                res.toast = Some("Provisioned ZFS pool 'local-zfs' (512 GB)".to_string());
                res.workspace_dirty = true;
            }
        }
    });
}

fn render_shell_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    node_id: u32,
    st: &mut ProxmoxPanelState,
    res: &mut ProxmoxPanelResult,
) {
    let node_name = lab
        .node(node_id)
        .map(|n| n.name.clone())
        .unwrap_or_else(|| "pve".to_string());
    let mut run_cmd: Option<String> = None;

    ui.horizontal_wrapped(|ui| {
        for cmd in [
            "pveversion",
            "qm list",
            "pct list",
            "brctl show",
            "pvesm status",
            &format!("pvesh get /nodes/{node_name}/status"),
        ] {
            if subtle_button(ui, p, cmd, false).clicked() {
                run_cmd = Some(cmd.to_string());
            }
        }
    });
    ui.add_space(6.0);

    egui::Frame::new()
        .fill(p.term_bg)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::ScrollArea::vertical()
                .id_salt(("pve_shell_out", node_id))
                .max_height(260.0)
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for line in &st.shell_lines {
                        ui.label(RichText::new(line).monospace().size(11.5).color(p.term_fg));
                    }
                });
        });

    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("root@{node_name}:~#")).monospace().strong().color(PVE_ORANGE));
        let resp = ui.add(
            egui::TextEdit::singleline(&mut st.shell_input)
                .font(egui::TextStyle::Monospace)
                .hint_text("qm start 100 | pct list | brctl show | help")
                .desired_width(ui.available_width() - 75.0),
        );
        let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if (enter || primary_button(ui, p, "Run").clicked()) && !st.shell_input.trim().is_empty() {
            run_cmd = Some(st.shell_input.trim().to_string());
            st.shell_input.clear();
            resp.request_focus();
        }
    });

    if let Some(cmd) = run_cmd {
        if cmd.eq_ignore_ascii_case("clear") {
            st.shell_lines.clear();
        } else {
            st.shell_lines.push(format!("root@{node_name}:~# {cmd}"));
            let out = execute_console_command(lab, node_id, &cmd);
            st.shell_lines.extend(out);
            if st.shell_lines.len() > 250 {
                let drop_n = st.shell_lines.len() - 250;
                st.shell_lines.drain(0..drop_n);
            }
            res.workspace_dirty = true;
        }
    }
}
