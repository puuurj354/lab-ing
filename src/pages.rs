use crate::accounts::{AccountRecord, AccountStore};
use crate::canvas::draw_device_symbol;
use crate::docker_engine::{
    default_docker_profile_for, default_docker_profiles, suggested_upstream_docker_images,
    validate_docker_image_ref, DockerRuntimeManager,
};
use crate::model::*;
use crate::office_engine::{ActivityTone, OfficeDeviceManager};
use crate::qemu_engine::{AsyncFilePicker, FilePickerContext, QemuRuntimeManager};
use crate::sim::{
    bulk_auto_address, bulk_deploy_default_route, bulk_deploy_loopbacks, bulk_deploy_ospf,
    compute_routing_summary, execute_console_command, parse_ipv4, simulate_ping, Ipv4Cidr,
};

/// Generates a collision-free lab ID derived from `base` (e.g. `lab-1`, `lab-2`, `my-lab-copy-2`).
pub fn unique_lab_id(existing: &[Lab], base: &str) -> String {
    let prefix = if base.trim().is_empty() { "lab" } else { base.trim() };
    for idx in 1u32..=100_000 {
        let candidate = format!("{prefix}-{idx}");
        if !existing.iter().any(|l| l.id == candidate) {
            return candidate;
        }
    }
    format!("{prefix}-{}", existing.len() + 1)
}
use crate::theme::{badge, card_frame, danger_button, primary_button, soft_badge, subtle_button, ThemeMode, ThemePalette};
use egui::{Align2, Color32, CornerRadius, Margin, RichText, Stroke};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkTab {
    AutoAddress,
    Routing,
    CliBatch,
    Tables,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableViewKind {
    Addresses,
    Routes,
    OspfNeighbors,
    AddressCheck,
    PingMatrix,
}

pub struct BulkPageState {
    pub tab: BulkTab,
    pub table_kind: TableViewKind,
    pub base_range: String,
    pub link_mask: u8,
    pub lan_mask: u8,
    pub overwrite_ips: bool,
    pub ospf_area: String,
    pub loopback_pool: String,
    pub batch_cli: String,
    pub output_log: Vec<String>,
    pub table_filter: String,
}

impl Default for BulkPageState {
    fn default() -> Self {
        Self {
            tab: BulkTab::AutoAddress,
            table_kind: TableViewKind::Addresses,
            base_range: "10.10.0.0/16".to_string(),
            link_mask: 30,
            lan_mask: 24,
            overwrite_ips: false,
            ospf_area: "0.0.0.0".to_string(),
            loopback_pool: "10.255.255.0/24".to_string(),
            batch_cli: "ip address print".to_string(),
            output_log: Vec::new(),
            table_filter: String::new(),
        }
    }
}

pub struct ProfilePageState {
    pub current_pw: String,
    pub new_pw: String,
    pub confirm_pw: String,
    pub new_acc_user: String,
    pub new_acc_display: String,
    pub new_acc_pw: String,
    pub feedback: Option<(bool, String)>,
}

impl Default for ProfilePageState {
    fn default() -> Self {
        Self {
            current_pw: String::new(),
            new_pw: String::new(),
            confirm_pw: String::new(),
            new_acc_user: String::new(),
            new_acc_display: String::new(),
            new_acc_pw: String::new(),
            feedback: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceEngineMode {
    BuiltIn,
    Docker,
    RealQemu,
}

pub struct AddNodeModalState {
    pub open: bool,
    pub kind: NodeKind,
    pub count: usize,
    pub name_prefix: String,
    pub ports: usize,
    pub ram_mb: u32,
    pub cpus: u8,
    pub selected_image_path: Option<String>,
    pub use_fabric_switch: bool,
    pub engine_mode: DeviceEngineMode,
    pub selected_docker_image: String,
    pub docker_pull_input: String,
}

impl Default for AddNodeModalState {
    fn default() -> Self {
        Self {
            open: false,
            kind: NodeKind::Router,
            count: 1,
            name_prefix: String::new(),
            ports: 4,
            ram_mb: 256,
            cpus: 1,
            selected_image_path: None,
            use_fabric_switch: true,
            engine_mode: DeviceEngineMode::RealQemu,
            selected_docker_image: String::new(),
            docker_pull_input: String::new(),
        }
    }
}

pub struct EditEngineModalState {
    pub open: bool,
    pub node_id: u32,
    pub kind: NodeKind,
    pub node_name: String,
    pub engine_mode: DeviceEngineMode,
    pub use_fabric_switch: bool,
    pub selected_image_path: Option<String>,
    pub selected_docker_image: String,
    pub docker_pull_input: String,
    pub ram_mb: u32,
    pub cpus: u8,
}

impl Default for EditEngineModalState {
    fn default() -> Self {
        Self {
            open: false,
            node_id: 0,
            kind: NodeKind::Router,
            node_name: String::new(),
            engine_mode: DeviceEngineMode::RealQemu,
            use_fabric_switch: true,
            selected_image_path: None,
            selected_docker_image: String::new(),
            docker_pull_input: String::new(),
            ram_mb: 256,
            cpus: 1,
        }
    }
}

impl EditEngineModalState {
    pub fn from_node(node: &Node) -> Self {
        let engine_mode = if node.is_docker_node() {
            DeviceEngineMode::Docker
        } else if node.is_builtin_office()
            || (node.kind == NodeKind::Switch && node.vm_image_path.is_none())
        {
            DeviceEngineMode::BuiltIn
        } else {
            DeviceEngineMode::RealQemu
        };
        let default_dk = node
            .docker_image
            .clone()
            .or_else(|| default_docker_profile_for(node.kind).map(|p| p.image_tag.to_string()))
            .unwrap_or_default();
        Self {
            open: true,
            node_id: node.id,
            kind: node.kind,
            node_name: node.name.clone(),
            engine_mode,
            use_fabric_switch: node.kind == NodeKind::Switch && node.vm_image_path.is_none(),
            selected_image_path: node.vm_image_path.clone(),
            selected_docker_image: default_dk,
            docker_pull_input: String::new(),
            ram_mb: node.ram_mb,
            cpus: node.cpus.max(1),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppliedEngineChange {
    pub node_id: u32,
    pub engine_mode: DeviceEngineMode,
    pub vm_image_path: Option<String>,
    pub vm_image_label: Option<String>,
    pub docker_image: Option<String>,
    pub os_version: String,
    pub ram_mb: u32,
    pub cpus: u8,
}

pub struct NewLabModalState {
    pub open: bool,
    pub name: String,
    pub description: String,
    pub mode: LabMode,
}

impl Default for NewLabModalState {
    fn default() -> Self {
        Self {
            open: false,
            name: String::new(),
            description: String::new(),
            mode: LabMode::Simulation,
        }
    }
}

pub struct CustomImageInputState {
    pub path: String,
    pub kind: NodeKind,
    pub docker_pull_ref: String,
}

impl Default for CustomImageInputState {
    fn default() -> Self {
        Self {
            path: String::new(),
            kind: NodeKind::Router,
            docker_pull_ref: String::new(),
        }
    }
}

pub struct YamlModalState {
    pub open: bool,
    pub title: String,
    pub is_import: bool,
    pub text: String,
    pub error: Option<String>,
}

impl Default for YamlModalState {
    fn default() -> Self {
        Self {
            open: false,
            title: String::new(),
            is_import: false,
            text: String::new(),
            error: None,
        }
    }
}

pub struct LinkImpairModalState {
    pub open: bool,
    pub link_id: u32,
    pub delay_ms: u32,
    pub jitter_ms: u32,
    pub loss_pct: f32,
    pub bandwidth_mbps: u32,
}

impl Default for LinkImpairModalState {
    fn default() -> Self {
        Self {
            open: false,
            link_id: 0,
            delay_ms: 0,
            jitter_ms: 0,
            loss_pct: 0.0,
            bandwidth_mbps: 1000,
        }
    }
}

pub struct QuickConfigModalState {
    pub open: bool,
    pub node_id: u32,
    pub port_ips: Vec<(String, String, bool)>, // (port_name, ip_cidr, enabled)
    pub loopback: String,
    pub default_gw: String,
    pub ospf_enabled: bool,
    pub ospf_area: String,
    pub nat_masquerade: bool,
    pub error: Option<String>,
}

impl Default for QuickConfigModalState {
    fn default() -> Self {
        Self {
            open: false,
            node_id: 0,
            port_ips: Vec::new(),
            loopback: String::new(),
            default_gw: String::new(),
            ospf_enabled: false,
            ospf_area: "0.0.0.0".to_string(),
            nat_masquerade: false,
            error: None,
        }
    }
}

pub struct RenameModalState {
    pub open: bool,
    pub node_id: u32,
    pub new_name: String,
}

impl Default for RenameModalState {
    fn default() -> Self {
        Self {
            open: false,
            node_id: 0,
            new_name: String::new(),
        }
    }
}

pub struct CaptureWindowState {
    pub open: bool,
    pub link_id: u32,
    pub paused: bool,
    pub filter: String,
    pub frames: Vec<PacketFrame>,
}

impl Default for CaptureWindowState {
    fn default() -> Self {
        Self {
            open: false,
            link_id: 0,
            paused: false,
            filter: String::new(),
            frames: Vec::new(),
        }
    }
}

/// Renders the Bulk Actions & Lab-Wide Tables page (adapts automatically between Simulation and Real VM QEMU mode).
#[allow(clippy::too_many_arguments)]
pub fn render_bulk_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    qemu: &mut QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    state: &mut BulkPageState,
    go_topology: &mut bool,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    if lab.mode == LabMode::RealQemu {
        render_qemu_bulk_page(ui, p, lab, qemu, docker, state, go_topology, workspace_dirty, toast);
        return;
    }

    ui.horizontal(|ui| {
        if subtle_button(ui, p, "← Back to Topology", false).clicked() {
            *go_topology = true;
        }
        ui.separator();
        for (tab, label) in [
            (BulkTab::AutoAddress, "Auto Addressing"),
            (BulkTab::Routing, "Routing & Services"),
            (BulkTab::CliBatch, "Batch CLI"),
            (BulkTab::Tables, "Whole-Lab Tables"),
        ] {
            if subtle_button(ui, p, label, state.tab == tab).clicked() {
                state.tab = tab;
            }
        }
    });
    ui.add_space(10.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        match state.tab {
            BulkTab::AutoAddress => {
                card_frame(p).show(ui, |ui| {
                    ui.label(RichText::new("Auto Addressing Planner").size(15.0).strong().color(p.fg));
                    ui.label(
                        RichText::new("Automatically assigns point-to-point subnets to router links and LAN subnets + gateways to connected PCs.")
                            .size(12.0)
                            .color(p.fg_dim),
                    );
                    ui.add_space(10.0);

                    egui::Grid::new("auto_addr_grid")
                        .num_columns(2)
                        .spacing([16.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Private address range:");
                            egui::ComboBox::from_id_salt("bulk_base_range")
                                .selected_text(&state.base_range)
                                .show_ui(ui, |ui| {
                                    for r in ["10.10.0.0/16", "172.16.0.0/16", "192.168.0.0/16"] {
                                        ui.selectable_value(&mut state.base_range, r.to_string(), r);
                                    }
                                });
                            ui.end_row();

                            ui.label("Router-to-router link prefix:");
                            ui.horizontal(|ui| {
                                for m in [30u8, 29, 28] {
                                    ui.selectable_value(&mut state.link_mask, m, format!("/{m}"));
                                }
                            });
                            ui.end_row();

                            ui.label("LAN / PC segment prefix:");
                            ui.horizontal(|ui| {
                                for m in [24u8, 25, 26] {
                                    ui.selectable_value(&mut state.lan_mask, m, format!("/{m}"));
                                }
                            });
                            ui.end_row();

                            ui.label("Existing addresses:");
                            ui.checkbox(&mut state.overwrite_ips, "Overwrite existing port IP addresses");
                            ui.end_row();
                        });

                    ui.add_space(10.0);
                    if primary_button(ui, p, "Apply Auto Addressing").clicked() {
                        state.output_log = bulk_auto_address(
                            lab,
                            &state.base_range,
                            state.link_mask,
                            state.lan_mask,
                            state.overwrite_ips,
                        );
                        *workspace_dirty = true;
                        *toast = Some("Auto addressing applied to lab".to_string());
                    }
                });
            }
            BulkTab::Routing => {
                ui.columns(2, |cols| {
                    card_frame(p).show(&mut cols[0], |ui| {
                        ui.label(RichText::new("OSPF Dynamic Routing").size(14.5).strong().color(p.fg));
                        ui.label(
                            RichText::new("Enable or remove OSPF across every router in the open lab.")
                                .size(12.0)
                                .color(p.fg_dim),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.label("Area ID:");
                            ui.add(egui::TextEdit::singleline(&mut state.ospf_area).desired_width(110.0));
                        });
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if primary_button(ui, p, "Deploy OSPF").clicked() {
                                state.output_log = bulk_deploy_ospf(lab, &state.ospf_area, true);
                                *workspace_dirty = true;
                                *toast = Some("OSPF deployed across routers".to_string());
                            }
                            if danger_button(ui, p, "Remove OSPF").clicked() {
                                state.output_log = bulk_deploy_ospf(lab, &state.ospf_area, false);
                                *workspace_dirty = true;
                                *toast = Some("OSPF removed from routers".to_string());
                            }
                        });
                    });

                    card_frame(p).show(&mut cols[1], |ui| {
                        ui.label(RichText::new("Loopback Addresses (lo0)").size(14.5).strong().color(p.fg));
                        ui.label(
                            RichText::new("Assign /32 router-ID loopbacks sequentially from a /24 pool.")
                                .size(12.0)
                                .color(p.fg_dim),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.label("Pool:");
                            ui.add(egui::TextEdit::singleline(&mut state.loopback_pool).desired_width(140.0));
                        });
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if primary_button(ui, p, "Deploy Loopbacks").clicked() {
                                state.output_log = bulk_deploy_loopbacks(lab, &state.loopback_pool, true);
                                *workspace_dirty = true;
                                *toast = Some("Loopback addresses assigned".to_string());
                            }
                            if danger_button(ui, p, "Remove").clicked() {
                                state.output_log = bulk_deploy_loopbacks(lab, &state.loopback_pool, false);
                                *workspace_dirty = true;
                                *toast = Some("Loopbacks cleared".to_string());
                            }
                        });
                    });
                });

                ui.add_space(10.0);
                card_frame(p).show(ui, |ui| {
                    ui.label(RichText::new("Internet Gateway & Default Route").size(14.5).strong().color(p.fg));
                    ui.label(
                        RichText::new("Configures WAN IP, default route 0.0.0.0/0, and NAT masquerade on routers facing an Internet cloud.")
                            .size(12.0)
                            .color(p.fg_dim),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, p, "Deploy Internet Access").clicked() {
                            state.output_log = bulk_deploy_default_route(lab, true);
                            *workspace_dirty = true;
                            *toast = Some("Internet gateway configured".to_string());
                        }
                        if danger_button(ui, p, "Remove Default Route").clicked() {
                            state.output_log = bulk_deploy_default_route(lab, false);
                            *workspace_dirty = true;
                            *toast = Some("Default route removed".to_string());
                        }
                    });
                });
            }
            BulkTab::CliBatch => {
                card_frame(p).show(ui, |ui| {
                    ui.label(RichText::new("Run CLI Command on Every Running Router").size(14.5).strong().color(p.fg));
                    ui.label(
                        RichText::new("Enter one or more RouterOS-style commands (one per line) to apply across all running L3 routers.")
                            .size(12.0)
                            .color(p.fg_dim),
                    );
                    ui.add_space(8.0);
                    ui.add(
                        egui::TextEdit::multiline(&mut state.batch_cli)
                            .font(egui::TextStyle::Monospace)
                            .desired_rows(4)
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(8.0);
                    if primary_button(ui, p, "Run on All Routers").clicked() {
                        let mut out = Vec::new();
                        let router_ids: Vec<(u32, String)> = lab
                            .nodes
                            .iter()
                            .filter(|n| n.kind.is_l3_router() && n.state == NodeState::Running)
                            .map(|n| (n.id, n.name.clone()))
                            .collect();
                        let cmds: Vec<String> = state
                            .batch_cli
                            .lines()
                            .map(|l| l.trim().to_string())
                            .filter(|l| !l.is_empty())
                            .collect();
                        for (rid, rname) in router_ids {
                            out.push(format!("=== {} ===", rname));
                            for c in &cmds {
                                out.extend(execute_console_command(lab, rid, c));
                            }
                        }
                        if out.is_empty() {
                            out.push("No running routers found. Start the lab first.".to_string());
                        } else {
                            *workspace_dirty = true;
                        }
                        state.output_log = out;
                        *toast = Some("Batch CLI completed".to_string());
                    }
                });
            }
            BulkTab::Tables => {
                render_whole_lab_tables(ui, p, lab, state);
            }
        }

        if !state.output_log.is_empty() && state.tab != BulkTab::Tables {
            ui.add_space(12.0);
            card_frame(p).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Action Output").size(13.5).strong().color(p.fg));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Clear").clicked() {
                            state.output_log.clear();
                        }
                    });
                });
                ui.separator();
                egui::Frame::new()
                    .fill(p.term_bg)
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        for line in &state.output_log {
                            ui.label(RichText::new(line).monospace().size(11.5).color(p.term_fg));
                        }
                    });
            });
        }
    });
}

/// Renders Real QEMU Batch Operations & Live VM Inventory when on the Real VM Canvas.
#[allow(clippy::too_many_arguments)]
fn render_qemu_bulk_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    qemu: &mut QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    state: &mut BulkPageState,
    go_topology: &mut bool,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    ui.horizontal(|ui| {
        if subtle_button(ui, p, "← Back to Real VM Canvas", false).clicked() {
            *go_topology = true;
        }
        badge(
            ui,
            &format!(
                "QEMU {} · {} VM(s) · {} Docker",
                qemu.host.accel_label(),
                qemu.running_count(),
                docker.running_count()
            ),
            p.violet,
            p.tint(p.violet, 28),
        );
    });
    ui.add_space(10.0);

    egui::ScrollArea::vertical().show(ui, |ui| {
        card_frame(p).show(ui, |ui| {
            ui.label(RichText::new("Real QEMU & Docker Power Operations").size(15.0).strong().color(p.fg));
            ui.label(
                RichText::new("Control every QEMU virtual machine and Docker container in the active lab at once.")
                    .size(12.0)
                    .color(p.fg_dim),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if primary_button(ui, p, "▶ Boot All Nodes").clicked() {
                    let snap = lab.clone();
                    let mut ok_vm = 0;
                    let mut ok_dk = 0;
                    for n in &snap.nodes {
                        if n.is_docker_node() {
                            if docker
                                .start_node(
                                    &snap,
                                    n,
                                    std::sync::Arc::clone(&qemu.fabric),
                                    qemu.fabric_started_at(),
                                )
                                .is_ok()
                            {
                                if let Some(nm) = lab.node_mut(n.id) {
                                    nm.state = NodeState::Running;
                                }
                                ok_dk += 1;
                            }
                        } else if QemuRuntimeManager::is_vm_node(n) {
                            if qemu.start_node(&snap, n).is_ok() {
                                if let Some(nm) = lab.node_mut(n.id) {
                                    nm.state = NodeState::Running;
                                }
                                ok_vm += 1;
                            }
                        } else if let Some(nm) = lab.node_mut(n.id) {
                            nm.state = NodeState::Running;
                        }
                    }
                    qemu.sync_fabric(lab);
                    lab.running = ok_vm > 0 || ok_dk > 0 || lab.nodes.iter().any(|n| n.state == NodeState::Running);
                    *workspace_dirty = true;
                    *toast = Some(format!("Started {ok_vm} QEMU VM(s) & {ok_dk} Docker container(s)"));
                }
                if subtle_button(ui, p, "Hard Reset All (QMP)", false).clicked() {
                    let mut cnt = 0;
                    for n in &lab.nodes {
                        if qemu.reset_node(n.id).is_ok() {
                            cnt += 1;
                        }
                    }
                    *toast = Some(format!("Sent QMP reset to {cnt} VM(s)"));
                }
                if danger_button(ui, p, "■ Stop All").clicked() {
                    qemu.stop_all();
                    docker.stop_all();
                    lab.stop_all();
                    *workspace_dirty = true;
                    *toast = Some("Stopped all QEMU VMs & Docker containers".to_string());
                }
            });
        });

        ui.add_space(10.0);

        card_frame(p).show(ui, |ui| {
            ui.label(RichText::new("Broadcast Serial Command to Running QEMU VMs").size(14.5).strong().color(p.fg));
            ui.label(
                RichText::new("Sends a line directly to every running VM's serial console.")
                    .size(12.0)
                    .color(p.fg_dim),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.batch_cli)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("e.g. /system resource print  or  uname -a")
                        .desired_width(380.0),
                );
                if primary_button(ui, p, "Send to All").clicked() {
                    let mut sent = 0;
                    for n in &lab.nodes {
                        if qemu.send_serial_command(n.id, &state.batch_cli) {
                            sent += 1;
                        }
                    }
                    *toast = Some(format!("Sent command to {sent} running QEMU VM(s)"));
                }
            });
        });

        ui.add_space(10.0);

        card_frame(p).show(ui, |ui| {
            ui.label(RichText::new("Live QEMU VM Inventory & Host Ports").size(14.5).strong().color(p.fg));
            ui.separator();
            egui::Grid::new("qemu_bulk_inv").striped(true).spacing([16.0, 6.0]).show(ui, |ui| {
                for h in ["Device", "Disk Image", "Status", "PID / RSS", "WinBox", "SSH", "Terminal"] {
                    ui.label(RichText::new(h).strong().size(12.0).color(p.fg_dim));
                }
                ui.end_row();
                for n in &lab.nodes {
                    ui.label(RichText::new(&n.name).strong());
                    ui.label(
                        RichText::new(
                            n.vm_image_label
                                .as_deref()
                                .unwrap_or(if QemuRuntimeManager::is_vm_node(n) {
                                    "Auto"
                                } else if n.is_builtin_office() {
                                    "Built-in Office"
                                } else if n.kind.is_fiber_device() {
                                    "Optical PON"
                                } else {
                                    "L2 Fabric"
                                }),
                        )
                        .size(11.5),
                    );
                    if let Some(info) = qemu.vm_info(n.id) {
                        badge(ui, &format!("Running ({})", info.accel), p.accent, p.tint(p.accent, 28));
                        ui.label(RichText::new(format!("{} · {}M", info.pid, info.rss_mb)).monospace());
                        ui.label(RichText::new(format!(":{}", info.winbox_port)).monospace().color(p.primary));
                        ui.label(RichText::new(format!(":{}", info.ssh_port)).monospace().color(p.info));
                        if subtle_button(ui, p, "Open Terminal", false).clicked() {
                            match qemu.open_native_terminal(&n.name, n.id, false) {
                                Ok(m) => *toast = Some(m),
                                Err(e) => *toast = Some(e),
                            }
                        }
                    } else if let Some(dinfo) = docker.container_info(n.id) {
                        soft_badge(ui, p, "Docker Running", p.accent);
                        let metrics_txt = if dinfo.mem_used_mb > 0 {
                            format!("{:.1}% · {}M", dinfo.cpu_pct, dinfo.mem_used_mb)
                        } else {
                            "Starting…".to_string()
                        };
                        let m_resp = ui.label(RichText::new(metrics_txt).monospace().color(p.fg_muted));
                        if !dinfo.mem_usage_label.is_empty() {
                            m_resp.on_hover_text(format!("Docker RAM: {}", dinfo.mem_usage_label));
                        }
                        ui.label(RichText::new(format!(":{}", dinfo.web_port)).monospace().color(p.primary));
                        ui.label(RichText::new(format!(":{}", dinfo.ssh_port)).monospace().color(p.info));
                        if subtle_button(ui, p, "Open Shell", false).clicked() {
                            match docker.open_native_terminal(
                                &n.name,
                                n.id,
                                qemu.host.detected_terminal.as_deref(),
                                &qemu.host.detected_shell,
                            ) {
                                Ok(m) => *toast = Some(m),
                                Err(e) => *toast = Some(e),
                            }
                        }
                    } else if n.is_docker_node() {
                        soft_badge(ui, p, "Docker Stopped", p.info);
                        ui.label("—");
                        ui.label(RichText::new(format!(":{}", n.management_port() + 2)).monospace().color(p.fg_dim));
                        ui.label(RichText::new(format!(":{}", n.management_port() + 1)).monospace().color(p.fg_dim));
                        ui.label(RichText::new("Offline").size(11.0).color(p.fg_dim));
                    } else if QemuRuntimeManager::is_vm_node(n) {
                        badge(ui, "Stopped", p.fg_dim, p.bg_elev_2);
                        ui.label("—");
                        ui.label(RichText::new(format!(":{}", n.management_port())).monospace().color(p.fg_dim));
                        ui.label(RichText::new(format!(":{}", n.management_port() + 1)).monospace().color(p.fg_dim));
                        ui.label(RichText::new("Offline").size(11.0).color(p.fg_dim));
                    } else {
                        let non_vm_lbl = if n.is_builtin_office() {
                            "Office Live"
                        } else if n.kind.is_fiber_device() {
                            "Optical PON"
                        } else {
                            "L2 Bridge"
                        };
                        badge(ui, non_vm_lbl, p.info, p.tint(p.info, 24));
                        ui.label("—");
                        ui.label("—");
                        ui.label("—");
                        ui.label("—");
                    }
                    ui.end_row();
                }
            });
        });
    });
}

fn render_whole_lab_tables(ui: &mut egui::Ui, p: &ThemePalette, lab: &Lab, state: &mut BulkPageState) {
    let summary = compute_routing_summary(lab);
    card_frame(p).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            for (kind, lbl) in [
                (TableViewKind::Addresses, "IP Addresses"),
                (TableViewKind::Routes, "Routing Tables"),
                (TableViewKind::OspfNeighbors, "OSPF Neighbors"),
                (TableViewKind::AddressCheck, "Cabling & IP Check"),
                (TableViewKind::PingMatrix, "Ping-Sweep Matrix"),
            ] {
                if subtle_button(ui, p, lbl, state.table_kind == kind).clicked() {
                    state.table_kind = kind;
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.table_filter)
                        .hint_text("Filter rows…")
                        .desired_width(170.0),
                );
            });
        });
        ui.separator();
        let q = state.table_filter.to_lowercase();

        match state.table_kind {
            TableViewKind::Addresses => {
                egui::Grid::new("tbl_addrs").striped(true).spacing([18.0, 6.0]).show(ui, |ui| {
                    for h in ["Device", "Port", "IPv4 / CIDR", "Subnet", "Status"] {
                        ui.label(RichText::new(h).strong().size(12.0).color(p.fg_dim));
                    }
                    ui.end_row();
                    for n in &lab.nodes {
                        if let Some(lo) = &n.loopback_ip {
                            if q.is_empty() || n.name.to_lowercase().contains(&q) || lo.contains(&q) {
                                ui.label(RichText::new(&n.name).strong());
                                ui.label(RichText::new("lo0").monospace());
                                ui.label(RichText::new(lo).monospace().color(p.primary));
                                ui.label(RichText::new(lo).monospace());
                                badge(ui, "Loopback", p.violet, p.tint(p.violet, 28));
                                ui.end_row();
                            }
                        }
                        for iface in &n.interfaces {
                            if let Some(ip) = &iface.ip_cidr {
                                if !q.is_empty()
                                    && !n.name.to_lowercase().contains(&q)
                                    && !ip.contains(&q)
                                    && !iface.name.to_lowercase().contains(&q)
                                {
                                    continue;
                                }
                                let sub = Ipv4Cidr::parse(ip).map(|c| c.network_string()).unwrap_or_default();
                                ui.label(RichText::new(&n.name).strong());
                                ui.label(RichText::new(&iface.name).monospace());
                                ui.label(RichText::new(ip).monospace().color(p.primary));
                                ui.label(RichText::new(sub).monospace());
                                if iface.enabled {
                                    badge(ui, "UP", p.accent, p.tint(p.accent, 28));
                                } else {
                                    badge(ui, "DISABLED", p.danger, p.tint(p.danger, 28));
                                }
                                ui.end_row();
                            }
                        }
                    }
                });
            }
            TableViewKind::Routes => {
                egui::Grid::new("tbl_routes").striped(true).spacing([18.0, 6.0]).show(ui, |ui| {
                    for h in ["Device", "Proto", "Destination", "Gateway", "Interface", "Dist"] {
                        ui.label(RichText::new(h).strong().size(12.0).color(p.fg_dim));
                    }
                    ui.end_row();
                    for n in &lab.nodes {
                        if let Some(routes) = summary.routes_by_node.get(&n.id) {
                            for r in routes {
                                if !q.is_empty()
                                    && !n.name.to_lowercase().contains(&q)
                                    && !r.dst_cidr.contains(&q)
                                    && !r.gateway.contains(&q)
                                {
                                    continue;
                                }
                                ui.label(RichText::new(&n.name).strong());
                                let pcol = match r.protocol {
                                    "O" => p.violet,
                                    "S" => p.primary,
                                    _ => p.accent,
                                };
                                badge(ui, r.protocol, pcol, p.tint(pcol, 28));
                                ui.label(RichText::new(&r.dst_cidr).monospace());
                                ui.label(RichText::new(&r.gateway).monospace());
                                ui.label(RichText::new(&r.interface).monospace());
                                ui.label(RichText::new(r.distance.to_string()).monospace());
                                ui.end_row();
                            }
                        }
                    }
                });
            }
            TableViewKind::OspfNeighbors => {
                if summary.ospf_adjacencies.is_empty() {
                    ui.label(RichText::new("No OSPF adjacencies active in this lab.").color(p.fg_dim));
                } else {
                    egui::Grid::new("tbl_ospf").striped(true).spacing([20.0, 6.0]).show(ui, |ui| {
                        for h in ["Router A", "Router B", "Area", "State"] {
                            ui.label(RichText::new(h).strong().size(12.0).color(p.fg_dim));
                        }
                        ui.end_row();
                        for adj in &summary.ospf_adjacencies {
                            let na = lab.node(adj.node_a).map(|n| n.name.as_str()).unwrap_or("?");
                            let nb = lab.node(adj.node_b).map(|n| n.name.as_str()).unwrap_or("?");
                            ui.label(RichText::new(na).strong());
                            ui.label(RichText::new(nb).strong());
                            ui.label(RichText::new(&adj.area).monospace());
                            if adj.up {
                                badge(ui, adj.state, p.accent, p.tint(p.accent, 28));
                            } else {
                                badge(ui, adj.state, p.warn, p.tint(p.warn, 28));
                            }
                            ui.end_row();
                        }
                    });
                }
            }
            TableViewKind::AddressCheck => {
                if summary.address_issues.is_empty() {
                    badge(ui, "✓ All cables and IP subnets are clean!", p.accent, p.tint(p.accent, 28));
                } else {
                    for iss in &summary.address_issues {
                        ui.horizontal(|ui| {
                            let col = if iss.severity == IssueSeverity::Error { p.danger } else { p.warn };
                            badge(
                                ui,
                                if iss.severity == IssueSeverity::Error { "ERROR" } else { "WARN" },
                                col,
                                p.tint(col, 28),
                            );
                            ui.label(format!("Link #{}: {}", iss.link_id, iss.message));
                        });
                    }
                }
            }
            TableViewKind::PingMatrix => {
                let hosts: Vec<&Node> = lab
                    .nodes
                    .iter()
                    .filter(|n| n.first_ip().is_some() && n.state == NodeState::Running)
                    .collect();
                if hosts.is_empty() {
                    ui.label(RichText::new("Start the lab and configure IPs to run the ping-sweep matrix.").color(p.fg_dim));
                } else {
                    egui::Grid::new("tbl_ping_mat").striped(true).spacing([12.0, 6.0]).show(ui, |ui| {
                        ui.label(RichText::new("From \\ To").strong().size(11.5).color(p.fg_dim));
                        for dst in &hosts {
                            ui.label(RichText::new(&dst.name).strong().size(11.5));
                        }
                        ui.end_row();
                        for src in &hosts {
                            ui.label(RichText::new(&src.name).strong().size(11.5));
                            for dst in &hosts {
                                if src.id == dst.id {
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                } else {
                                    let res = simulate_ping(lab, src.id, &dst.name, 1);
                                    if res.success {
                                        badge(ui, &format!("{:.0}ms", res.avg_rtt_ms), p.accent, p.tint(p.accent, 28));
                                    } else {
                                        badge(ui, "FAIL", p.danger, p.tint(p.danger, 26));
                                    }
                                }
                            }
                            ui.end_row();
                        }
                    });
                }
            }
        }
    });
}

/// Renders a clean, centered empty-workspace state when an account has no lab open yet.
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
    let card_w = 500.0_f32.min(avail.x - 32.0);
    let top_pad = ((avail.y - 260.0) * 0.42).max(28.0);
    ui.add_space(top_pad);
    ui.vertical_centered(|ui| {
        ui.allocate_ui(egui::vec2(card_w, 240.0), |ui| {
            egui::Frame::new()
                .fill(p.surface)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(28))
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        // Clean circular icon badge
                        let (ir, _) = ui.allocate_exact_size(egui::vec2(52.0, 52.0), egui::Sense::hover());
                        let accent = if preferred_mode == LabMode::RealQemu { p.violet } else { p.primary };
                        ui.painter().circle_filled(ir.center(), 26.0, p.tint(accent, 26));
                        ui.painter().circle_stroke(ir.center(), 26.0, Stroke::new(1.2_f32, p.tint(accent, 85)));
                        let c = ir.center();
                        let s = Stroke::new(1.8_f32, accent);
                        let t = c + egui::vec2(0.0, -9.0);
                        let bl = c + egui::vec2(-10.0, 8.0);
                        let br = c + egui::vec2(10.0, 8.0);
                        ui.painter().line_segment([t, bl], s);
                        ui.painter().line_segment([t, br], s);
                        ui.painter().line_segment([bl, br], s);
                        for pt in [t, bl, br] {
                            ui.painter().circle_filled(pt, 3.6, accent);
                        }

                        ui.add_space(14.0);
                        ui.label(RichText::new(title).size(18.0).strong().color(p.fg));
                        ui.add_space(6.0);
                        ui.label(RichText::new(subtitle).size(13.0).color(p.fg_dim));
                        ui.add_space(20.0);

                        ui.horizontal(|ui| {
                            ui.add_space(((ui.available_width() - 340.0) * 0.5).max(0.0));
                            if primary_button(ui, p, "+ New Simulation Lab").clicked() {
                                *create_with_mode = Some(LabMode::Simulation);
                            }
                            let vm_btn = egui::Button::new(
                                RichText::new("+ New Real VM (QEMU) Lab")
                                    .color(Color32::WHITE)
                                    .strong()
                                    .size(12.5),
                            )
                            .fill(p.violet)
                            .stroke(Stroke::new(1.0_f32, p.violet))
                            .corner_radius(CornerRadius::same(7));
                            if ui.add(vm_btn).clicked() {
                                *create_with_mode = Some(LabMode::RealQemu);
                            }
                        });

                        if has_other_labs {
                            ui.add_space(10.0);
                            if subtle_button(ui, p, "Open from My Labs", false).clicked() {
                                *open_labs_page = true;
                            }
                        }
                    });
                });
        });
    });
}

/// Renders the Profile & Account Management page (modeled on SILAB's profile.html + multi-account support).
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
    egui::ScrollArea::vertical().show(ui, |ui| {
        if let Some((ok, msg)) = &state.feedback {
            let col = if *ok { p.accent } else { p.danger };
            egui::Frame::new()
                .fill(p.tint(col, 24))
                .stroke(Stroke::new(1.0_f32, p.tint(col, 90)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.label(RichText::new(msg).strong().color(col));
                });
            ui.add_space(10.0);
        }

        ui.columns(2, |cols| {
            // Left: Account Info card
            card_frame(p).show(&mut cols[0], |ui| {
                ui.label(RichText::new("Account Information").size(15.0).strong().color(p.fg));
                ui.separator();
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let (av, _) = ui.allocate_exact_size(egui::vec2(46.0, 46.0), egui::Sense::hover());
                    ui.painter().circle_filled(av.center(), 23.0, p.primary);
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
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&user.display_name).size(15.5).strong().color(p.fg));
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("@{}", user.username)).monospace().color(p.fg_dim));
                            badge(ui, &user.role, p.primary, p.tint(p.primary, 26));
                        });
                    });
                });

                ui.add_space(12.0);
                egui::Grid::new("prof_meta").spacing([16.0, 6.0]).show(ui, |ui| {
                    ui.label(RichText::new("My Labs:").color(p.fg_dim));
                    ui.label(RichText::new(format!("{labs_count} saved lab(s)")).strong());
                    ui.end_row();
                    ui.label(RichText::new("Snapshots:").color(p.fg_dim));
                    ui.label(RichText::new(format!("{snaps_count} checkpoint(s)")).strong());
                    ui.end_row();
                    ui.label(RichText::new("Workspace folder:").color(p.fg_dim));
                    ui.label(
                        RichText::new(store.account_dir(&user.username).display().to_string())
                            .monospace()
                            .size(11.0)
                            .color(p.fg_dim),
                    );
                    ui.end_row();
                });

                ui.add_space(14.0);
                if danger_button(ui, p, "Sign Out / Switch Account").clicked() {
                    *sign_out_requested = true;
                }
            });

            // Right: Change Password card
            card_frame(p).show(&mut cols[1], |ui| {
                ui.label(RichText::new("Change Password").size(15.0).strong().color(p.fg));
                ui.separator();
                ui.add_space(6.0);
                ui.label(RichText::new("Current password").size(12.0).color(p.fg_dim));
                ui.add(
                    egui::TextEdit::singleline(&mut state.current_pw)
                        .password(true)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.0);
                ui.label(RichText::new("New password (min 4 chars)").size(12.0).color(p.fg_dim));
                ui.add(
                    egui::TextEdit::singleline(&mut state.new_pw)
                        .password(true)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.0);
                ui.label(RichText::new("Confirm new password").size(12.0).color(p.fg_dim));
                ui.add(
                    egui::TextEdit::singleline(&mut state.confirm_pw)
                        .password(true)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(10.0);
                if primary_button(ui, p, "Save New Password").clicked() {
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
            });
        });

        ui.add_space(12.0);

        // Local Accounts Directory Card
        card_frame(p).show(ui, |ui| {
            ui.label(RichText::new("Accounts on this Laptop").size(15.0).strong().color(p.fg));
            ui.label(
                RichText::new("Every account starts with a clean empty workspace and keeps its own private labs, snapshots, and QEMU disk overlays.")
                    .size(12.0)
                    .color(p.fg_dim),
            );
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.new_acc_user)
                        .hint_text("Username (e.g. student1)")
                        .desired_width(160.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.new_acc_display)
                        .hint_text("Display name")
                        .desired_width(160.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut state.new_acc_pw)
                        .password(true)
                        .hint_text("Password (4+ chars)")
                        .desired_width(150.0),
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

            ui.add_space(10.0);
            let accounts_snap = store.registry.accounts.clone();
            let mut to_delete: Option<String> = None;
            egui::Grid::new("accts_tbl").striped(true).spacing([20.0, 6.0]).show(ui, |ui| {
                for h in ["Username", "Name", "Role", "Saved Labs", "Action"] {
                    ui.label(RichText::new(h).strong().size(12.0).color(p.fg_dim));
                }
                ui.end_row();
                for acc in &accounts_snap {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&acc.username).monospace().strong());
                        if acc.username == user.username {
                            badge(ui, "Current", p.accent, p.tint(p.accent, 28));
                        }
                    });
                    ui.label(&acc.display_name);
                    badge(ui, &acc.role, p.primary, p.tint(p.primary, 24));
                    ui.label(format!("{} lab(s)", store.account_lab_count(&acc.username)));
                    if acc.username != "admin" && acc.username != user.username {
                        if subtle_button(ui, p, "Delete", false).clicked() {
                            to_delete = Some(acc.username.clone());
                        }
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
        });
    });
}

/// Renders the Labs Manager page (clean per-account list; empty state when no labs exist yet).
#[allow(clippy::too_many_arguments)]
pub fn render_labs_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    saved_labs: &mut Vec<Lab>,
    active_lab_idx: &mut Option<usize>,
    new_lab_modal: &mut NewLabModalState,
    yaml_modal: &mut YamlModalState,
    go_topology: &mut bool,
    lab_context_changed: &mut bool,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    // Active opened lab banner
    if let Some(active) = active_lab_idx.and_then(|i| saved_labs.get(i)) {
        card_frame(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("OPENED LAB").size(10.5).strong().color(p.fg_dim));
                    ui.label(RichText::new(&active.name).size(16.0).strong().color(p.fg));
                    if !active.description.is_empty() {
                        ui.label(RichText::new(&active.description).size(12.0).color(p.fg_dim));
                    }
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if primary_button(ui, p, "Open Topology →").clicked() {
                        *go_topology = true;
                    }
                    match active.mode {
                        LabMode::RealQemu => badge(ui, "Real VM (QEMU)", p.violet, p.tint(p.violet, 28)),
                        LabMode::Simulation => badge(ui, "Simulation", p.info, p.tint(p.info, 26)),
                    }
                    if active.running {
                        badge(ui, "Running", p.accent, p.tint(p.accent, 28));
                    } else {
                        badge(ui, "Stopped", p.fg_dim, p.bg_elev_2);
                    }
                });
            });
        });
        ui.add_space(10.0);
    }

    card_frame(p).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("My Labs").size(15.0).strong().color(p.fg));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if primary_button(ui, p, "+ New Lab").clicked() {
                    new_lab_modal.open = true;
                    new_lab_modal.name.clear();
                    new_lab_modal.description.clear();
                }
                if subtle_button(ui, p, "Import YAML", false).clicked() {
                    yaml_modal.open = true;
                    yaml_modal.title = "Import Lab (.yaml)".to_string();
                    yaml_modal.is_import = true;
                    yaml_modal.text.clear();
                    yaml_modal.error = None;
                }
                if let Some(cur) = active_lab_idx.and_then(|i| saved_labs.get(i)) {
                    if subtle_button(ui, p, "Export Active YAML", false).clicked() {
                        yaml_modal.open = true;
                        yaml_modal.title = format!("Export YAML — {}", cur.name);
                        yaml_modal.is_import = false;
                        yaml_modal.text = serde_yaml::to_string(cur).unwrap_or_else(|e| format!("# Error: {e}"));
                        yaml_modal.error = None;
                    }
                }
            });
        });
        ui.separator();

        if saved_labs.is_empty() {
            ui.add_space(18.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("No labs created in this account yet").size(15.0).strong().color(p.fg));
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Create a clean Simulation lab or Real VM (QEMU) lab to start building your topology.")
                        .size(12.5)
                        .color(p.fg_dim),
                );
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    ui.add_space(((ui.available_width() - 320.0) * 0.5).max(0.0));
                    if primary_button(ui, p, "+ New Simulation Lab").clicked() {
                        new_lab_modal.open = true;
                        new_lab_modal.mode = LabMode::Simulation;
                        new_lab_modal.name.clear();
                        new_lab_modal.description.clear();
                    }
                    if subtle_button(ui, p, "+ New Real VM (QEMU) Lab", false).clicked() {
                        new_lab_modal.open = true;
                        new_lab_modal.mode = LabMode::RealQemu;
                        new_lab_modal.name.clear();
                        new_lab_modal.description.clear();
                    }
                });
            });
            ui.add_space(18.0);
            return;
        }

        let mut switch_to: Option<usize> = None;
        let mut duplicate_idx: Option<usize> = None;
        let mut delete_idx: Option<usize> = None;

        egui::Grid::new("labs_table").striped(true).spacing([18.0, 8.0]).show(ui, |ui| {
            for h in ["Lab Name", "Canvas Mode", "Devices", "Links", "RAM", "Actions"] {
                ui.label(RichText::new(h).strong().size(12.0).color(p.fg_dim));
            }
            ui.end_row();
            for (i, l) in saved_labs.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&l.name).strong());
                    if *active_lab_idx == Some(i) {
                        badge(ui, "Active", p.primary, p.tint(p.primary, 26));
                    }
                });
                match l.mode {
                    LabMode::RealQemu => badge(ui, "Real VM (QEMU)", p.violet, p.tint(p.violet, 28)),
                    LabMode::Simulation => badge(ui, "Simulation", p.info, p.tint(p.info, 26)),
                }
                ui.label(l.nodes.len().to_string());
                ui.label(l.links.len().to_string());
                ui.label(format!("{} MB", l.total_ram_mb()));
                ui.horizontal(|ui| {
                    if subtle_button(ui, p, "Open", *active_lab_idx == Some(i)).clicked() {
                        switch_to = Some(i);
                    }
                    if subtle_button(ui, p, "Duplicate", false).clicked() {
                        duplicate_idx = Some(i);
                    }
                    if subtle_button(ui, p, "Delete", false).clicked() {
                        delete_idx = Some(i);
                    }
                });
                ui.end_row();
            }
        });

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
    });
}

/// Renders the Device Images & Host QEMU Hypervisor page (focused cleanly on real VM disk images).
pub fn render_images_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    qemu: &mut QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    custom_img: &mut CustomImageInputState,
    file_picker: &mut AsyncFilePicker,
    toast: &mut Option<String>,
) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        // 1. Live Host QEMU Hypervisor & Tools Card
        card_frame(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("Host Virtualization & Tools").size(15.5).strong().color(p.fg));
                    ui.label(RichText::new(&qemu.host.qemu_version).size(12.0).color(p.fg_dim));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if qemu.host.qemu_bin.is_some() {
                        let accel_col = if qemu.host.kvm_available { p.accent } else { p.warn };
                        badge(
                            ui,
                            if qemu.host.kvm_available { "KVM Ready" } else { "TCG Mode" },
                            accel_col,
                            p.tint(accel_col, 28),
                        );
                    } else {
                        badge(ui, "QEMU not found", p.danger, p.tint(p.danger, 28));
                    }
                    if let Some(term) = &qemu.host.detected_terminal {
                        badge(ui, &format!("Terminal: {term}"), p.primary, p.tint(p.primary, 24));
                    }
                    if let Some(vnc) = &qemu.host.detected_vnc_viewer {
                        badge(ui, &format!("Desktop: {vnc}"), p.info, p.tint(p.info, 24));
                    }
                    badge(
                        ui,
                        &format!("{} active VM(s)", qemu.running_count()),
                        p.violet,
                        p.tint(p.violet, 26),
                    );
                });
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!(
                    "VM overlays folder: {}  ·  Shell: {}",
                    qemu.host.data_dir.join("vms").display(),
                    qemu.host.detected_shell,
                ))
                .size(11.5)
                .color(p.fg_dim),
            );
        });

        ui.add_space(12.0);

        // 2. Real Discovered QEMU Disk Images + Native Upload Picker!
        card_frame(p).show(ui, |ui| {
            ui.label(RichText::new("VM Disk Images (.qcow2 / .img)").size(15.0).strong().color(p.fg));
            ui.label(
                RichText::new("Click the file box below to select a disk image from your laptop.")
                    .size(12.0)
                    .color(p.fg_dim),
            );
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                let display_path = if file_picker.active {
                    "Opening file browser…".to_string()
                } else if custom_img.path.trim().is_empty() {
                    "Click here to choose a .qcow2 / .img file…".to_string()
                } else {
                    custom_img.path.clone()
                };

                let picker_btn = egui::Button::new(
                    RichText::new(display_path)
                        .size(12.0)
                        .color(if custom_img.path.is_empty() { p.fg_dim } else { p.fg }),
                )
                .fill(p.surface_2)
                .stroke(Stroke::new(1.0_f32, p.border_strong))
                .corner_radius(CornerRadius::same(7))
                .min_size(egui::vec2(340.0, 28.0));

                if ui
                    .add(picker_btn)
                    .on_hover_text("Click to open file chooser")
                    .clicked()
                {
                    if let Err(e) = file_picker.open(FilePickerContext::ImagesPage) {
                        *toast = Some(e);
                    }
                }

                if subtle_button(ui, p, "Browse…", file_picker.active).clicked() {
                    if let Err(e) = file_picker.open(FilePickerContext::ImagesPage) {
                        *toast = Some(e);
                    }
                }

                egui::ComboBox::from_id_salt("custom_img_kind")
                    .selected_text(custom_img.kind.label())
                    .show_ui(ui, |ui| {
                        for &k in &[
                            NodeKind::Router,
                            NodeKind::Switch,
                            NodeKind::Firewall,
                            NodeKind::WifiAp,
                            NodeKind::Server,
                            NodeKind::Pc,
                            NodeKind::Printer,
                            NodeKind::Nas,
                            NodeKind::IpCamera,
                            NodeKind::IpPhone,
                            NodeKind::Fingerprint,
                        ] {
                            ui.selectable_value(&mut custom_img.kind, k, k.label());
                        }
                    });

                if primary_button(ui, p, "+ Add Image").clicked() {
                    if custom_img.path.trim().is_empty() {
                        if let Err(e) = file_picker.open(FilePickerContext::ImagesPage) {
                            *toast = Some(e);
                        }
                    } else {
                        match qemu.host.add_custom_image(&custom_img.path, custom_img.kind) {
                            Ok(added) => {
                                custom_img.path.clear();
                                *toast = Some(format!("Added '{}' ({})", added.label, added.kind.label()));
                            }
                            Err(e) => {
                                *toast = Some(e);
                            }
                        }
                    }
                }
            });

            ui.add_space(10.0);
            if qemu.host.images.is_empty() {
                ui.label(RichText::new("No disk images found yet. Click the file box above to add one.").color(p.warn));
            } else {
                egui::Grid::new("qemu_real_images_tbl").striped(true).spacing([18.0, 7.0]).show(ui, |ui| {
                    for h in ["Icon", "Image", "Category", "Included Tools", "Default Specs", "Size"] {
                        ui.label(RichText::new(h).strong().size(12.0).color(p.fg_dim));
                    }
                    ui.end_row();
                    for img in &qemu.host.images {
                        let (r, _) = ui.allocate_exact_size(egui::vec2(36.0, 26.0), egui::Sense::hover());
                        draw_device_symbol(ui.painter(), img.kind, r, p);
                        ui.label(RichText::new(&img.label).strong());
                        badge(ui, img.kind.label(), p.primary, p.tint(p.primary, 24));
                        let tools_note = match img.kind {
                            NodeKind::WifiAp => "RF Heatmap · Walls · Walk Mode · Antenna",
                            NodeKind::Pc => "Desktop GUI · Nmap Scanner · Walk Mode",
                            NodeKind::Router => "Terminal · WinBox · SSH · Nmap Scanner",
                            NodeKind::Firewall => "Terminal · Web UI · Nmap Firewall Probe",
                            NodeKind::Server => "Terminal · SSH · Nmap Scanner",
                            NodeKind::Switch => "Terminal · L2 Switching · Packet Capture",
                            _ => "Terminal · Network Lab",
                        };
                        ui.label(RichText::new(tools_note).size(11.0).color(p.fg_muted));
                        ui.label(
                            RichText::new(format!("{}M · {} vCPU", img.recommended_ram_mb, img.recommended_cpus))
                                .monospace()
                                .size(11.0)
                                .color(p.fg_dim),
                        );
                        ui.label(format!("{} MB", img.size_mb));
                        ui.end_row();
                    }
                });
            }
            ui.add_space(10.0);
            ui.label(
                RichText::new("Built-in zero-image devices (ready out of the box): Virtual Switch, Office IT (Printer, NAS, CCTV, IP Phone, Attendance), and FTTH Optical (OLT + GPON CLI, Splitter, ONU, OTDR).")
                    .size(11.5)
                    .color(p.fg_dim),
            );
        });

        ui.add_space(12.0);

        // 3. Lightweight Docker Container Images + Built-in Realistic Default Device Templates
        card_frame(p).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Docker Container Images (Lightweight Runtime)")
                            .size(15.0)
                            .strong()
                            .color(p.fg),
                    );
                    ui.label(
                        RichText::new("Build realistic built-in device images (Printer, NAS, Server, PC), pull any Docker Hub image, or import a .tar archive.")
                            .size(12.0)
                            .color(p.fg_dim),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if subtle_button(ui, p, "Refresh", false).clicked() {
                        docker.host.refresh();
                    }
                    if docker.host.daemon_ready {
                        soft_badge(ui, p, &docker.host.version_label, p.accent);
                    } else {
                        soft_badge(ui, p, &docker.host.version_label, p.danger);
                    }
                    soft_badge(ui, p, &format!("{} active container(s)", docker.running_count()), p.info);
                });
            });

            if let Some(err) = &docker.host.daemon_error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).size(11.5).color(p.readable_accent(p.warn)));
            }

            ui.add_space(10.0);
            ui.label(
                RichText::new("BUILT-IN REALISTIC LAB-ING DOCKER TEMPLATES")
                    .size(10.5)
                    .strong()
                    .color(p.fg_dim),
            );
            ui.add_space(4.0);
            egui::Grid::new("docker_default_templates_tbl")
                .striped(true)
                .spacing([16.0, 7.0])
                .show(ui, |ui| {
                    for h in ["Device", "Image Tag", "Real Services Inside", "Status", "Action"] {
                        ui.label(RichText::new(h).strong().size(12.0).color(p.fg_dim));
                    }
                    ui.end_row();
                    for prof in default_docker_profiles() {
                        let installed = docker.host.has_image(prof.image_tag);
                        ui.label(RichText::new(prof.kind.label()).strong())
                            .on_hover_text(prof.display_name);
                        ui.label(RichText::new(prof.image_tag).monospace().color(p.readable_accent(p.primary)));
                        ui.label(RichText::new(prof.short_desc).size(11.0).color(p.fg_muted));
                        if installed {
                            soft_badge(ui, p, "Ready", p.accent);
                        } else {
                            soft_badge(ui, p, "Not Built", p.warn);
                        }
                        let btn_lbl = if installed { "Rebuild" } else { "Build Default" };
                        let can_build = docker.host.daemon_ready && !docker.image_op.active;
                        ui.add_enabled_ui(can_build, |ui| {
                            if subtle_button(ui, p, btn_lbl, !installed).clicked() {
                                if let Some(bin) = docker.host.docker_bin.clone() {
                                    if let Err(e) = docker.image_op.start_build_default(
                                        bin,
                                        docker.host.data_dir.clone(),
                                        prof.kind,
                                    ) {
                                        *toast = Some(e);
                                    }
                                }
                            }
                        });
                        ui.end_row();
                    }
                });

            ui.add_space(10.0);
            ui.label(
                RichText::new("PULL FROM REGISTRY OR IMPORT LOCAL .TAR ARCHIVE")
                    .size(10.5)
                    .strong()
                    .color(p.fg_dim),
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut custom_img.docker_pull_ref)
                        .hint_text("e.g. nginx:alpine, ubuntu:24.04, frrouting/frr:latest")
                        .desired_width(310.0),
                );
                let can_op = docker.host.daemon_ready && !docker.image_op.active;
                ui.add_enabled_ui(can_op, |ui| {
                    if primary_button(ui, p, "Pull Image").clicked() {
                        if let Some(bin) = docker.host.docker_bin.clone() {
                            let ref_str = custom_img.docker_pull_ref.clone();
                            match docker.image_op.start_pull(bin, &ref_str, None) {
                                Ok(()) => custom_img.docker_pull_ref.clear(),
                                Err(e) => *toast = Some(e),
                            }
                        }
                    }
                    if subtle_button(ui, p, "Upload / Import .tar…", file_picker.active).clicked() {
                        if let Err(e) = file_picker.open(FilePickerContext::DockerTarImagesPage) {
                            *toast = Some(e);
                        }
                    }
                });
            });

            if docker.image_op.active {
                ui.add_space(8.0);
                egui::Frame::new()
                    .fill(p.term_bg)
                    .stroke(Stroke::new(1.0_f32, p.info))
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::same(9))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new(&docker.image_op.label)
                                    .strong()
                                    .color(p.readable_accent(p.info)),
                            );
                        });
                        for line in docker.image_op.recent_logs().iter().rev().take(4).rev() {
                            ui.label(RichText::new(line).monospace().size(10.5).color(p.term_fg));
                        }
                    });
            }

            ui.add_space(10.0);
            ui.label(
                RichText::new("SUGGESTED LAB IMAGES")
                    .size(10.5)
                    .strong()
                    .color(p.fg_dim),
            );
            ui.add_space(4.0);
            let suggested_all: &[(&str, &str)] = &[
                ("nginx:alpine", "Web Server (Nginx, ~43 MB)"),
                ("frrouting/frr:latest", "FRRouting (OSPF / BGP / RIP)"),
                ("dperson/samba:latest", "Upstream Samba File Server"),
                ("nicolaka/netshoot:latest", "Netshoot Network Troubleshooting"),
                ("alpine:latest", "Minimal Alpine Linux (~8 MB)"),
                ("ubuntu:24.04", "Ubuntu 24.04 LTS Base (~78 MB)"),
            ];
            let can_pull = docker.host.daemon_ready && !docker.image_op.active;
            egui::Grid::new("suggested_docker_imgs_tbl")
                .striped(true)
                .spacing([18.0, 6.0])
                .show(ui, |ui| {
                    for h in ["Image", "Description", "Status", "Action"] {
                        ui.label(RichText::new(h).strong().size(11.5).color(p.fg_dim));
                    }
                    ui.end_row();
                    for (img_ref, desc) in suggested_all {
                        let ready = docker.host.has_image(img_ref);
                        ui.label(RichText::new(*img_ref).monospace().size(11.5));
                        ui.label(RichText::new(*desc).size(11.0).color(p.fg_muted));
                        if ready {
                            soft_badge(ui, p, "Ready", p.accent);
                            ui.label(RichText::new("Installed").size(11.0).color(p.fg_dim));
                        } else {
                            soft_badge(ui, p, "Not Pulled", p.fg_dim);
                            ui.add_enabled_ui(can_pull, |ui| {
                                if subtle_button(ui, p, "Pull", false).clicked() {
                                    if let Some(bin) = docker.host.docker_bin.clone() {
                                        if let Err(e) = docker.image_op.start_pull(bin, img_ref, None) {
                                            *toast = Some(e);
                                        }
                                    }
                                }
                            });
                        }
                        ui.end_row();
                    }
                    for custom_ref in &docker.host.custom_images {
                        if suggested_all.iter().any(|(s, _)| *s == custom_ref.as_str()) {
                            continue;
                        }
                        let ready = docker.host.has_image(custom_ref);
                        ui.label(RichText::new(custom_ref).monospace().size(11.5));
                        ui.label(RichText::new("Added via Lab-ing").size(11.0).color(p.fg_muted));
                        if ready {
                            soft_badge(ui, p, "Ready", p.accent);
                        } else {
                            soft_badge(ui, p, "Missing", p.warn);
                        }
                        ui.label("");
                        ui.end_row();
                    }
                });
        });
    });
}

/// Renders the Snapshots & Backup page.
#[allow(clippy::too_many_arguments)]
pub fn render_snapshots_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    active_lab: Option<&mut Lab>,
    snapshots: &mut Vec<LabSnapshot>,
    take_snap_now: &mut bool,
    restored_snapshot: &mut bool,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    card_frame(p).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Lab Snapshots & Restore Points").size(15.5).strong().color(p.fg));
                ui.label(
                    RichText::new("Save a complete checkpoint of every node, cable, IP address, and route — revert anytime with one click.")
                        .size(12.0)
                        .color(p.fg_dim),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if active_lab.is_some() && primary_button(ui, p, "+ Take Snapshot").clicked() {
                    *take_snap_now = true;
                }
            });
        });
        ui.separator();

        if snapshots.is_empty() {
            ui.label(RichText::new("No snapshots saved in this account yet. Open a lab and click '+ Snapshot' to create a checkpoint.").color(p.fg_dim));
        } else {
            let mut restore_idx: Option<usize> = None;
            let mut delete_idx: Option<usize> = None;
            egui::Grid::new("snap_tbl").striped(true).spacing([20.0, 8.0]).show(ui, |ui| {
                for h in ["#", "Checkpoint Name", "Saved At", "Topology", "Actions"] {
                    ui.label(RichText::new(h).strong().size(12.0).color(p.fg_dim));
                }
                ui.end_row();
                for (i, s) in snapshots.iter().enumerate() {
                    ui.label(RichText::new(format!("#{}", s.id)).monospace());
                    ui.label(RichText::new(&s.name).strong());
                    ui.label(RichText::new(&s.timestamp).monospace().color(p.fg_dim));
                    ui.label(format!(
                        "{} nodes · {} links",
                        s.lab_state.nodes.len(),
                        s.lab_state.links.len()
                    ));
                    ui.horizontal(|ui| {
                        if active_lab.is_some() && primary_button(ui, p, "Restore").clicked() {
                            restore_idx = Some(i);
                        }
                        if subtle_button(ui, p, "Delete", false).clicked() {
                            delete_idx = Some(i);
                        }
                    });
                    ui.end_row();
                }
            });
            if let (Some(i), Some(lab)) = (restore_idx, active_lab) {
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
    });
}

/// Renders the Settings page.
pub fn render_settings_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    theme_mode: &mut ThemeMode,
    grid_snap: &mut bool,
    show_flags: &mut CanvasShowFlags,
    qemu: &QemuRuntimeManager,
) {
    card_frame(p).show(ui, |ui| {
        ui.label(RichText::new("Settings").size(15.5).strong().color(p.fg));
        ui.add_space(10.0);

        ui.label(RichText::new("Appearance").strong());
        ui.horizontal(|ui| {
            if subtle_button(ui, p, "☀ Day", *theme_mode == ThemeMode::Day).clicked() {
                *theme_mode = ThemeMode::Day;
            }
            if subtle_button(ui, p, "🌙 Night", *theme_mode == ThemeMode::Night).clicked() {
                *theme_mode = ThemeMode::Night;
            }
        });

        ui.add_space(14.0);
        ui.label(RichText::new("Laptop Integration (Real VM)").strong());
        let term_name = qemu.host.detected_terminal.as_deref().unwrap_or("not detected");
        let vnc_name = qemu.host.detected_vnc_viewer.as_deref().unwrap_or("not detected");
        ui.label(
            RichText::new(format!(
                "Terminal: {term_name} ({})  ·  Desktop Viewer: {vnc_name}",
                qemu.host.detected_shell
            ))
            .size(12.0)
            .color(p.fg_dim),
        );

        ui.add_space(14.0);
        ui.label(RichText::new("Canvas Defaults").strong());
        ui.checkbox(grid_snap, "Snap dragged devices to grid");
        ui.checkbox(&mut show_flags.ports, "Show port names");
        ui.checkbox(&mut show_flags.ipv4, "Show IPv4 addresses");
        ui.checkbox(&mut show_flags.subnets, "Show link subnets");
        ui.checkbox(&mut show_flags.traffic_flow, "Animate traffic flow pulses");
    });
}

/// Renders floating CLI console windows (Simulation devices + built-in GPON OLT/ONU consoles).
pub fn render_console_windows(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    consoles: &mut Vec<ConsoleWindowState>,
    workspace_dirty: &mut bool,
) {
    if lab.mode == LabMode::RealQemu {
        consoles.retain(|c| lab.node(c.node_id).map(|n| n.kind.is_fiber_device()).unwrap_or(false));
    }
    for cons in consoles.iter_mut() {
        if !cons.open {
            continue;
        }
        let Some(node_info) = lab.node(cons.node_id).map(|n| (n.name.clone(), n.kind)) else {
            cons.open = false;
            continue;
        };

        let title = format!(
            "Console — {} ({})",
            node_info.0,
            if node_info.1.is_fiber_device() {
                "GPON CLI"
            } else if node_info.1.is_endpoint() {
                "Virtual PC"
            } else {
                "CLI"
            }
        );
        let mut is_open = cons.open;
        egui::Window::new(title)
            .id(egui::Id::new(("console_win", cons.node_id)))
            .open(&mut is_open)
            .default_size([560.0, 340.0])
            .resizable(true)
            .show(ctx, |ui| {
                // Quick-command shortcut bar
                ui.horizontal_wrapped(|ui| {
                    let quick_cmds: &[&str] = if node_info.1.is_fiber_device() {
                        &["show onu", "show optical", "show pon", "show autofind", "help"]
                    } else if node_info.1.is_endpoint() {
                        &["show ip", "route", "arp", "ip dhcp", "help"]
                    } else {
                        &["ip address print", "ip route print", "interface print", "routing ospf neighbor print", "export"]
                    };
                    for &qc in quick_cmds {
                        if ui.small_button(qc).clicked() {
                            if run_console_line(lab, cons, &node_info.0, node_info.1, qc) {
                                *workspace_dirty = true;
                            }
                        }
                    }
                });

                egui::Frame::new()
                    .fill(p.term_bg)
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::same(10))
                    .show(ui, |ui| {
                        let scroll_h = (ui.available_height() - 34.0).max(120.0);
                        egui::ScrollArea::vertical()
                            .max_height(scroll_h)
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                for line in &cons.output_lines {
                                    let col = if line.starts_with('[')
                                        || line.contains("(pon)# ")
                                        || line.starts_with(&format!("{}> ", node_info.0))
                                    {
                                        p.term_prompt
                                    } else {
                                        p.term_fg
                                    };
                                    ui.label(RichText::new(line).monospace().size(12.0).color(col));
                                }
                            });
                    });

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    let prompt = console_prompt_for(&node_info.0, node_info.1);
                    ui.label(RichText::new(&prompt).monospace().strong().color(p.primary));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut cons.input)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(ui.available_width() - 64.0)
                            .hint_text("Type a command and press Enter (Up/Down for history)…"),
                    );
                    if resp.has_focus() && !cons.history.is_empty() {
                        if ui.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
                            let next_idx = match cons.history_idx {
                                None => cons.history.len() - 1,
                                Some(0) => 0,
                                Some(idx) => idx - 1,
                            };
                            cons.history_idx = Some(next_idx);
                            cons.input = cons.history[next_idx].clone();
                        } else if ui.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
                            match cons.history_idx {
                                Some(idx) if idx + 1 < cons.history.len() => {
                                    cons.history_idx = Some(idx + 1);
                                    cons.input = cons.history[idx + 1].clone();
                                }
                                Some(_) => {
                                    cons.history_idx = None;
                                    cons.input.clear();
                                }
                                None => {}
                            }
                        }
                    }
                    let enter_pressed = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let run_clicked = primary_button(ui, p, "Run").clicked();
                    if enter_pressed || run_clicked {
                        let cmd = std::mem::take(&mut cons.input);
                        if run_console_line(lab, cons, &node_info.0, node_info.1, &cmd) {
                            *workspace_dirty = true;
                        }
                        resp.request_focus();
                    }
                });
            });
        cons.open = is_open;
    }
    consoles.retain(|c| c.open);
}

fn console_prompt_for(node_name: &str, kind: NodeKind) -> String {
    if kind.is_fiber_device() {
        format!("{node_name}(pon)#")
    } else if kind.is_endpoint() {
        format!("{node_name}>")
    } else {
        format!("[admin@{node_name}] >")
    }
}

fn run_console_line(
    lab: &mut Lab,
    cons: &mut ConsoleWindowState,
    node_name: &str,
    node_kind: NodeKind,
    cmd: &str,
) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.eq_ignore_ascii_case("clear") {
        cons.output_lines.clear();
        cons.history_idx = None;
        return false;
    }
    let prompt = console_prompt_for(node_name, node_kind);
    cons.output_lines.push(format!("{prompt} {trimmed}"));
    if cons.history.last().map(|s| s.as_str()) != Some(trimmed) {
        cons.history.push(trimmed.to_string());
    }
    cons.history_idx = None;
    let out = execute_console_command(lab, cons.node_id, trimmed);
    cons.output_lines.extend(out);
    cons.output_lines.push(String::new());
    let low = trimmed.to_ascii_lowercase();
    !(low == "help"
        || low == "?"
        || low.starts_with("ping ")
        || low.starts_with("trace")
        || low.starts_with("show ")
        || low.ends_with(" print")
        || low == "route"
        || low == "arp"
        || low == "export"
        || low == "status"
        || low == "info")
}

/// Renders Add Node modal — supports 3-way Engine Mode (`Built-in` · `Docker` · `Real QEMU`),
/// realistic default Lab-ing Docker image building/pulling/importing, and strict QEMU image matching.
#[allow(clippy::too_many_arguments)]
pub fn render_add_node_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    qemu: &QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    modal: &mut AddNodeModalState,
    file_picker: &mut AsyncFilePicker,
    toast: &mut Option<String>,
) {
    if !modal.open {
        return;
    }
    let is_real_vm = lab.mode == LabMode::RealQemu;

    // Normalize engine_mode so it is always valid for the current modal.kind
    if is_real_vm {
        match modal.engine_mode {
            DeviceEngineMode::BuiltIn => {
                if !modal.kind.is_office_device()
                    && !modal.kind.is_fiber_device()
                    && !matches!(modal.kind, NodeKind::Hub | NodeKind::Internet | NodeKind::Switch)
                {
                    modal.engine_mode = DeviceEngineMode::RealQemu;
                }
            }
            DeviceEngineMode::Docker => {
                if !modal.kind.supports_docker() {
                    modal.engine_mode = if modal.kind.is_office_device() {
                        DeviceEngineMode::BuiltIn
                    } else {
                        DeviceEngineMode::RealQemu
                    };
                }
            }
            DeviceEngineMode::RealQemu => {
                if matches!(modal.kind, NodeKind::Hub | NodeKind::Internet) || modal.kind.is_fiber_device() {
                    modal.engine_mode = DeviceEngineMode::BuiltIn;
                }
            }
        }
        if modal.engine_mode == DeviceEngineMode::Docker && modal.selected_docker_image.trim().is_empty() {
            if let Some(prof) = default_docker_profile_for(modal.kind) {
                modal.selected_docker_image = prof.image_tag.to_string();
                modal.ram_mb = prof.recommended_ram_mb;
                modal.cpus = prof.recommended_cpus;
                modal.ports = prof.recommended_ports;
            } else {
                modal.selected_docker_image = "alpine:latest".to_string();
            }
        }
    }

    // Category-matched QEMU disk images (Office devices can also reuse Linux Server images!)
    let matching_imgs = if modal.kind.supports_real_vm_office() {
        qemu.host.images_for_office_vm(modal.kind)
    } else {
        qemu.host.images_for_kind(modal.kind)
    };
    let is_docker_mode = is_real_vm && modal.kind.supports_docker() && modal.engine_mode == DeviceEngineMode::Docker;
    let is_pure_fabric = matches!(modal.kind, NodeKind::Hub | NodeKind::Internet)
        || modal.kind.is_fiber_device()
        || (modal.kind == NodeKind::Switch && modal.use_fabric_switch)
        || (modal.kind.is_office_device() && modal.engine_mode == DeviceEngineMode::BuiltIn);

    // Ensure selected_image_path always belongs to the current Device Type when in Real QEMU mode
    if is_real_vm && !is_pure_fabric && !is_docker_mode {
        let valid_sel = modal
            .selected_image_path
            .as_ref()
            .map(|p_str| matching_imgs.iter().any(|i| i.path.to_string_lossy() == *p_str))
            .unwrap_or(false);
        if !valid_sel {
            if let Some(first) = matching_imgs.first() {
                modal.selected_image_path = Some(first.path.to_string_lossy().to_string());
                modal.ram_mb = first.recommended_ram_mb;
                modal.cpus = first.recommended_cpus;
                modal.ports = first.recommended_ports;
            } else {
                modal.selected_image_path = None;
            }
        }
    }

    let device_groups: &[(&str, &[NodeKind])] = &[
        ("NETWORK", &[NodeKind::Router, NodeKind::Switch, NodeKind::Hub, NodeKind::Firewall, NodeKind::WifiAp, NodeKind::Internet]),
        ("WORKSTATIONS & SERVERS", &[NodeKind::Pc, NodeKind::Server]),
        ("OFFICE IT DEVICES", &[NodeKind::Printer, NodeKind::Nas, NodeKind::IpCamera, NodeKind::IpPhone, NodeKind::Fingerprint]),
        ("FIBER / FTTH", &[NodeKind::Olt, NodeKind::Onu, NodeKind::Splitter]),
    ];

    let mut is_open = modal.open;
    egui::Window::new("Add Device")
        .id(egui::Id::new("add_node_modal"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(470.0);
            egui::Grid::new("add_node_grid").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
                ui.label("Device Type:");
                egui::ComboBox::from_id_salt("add_node_kind")
                    .selected_text(modal.kind.label())
                    .width(290.0)
                    .show_ui(ui, |ui| {
                        for (idx, (group_name, kinds)) in device_groups.iter().enumerate() {
                            if idx > 0 {
                                ui.add_space(4.0);
                            }
                            ui.label(RichText::new(*group_name).size(9.5).strong().color(p.fg_dim));
                            for &k in *kinds {
                                if ui.selectable_value(&mut modal.kind, k, k.label()).clicked() {
                                    modal.use_fabric_switch = k == NodeKind::Switch;
                                    modal.selected_image_path = None;
                                    modal.selected_docker_image = default_docker_profile_for(k)
                                        .map(|pr| pr.image_tag.to_string())
                                        .unwrap_or_default();
                                    if is_real_vm {
                                        if matches!(k, NodeKind::Hub | NodeKind::Internet)
                                            || k == NodeKind::Switch
                                            || k.is_office_device()
                                            || k.is_fiber_device()
                                        {
                                            modal.engine_mode = DeviceEngineMode::BuiltIn;
                                            modal.ports = k.default_ports();
                                            modal.ram_mb = 0;
                                            modal.cpus = 1;
                                        } else if let Some(first) = qemu.host.images_for_kind(k).first() {
                                            modal.engine_mode = DeviceEngineMode::RealQemu;
                                            modal.selected_image_path = Some(first.path.to_string_lossy().to_string());
                                            modal.ram_mb = first.recommended_ram_mb;
                                            modal.cpus = first.recommended_cpus;
                                            modal.ports = first.recommended_ports;
                                        } else if k.supports_docker() {
                                            // If no heavy QEMU image is installed for Server/PC yet, default smoothly to Docker!
                                            modal.engine_mode = DeviceEngineMode::Docker;
                                            if let Some(prof) = default_docker_profile_for(k) {
                                                modal.ram_mb = prof.recommended_ram_mb;
                                                modal.cpus = prof.recommended_cpus;
                                                modal.ports = prof.recommended_ports;
                                            }
                                        } else {
                                            modal.engine_mode = DeviceEngineMode::RealQemu;
                                            modal.ports = k.default_ports();
                                            modal.ram_mb = k.default_ram_mb().max(256);
                                            modal.cpus = 1;
                                        }
                                    } else {
                                        modal.ports = k.default_ports();
                                        modal.ram_mb = k.default_ram_mb();
                                        modal.cpus = 1;
                                    }
                                }
                            }
                        }
                    });
                ui.end_row();

                if is_real_vm {
                    // 1. Segmented Engine Mode selector for hybrid devices (Printer/NAS: 3-way; Server/PC: Docker vs QEMU; Other Office: Built-in vs QEMU)
                    if modal.kind.supports_docker() || modal.kind.supports_real_vm_office() {
                        ui.label("Engine Mode:");
                        ui.horizontal(|ui| {
                            if modal.kind.is_office_device()
                                && subtle_button(
                                    ui,
                                    p,
                                    "Built-in (0 MB)",
                                    modal.engine_mode == DeviceEngineMode::BuiltIn,
                                )
                                .clicked()
                            {
                                modal.engine_mode = DeviceEngineMode::BuiltIn;
                                modal.selected_image_path = None;
                                modal.ram_mb = 0;
                                modal.cpus = 1;
                                modal.ports = modal.kind.default_ports();
                            }
                            if modal.kind.supports_docker()
                                && subtle_button(
                                    ui,
                                    p,
                                    "Docker (Light)",
                                    modal.engine_mode == DeviceEngineMode::Docker,
                                )
                                .clicked()
                            {
                                modal.engine_mode = DeviceEngineMode::Docker;
                                if let Some(prof) = default_docker_profile_for(modal.kind) {
                                    if modal.selected_docker_image.trim().is_empty() {
                                        modal.selected_docker_image = prof.image_tag.to_string();
                                    }
                                    modal.ram_mb = prof.recommended_ram_mb;
                                    modal.cpus = prof.recommended_cpus;
                                    modal.ports = prof.recommended_ports;
                                }
                            }
                            if subtle_button(
                                ui,
                                p,
                                "Real QEMU VM",
                                modal.engine_mode == DeviceEngineMode::RealQemu,
                            )
                            .clicked()
                            {
                                modal.engine_mode = DeviceEngineMode::RealQemu;
                                if let Some(first) = matching_imgs.first() {
                                    modal.selected_image_path = Some(first.path.to_string_lossy().to_string());
                                    modal.ram_mb = first.recommended_ram_mb.max(256);
                                    modal.cpus = first.recommended_cpus;
                                    modal.ports = modal.kind.default_ports();
                                } else {
                                    modal.ram_mb = modal.kind.default_ram_mb().max(256);
                                    modal.cpus = 1;
                                }
                            }
                        });
                        ui.end_row();
                    }

                    // 2. Runtime-specific image picker row
                    if matches!(modal.kind, NodeKind::Hub | NodeKind::Internet) {
                        ui.label("Runtime:");
                        soft_badge(ui, p, "Built-in Virtual Network (0 MB)", p.info);
                        ui.end_row();
                    } else if modal.kind.is_fiber_device() {
                        ui.label("Runtime:");
                        soft_badge(ui, p, "Built-in Optical PON (0 MB)", Color32::from_rgb(0xEA, 0xB3, 0x08));
                        ui.end_row();
                    } else if modal.kind == NodeKind::Switch {
                        ui.label("Switch Mode:");
                        let cur_sw_label = if modal.use_fabric_switch {
                            "Virtual Switch (Built-in, 0 MB)".to_string()
                        } else {
                            matching_imgs
                                .iter()
                                .find(|i| Some(i.path.to_string_lossy().to_string()) == modal.selected_image_path)
                                .map(|i| format!("{} ({} MB)", i.label, i.size_mb))
                                .unwrap_or_else(|| "Select switch disk image…".to_string())
                        };
                        egui::ComboBox::from_id_salt("add_node_sw_img")
                            .selected_text(cur_sw_label)
                            .width(290.0)
                            .show_ui(ui, |ui| {
                                if ui
                                    .selectable_label(modal.use_fabric_switch, "Virtual Switch (Built-in, 0 MB)")
                                    .clicked()
                                {
                                    modal.use_fabric_switch = true;
                                    modal.selected_image_path = None;
                                    modal.ram_mb = 0;
                                }
                                for img in &matching_imgs {
                                    let pstr = img.path.to_string_lossy().to_string();
                                    let sel = !modal.use_fabric_switch && modal.selected_image_path.as_deref() == Some(pstr.as_str());
                                    if ui.selectable_label(sel, format!("{} ({} MB)", img.label, img.size_mb)).clicked() {
                                        modal.use_fabric_switch = false;
                                        modal.selected_image_path = Some(pstr);
                                        modal.ram_mb = img.recommended_ram_mb;
                                        modal.cpus = img.recommended_cpus;
                                        modal.ports = img.recommended_ports;
                                    }
                                }
                            });
                        ui.end_row();
                    } else if modal.kind.is_office_device() && modal.engine_mode == DeviceEngineMode::BuiltIn {
                        ui.label("Runtime:");
                        soft_badge(ui, p, "Built-in Protocol Engine (0 MB, Instant)", p.accent);
                        ui.end_row();
                    } else if is_docker_mode {
                        ui.label("Docker Image:");
                        ui.vertical(|ui| {
                            let def_prof = default_docker_profile_for(modal.kind);
                            let selected_is_default = def_prof
                                .map(|pr| pr.image_tag == modal.selected_docker_image.trim())
                                .unwrap_or(false);
                            let selected_ready = docker.host.has_image(&modal.selected_docker_image);

                            // Primary selector + instant Build Default / Pull button right beside it!
                            ui.horizontal(|ui| {
                                let cur_dk_lbl = if modal.selected_docker_image.trim().is_empty() {
                                    "Select Docker image…".to_string()
                                } else {
                                    modal.selected_docker_image.clone()
                                };
                                egui::ComboBox::from_id_salt("add_node_docker_img")
                                    .selected_text(cur_dk_lbl)
                                    .width(235.0)
                                    .show_ui(ui, |ui| {
                                        if let Some(prof) = def_prof {
                                            ui.label(
                                                RichText::new("LAB-ING DEFAULT (REALISTIC DEVICE)")
                                                    .size(9.5)
                                                    .strong()
                                                    .color(p.fg_dim),
                                            );
                                            let st_tag = if docker.host.has_image(prof.image_tag) {
                                                "Ready"
                                            } else {
                                                "Build Needed"
                                            };
                                            let sel = modal.selected_docker_image == prof.image_tag;
                                            if ui
                                                .selectable_label(sel, format!("{} [{}]", prof.image_tag, st_tag))
                                                .on_hover_text(prof.display_name)
                                                .clicked()
                                            {
                                                modal.selected_docker_image = prof.image_tag.to_string();
                                                modal.ram_mb = prof.recommended_ram_mb;
                                                modal.cpus = prof.recommended_cpus;
                                                modal.ports = prof.recommended_ports;
                                            }
                                        }

                                        ui.separator();
                                        ui.label(
                                            RichText::new("SUGGESTED IMAGES")
                                                .size(9.5)
                                                .strong()
                                                .color(p.fg_dim),
                                        );
                                        for (img_ref, desc) in suggested_upstream_docker_images(modal.kind) {
                                            let st_tag = if docker.host.has_image(img_ref) {
                                                "Ready"
                                            } else {
                                                "Pull"
                                            };
                                            let sel = modal.selected_docker_image == *img_ref;
                                            if ui
                                                .selectable_label(sel, format!("{img_ref} [{st_tag}] — {desc}"))
                                                .clicked()
                                            {
                                                modal.selected_docker_image = (*img_ref).to_string();
                                            }
                                        }

                                        if !docker.host.custom_images.is_empty() {
                                            ui.separator();
                                            ui.label(
                                                RichText::new("ADDED VIA LAB-ING")
                                                    .size(9.5)
                                                    .strong()
                                                    .color(p.fg_dim),
                                            );
                                            for img_ref in &docker.host.custom_images {
                                                let st_tag = if docker.host.has_image(img_ref) {
                                                    "Ready"
                                                } else {
                                                    "Pull"
                                                };
                                                let sel = modal.selected_docker_image == *img_ref;
                                                if ui
                                                    .selectable_label(sel, format!("{img_ref} [{st_tag}]"))
                                                    .clicked()
                                                {
                                                    modal.selected_docker_image = img_ref.clone();
                                                }
                                            }
                                        }
                                    });

                                let can_op = docker.host.daemon_ready && !docker.image_op.active;
                                if selected_ready {
                                    soft_badge(ui, p, "Ready", p.accent);
                                } else if selected_is_default {
                                    ui.add_enabled_ui(can_op, |ui| {
                                        if primary_button(ui, p, "Build Default").clicked() {
                                            if let Some(bin) = docker.host.docker_bin.clone() {
                                                if let Err(e) = docker.image_op.start_build_default(
                                                    bin,
                                                    docker.host.data_dir.clone(),
                                                    modal.kind,
                                                ) {
                                                    *toast = Some(e);
                                                }
                                            }
                                        }
                                    });
                                } else {
                                    ui.add_enabled_ui(can_op, |ui| {
                                        if primary_button(ui, p, "Pull").clicked() {
                                            if let Some(bin) = docker.host.docker_bin.clone() {
                                                let target = modal.selected_docker_image.clone();
                                                if let Err(e) = docker.image_op.start_pull(bin, &target, Some(modal.kind)) {
                                                    *toast = Some(e);
                                                }
                                            }
                                        }
                                    });
                                }
                            });

                            // Pull custom image or Upload .tar archive directly inside modal
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut modal.docker_pull_input)
                                        .hint_text("Pull image (e.g. nginx:alpine)")
                                        .desired_width(170.0),
                                );
                                let can_op = docker.host.daemon_ready && !docker.image_op.active;
                                ui.add_enabled_ui(can_op, |ui| {
                                    if subtle_button(ui, p, "Pull", false).clicked() {
                                        if let Some(bin) = docker.host.docker_bin.clone() {
                                            let raw = modal.docker_pull_input.clone();
                                            match docker.image_op.start_pull(bin, &raw, Some(modal.kind)) {
                                                Ok(()) => modal.docker_pull_input.clear(),
                                                Err(e) => *toast = Some(e),
                                            }
                                        }
                                    }
                                    if subtle_button(ui, p, "Upload .tar…", file_picker.active).clicked() {
                                        if let Err(e) = file_picker.open(FilePickerContext::DockerTarAddNodeModal) {
                                            *toast = Some(e);
                                        }
                                    }
                                });
                            });

                            if let Some(err) = docker.host.daemon_error.clone() {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&err).size(10.5).color(p.readable_accent(p.warn)));
                                    if ui.small_button("Refresh").clicked() {
                                        docker.host.refresh();
                                    }
                                });
                            } else if docker.image_op.active {
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label(
                                        RichText::new(&docker.image_op.label)
                                            .size(11.0)
                                            .strong()
                                            .color(p.readable_accent(p.info)),
                                    );
                                });
                                if let Some(last) = docker.image_op.recent_logs().last() {
                                    ui.label(RichText::new(last).monospace().size(10.0).color(p.fg_dim));
                                }
                            } else if let Some(prof) = def_prof.filter(|_| selected_is_default) {
                                ui.label(RichText::new(prof.short_desc).size(10.5).color(p.readable_accent(p.accent)));
                            } else {
                                ui.label(
                                    RichText::new("Lightweight Linux container · Bridges eth1+ to L2 Fabric + host port forwarding")
                                        .size(10.5)
                                        .color(p.fg_muted),
                                );
                            }
                        });
                        ui.end_row();
                    } else {
                        ui.label("QEMU Disk Image:");
                        ui.vertical(|ui| {
                            if matching_imgs.is_empty() {
                                ui.label(
                                    RichText::new(format!("No {} image installed yet.", modal.kind.label()))
                                        .size(11.5)
                                        .color(p.warn),
                                );
                            } else {
                                let cur_label = matching_imgs
                                    .iter()
                                    .find(|i| Some(i.path.to_string_lossy().to_string()) == modal.selected_image_path)
                                    .map(|i| format!("{} ({} MB)", i.label, i.size_mb))
                                    .unwrap_or_else(|| "Choose image…".to_string());
                                egui::ComboBox::from_id_salt("add_node_qemu_img")
                                    .selected_text(cur_label)
                                    .width(290.0)
                                    .show_ui(ui, |ui| {
                                        for img in &matching_imgs {
                                            let pstr = img.path.to_string_lossy().to_string();
                                            let sel = modal.selected_image_path.as_deref() == Some(pstr.as_str());
                                            let lbl = if modal.kind.is_office_device() && img.kind != modal.kind {
                                                format!("[Linux Base] {} ({} MB)", img.label, img.size_mb)
                                            } else {
                                                format!("{} ({} MB)", img.label, img.size_mb)
                                            };
                                            if ui.selectable_label(sel, lbl).clicked() {
                                                modal.selected_image_path = Some(pstr);
                                                modal.ram_mb = img.recommended_ram_mb.max(256);
                                                modal.cpus = img.recommended_cpus;
                                                modal.ports = if modal.kind.is_office_device() {
                                                    modal.kind.default_ports()
                                                } else {
                                                    img.recommended_ports
                                                };
                                            }
                                        }
                                    });
                            }
                            ui.horizontal(|ui| {
                                if subtle_button(ui, p, "Upload / Browse .qcow2…", file_picker.active).clicked() {
                                    if let Err(e) = file_picker.open(FilePickerContext::AddNodeModal) {
                                        *toast = Some(e);
                                    }
                                }
                                let official_dl = match modal.kind {
                                    NodeKind::Router => Some(("Download Official…", "https://mikrotik.com/download")),
                                    NodeKind::WifiAp => Some(("Download Official…", "https://downloads.openwrt.org/")),
                                    NodeKind::Firewall => Some(("Download Official…", "https://opnsense.org/download/")),
                                    NodeKind::Server
                                    | NodeKind::Printer
                                    | NodeKind::Nas
                                    | NodeKind::IpCamera
                                    | NodeKind::IpPhone
                                    | NodeKind::Fingerprint => {
                                        Some(("Download Ubuntu Cloud…", "https://cloud-images.ubuntu.com/"))
                                    }
                                    NodeKind::Pc => Some(("Download Official…", "https://www.kali.org/get-kali/#kali-virtual-machines")),
                                    _ => None,
                                };
                                if let Some((lbl, url)) = official_dl {
                                    if subtle_button(ui, p, lbl, false)
                                        .on_hover_text(format!("Open official download page: {url}"))
                                        .clicked()
                                    {
                                        ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                                        *toast = Some(format!("Opened {url}"));
                                    }
                                }
                            });
                            if modal.kind.is_office_device() {
                                let hint = match modal.kind {
                                    NodeKind::Printer => {
                                        "Real Linux VM · Auto-forwards CUPS/IPP (:631), JetDirect (:9100), SSH (:22) + cloud-init"
                                    }
                                    NodeKind::Nas => {
                                        "Real Linux VM · Auto-attaches 3× 2 GB RAID bays (/dev/vdb–vdd) + SMB (:445), HTTP (:80), NFS (:2049)"
                                    }
                                    NodeKind::IpCamera => {
                                        "Real Linux VM · Auto-forwards RTSP (:554), ONVIF/HTTP (:8080), Web (:80), SSH (:22)"
                                    }
                                    NodeKind::IpPhone => {
                                        "Real Linux VM · Auto-forwards SIP TCP/UDP (:5060), SIP TLS (:5061), Web (:80), SSH (:22)"
                                    }
                                    NodeKind::Fingerprint => {
                                        "Real Linux VM · Auto-forwards Biometric (:4370), Attendance API (:8080), Web (:80), SSH (:22)"
                                    }
                                    _ => "Real QEMU VM mode",
                                };
                                ui.label(RichText::new(hint).size(10.5).color(p.readable_accent(p.accent)));
                            }
                        });
                        ui.end_row();
                    }
                }

                ui.label("Quantity:");
                ui.add(egui::DragValue::new(&mut modal.count).range(1..=10));
                ui.end_row();

                ui.label("Name:");
                ui.add(
                    egui::TextEdit::singleline(&mut modal.name_prefix)
                        .hint_text(format!("Auto ({}1, {}2…)", modal.kind.short_prefix(), modal.kind.short_prefix()))
                        .desired_width(290.0),
                );
                ui.end_row();

                ui.label("Ports:");
                ui.add(egui::DragValue::new(&mut modal.ports).range(1..=16));
                ui.end_row();

                if !is_real_vm || !is_pure_fabric {
                    ui.label("RAM (MB):");
                    ui.add(egui::DragValue::new(&mut modal.ram_mb).range(0..=16384).speed(32));
                    ui.end_row();

                    ui.label("vCPUs:");
                    ui.add(egui::DragValue::new(&mut modal.cpus).range(1..=8));
                    ui.end_row();
                }
            });

            ui.add_space(12.0);
            let can_add = if !is_real_vm || is_pure_fabric {
                true
            } else if is_docker_mode {
                validate_docker_image_ref(&modal.selected_docker_image).is_ok()
            } else {
                modal.selected_image_path.is_some()
            };
            ui.horizontal(|ui| {
                if ui.add_enabled(can_add, egui::Button::new(RichText::new("+ Add to Canvas").color(p.primary_fg).strong()).fill(p.primary).corner_radius(CornerRadius::same(7))).clicked() {
                    let base_x = 140.0 + ((lab.nodes.len() % 4) as f32) * 220.0;
                    let base_y = 110.0 + ((lab.nodes.len() / 4) as f32) * 145.0;
                    let chosen_img = modal.selected_image_path.as_ref().and_then(|pstr| {
                        qemu.host
                            .images
                            .iter()
                            .find(|i| i.path.to_string_lossy() == *pstr)
                            .cloned()
                    });
                    let chosen_docker = if is_docker_mode {
                        validate_docker_image_ref(&modal.selected_docker_image).ok()
                    } else {
                        None
                    };

                    for i in 0..modal.count {
                        let name = if modal.count == 1 && !modal.name_prefix.trim().is_empty() {
                            modal.name_prefix.trim().to_string()
                        } else {
                            lab.next_auto_name(modal.kind, &modal.name_prefix)
                        };
                        let nid = lab.add_node(
                            name,
                            modal.kind,
                            base_x + (i as f32) * 215.0,
                            base_y,
                            modal.ports,
                            if is_real_vm && is_pure_fabric { 0 } else { modal.ram_mb },
                            modal.cpus,
                        );
                        if is_real_vm {
                            if let Some(n) = lab.node_mut(nid) {
                                n.state = NodeState::Stopped;
                                n.cpu_pct = 0.0;
                                n.mem_used_mb = 0;
                                if let Some(dk_img) = &chosen_docker {
                                    n.docker_image = Some(dk_img.clone());
                                    n.vm_image_label = Some(format!("Docker · {dk_img}"));
                                    n.os_version = dk_img.clone();
                                } else if !is_pure_fabric {
                                    if let Some(img) = &chosen_img {
                                        n.vm_image_path = Some(img.path.to_string_lossy().to_string());
                                        n.vm_image_label = Some(img.label.clone());
                                        n.os_version = img.version.clone();
                                    }
                                }
                            }
                        }
                    }
                    let mode_tag = if is_docker_mode { " (Docker)" } else { "" };
                    *toast = Some(format!("Added {} {}{} node(s)", modal.count, modal.kind.label(), mode_tag));
                    modal.open = false;
                }
                if ui.button("Cancel").clicked() {
                    modal.open = false;
                }
            });
        });
    if !is_open {
        modal.open = false;
    }
}

/// Renders the "Change Engine / Image…" modal for an existing node on the canvas,
/// allowing instant switching between Built-in / Docker / Real QEMU without deleting cables.
#[allow(clippy::too_many_arguments)]
pub fn render_edit_engine_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    qemu: &QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    modal: &mut EditEngineModalState,
    file_picker: &mut AsyncFilePicker,
    toast: &mut Option<String>,
) -> Option<AppliedEngineChange> {
    if !modal.open {
        return None;
    }

    let matching_imgs = if modal.kind.supports_real_vm_office() {
        qemu.host.images_for_office_vm(modal.kind)
    } else {
        qemu.host.images_for_kind(modal.kind)
    };
    let is_docker_mode = modal.kind.supports_docker() && modal.engine_mode == DeviceEngineMode::Docker;
    let is_builtin_mode = (modal.kind == NodeKind::Switch && modal.use_fabric_switch)
        || (modal.kind.is_office_device() && modal.engine_mode == DeviceEngineMode::BuiltIn);

    if is_docker_mode && modal.selected_docker_image.trim().is_empty() {
        modal.selected_docker_image = default_docker_profile_for(modal.kind)
            .map(|pr| pr.image_tag.to_string())
            .unwrap_or_else(|| "alpine:latest".to_string());
    }
    if !is_docker_mode && !is_builtin_mode {
        let valid_sel = modal
            .selected_image_path
            .as_ref()
            .map(|p_str| matching_imgs.iter().any(|i| i.path.to_string_lossy() == *p_str))
            .unwrap_or(false);
        if !valid_sel {
            modal.selected_image_path = matching_imgs
                .first()
                .map(|i| i.path.to_string_lossy().to_string());
        }
    }

    let mut applied: Option<AppliedEngineChange> = None;
    let mut is_open = modal.open;
    let win_title = format!("Change Engine / Image — {}", modal.node_name);
    egui::Window::new(win_title)
        .id(egui::Id::new(("edit_engine_modal", modal.node_id)))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(470.0);
            ui.label(
                RichText::new("Switch runtime engine or disk image while keeping all cables and interfaces intact. Running nodes will be stopped automatically.")
                    .size(11.5)
                    .color(p.fg_muted),
            );
            ui.add_space(8.0);

            egui::Grid::new("edit_engine_grid").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
                ui.label("Device:");
                ui.label(
                    RichText::new(format!("{} ({})", modal.node_name, modal.kind.label()))
                        .strong()
                        .color(p.fg),
                );
                ui.end_row();

                if modal.kind.supports_docker() || modal.kind.supports_real_vm_office() {
                    ui.label("Engine Mode:");
                    ui.horizontal(|ui| {
                        if modal.kind.is_office_device()
                            && subtle_button(
                                ui,
                                p,
                                "Built-in (0 MB)",
                                modal.engine_mode == DeviceEngineMode::BuiltIn,
                            )
                            .clicked()
                        {
                            modal.engine_mode = DeviceEngineMode::BuiltIn;
                            modal.ram_mb = 0;
                            modal.cpus = 1;
                        }
                        if modal.kind.supports_docker()
                            && subtle_button(
                                ui,
                                p,
                                "Docker (Light)",
                                modal.engine_mode == DeviceEngineMode::Docker,
                            )
                            .clicked()
                        {
                            modal.engine_mode = DeviceEngineMode::Docker;
                            if let Some(prof) = default_docker_profile_for(modal.kind) {
                                if modal.selected_docker_image.trim().is_empty() {
                                    modal.selected_docker_image = prof.image_tag.to_string();
                                }
                                modal.ram_mb = prof.recommended_ram_mb;
                                modal.cpus = prof.recommended_cpus;
                            }
                        }
                        if subtle_button(
                            ui,
                            p,
                            "Real QEMU VM",
                            modal.engine_mode == DeviceEngineMode::RealQemu,
                        )
                        .clicked()
                        {
                            modal.engine_mode = DeviceEngineMode::RealQemu;
                            if let Some(first) = matching_imgs.first() {
                                modal.selected_image_path = Some(first.path.to_string_lossy().to_string());
                                modal.ram_mb = first.recommended_ram_mb.max(256);
                                modal.cpus = first.recommended_cpus;
                            } else {
                                modal.ram_mb = modal.kind.default_ram_mb().max(256);
                            }
                        }
                    });
                    ui.end_row();
                }

                if modal.kind == NodeKind::Switch {
                    ui.label("Switch Mode:");
                    let cur_sw_label = if modal.use_fabric_switch {
                        "Virtual Switch (Built-in, 0 MB)".to_string()
                    } else {
                        matching_imgs
                            .iter()
                            .find(|i| Some(i.path.to_string_lossy().to_string()) == modal.selected_image_path)
                            .map(|i| format!("{} ({} MB)", i.label, i.size_mb))
                            .unwrap_or_else(|| "Select switch disk image…".to_string())
                    };
                    egui::ComboBox::from_id_salt("edit_eng_sw_img")
                        .selected_text(cur_sw_label)
                        .width(290.0)
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_label(modal.use_fabric_switch, "Virtual Switch (Built-in, 0 MB)")
                                .clicked()
                            {
                                modal.use_fabric_switch = true;
                                modal.engine_mode = DeviceEngineMode::BuiltIn;
                                modal.selected_image_path = None;
                                modal.ram_mb = 0;
                            }
                            for img in &matching_imgs {
                                let pstr = img.path.to_string_lossy().to_string();
                                let sel = !modal.use_fabric_switch
                                    && modal.selected_image_path.as_deref() == Some(pstr.as_str());
                                if ui.selectable_label(sel, format!("{} ({} MB)", img.label, img.size_mb)).clicked() {
                                    modal.use_fabric_switch = false;
                                    modal.engine_mode = DeviceEngineMode::RealQemu;
                                    modal.selected_image_path = Some(pstr);
                                    modal.ram_mb = img.recommended_ram_mb;
                                    modal.cpus = img.recommended_cpus;
                                }
                            }
                        });
                    ui.end_row();
                } else if is_builtin_mode {
                    ui.label("Runtime:");
                    soft_badge(ui, p, "Built-in Protocol Engine (0 MB, Instant)", p.accent);
                    ui.end_row();
                } else if is_docker_mode {
                    ui.label("Docker Image:");
                    ui.vertical(|ui| {
                        let def_prof = default_docker_profile_for(modal.kind);
                        let selected_is_default = def_prof
                            .map(|pr| pr.image_tag == modal.selected_docker_image.trim())
                            .unwrap_or(false);
                        let selected_ready = docker.host.has_image(&modal.selected_docker_image);

                        ui.horizontal(|ui| {
                            let cur_lbl = if modal.selected_docker_image.trim().is_empty() {
                                "Select Docker image…".to_string()
                            } else {
                                modal.selected_docker_image.clone()
                            };
                            egui::ComboBox::from_id_salt("edit_eng_docker_img")
                                .selected_text(cur_lbl)
                                .width(235.0)
                                .show_ui(ui, |ui| {
                                    if let Some(prof) = def_prof {
                                        ui.label(
                                            RichText::new("LAB-ING DEFAULT (REALISTIC DEVICE)")
                                                .size(9.5)
                                                .strong()
                                                .color(p.fg_dim),
                                        );
                                        let st_tag = if docker.host.has_image(prof.image_tag) {
                                            "Ready"
                                        } else {
                                            "Build Needed"
                                        };
                                        let sel = modal.selected_docker_image == prof.image_tag;
                                        if ui
                                            .selectable_label(sel, format!("{} [{}]", prof.image_tag, st_tag))
                                            .on_hover_text(prof.display_name)
                                            .clicked()
                                        {
                                            modal.selected_docker_image = prof.image_tag.to_string();
                                            modal.ram_mb = prof.recommended_ram_mb;
                                            modal.cpus = prof.recommended_cpus;
                                        }
                                    }
                                    ui.separator();
                                    ui.label(
                                        RichText::new("SUGGESTED IMAGES")
                                            .size(9.5)
                                            .strong()
                                            .color(p.fg_dim),
                                    );
                                    for (img_ref, desc) in suggested_upstream_docker_images(modal.kind) {
                                        let st_tag = if docker.host.has_image(img_ref) { "Ready" } else { "Pull" };
                                        let sel = modal.selected_docker_image == *img_ref;
                                        if ui
                                            .selectable_label(sel, format!("{img_ref} [{st_tag}] — {desc}"))
                                            .clicked()
                                        {
                                            modal.selected_docker_image = (*img_ref).to_string();
                                        }
                                    }
                                    if !docker.host.custom_images.is_empty() {
                                        ui.separator();
                                        ui.label(
                                            RichText::new("ADDED VIA LAB-ING")
                                                .size(9.5)
                                                .strong()
                                                .color(p.fg_dim),
                                        );
                                        for img_ref in &docker.host.custom_images {
                                            let st_tag = if docker.host.has_image(img_ref) { "Ready" } else { "Pull" };
                                            let sel = modal.selected_docker_image == *img_ref;
                                            if ui.selectable_label(sel, format!("{img_ref} [{st_tag}]")).clicked() {
                                                modal.selected_docker_image = img_ref.clone();
                                            }
                                        }
                                    }
                                });

                            let can_op = docker.host.daemon_ready && !docker.image_op.active;
                            if selected_ready {
                                soft_badge(ui, p, "Ready", p.accent);
                            } else if selected_is_default {
                                ui.add_enabled_ui(can_op, |ui| {
                                    if primary_button(ui, p, "Build Default").clicked() {
                                        if let Some(bin) = docker.host.docker_bin.clone() {
                                            if let Err(e) = docker.image_op.start_build_default(
                                                bin,
                                                docker.host.data_dir.clone(),
                                                modal.kind,
                                            ) {
                                                *toast = Some(e);
                                            }
                                        }
                                    }
                                });
                            } else {
                                ui.add_enabled_ui(can_op, |ui| {
                                    if primary_button(ui, p, "Pull").clicked() {
                                        if let Some(bin) = docker.host.docker_bin.clone() {
                                            let target = modal.selected_docker_image.clone();
                                            if let Err(e) = docker.image_op.start_pull(bin, &target, Some(modal.kind)) {
                                                *toast = Some(e);
                                            }
                                        }
                                    }
                                });
                            }
                        });

                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut modal.docker_pull_input)
                                    .hint_text("Pull custom image…")
                                    .desired_width(170.0),
                            );
                            let can_op = docker.host.daemon_ready && !docker.image_op.active;
                            ui.add_enabled_ui(can_op, |ui| {
                                if subtle_button(ui, p, "Pull", false).clicked() {
                                    if let Some(bin) = docker.host.docker_bin.clone() {
                                        let raw = modal.docker_pull_input.clone();
                                        match docker.image_op.start_pull(bin, &raw, Some(modal.kind)) {
                                            Ok(()) => modal.docker_pull_input.clear(),
                                            Err(e) => *toast = Some(e),
                                        }
                                    }
                                }
                                if subtle_button(ui, p, "Upload .tar…", file_picker.active).clicked() {
                                    if let Err(e) = file_picker.open(FilePickerContext::EditEngineDockerTar) {
                                        *toast = Some(e);
                                    }
                                }
                            });
                        });

                        if docker.image_op.active {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(
                                    RichText::new(&docker.image_op.label)
                                        .size(11.0)
                                        .strong()
                                        .color(p.readable_accent(p.info)),
                                );
                            });
                        }
                    });
                    ui.end_row();
                } else {
                    ui.label("QEMU Disk Image:");
                    ui.vertical(|ui| {
                        if matching_imgs.is_empty() {
                            ui.label(
                                RichText::new(format!("No {} image installed yet.", modal.kind.label()))
                                    .size(11.5)
                                    .color(p.warn),
                            );
                        } else {
                            let cur_lbl = matching_imgs
                                .iter()
                                .find(|i| Some(i.path.to_string_lossy().to_string()) == modal.selected_image_path)
                                .map(|i| format!("{} ({} MB)", i.label, i.size_mb))
                                .unwrap_or_else(|| "Choose image…".to_string());
                            egui::ComboBox::from_id_salt("edit_eng_qemu_img")
                                .selected_text(cur_lbl)
                                .width(290.0)
                                .show_ui(ui, |ui| {
                                    for img in &matching_imgs {
                                        let pstr = img.path.to_string_lossy().to_string();
                                        let sel = modal.selected_image_path.as_deref() == Some(pstr.as_str());
                                        if ui
                                            .selectable_label(sel, format!("{} ({} MB)", img.label, img.size_mb))
                                            .clicked()
                                        {
                                            modal.selected_image_path = Some(pstr);
                                            modal.ram_mb = img.recommended_ram_mb.max(256);
                                            modal.cpus = img.recommended_cpus;
                                        }
                                    }
                                });
                        }
                        if subtle_button(ui, p, "Upload / Browse .qcow2…", file_picker.active).clicked() {
                            if let Err(e) = file_picker.open(FilePickerContext::EditEngineQemu) {
                                *toast = Some(e);
                            }
                        }
                    });
                    ui.end_row();
                }

                if !is_builtin_mode {
                    ui.label("RAM (MB):");
                    ui.add(egui::DragValue::new(&mut modal.ram_mb).range(64..=16384).speed(32));
                    ui.end_row();

                    ui.label("vCPUs:");
                    ui.add(egui::DragValue::new(&mut modal.cpus).range(1..=8));
                    ui.end_row();
                }
            });

            ui.add_space(12.0);
            let can_apply = if is_builtin_mode {
                true
            } else if is_docker_mode {
                validate_docker_image_ref(&modal.selected_docker_image).is_ok()
            } else {
                modal.selected_image_path.is_some()
            };
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        can_apply,
                        egui::Button::new(RichText::new("Apply Changes").color(p.primary_fg).strong())
                            .fill(p.primary)
                            .corner_radius(CornerRadius::same(7)),
                    )
                    .clicked()
                {
                    if is_builtin_mode {
                        applied = Some(AppliedEngineChange {
                            node_id: modal.node_id,
                            engine_mode: DeviceEngineMode::BuiltIn,
                            vm_image_path: None,
                            vm_image_label: None,
                            docker_image: None,
                            os_version: modal.kind.label().to_string(),
                            ram_mb: 0,
                            cpus: 1,
                        });
                    } else if is_docker_mode {
                        if let Ok(dk) = validate_docker_image_ref(&modal.selected_docker_image) {
                            applied = Some(AppliedEngineChange {
                                node_id: modal.node_id,
                                engine_mode: DeviceEngineMode::Docker,
                                vm_image_path: None,
                                vm_image_label: Some(format!("Docker · {dk}")),
                                docker_image: Some(dk.clone()),
                                os_version: dk,
                                ram_mb: modal.ram_mb.max(64),
                                cpus: modal.cpus.max(1),
                            });
                        }
                    } else if let Some(pstr) = &modal.selected_image_path {
                        let img = qemu
                            .host
                            .images
                            .iter()
                            .find(|i| i.path.to_string_lossy() == *pstr);
                        applied = Some(AppliedEngineChange {
                            node_id: modal.node_id,
                            engine_mode: DeviceEngineMode::RealQemu,
                            vm_image_path: Some(pstr.clone()),
                            vm_image_label: img.map(|i| i.label.clone()),
                            docker_image: None,
                            os_version: img
                                .map(|i| i.version.clone())
                                .unwrap_or_else(|| "QEMU".to_string()),
                            ram_mb: modal.ram_mb.max(128),
                            cpus: modal.cpus.max(1),
                        });
                    }
                    modal.open = false;
                }
                if ui.button("Cancel").clicked() {
                    modal.open = false;
                }
            });
        });

    if !is_open {
        modal.open = false;
    }
    applied
}

/// Renders Link Quality (Impairment) modal.
pub fn render_impair_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    modal: &mut LinkImpairModalState,
    toast: &mut Option<String>,
) {
    if !modal.open {
        return;
    }
    let mut is_open = modal.open;
    egui::Window::new("Link Quality (Delay / Jitter / Loss)")
        .id(egui::Id::new("impair_modal"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(340.0);
            egui::Grid::new("impair_grid").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
                ui.label("Latency Delay (ms):");
                ui.add(egui::Slider::new(&mut modal.delay_ms, 0..=500));
                ui.end_row();
                ui.label("Jitter (ms):");
                ui.add(egui::Slider::new(&mut modal.jitter_ms, 0..=100));
                ui.end_row();
                ui.label("Packet Loss (%):");
                ui.add(egui::Slider::new(&mut modal.loss_pct, 0.0..=50.0));
                ui.end_row();
                ui.label("Bandwidth Cap (Mbps):");
                ui.add(egui::Slider::new(&mut modal.bandwidth_mbps, 1..=1000));
                ui.end_row();
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if primary_button(ui, p, "Apply Impairment").clicked() {
                    if let Some(link) = lab.link_mut(modal.link_id) {
                        link.impairment = LinkImpairment {
                            delay_ms: modal.delay_ms,
                            jitter_ms: modal.jitter_ms,
                            loss_pct: modal.loss_pct,
                            bandwidth_mbps: modal.bandwidth_mbps,
                        };
                    }
                    *toast = Some("Link impairment updated".to_string());
                    modal.open = false;
                }
                if subtle_button(ui, p, "Clear All", false).clicked() {
                    if let Some(link) = lab.link_mut(modal.link_id) {
                        link.impairment = LinkImpairment::default();
                    }
                    *toast = Some("Link impairment removed".to_string());
                    modal.open = false;
                }
            });
        });
    if !is_open {
        modal.open = false;
    }
}

/// Renders Quick Node IP/OSPF Config Modal.
pub fn render_quick_config_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    modal: &mut QuickConfigModalState,
    toast: &mut Option<String>,
) {
    if !modal.open {
        return;
    }
    let node_name = lab.node(modal.node_id).map(|n| n.name.clone()).unwrap_or_else(|| "Device".into());
    let is_router = lab.node(modal.node_id).map(|n| n.kind.is_l3_router()).unwrap_or(false);
    let mut is_open = modal.open;

    egui::Window::new(format!("Configure {} — IP & Routing", node_name))
        .id(egui::Id::new("quick_cfg_modal"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(true)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(400.0);
            ui.label(RichText::new("INTERFACES").size(11.0).strong().color(p.fg_dim));
            ui.separator();
            egui::Grid::new("qcfg_ifs").num_columns(3).spacing([10.0, 6.0]).show(ui, |ui| {
                for (port, ip, en) in &mut modal.port_ips {
                    ui.label(RichText::new(port.as_str()).monospace().strong());
                    ui.add(
                        egui::TextEdit::singleline(ip)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("e.g. 10.10.0.1/30")
                            .desired_width(190.0),
                    );
                    ui.checkbox(en, "UP");
                    ui.end_row();
                }
            });

            ui.add_space(8.0);
            ui.label(RichText::new("ROUTING").size(11.0).strong().color(p.fg_dim));
            ui.separator();
            egui::Grid::new("qcfg_rt").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                ui.label("Default Gateway:");
                ui.add(
                    egui::TextEdit::singleline(&mut modal.default_gw)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("e.g. 192.168.10.1")
                        .desired_width(190.0),
                );
                ui.end_row();
                if is_router {
                    ui.label("Loopback (lo0):");
                    ui.add(
                        egui::TextEdit::singleline(&mut modal.loopback)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("e.g. 10.255.255.1/32")
                            .desired_width(190.0),
                    );
                    ui.end_row();
                    ui.label("OSPF Routing:");
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut modal.ospf_enabled, "Enable");
                        ui.label("Area:");
                        ui.add(egui::TextEdit::singleline(&mut modal.ospf_area).desired_width(90.0));
                    });
                    ui.end_row();
                    ui.label("NAT Masquerade:");
                    ui.checkbox(&mut modal.nat_masquerade, "Masquerade outbound traffic");
                    ui.end_row();
                }
            });

            if let Some(err) = &modal.error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).color(p.danger).size(12.0));
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if primary_button(ui, p, "Save Changes").clicked() {
                    let mut bad = None;
                    for (port, ip, _) in &modal.port_ips {
                        if !ip.trim().is_empty() && Ipv4Cidr::parse(ip).is_none() {
                            bad = Some(format!("Invalid IPv4/CIDR on {port}: '{ip}'"));
                            break;
                        }
                    }
                    if bad.is_none() && !modal.default_gw.trim().is_empty() && parse_ipv4(&modal.default_gw).is_none() {
                        bad = Some(format!("Invalid default gateway IPv4: '{}'", modal.default_gw));
                    }
                    if bad.is_none() && !modal.loopback.trim().is_empty() && Ipv4Cidr::parse(&modal.loopback).is_none() {
                        bad = Some(format!("Invalid loopback CIDR: '{}'", modal.loopback));
                    }
                    if let Some(msg) = bad {
                        modal.error = Some(msg);
                    } else if let Some(n) = lab.node_mut(modal.node_id) {
                        for (port, ip, en) in &modal.port_ips {
                            if let Some(iface) = n.interface_mut(port) {
                                iface.ip_cidr = if ip.trim().is_empty() { None } else { Some(ip.trim().to_string()) };
                                iface.enabled = *en;
                            }
                        }
                        n.default_gateway = if modal.default_gw.trim().is_empty() {
                            None
                        } else {
                            Some(modal.default_gw.trim().to_string())
                        };
                        n.loopback_ip = if modal.loopback.trim().is_empty() {
                            None
                        } else {
                            Some(modal.loopback.trim().to_string())
                        };
                        n.ospf_enabled = modal.ospf_enabled;
                        n.ospf_area = modal.ospf_area.trim().to_string();
                        n.nat_masquerade = modal.nat_masquerade;
                        *toast = Some(format!("Updated configuration on {}", n.name));
                        modal.open = false;
                    }
                }
                if ui.button("Cancel").clicked() {
                    modal.open = false;
                }
            });
        });
    if !is_open {
        modal.open = false;
    }
}

pub struct SimDesktopState {
    pub node_id: u32,
    pub open: bool,
    pub active_app: SimDesktopApp,
    pub browser_url: String,
    pub browser_output: Vec<String>,
    pub ping_target: String,
    pub ping_output: Vec<String>,
    pub ip_draft: String,
    pub gw_draft: String,
    pub term_input: String,
    pub term_lines: Vec<String>,
    // Office Print & NAS client state
    pub selected_printer_id: Option<u32>,
    pub print_doc_title: String,
    pub print_doc_body: String,
    pub print_feedback: String,
    pub selected_nas_id: Option<u32>,
    pub nas_file_name: String,
    pub nas_file_body: String,
    pub nas_feedback: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimDesktopApp {
    Browser,
    OfficeApps,
    Network,
    Ping,
    Terminal,
}

impl SimDesktopState {
    pub fn new(node: &Node) -> Self {
        let cur_ip = node
            .interfaces
            .first()
            .and_then(|i| i.ip_cidr.clone())
            .unwrap_or_default();
        let cur_gw = node.default_gateway.clone().unwrap_or_default();
        Self {
            node_id: node.id,
            open: true,
            active_app: SimDesktopApp::Browser,
            browser_url: "8.8.8.8".to_string(),
            browser_output: vec![
                "Lab-ing Virtual PC Desktop Browser".to_string(),
                "Enter any lab IP, device name, or 8.8.8.8 and press Go to test connectivity.".to_string(),
            ],
            ping_target: "8.8.8.8".to_string(),
            ping_output: Vec::new(),
            ip_draft: cur_ip,
            gw_draft: cur_gw,
            term_input: String::new(),
            term_lines: vec![
                format!("{} — Lab-ing Virtual PC Desktop", node.name),
                "Type 'help', 'show ip', 'ip dhcp', 'ping <host>', or 'trace <host>'.".to_string(),
            ],
            selected_printer_id: None,
            print_doc_title: "Laporan-Harian.pdf".to_string(),
            print_doc_body: format!("Dokumen dicetak langsung dari Desktop {}.", node.name),
            print_feedback: String::new(),
            selected_nas_id: None,
            nas_file_name: format!("backup-{}.txt", node.name.to_lowercase()),
            nas_file_body: format!("File kerja kantor diunggah dari Desktop {}.", node.name),
            nas_feedback: String::new(),
        }
    }
}

/// Renders a true separate OS pop-up window for Simulated Virtual PC Desktop GUI mode.
pub fn render_sim_desktop_popup(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    office_mgr: &mut OfficeDeviceManager,
    desk: &mut Option<SimDesktopState>,
    workspace_dirty: &mut bool,
) {
    let Some(state) = desk.as_mut() else {
        return;
    };
    if !state.open {
        *desk = None;
        return;
    }
    let Some(node_snap) = lab.node(state.node_id).cloned() else {
        *desk = None;
        return;
    };

    let vp_id = egui::ViewportId::from_hash_of(("labing_pc_desktop", state.node_id));
    let vp_builder = egui::ViewportBuilder::default()
        .with_title(format!("Lab-ing Desktop — {} (Virtual PC GUI)", node_snap.name))
        .with_inner_size([860.0, 560.0])
        .with_min_inner_size([640.0, 420.0]);

    let mut close_now = false;
    ctx.show_viewport_immediate(vp_id, vp_builder, |vp_ctx, _class| {
        if vp_ctx.input(|i| i.viewport().close_requested()) {
            close_now = true;
            return;
        }

        let is_kali = node_snap.os_version.to_lowercase().contains("kali")
            || node_snap
                .vm_image_label
                .as_deref()
                .map(|s| s.to_lowercase().contains("kali"))
                .unwrap_or(false);
        let desk_badge = if is_kali {
            "Kali Desktop"
        } else if !node_snap.os_version.is_empty() {
            node_snap.os_version.as_str()
        } else {
            "Virtual PC"
        };
        let shell_user = if is_kali { "kali" } else { "user" };

        // Dark desktop taskbar
        egui::TopBottomPanel::top("sim_desk_bar")
            .exact_height(38.0)
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(0x0D, 0x13, 0x22))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(0x23, 0x2F, 0x47)))
                    .inner_margin(Margin::symmetric(12, 6)),
            )
            .show(vp_ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    badge(ui, desk_badge, p.primary, p.tint(p.primary, 36));
                    ui.label(RichText::new(&node_snap.name).strong().color(Color32::WHITE));
                    ui.separator();
                    for (app_kind, lbl) in [
                        (SimDesktopApp::Browser, "Web Browser"),
                        (SimDesktopApp::OfficeApps, "Office Print & NAS"),
                        (SimDesktopApp::Network, "Network Manager"),
                        (SimDesktopApp::Ping, "Ping & Trace"),
                        (SimDesktopApp::Terminal, "Terminal"),
                    ] {
                        let act = state.active_app == app_kind;
                        let btn = egui::Button::new(
                            RichText::new(lbl)
                                .size(12.0)
                                .strong()
                                .color(if act { Color32::WHITE } else { Color32::from_rgb(0x9A, 0xA8, 0xC2) }),
                        )
                        .fill(if act { p.primary } else { Color32::TRANSPARENT })
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(6));
                        if ui.add(btn).clicked() {
                            state.active_app = app_kind;
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let ip_lbl = node_snap
                            .interfaces
                            .first()
                            .and_then(|i| i.ip_cidr.as_deref())
                            .unwrap_or("No IP");
                        badge(ui, ip_lbl, p.accent, p.tint(p.accent, 30));
                    });
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(0x11, 0x18, 0x27))
                    .inner_margin(Margin::same(18)),
            )
            .show(vp_ctx, |ui| {
                let dark_p = ThemePalette::for_mode(ThemeMode::Night);
                match state.active_app {
                    SimDesktopApp::Browser => {
                        card_frame(&dark_p).show(ui, |ui| {
                            ui.label(RichText::new("Virtual PC Web Browser").size(15.0).strong().color(dark_p.fg));
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("URL / Host:").color(dark_p.fg_muted));
                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut state.browser_url)
                                        .desired_width(ui.available_width() - 90.0),
                                );
                                let enter = resp.lost_focus() && vp_ctx.input(|i| i.key_pressed(egui::Key::Enter));
                                if primary_button(ui, &dark_p, "Go").clicked() || enter {
                                    let cmd = format!("web {}", state.browser_url.trim());
                                    state.browser_output = execute_console_command(lab, state.node_id, &cmd);
                                }
                            });
                            ui.add_space(10.0);
                            egui::Frame::new()
                                .fill(dark_p.term_bg)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(12))
                                .show(ui, |ui| {
                                    ui.set_min_size(egui::vec2(ui.available_width(), 320.0));
                                    for line in &state.browser_output {
                                        ui.label(RichText::new(line).monospace().size(12.5).color(dark_p.term_fg));
                                    }
                                });
                        });
                    }
                    SimDesktopApp::OfficeApps => {
                        let printers: Vec<(u32, String, Option<String>, bool)> = lab
                            .nodes
                            .iter()
                            .filter(|n| n.kind == NodeKind::Printer)
                            .map(|n| (n.id, n.name.clone(), n.first_ip(), n.state == NodeState::Running))
                            .collect();
                        let nas_list: Vec<(u32, String, Option<String>, bool)> = lab
                            .nodes
                            .iter()
                            .filter(|n| n.kind == NodeKind::Nas)
                            .map(|n| (n.id, n.name.clone(), n.first_ip(), n.state == NodeState::Running))
                            .collect();

                        // Clear stale Printer/NAS selections if those devices were deleted from the lab
                        if let Some(pid) = state.selected_printer_id {
                            if !printers.iter().any(|(id, _, _, _)| *id == pid) {
                                state.selected_printer_id = printers.first().map(|(id, _, _, _)| *id);
                            }
                        }
                        if let Some(nid) = state.selected_nas_id {
                            if !nas_list.iter().any(|(id, _, _, _)| *id == nid) {
                                state.selected_nas_id = nas_list.first().map(|(id, _, _, _)| *id);
                            }
                        }

                        ui.columns(2, |cols| {
                            // Left: Print to Network Printer
                            card_frame(&dark_p).show(&mut cols[0], |ui| {
                                ui.label(RichText::new("Network Printer Client").size(15.0).strong().color(dark_p.fg));
                                ui.add_space(6.0);
                                if printers.is_empty() {
                                    ui.label(RichText::new("No Network Printer in this lab yet. Add one from '+ Device'.").color(dark_p.fg_dim));
                                } else {
                                    if state.selected_printer_id.is_none() {
                                        state.selected_printer_id = Some(printers[0].0);
                                    }
                                    let cur_prn = state
                                        .selected_printer_id
                                        .and_then(|id| printers.iter().find(|x| x.0 == id))
                                        .map(|(_, nm, ip, up)| format!("{nm} ({}, {})", ip.as_deref().unwrap_or("no IP"), if *up { "Online" } else { "Off" }))
                                        .unwrap_or_else(|| "Select printer".to_string());
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new("Printer:").color(dark_p.fg_muted));
                                        egui::ComboBox::from_id_salt("desk_prn_sel")
                                            .selected_text(cur_prn)
                                            .width(210.0)
                                            .show_ui(ui, |ui| {
                                                for (pid, nm, ip, up) in &printers {
                                                    ui.selectable_value(
                                                        &mut state.selected_printer_id,
                                                        Some(*pid),
                                                        format!("{nm} ({}, {})", ip.as_deref().unwrap_or("no IP"), if *up { "Online" } else { "Off" }),
                                                    );
                                                }
                                            });
                                    });
                                    ui.add_space(6.0);
                                    ui.label(RichText::new("Document Title:").size(11.5).color(dark_p.fg_muted));
                                    ui.add(egui::TextEdit::singleline(&mut state.print_doc_title).desired_width(f32::INFINITY));
                                    ui.add_space(4.0);
                                    ui.label(RichText::new("Document Content:").size(11.5).color(dark_p.fg_muted));
                                    ui.add(egui::TextEdit::multiline(&mut state.print_doc_body).desired_rows(5).desired_width(f32::INFINITY));
                                    ui.add_space(8.0);
                                    if primary_button(ui, &dark_p, "Print Over Network").clicked() {
                                        if let Some(pid) = state.selected_printer_id {
                                            if let Some(pnode) = lab.node(pid).cloned() {
                                                if pnode.state != NodeState::Running {
                                                    state.print_feedback = format!("Error: {} is powered off.", pnode.name);
                                                } else {
                                                    let reachable = match pnode.first_ip() {
                                                        Some(ip) => simulate_ping(lab, state.node_id, &ip, 1).success,
                                                        None => true,
                                                    };
                                                    if !reachable {
                                                        state.print_feedback = format!("Network error: {} is unreachable (check IP/routing).", pnode.name);
                                                    } else {
                                                        let prn_arc = office_mgr.ensure_state(&pnode);
                                                        if let Ok(mut pst) = prn_arc.lock() {
                                                            pst.running = true;
                                                            let src = node_snap
                                                                .first_ip()
                                                                .map(|ip| format!("{} ({ip})", node_snap.name))
                                                                .unwrap_or_else(|| node_snap.name.clone());
                                                            pst.queue_print_job(
                                                                state.print_doc_title.clone(),
                                                                src,
                                                                state.print_doc_body.clone(),
                                                            );
                                                            let st_txt = pst.print_jobs.first().map(|j| j.status.clone()).unwrap_or_default();
                                                            state.print_feedback = format!("Sent to {} — Status: {st_txt}", pnode.name);
                                                        }
                                                        *workspace_dirty = true;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if !state.print_feedback.is_empty() {
                                        ui.add_space(6.0);
                                        ui.label(RichText::new(&state.print_feedback).size(11.5).color(dark_p.info));
                                    }
                                }
                            });

                            // Right: Upload File to NAS Storage
                            card_frame(&dark_p).show(&mut cols[1], |ui| {
                                ui.label(RichText::new("NAS Shared Storage Client").size(15.0).strong().color(dark_p.fg));
                                ui.add_space(6.0);
                                if nas_list.is_empty() {
                                    ui.label(RichText::new("No NAS Storage in this lab yet. Add one from '+ Device'.").color(dark_p.fg_dim));
                                } else {
                                    if state.selected_nas_id.is_none() {
                                        state.selected_nas_id = Some(nas_list[0].0);
                                    }
                                    let cur_nas = state
                                        .selected_nas_id
                                        .and_then(|id| nas_list.iter().find(|x| x.0 == id))
                                        .map(|(_, nm, ip, up)| format!("{nm} ({}, {})", ip.as_deref().unwrap_or("no IP"), if *up { "Online" } else { "Off" }))
                                        .unwrap_or_else(|| "Select NAS".to_string());
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new("NAS Server:").color(dark_p.fg_muted));
                                        egui::ComboBox::from_id_salt("desk_nas_sel")
                                            .selected_text(cur_nas)
                                            .width(200.0)
                                            .show_ui(ui, |ui| {
                                                for (nid, nm, ip, up) in &nas_list {
                                                    ui.selectable_value(
                                                        &mut state.selected_nas_id,
                                                        Some(*nid),
                                                        format!("{nm} ({}, {})", ip.as_deref().unwrap_or("no IP"), if *up { "Online" } else { "Off" }),
                                                    );
                                                }
                                            });
                                    });
                                    ui.add_space(6.0);
                                    ui.label(RichText::new("Filename (saves to /office-docs):").size(11.5).color(dark_p.fg_muted));
                                    ui.add(egui::TextEdit::singleline(&mut state.nas_file_name).desired_width(f32::INFINITY));
                                    ui.add_space(4.0);
                                    ui.label(RichText::new("File Content:").size(11.5).color(dark_p.fg_muted));
                                    ui.add(egui::TextEdit::multiline(&mut state.nas_file_body).desired_rows(5).desired_width(f32::INFINITY));
                                    ui.add_space(8.0);
                                    if primary_button(ui, &dark_p, "Upload to NAS").clicked() {
                                        if let Some(nid) = state.selected_nas_id {
                                            if let Some(nnode) = lab.node(nid).cloned() {
                                                if nnode.state != NodeState::Running {
                                                    state.nas_feedback = format!("Error: {} is powered off.", nnode.name);
                                                } else {
                                                    let reachable = match nnode.first_ip() {
                                                        Some(ip) => simulate_ping(lab, state.node_id, &ip, 1).success,
                                                        None => true,
                                                    };
                                                    if !reachable {
                                                        state.nas_feedback = format!("Network error: {} is unreachable (check IP/routing).", nnode.name);
                                                    } else {
                                                        let fname = state.nas_file_name.trim().to_string();
                                                        if fname.is_empty() {
                                                            state.nas_feedback = "Please enter a filename.".to_string();
                                                        } else {
                                                            let nas_arc = office_mgr.ensure_state(&nnode);
                                                            if let Ok(mut nst) = nas_arc.lock() {
                                                                nst.running = true;
                                                                let sz = ((state.nas_file_body.len() / 1024) as u32).max(1);
                                                                nst.nas_files.retain(|f| !(f.folder == "/office-docs" && f.name == fname));
                                                                nst.nas_files.insert(
                                                                    0,
                                                                    NasFile {
                                                                        folder: "/office-docs".to_string(),
                                                                        name: fname.clone(),
                                                                        size_kb: sz,
                                                                        content: state.nas_file_body.clone(),
                                                                        uploaded_by: node_snap.name.clone(),
                                                                    },
                                                                );
                                                                nst.pulse_activity("SYNC", ActivityTone::Success);
                                                                nst.push_log(format!("SMB Upload: /office-docs/{fname} from {}", node_snap.name));
                                                                state.nas_feedback = format!("Uploaded /office-docs/{fname} to {}!", nnode.name);
                                                            }
                                                            *workspace_dirty = true;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if !state.nas_feedback.is_empty() {
                                        ui.add_space(6.0);
                                        ui.label(RichText::new(&state.nas_feedback).size(11.5).color(dark_p.accent));
                                    }
                                }
                            });
                        });
                    }
                    SimDesktopApp::Network => {
                        card_frame(&dark_p).show(ui, |ui| {
                            ui.label(RichText::new("Network Manager (eth1)").size(15.0).strong().color(dark_p.fg));
                            ui.add_space(8.0);
                            egui::Grid::new("sim_desk_net").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
                                ui.label(RichText::new("IPv4 / CIDR:").color(dark_p.fg_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.ip_draft)
                                        .hint_text("e.g. 192.168.10.10/24")
                                        .desired_width(240.0),
                                );
                                ui.end_row();
                                ui.label(RichText::new("Default Gateway:").color(dark_p.fg_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.gw_draft)
                                        .hint_text("e.g. 192.168.10.1")
                                        .desired_width(240.0),
                                );
                                ui.end_row();
                            });
                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                if primary_button(ui, &dark_p, "Apply Static IP").clicked() {
                                    let cmd = if state.gw_draft.trim().is_empty() {
                                        format!("ip {}", state.ip_draft.trim())
                                    } else {
                                        format!("ip {} {}", state.ip_draft.trim(), state.gw_draft.trim())
                                    };
                                    let out = execute_console_command(lab, state.node_id, &cmd);
                                    state.term_lines.extend(out);
                                    *workspace_dirty = true;
                                }
                                if subtle_button(ui, &dark_p, "Request DHCP", false).clicked() {
                                    let out = execute_console_command(lab, state.node_id, "ip dhcp");
                                    state.term_lines.extend(out);
                                    if let Some(n) = lab.node(state.node_id) {
                                        state.ip_draft = n
                                            .interfaces
                                            .first()
                                            .and_then(|i| i.ip_cidr.clone())
                                            .unwrap_or_default();
                                        state.gw_draft = n.default_gateway.clone().unwrap_or_default();
                                    }
                                    *workspace_dirty = true;
                                }
                            });
                        });
                    }
                    SimDesktopApp::Ping => {
                        card_frame(&dark_p).show(ui, |ui| {
                            ui.label(RichText::new("Network Diagnostics (Ping / Trace)").size(15.0).strong().color(dark_p.fg));
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Target:").color(dark_p.fg_muted));
                                ui.add(egui::TextEdit::singleline(&mut state.ping_target).desired_width(240.0));
                                if primary_button(ui, &dark_p, "Ping").clicked() {
                                    let cmd = format!("ping {}", state.ping_target.trim());
                                    state.ping_output = execute_console_command(lab, state.node_id, &cmd);
                                }
                                if subtle_button(ui, &dark_p, "Traceroute", false).clicked() {
                                    let cmd = format!("trace {}", state.ping_target.trim());
                                    state.ping_output = execute_console_command(lab, state.node_id, &cmd);
                                }
                            });
                            ui.add_space(10.0);
                            egui::Frame::new()
                                .fill(dark_p.term_bg)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(12))
                                .show(ui, |ui| {
                                    ui.set_min_size(egui::vec2(ui.available_width(), 320.0));
                                    for line in &state.ping_output {
                                        ui.label(RichText::new(line).monospace().size(12.0).color(dark_p.term_fg));
                                    }
                                });
                        });
                    }
                    SimDesktopApp::Terminal => {
                        card_frame(&dark_p).show(ui, |ui| {
                            egui::Frame::new()
                                .fill(dark_p.term_bg)
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::same(10))
                                .show(ui, |ui| {
                                    egui::ScrollArea::vertical()
                                        .max_height(350.0)
                                        .stick_to_bottom(true)
                                        .show(ui, |ui| {
                                            ui.set_min_width(ui.available_width());
                                            for line in &state.term_lines {
                                                ui.label(RichText::new(line).monospace().size(12.0).color(dark_p.term_fg));
                                            }
                                        });
                                });
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("{shell_user}@{}$", node_snap.name)).monospace().strong().color(dark_p.accent));
                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut state.term_input)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(ui.available_width() - 70.0),
                                );
                                let enter = resp.lost_focus() && vp_ctx.input(|i| i.key_pressed(egui::Key::Enter));
                                if enter || primary_button(ui, &dark_p, "Run").clicked() {
                                    let cmd = std::mem::take(&mut state.term_input);
                                    if !cmd.trim().is_empty() {
                                        state.term_lines.push(format!("{shell_user}@{}$ {}", node_snap.name, cmd.trim()));
                                        let out = execute_console_command(lab, state.node_id, &cmd);
                                        state.term_lines.extend(out);
                                        if let Some(n) = lab.node(state.node_id) {
                                            state.ip_draft = n
                                                .interfaces
                                                .first()
                                                .and_then(|i| i.ip_cidr.clone())
                                                .unwrap_or_default();
                                            state.gw_draft = n.default_gateway.clone().unwrap_or_default();
                                        }
                                        *workspace_dirty = true;
                                    }
                                    resp.request_focus();
                                }
                            });
                        });
                    }
                }
            });
    });

    if close_now {
        *desk = None;
    }
}

/// Actions emitted from the built-in Packet Capture sniffer window.
#[derive(Debug, Default)]
pub struct CaptureWindowActions {
    pub toggle_wireshark: Option<u32>,
    pub export_pcap: Option<u32>,
    pub clear_raw: bool,
}

/// Renders Live Packet Capture sniffer window (with direct Open in Wireshark & Export .pcap controls).
pub fn render_capture_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &Lab,
    cap: &mut CaptureWindowState,
    wireshark_active: bool,
) -> CaptureWindowActions {
    let mut out = CaptureWindowActions::default();
    if !cap.open {
        return out;
    }
    let link_title = lab
        .link(cap.link_id)
        .map(|l| {
            let a = lab.node(l.a_node).map(|n| n.name.as_str()).unwrap_or("?");
            let b = lab.node(l.b_node).map(|n| n.name.as_str()).unwrap_or("?");
            format!("Packet Capture — {}:{} <-> {}:{}", a, l.a_port, b, l.b_port)
        })
        .unwrap_or_else(|| "Packet Capture".to_string());

    let mut is_open = cap.open;
    egui::Window::new(link_title)
        .id(egui::Id::new("packet_capture_win"))
        .open(&mut is_open)
        .collapsible(false)
        .default_size([700.0, 360.0])
        .resizable(true)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                if subtle_button(ui, p, if cap.paused { "Resume" } else { "Pause" }, cap.paused).clicked() {
                    cap.paused = !cap.paused;
                }
                if subtle_button(ui, p, "Clear", false).clicked() {
                    cap.frames.clear();
                    out.clear_raw = true;
                }
                if wireshark_active {
                    if danger_button(ui, p, "Stop Wireshark").clicked() {
                        out.toggle_wireshark = Some(cap.link_id);
                    }
                } else if primary_button(ui, p, "Open in Wireshark").clicked() {
                    out.toggle_wireshark = Some(cap.link_id);
                }
                if subtle_button(ui, p, "Export .pcap", false).clicked() {
                    out.export_pcap = Some(cap.link_id);
                }
                ui.add(
                    egui::TextEdit::singleline(&mut cap.filter)
                        .hint_text("Filter (e.g. OSPF, ICMP, ARP)…")
                        .desired_width(185.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    soft_badge(ui, p, &format!("{} frames", cap.frames.len()), p.info);
                });
            });
            ui.separator();

            let q = cap.filter.to_lowercase();
            egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                egui::Grid::new("pcap_tbl").striped(true).spacing([12.0, 4.0]).show(ui, |ui| {
                    for h in ["No.", "Time", "Source", "Destination", "Proto", "Len", "Info"] {
                        ui.label(RichText::new(h).strong().size(11.5).color(p.fg_dim));
                    }
                    ui.end_row();
                    for f in &cap.frames {
                        if !q.is_empty()
                            && !f.proto.to_lowercase().contains(&q)
                            && !f.info.to_lowercase().contains(&q)
                            && !f.src.to_lowercase().contains(&q)
                            && !f.dst.to_lowercase().contains(&q)
                        {
                            continue;
                        }
                        ui.label(RichText::new(f.seq.to_string()).monospace().size(11.0));
                        ui.label(RichText::new(format!("{:.2}s", f.time_s)).monospace().size(11.0));
                        ui.label(RichText::new(&f.src).monospace().size(11.0));
                        ui.label(RichText::new(&f.dst).monospace().size(11.0));
                        let pcol = match f.proto.as_str() {
                            "OSPF" => p.violet,
                            "ICMP" => p.accent,
                            _ => p.info,
                        };
                        soft_badge(ui, p, &f.proto, pcol);
                        ui.label(RichText::new(f.length.to_string()).monospace().size(11.0));
                        ui.label(RichText::new(&f.info).monospace().size(11.0));
                        ui.end_row();
                    }
                });
            });
        });
    cap.open = is_open;
    out
}
