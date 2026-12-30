use crate::accounts::{AccountRecord, AccountStore};
use crate::canvas::draw_device_symbol;
use crate::docker_engine::{
    default_docker_profile_for, default_docker_profiles, suggested_upstream_docker_images,
    validate_docker_image_ref, DockerRuntimeManager,
};
use crate::model::*;
use crate::office_engine::{ActivityTone, OfficeDeviceManager};
use crate::qemu_engine::{
    compute_guest_port_mapping, AsyncFilePicker, FilePickerContext, QemuHardwarePreset,
    QemuRuntimeManager,
};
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
use crate::ui_kit::{
    action_button, copy_chip, empty_hint, icon_action_button, kv_grid, kv_row, notice_banner,
    page_header, page_scroll_container, page_section_card, segmented_tabs, stat_tile,
    status_dot_pill, table_header_row, BtnKind, UiIcon, SP_L, SP_M, SP_S, SP_XS,
};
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

#[derive(Default)]
pub struct ProfilePageState {
    pub current_pw: String,
    pub new_pw: String,
    pub confirm_pw: String,
    pub new_acc_user: String,
    pub new_acc_display: String,
    pub new_acc_pw: String,
    pub feedback: Option<(bool, String)>,
    pub confirm_delete_user: Option<String>,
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
    pub qemu_nic_model: Option<String>,
    pub qemu_machine: Option<String>,
    pub qemu_mgmt_mode: QemuMgmtNicMode,
    pub qemu_disk_if: Option<String>,
    pub qemu_cpu_model: Option<String>,
    pub qemu_display: Option<String>,
    pub qemu_iso_path: String,
    pub qemu_extra_args: String,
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
            qemu_nic_model: None,
            qemu_machine: None,
            qemu_mgmt_mode: QemuMgmtNicMode::Trailing,
            qemu_disk_if: None,
            qemu_cpu_model: None,
            qemu_display: None,
            qemu_iso_path: String::new(),
            qemu_extra_args: String::new(),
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
    pub ports: usize,
    pub ram_mb: u32,
    pub cpus: u8,
    pub qemu_nic_model: Option<String>,
    pub qemu_machine: Option<String>,
    pub qemu_mgmt_mode: QemuMgmtNicMode,
    pub qemu_disk_if: Option<String>,
    pub qemu_cpu_model: Option<String>,
    pub qemu_display: Option<String>,
    pub qemu_iso_path: String,
    pub qemu_extra_args: String,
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
            ports: 4,
            ram_mb: 256,
            cpus: 1,
            qemu_nic_model: None,
            qemu_machine: None,
            qemu_mgmt_mode: QemuMgmtNicMode::Trailing,
            qemu_disk_if: None,
            qemu_cpu_model: None,
            qemu_display: None,
            qemu_iso_path: String::new(),
            qemu_extra_args: String::new(),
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
            ports: node.interfaces.len().clamp(1, 16),
            ram_mb: node.ram_mb,
            cpus: node.cpus.max(1),
            qemu_nic_model: node.qemu_nic_model.clone(),
            qemu_machine: node.qemu_machine.clone(),
            qemu_mgmt_mode: node.effective_qemu_mgmt_mode(),
            qemu_disk_if: node.qemu_disk_if.clone(),
            qemu_cpu_model: node.qemu_cpu_model.clone(),
            qemu_display: node.qemu_display.clone(),
            qemu_iso_path: node.qemu_iso_path.clone().unwrap_or_default(),
            qemu_extra_args: node.qemu_extra_args.clone(),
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
    pub ports: usize,
    pub ram_mb: u32,
    pub cpus: u8,
    pub qemu_nic_model: Option<String>,
    pub qemu_machine: Option<String>,
    pub qemu_mgmt_mode: QemuMgmtNicMode,
    pub qemu_disk_if: Option<String>,
    pub qemu_cpu_model: Option<String>,
    pub qemu_display: Option<String>,
    pub qemu_iso_path: Option<String>,
    pub qemu_extra_args: String,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabsFilter {
    All,
    Simulation,
    RealQemu,
}

pub struct LabsPageState {
    pub search: String,
    pub filter: LabsFilter,
    pub confirm_delete_id: Option<String>,
}

impl Default for LabsPageState {
    fn default() -> Self {
        Self {
            search: String::new(),
            filter: LabsFilter::All,
            confirm_delete_id: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImagesTab {
    VmDisks,
    Docker,
    HostRuntime,
}

pub struct CustomImageInputState {
    pub path: String,
    pub kind: NodeKind,
    pub docker_pull_ref: String,
    pub tab: ImagesTab,
    pub blank_disk_name: String,
    pub blank_disk_size_gb: u32,
    pub blank_disk_kind: NodeKind,
}

impl Default for CustomImageInputState {
    fn default() -> Self {
        Self {
            path: String::new(),
            kind: NodeKind::Router,
            docker_pull_ref: String::new(),
            tab: ImagesTab::VmDisks,
            blank_disk_name: "proxmox-ve-32g".to_string(),
            blank_disk_size_gb: 32,
            blank_disk_kind: NodeKind::Server,
        }
    }
}

#[derive(Default)]
pub struct YamlModalState {
    pub open: bool,
    pub title: String,
    pub is_import: bool,
    pub text: String,
    pub error: Option<String>,
}


pub struct LinkImpairModalState {
    pub open: bool,
    pub link_id: u32,
    pub delay_ms: u32,
    pub jitter_ms: u32,
    pub loss_pct: f32,
    pub bandwidth_mbps: u32,
    pub mtu: u16,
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
            mtu: 1500,
        }
    }
}

pub struct QuickConfigPortRow {
    pub port: String,
    pub ip: String,
    pub vlan: String,
    pub tagged: bool,
    pub enabled: bool,
}

pub struct QuickConfigModalState {
    pub open: bool,
    pub node_id: u32,
    pub port_ips: Vec<QuickConfigPortRow>,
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

#[derive(Default)]
pub struct RenameModalState {
    pub open: bool,
    pub node_id: u32,
    pub new_name: String,
}


#[derive(Default)]
pub struct CaptureWindowState {
    pub open: bool,
    pub link_id: u32,
    pub paused: bool,
    pub filter: String,
    pub frames: Vec<PacketFrame>,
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

    let summary = compute_routing_summary(lab);
    let devices_str = lab.nodes.len().to_string();
    let links_str = lab.links.len().to_string();
    let ospf_str = summary.ospf_adjacencies.len().to_string();
    let issue_cnt = summary.address_issues.len();
    let issue_str = issue_cnt.to_string();

    page_scroll_container(ui, "bulk_sim_page_scroll", |ui| {
        page_header(
            ui,
            p,
            "Bulk Actions",
            &format!("Batch addressing, routing automation, and lab-wide tables for '{}'.", lab.name),
            |ui| {
                if action_button(ui, p, "< Back to Topology", BtnKind::Neutral, false).clicked() {
                    *go_topology = true;
                }
                soft_badge(ui, p, "Simulation", p.info);
            },
        );

        ui.columns(4, |cols| {
            stat_tile(&mut cols[0], p, "DEVICES", &devices_str, Some("Nodes in topology"), p.primary);
            stat_tile(&mut cols[1], p, "CABLES", &links_str, Some("Connected links"), p.info);
            stat_tile(&mut cols[2], p, "OSPF NEIGHBORS", &ospf_str, Some("Active adjacencies"), p.violet);
            stat_tile(
                &mut cols[3],
                p,
                "IP ISSUES",
                &issue_str,
                Some(if issue_cnt == 0 { "All subnets clean" } else { "Check Cabling & IP tab" }),
                if issue_cnt == 0 { p.accent } else { p.warn },
            );
        });
        ui.add_space(SP_M);

        segmented_tabs(
            ui,
            p,
            &mut state.tab,
            &[
                (BulkTab::AutoAddress, "Auto Addressing"),
                (BulkTab::Routing, "Routing & Services"),
                (BulkTab::CliBatch, "Batch CLI"),
                (BulkTab::Tables, "Whole-Lab Tables"),
            ],
        );
        ui.add_space(SP_M);

        match state.tab {
            BulkTab::AutoAddress => {
                page_section_card(
                    ui,
                    p,
                    "Auto Addressing Planner",
                    Some("Assign point-to-point subnets to router links and LAN subnets + gateways to connected PCs."),
                    |_| {},
                    |ui| {
                        egui::Grid::new("auto_addr_grid")
                            .num_columns(2)
                            .spacing([20.0, 10.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("Private address range").color(p.fg_muted));
                                egui::ComboBox::from_id_salt("bulk_base_range")
                                    .selected_text(&state.base_range)
                                    .width(190.0)
                                    .show_ui(ui, |ui| {
                                        for r in ["10.10.0.0/16", "172.16.0.0/16", "192.168.0.0/16"] {
                                            ui.selectable_value(&mut state.base_range, r.to_string(), r);
                                        }
                                    });
                                ui.end_row();

                                ui.label(RichText::new("Router-to-router link prefix").color(p.fg_muted));
                                segmented_tabs(
                                    ui,
                                    p,
                                    &mut state.link_mask,
                                    &[(30u8, "/30"), (29, "/29"), (28, "/28")],
                                );
                                ui.end_row();

                                ui.label(RichText::new("LAN / PC segment prefix").color(p.fg_muted));
                                segmented_tabs(
                                    ui,
                                    p,
                                    &mut state.lan_mask,
                                    &[(24u8, "/24"), (25, "/25"), (26, "/26")],
                                );
                                ui.end_row();

                                ui.label(RichText::new("Existing addresses").color(p.fg_muted));
                                ui.checkbox(&mut state.overwrite_ips, "Overwrite existing port IP addresses");
                                ui.end_row();
                            });

                        ui.add_space(SP_M);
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
                    },
                );
            }
            BulkTab::Routing => {
                ui.columns(2, |cols| {
                    page_section_card(
                        &mut cols[0],
                        p,
                        "OSPF Dynamic Routing",
                        Some("Enable or remove OSPF across every router in the open lab."),
                        |_| {},
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Area ID").color(p.fg_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.ospf_area)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(130.0),
                                );
                            });
                            ui.add_space(SP_M);
                            ui.horizontal(|ui| {
                                if primary_button(ui, p, "Deploy OSPF").clicked() {
                                    state.output_log = bulk_deploy_ospf(lab, &state.ospf_area, true);
                                    *workspace_dirty = true;
                                    *toast = Some("OSPF deployed across routers".to_string());
                                }
                                if action_button(ui, p, "Remove OSPF", BtnKind::Danger, false).clicked() {
                                    state.output_log = bulk_deploy_ospf(lab, &state.ospf_area, false);
                                    *workspace_dirty = true;
                                    *toast = Some("OSPF removed from routers".to_string());
                                }
                            });
                        },
                    );

                    page_section_card(
                        &mut cols[1],
                        p,
                        "Loopback Addresses (lo0)",
                        Some("Assign /32 router-ID loopbacks sequentially from a /24 pool."),
                        |_| {},
                        |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Pool").color(p.fg_muted));
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.loopback_pool)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(160.0),
                                );
                            });
                            ui.add_space(SP_M);
                            ui.horizontal(|ui| {
                                if primary_button(ui, p, "Deploy Loopbacks").clicked() {
                                    state.output_log = bulk_deploy_loopbacks(lab, &state.loopback_pool, true);
                                    *workspace_dirty = true;
                                    *toast = Some("Loopback addresses assigned".to_string());
                                }
                                if action_button(ui, p, "Clear Loopbacks", BtnKind::Danger, false).clicked() {
                                    state.output_log = bulk_deploy_loopbacks(lab, &state.loopback_pool, false);
                                    *workspace_dirty = true;
                                    *toast = Some("Loopbacks cleared".to_string());
                                }
                            });
                        },
                    );
                });

                ui.add_space(SP_M);
                page_section_card(
                    ui,
                    p,
                    "Internet Gateway & Default Route",
                    Some("Configures WAN IP, default route 0.0.0.0/0, and NAT masquerade on routers facing an Internet cloud."),
                    |_| {},
                    |ui| {
                        ui.horizontal(|ui| {
                            if primary_button(ui, p, "Deploy Internet Access").clicked() {
                                state.output_log = bulk_deploy_default_route(lab, true);
                                *workspace_dirty = true;
                                *toast = Some("Internet gateway configured".to_string());
                            }
                            if action_button(ui, p, "Remove Default Route", BtnKind::Danger, false).clicked() {
                                state.output_log = bulk_deploy_default_route(lab, false);
                                *workspace_dirty = true;
                                *toast = Some("Default route removed".to_string());
                            }
                        });
                    },
                );
            }
            BulkTab::CliBatch => {
                page_section_card(
                    ui,
                    p,
                    "Batch Router CLI Execution",
                    Some("Enter one or more RouterOS-style commands (one per line) to apply across all running L3 routers."),
                    |_| {},
                    |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut state.batch_cli)
                                .font(egui::TextStyle::Monospace)
                                .desired_rows(5)
                                .desired_width(f32::INFINITY),
                        );
                        ui.add_space(SP_M);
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
                    },
                );
            }
            BulkTab::Tables => {
                render_whole_lab_tables(ui, p, lab, state);
            }
        }

        if !state.output_log.is_empty() && state.tab != BulkTab::Tables {
            ui.add_space(SP_M);
            let mut clear_log = false;
            page_section_card(
                ui,
                p,
                "Action Output",
                Some("Most recent batch execution result."),
                |ui| {
                    if action_button(ui, p, "Clear", BtnKind::Ghost, false).clicked() {
                        clear_log = true;
                    }
                },
                |ui| {
                    egui::Frame::new()
                        .fill(p.term_bg)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            for line in &state.output_log {
                                ui.label(RichText::new(line).monospace().size(11.5).color(p.term_fg));
                            }
                        });
                },
            );
            if clear_log {
                state.output_log.clear();
            }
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
    let accel_lbl = qemu.host.accel_label();
    let vm_running = qemu.running_count().to_string();
    let dk_running = docker.running_count().to_string();
    let total_nodes = lab.nodes.len().to_string();

    page_scroll_container(ui, "bulk_qemu_page_scroll", |ui| {
        page_header(
            ui,
            p,
            "Bulk Operations (Real VM & Docker)",
            &format!("Power control, serial broadcast, and live port inventory for '{}'.", lab.name),
            |ui| {
                if action_button(ui, p, "< Back to Topology", BtnKind::Neutral, false).clicked() {
                    *go_topology = true;
                }
                soft_badge(ui, p, "Real VM", p.violet);
            },
        );

        ui.columns(4, |cols| {
            stat_tile(
                &mut cols[0],
                p,
                "ACCELERATION",
                accel_lbl,
                Some(if qemu.host.kvm_available { "Hardware virtualized" } else { "Software emulation" }),
                if qemu.host.kvm_available { p.accent } else { p.warn },
            );
            stat_tile(&mut cols[1], p, "QEMU VMS", &vm_running, Some("Currently running"), p.violet);
            stat_tile(&mut cols[2], p, "DOCKER CONTAINERS", &dk_running, Some("Currently running"), p.primary);
            stat_tile(&mut cols[3], p, "LAB DEVICES", &total_nodes, Some(&format!("{} MB allocated", lab.total_ram_mb())), p.info);
        });
        ui.add_space(SP_M);

        ui.columns(2, |cols| {
            page_section_card(
                &mut cols[0],
                p,
                "Power Operations",
                Some("Start, reset, or stop all QEMU VMs and Docker containers together."),
                |_| {},
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if icon_action_button(ui, p, UiIcon::Play, "Boot All Nodes", None, BtnKind::Primary, false).clicked() {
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
                            lab.running =
                                ok_vm > 0 || ok_dk > 0 || lab.nodes.iter().any(|n| n.state == NodeState::Running);
                            *workspace_dirty = true;
                            *toast = Some(format!("Started {ok_vm} QEMU VM(s) & {ok_dk} Docker container(s)"));
                        }
                        if icon_action_button(ui, p, UiIcon::Refresh, "Hard Reset (QMP)", Some(p.violet), BtnKind::Neutral, false).clicked() {
                            let mut cnt = 0;
                            for n in &lab.nodes {
                                if qemu.reset_node(n.id).is_ok() {
                                    cnt += 1;
                                }
                            }
                            *toast = Some(format!("Sent QMP reset to {cnt} VM(s)"));
                        }
                        if icon_action_button(ui, p, UiIcon::Power, "Stop All", None, BtnKind::Danger, false).clicked() {
                            qemu.stop_all();
                            docker.stop_all();
                            lab.stop_all();
                            *workspace_dirty = true;
                            *toast = Some("Stopped all QEMU VMs & Docker containers".to_string());
                        }
                    });
                },
            );

            page_section_card(
                &mut cols[1],
                p,
                "Broadcast Serial Command",
                Some("Sends a single command line directly to every running QEMU VM serial console."),
                |_| {},
                |ui| {
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.batch_cli)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("e.g. /system resource print  or  uname -a")
                                .desired_width((ui.available_width() - 105.0).max(160.0)),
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
                },
            );
        });

        ui.add_space(SP_M);

        page_section_card(
            ui,
            p,
            "Live Runtime Inventory & Host Ports",
            Some("Status, CPU/RAM metrics, and mapped localhost access ports for every device."),
            |_| {},
            |ui| {
                if lab.nodes.is_empty() {
                    empty_hint(
                        ui,
                        p,
                        "No devices in this lab yet",
                        "Return to the Topology canvas and click '+ Device' to place routers, servers, or containers.",
                    );
                } else {
                    egui::Grid::new("qemu_bulk_inv")
                        .striped(true)
                        .spacing([18.0, 8.0])
                        .show(ui, |ui| {
                            table_header_row(
                                ui,
                                p,
                                &["Device", "Runtime / Image", "Status", "Metrics", "Web / WinBox", "SSH", "Console"],
                            );
                            for n in &lab.nodes {
                                ui.label(RichText::new(&n.name).strong().color(p.fg));
                                let img_lbl = n
                                    .docker_image
                                    .as_deref()
                                    .or(n.vm_image_label.as_deref())
                                    .unwrap_or(if QemuRuntimeManager::is_vm_node(n) {
                                        "Auto VM"
                                    } else if n.is_builtin_office() {
                                        "Built-in Office"
                                    } else if n.kind.is_fiber_device() {
                                        "Optical PON"
                                    } else {
                                        "L2 Fabric"
                                    });
                                ui.label(RichText::new(img_lbl).monospace().size(11.5).color(p.fg_muted));
                                if let Some(info) = qemu.vm_info(n.id) {
                                    status_dot_pill(ui, p, &format!("VM ({})", info.accel), p.accent, true);
                                    ui.label(RichText::new(format!("PID {} · {}M", info.pid, info.rss_mb)).monospace().size(11.5));
                                    ui.label(
                                        RichText::new(format!(":{}", info.winbox_port))
                                            .monospace()
                                            .color(p.readable_accent(p.primary)),
                                    );
                                    ui.label(
                                        RichText::new(format!(":{}", info.ssh_port))
                                            .monospace()
                                            .color(p.readable_accent(p.info)),
                                    );
                                    if icon_action_button(ui, p, UiIcon::Terminal, "Terminal", Some(p.accent), BtnKind::Neutral, false).clicked() {
                                        match qemu.open_native_terminal(&n.name, n.id, false) {
                                            Ok(m) => *toast = Some(m),
                                            Err(e) => *toast = Some(e),
                                        }
                                    }
                                } else if let Some(dinfo) = docker.container_info(n.id) {
                                    status_dot_pill(ui, p, "Docker Up", p.accent, true);
                                    let metrics_txt = if dinfo.mem_used_mb > 0 {
                                        format!("{:.1}% · {}M", dinfo.cpu_pct, dinfo.mem_used_mb)
                                    } else {
                                        "Collecting...".to_string()
                                    };
                                    let m_resp = ui.label(RichText::new(metrics_txt).monospace().size(11.5).color(p.fg_muted));
                                    if !dinfo.mem_usage_label.is_empty() {
                                        m_resp.on_hover_text(format!("Docker RAM: {}", dinfo.mem_usage_label));
                                    }
                                    ui.label(
                                        RichText::new(format!(":{}", dinfo.web_port))
                                            .monospace()
                                            .color(p.readable_accent(p.primary)),
                                    );
                                    ui.label(
                                        RichText::new(format!(":{}", dinfo.ssh_port))
                                            .monospace()
                                            .color(p.readable_accent(p.info)),
                                    );
                                    if icon_action_button(ui, p, UiIcon::Terminal, "Shell", Some(p.accent), BtnKind::Neutral, false).clicked() {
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
                                    status_dot_pill(ui, p, "Stopped", p.fg_dim, false);
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                    ui.label(RichText::new(format!(":{}", n.management_port() + 2)).monospace().color(p.fg_dim));
                                    ui.label(RichText::new(format!(":{}", n.management_port() + 1)).monospace().color(p.fg_dim));
                                    ui.label(RichText::new("Offline").size(11.5).color(p.fg_dim));
                                } else if QemuRuntimeManager::is_vm_node(n) {
                                    status_dot_pill(ui, p, "Stopped", p.fg_dim, false);
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                    ui.label(RichText::new(format!(":{}", n.management_port())).monospace().color(p.fg_dim));
                                    ui.label(RichText::new(format!(":{}", n.management_port() + 1)).monospace().color(p.fg_dim));
                                    ui.label(RichText::new("Offline").size(11.5).color(p.fg_dim));
                                } else {
                                    let non_vm_lbl = if n.is_builtin_office() {
                                        "Office Built-in"
                                    } else if n.kind.is_fiber_device() {
                                        "Optical PON"
                                    } else {
                                        "L2 Bridge"
                                    };
                                    soft_badge(ui, p, non_vm_lbl, p.info);
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                }
                                ui.end_row();
                            }
                        });
                }
            },
        );
    });
}

fn render_whole_lab_tables(ui: &mut egui::Ui, p: &ThemePalette, lab: &Lab, state: &mut BulkPageState) {
    let summary = compute_routing_summary(lab);
    page_section_card(
        ui,
        p,
        "Whole-Lab Inspection Tables",
        Some("Filterable inventory of IP addresses, routing tables, OSPF neighbors, and reachability."),
        |_| {},
        |ui| {
            ui.horizontal_wrapped(|ui| {
                segmented_tabs(
                    ui,
                    p,
                    &mut state.table_kind,
                    &[
                        (TableViewKind::Addresses, "IP Addresses"),
                        (TableViewKind::Routes, "Routing Tables"),
                        (TableViewKind::OspfNeighbors, "OSPF Neighbors"),
                        (TableViewKind::AddressCheck, "Cabling & IP Check"),
                        (TableViewKind::PingMatrix, "Ping-Sweep Matrix"),
                    ],
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.table_filter)
                            .hint_text("Filter rows...")
                            .desired_width(190.0),
                    );
                });
            });
            ui.add_space(SP_M);
            let q = state.table_filter.to_lowercase();

            match state.table_kind {
                TableViewKind::Addresses => {
                    let mut rows = 0usize;
                    egui::Grid::new("tbl_addrs").striped(true).spacing([18.0, 7.0]).show(ui, |ui| {
                        table_header_row(ui, p, &["Device", "Port", "IPv4 / CIDR", "Subnet", "Status"]);
                        for n in &lab.nodes {
                            if let Some(lo) = &n.loopback_ip {
                                if q.is_empty() || n.name.to_lowercase().contains(&q) || lo.contains(&q) {
                                    rows += 1;
                                    ui.label(RichText::new(&n.name).strong());
                                    ui.label(RichText::new("lo0").monospace());
                                    ui.label(RichText::new(lo).monospace().color(p.readable_accent(p.primary)));
                                    ui.label(RichText::new(lo).monospace().color(p.fg_muted));
                                    soft_badge(ui, p, "Loopback", p.violet);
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
                                    rows += 1;
                                    let sub = Ipv4Cidr::parse(ip).map(|c| c.network_string()).unwrap_or_default();
                                    ui.label(RichText::new(&n.name).strong());
                                    ui.label(RichText::new(&iface.name).monospace());
                                    ui.label(RichText::new(ip).monospace().color(p.readable_accent(p.primary)));
                                    ui.label(RichText::new(sub).monospace().color(p.fg_muted));
                                    if iface.enabled {
                                        status_dot_pill(ui, p, "UP", p.accent, true);
                                    } else {
                                        status_dot_pill(ui, p, "DISABLED", p.danger, true);
                                    }
                                    ui.end_row();
                                }
                            }
                        }
                    });
                    if rows == 0 {
                        empty_hint(ui, p, "No IP addresses found", "Configure IPs manually or use the Auto Addressing tab.");
                    }
                }
                TableViewKind::Routes => {
                    let mut rows = 0usize;
                    egui::Grid::new("tbl_routes").striped(true).spacing([18.0, 7.0]).show(ui, |ui| {
                        table_header_row(ui, p, &["Device", "Proto", "Destination", "Gateway", "Interface", "Dist"]);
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
                                    rows += 1;
                                    ui.label(RichText::new(&n.name).strong());
                                    let pcol = match r.protocol {
                                        "O" => p.violet,
                                        "S" => p.primary,
                                        _ => p.accent,
                                    };
                                    soft_badge(ui, p, r.protocol, pcol);
                                    ui.label(RichText::new(&r.dst_cidr).monospace());
                                    ui.label(RichText::new(&r.gateway).monospace().color(p.fg_muted));
                                    ui.label(RichText::new(&r.interface).monospace().color(p.fg_muted));
                                    ui.label(RichText::new(r.distance.to_string()).monospace());
                                    ui.end_row();
                                }
                            }
                        }
                    });
                    if rows == 0 {
                        empty_hint(ui, p, "No routing entries", "Assign interface subnets or deploy OSPF to populate routing tables.");
                    }
                }
                TableViewKind::OspfNeighbors => {
                    if summary.ospf_adjacencies.is_empty() {
                        empty_hint(ui, p, "No active OSPF adjacencies", "Enable OSPF in the Routing & Services tab and start the lab.");
                    } else {
                        egui::Grid::new("tbl_ospf").striped(true).spacing([20.0, 7.0]).show(ui, |ui| {
                            table_header_row(ui, p, &["Router A", "Router B", "Area", "State"]);
                            for adj in &summary.ospf_adjacencies {
                                let na = lab.node(adj.node_a).map(|n| n.name.as_str()).unwrap_or("?");
                                let nb = lab.node(adj.node_b).map(|n| n.name.as_str()).unwrap_or("?");
                                ui.label(RichText::new(na).strong());
                                ui.label(RichText::new(nb).strong());
                                ui.label(RichText::new(&adj.area).monospace());
                                if adj.up {
                                    status_dot_pill(ui, p, adj.state, p.accent, true);
                                } else {
                                    status_dot_pill(ui, p, adj.state, p.warn, true);
                                }
                                ui.end_row();
                            }
                        });
                    }
                }
                TableViewKind::AddressCheck => {
                    if summary.address_issues.is_empty() {
                        notice_banner(ui, p, "All cables and IP subnets are clean with zero conflicts.", p.accent);
                    } else {
                        for iss in &summary.address_issues {
                            ui.horizontal(|ui| {
                                let col = if iss.severity == IssueSeverity::Error { p.danger } else { p.warn };
                                soft_badge(
                                    ui,
                                    p,
                                    if iss.severity == IssueSeverity::Error { "ERROR" } else { "WARN" },
                                    col,
                                );
                                ui.label(format!("Link #{}: {}", iss.link_id, iss.message));
                            });
                            ui.add_space(SP_XS);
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
                        empty_hint(
                            ui,
                            p,
                            "Ping matrix unavailable",
                            "Start the lab and configure IP addresses on at least two devices to run reachability checks.",
                        );
                    } else {
                        egui::Grid::new("tbl_ping_mat").striped(true).spacing([12.0, 6.0]).show(ui, |ui| {
                            ui.label(RichText::new("FROM \\ TO").strong().size(10.0).color(p.fg_dim));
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
                                            soft_badge(ui, p, &format!("{:.0}ms", res.avg_rtt_ms), p.accent);
                                        } else {
                                            soft_badge(ui, p, "FAIL", p.danger);
                                        }
                                    }
                                }
                                ui.end_row();
                            }
                        });
                    }
                }
            }
        },
    );
}

/// Renders a clean, centered empty-workspace state when an account has no lab open yet.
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

/// Renders the Labs Manager page (clean per-account list; empty state when no labs exist yet).
#[allow(clippy::too_many_arguments)]
pub fn render_labs_page(
    ui: &mut egui::Ui,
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

/// Renders the Device Images & Host Runtime page organized into calm, focused tabs.
pub fn render_images_page(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    qemu: &mut QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    custom_img: &mut CustomImageInputState,
    file_picker: &mut AsyncFilePicker,
    toast: &mut Option<String>,
) {
    let hypervisor_val = if qemu.host.qemu_bin.is_none() {
        "Not Found"
    } else if qemu.host.kvm_available {
        "KVM Ready"
    } else {
        "TCG Mode"
    };
    let hypervisor_col = if qemu.host.qemu_bin.is_none() {
        p.danger
    } else if qemu.host.kvm_available {
        p.accent
    } else {
        p.warn
    };
    let docker_val = if docker.host.daemon_ready { "Ready" } else { "Offline" };
    let docker_col = if docker.host.daemon_ready { p.accent } else { p.danger };
    let active_total = qemu.running_count() + docker.running_count();
    let built_templates = default_docker_profiles()
        .iter()
        .filter(|prof| docker.host.has_image(prof.image_tag))
        .count();

    page_scroll_container(ui, "images_page_scroll", |ui| {
        page_header(
            ui,
            p,
            "Device Images & Runtimes",
            "Manage QEMU VM disk images, lightweight Docker device templates, and host virtualization.",
            |ui| {
                if action_button(ui, p, "Refresh Status", BtnKind::Neutral, false).clicked() {
                    docker.host.refresh();
                    *toast = Some("Refreshed host Docker & runtime status".to_string());
                }
            },
        );

        ui.columns(4, |cols| {
            stat_tile(
                &mut cols[0],
                p,
                "HYPERVISOR",
                hypervisor_val,
                Some(&qemu.host.qemu_version),
                hypervisor_col,
            );
            stat_tile(
                &mut cols[1],
                p,
                "VM DISK IMAGES",
                &qemu.host.images.len().to_string(),
                Some("Detected .qcow2 / .img"),
                p.violet,
            );
            stat_tile(
                &mut cols[2],
                p,
                "DOCKER ENGINE",
                docker_val,
                Some(&format!("{built_templates}/{} default templates", default_docker_profiles().len())),
                docker_col,
            );
            stat_tile(
                &mut cols[3],
                p,
                "ACTIVE RUNTIMES",
                &active_total.to_string(),
                Some(&format!("{} VM · {} Docker", qemu.running_count(), docker.running_count())),
                p.info,
            );
        });
        ui.add_space(SP_M);

        // Keep live Docker pull/build progress visible across all tabs
        if docker.image_op.active {
            egui::Frame::new()
                .fill(p.term_bg)
                .stroke(Stroke::new(1.0_f32, p.info))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(12))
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
                    ui.add_space(SP_XS);
                    for line in docker.image_op.recent_logs().iter().rev().take(4).rev() {
                        ui.label(RichText::new(line).monospace().size(11.0).color(p.term_fg));
                    }
                });
            ui.add_space(SP_M);
        }

        segmented_tabs(
            ui,
            p,
            &mut custom_img.tab,
            &[
                (ImagesTab::VmDisks, "VM Disk Images (QEMU)"),
                (ImagesTab::Docker, "Docker Templates & Registry"),
                (ImagesTab::HostRuntime, "Host Runtime Details"),
            ],
        );
        ui.add_space(SP_M);

        match custom_img.tab {
            ImagesTab::VmDisks => {
                page_section_card(
                    ui,
                    p,
                    "Add VM Disk Image (.qcow2 / .img)",
                    Some("Register a ready-to-boot .qcow2 / .img / .vmdk disk. For installer .iso files, create a Blank .qcow2 below and attach the .iso in the node's Installer ISO field."),
                    |_| {},
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let display_path = if file_picker.active {
                                "Opening file browser...".to_string()
                            } else if custom_img.path.trim().is_empty() {
                                "Click here to choose a .qcow2 / .img file...".to_string()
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

                            if ui.add(picker_btn).on_hover_text("Click to open file chooser").clicked() {
                                if let Err(e) = file_picker.open(FilePickerContext::ImagesPage) {
                                    *toast = Some(e);
                                }
                            }

                            if action_button(ui, p, "Browse...", BtnKind::Neutral, false).clicked() {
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
                                        NodeKind::Proxmox,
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
                                        Err(e) => *toast = Some(e),
                                    }
                                }
                            }
                        });
                    },
                );

                ui.add_space(SP_M);

                let img_count = qemu.host.images.len();
                page_section_card(
                    ui,
                    p,
                    "Installed VM Disk Images",
                    Some("Images available immediately when adding Real QEMU nodes on the canvas."),
                    |ui| {
                        soft_badge(ui, p, &format!("{img_count} image(s)"), p.violet);
                    },
                    |ui| {
                        if qemu.host.images.is_empty() {
                            empty_hint(
                                ui,
                                p,
                                "No VM disk images registered yet",
                                "Use 'Browse...' above to add a .qcow2 or .img disk image (RouterOS CHR, OpenWrt, Ubuntu, etc.).",
                            );
                        } else {
                            let mut remove_req: Option<(String, bool)> = None;
                            egui::Grid::new("qemu_real_images_tbl")
                                .striped(true)
                                .spacing([18.0, 8.0])
                                .show(ui, |ui| {
                                    table_header_row(
                                        ui,
                                        p,
                                        &["Icon", "Image", "Category", "Included Tools", "Default Specs", "Size", "Action"],
                                    );
                                    for img in &qemu.host.images {
                                        let (r, _) = ui.allocate_exact_size(egui::vec2(36.0, 26.0), egui::Sense::hover());
                                        draw_device_symbol(ui.painter(), img.kind, r, p);
                                        ui.label(RichText::new(&img.label).strong().color(p.fg));
                                        soft_badge(ui, p, img.kind.label(), p.primary);
                                        let tools_note = match img.kind {
                                            NodeKind::WifiAp => "RF Heatmap · Walls · Antenna & TX Power",
                                            NodeKind::Pc => "Desktop GUI · Nmap Scanner · Live RF",
                                            NodeKind::Router => "Terminal · WinBox · SSH · Nmap Scanner",
                                            NodeKind::Firewall => "Terminal · Web UI · Nmap Firewall Probe",
                                            NodeKind::Server => "Terminal · SSH · Nmap Scanner",
                                            NodeKind::Proxmox => "Proxmox UI (:8006) · KVM VMs · LXC · vmbr",
                                            NodeKind::Switch => "Terminal · L2 Switching · Packet Capture",
                                            _ => "Terminal · Network Lab",
                                        };
                                        ui.label(RichText::new(tools_note).size(11.5).color(p.fg_muted));
                                        ui.label(
                                            RichText::new(format!("{} MB · {} vCPU", img.recommended_ram_mb, img.recommended_cpus))
                                                .monospace()
                                                .size(11.5)
                                                .color(p.fg_dim),
                                        );
                                        ui.label(RichText::new(format!("{} MB", img.size_mb)).monospace().size(11.5));
                                        if qemu.host.is_managed_local_image(&img.path) {
                                            if action_button(ui, p, "Delete", BtnKind::Danger, false)
                                                .on_hover_text("Delete this .qcow2 file from ~/.local/share/lab-ing/images/")
                                                .clicked()
                                            {
                                                remove_req = Some((img.id.clone(), true));
                                            }
                                        } else if qemu.host.can_remove_image(img) {
                                            if action_button(ui, p, "Remove", BtnKind::Ghost, false)
                                                .on_hover_text("Remove from list (keeps original file on disk)")
                                                .clicked()
                                            {
                                                remove_req = Some((img.id.clone(), false));
                                            }
                                        } else {
                                            ui.label(RichText::new("Host lib").size(11.0).color(p.fg_dim));
                                        }
                                        ui.end_row();
                                    }
                                });
                            if let Some((img_id, del_file)) = remove_req {
                                match qemu.host.remove_image(&img_id, del_file) {
                                    Ok(msg) => *toast = Some(msg),
                                    Err(err) => *toast = Some(err),
                                }
                            }
                        }
                    },
                );

                ui.add_space(SP_M);
                page_section_card(
                    ui,
                    p,
                    "Create Blank Disk (.qcow2)",
                    Some("Create a thin-provisioned empty disk (starts ~200 KB on host) for fresh ISO installations like Proxmox VE, VyOS, OPNsense, or Alpine."),
                    |_| {},
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Name:");
                            ui.add(
                                egui::TextEdit::singleline(&mut custom_img.blank_disk_name)
                                    .hint_text("e.g. proxmox-ve-32g")
                                    .desired_width(175.0),
                            );
                            ui.label("Size (GB):");
                            ui.add(egui::DragValue::new(&mut custom_img.blank_disk_size_gb).range(1..=512));
                            for (lbl, sz) in [("8G", 8u32), ("16G", 16), ("32G Proxmox", 32), ("64G", 64)] {
                                if subtle_button(ui, p, lbl, custom_img.blank_disk_size_gb == sz).clicked() {
                                    custom_img.blank_disk_size_gb = sz;
                                    if sz == 32 && custom_img.blank_disk_name.trim().is_empty() {
                                        custom_img.blank_disk_name = "proxmox-ve-32g".to_string();
                                        custom_img.blank_disk_kind = NodeKind::Server;
                                    }
                                }
                            }
                            egui::ComboBox::from_id_salt("blank_disk_kind")
                                .selected_text(custom_img.blank_disk_kind.label())
                                .show_ui(ui, |ui| {
                                    for &k in &[
                                        NodeKind::Server,
                                        NodeKind::Proxmox,
                                        NodeKind::Router,
                                        NodeKind::Switch,
                                        NodeKind::Firewall,
                                        NodeKind::Pc,
                                        NodeKind::Nas,
                                    ] {
                                        ui.selectable_value(&mut custom_img.blank_disk_kind, k, k.label());
                                    }
                                });
                            if primary_button(ui, p, "+ Create Blank .qcow2").clicked() {
                                match qemu.host.create_blank_qcow2(
                                    &custom_img.blank_disk_name,
                                    custom_img.blank_disk_size_gb,
                                    custom_img.blank_disk_kind,
                                ) {
                                    Ok(added) => {
                                        *toast = Some(format!(
                                            "Created {} GB blank disk '{}' ({})",
                                            custom_img.blank_disk_size_gb,
                                            added.label,
                                            added.kind.label()
                                        ));
                                        custom_img.blank_disk_name.clear();
                                    }
                                    Err(e) => *toast = Some(e),
                                }
                            }
                        });
                    },
                );

                ui.add_space(SP_M);
                page_section_card(
                    ui,
                    p,
                    "Free Network OS Downloads (QEMU / ISO)",
                    Some("Official download pages. Register .qcow2/.img/.vmdk disks above; attach .iso installers in Add Device or Inspector → Hardware / Engine → Installer ISO."),
                    |_| {},
                    |ui| {
                        let links: &[(&str, &str, &str)] = &[
                            ("Proxmox VE ISO (Free Hypervisor)", "Full Debian KVM/LXC hypervisor with HTTPS :8006 Web UI (install to 32G blank .qcow2)", "https://www.proxmox.com/en/downloads/proxmox-virtual-environment/iso"),
                            ("VyOS Rolling (Free ISO/QEMU)", "JunOS-style BGP/OSPF/WireGuard router (~450 MB, no account)", "https://github.com/vyos/vyos-rolling-nightly-builds/releases"),
                            ("Alpine Linux Virtual (Free, ~60 MB)", "Ultra-lightweight router/server — ideal for FRRouting ('apk add frr')", "https://alpinelinux.org/downloads/"),
                            ("Arista vEOS / cEOS (Free Account)", "Enterprise EOS switch (vEOS QEMU needs Aboot ISO; cEOS uses Docker .tar)", "https://www.arista.com/en/support/software-download"),
                            ("MikroTik RouterOS CHR (Free Tier)", "Ready-to-boot .img/.qcow2 cloud hosted router", "https://mikrotik.com/download"),
                            ("OpenWrt x86/64 (Free)", "Lightweight Linux router & Wi-Fi AP image", "https://downloads.openwrt.org/"),
                            ("OPNsense Firewall (Free)", "Enterprise FreeBSD firewall with Web GUI", "https://opnsense.org/download/"),
                        ];
                        egui::Grid::new("free_netos_downloads_grid")
                            .striped(true)
                            .spacing([14.0, 6.0])
                            .show(ui, |ui| {
                                for (title, desc, url) in links {
                                    ui.label(RichText::new(*title).strong().size(12.0).color(p.fg));
                                    ui.label(RichText::new(*desc).size(11.5).color(p.fg_muted));
                                    if subtle_button(ui, p, "Open Download…", false)
                                        .on_hover_text(*url)
                                        .clicked()
                                    {
                                        ui.ctx().open_url(egui::OpenUrl::new_tab(*url));
                                        *toast = Some(format!("Opened {url}"));
                                    }
                                    ui.end_row();
                                }
                            });
                    },
                );

                ui.add_space(SP_M);
                notice_banner(
                    ui,
                    p,
                    "Built-in zero-image devices (ready out of the box): Virtual Switch, Office IT (Printer, NAS, CCTV, IP Phone, Attendance), and FTTH Optical (OLT + GPON CLI, Splitter, ONU, OTDR).",
                    p.info,
                );
            }
            ImagesTab::Docker => {
                if let Some(err) = &docker.host.daemon_error {
                    notice_banner(ui, p, err, p.warn);
                    ui.add_space(SP_M);
                }

                page_section_card(
                    ui,
                    p,
                    "Built-in Realistic Lab-ing Docker Templates",
                    Some("Alpine-based lightweight containers preconfigured with real network services (JetDirect/CUPS, Samba/WebDAV, Nginx/SSH, Workstation)."),
                    |ui| {
                        soft_badge(ui, p, &docker.host.version_label, docker_col);
                    },
                    |ui| {
                        egui::Grid::new("docker_default_templates_tbl")
                            .striped(true)
                            .spacing([18.0, 8.0])
                            .show(ui, |ui| {
                                table_header_row(
                                    ui,
                                    p,
                                    &["Device", "Image Tag", "Real Services Inside", "Status", "Action"],
                                );
                                for prof in default_docker_profiles() {
                                    let installed = docker.host.has_image(prof.image_tag);
                                    ui.label(RichText::new(prof.kind.label()).strong().color(p.fg))
                                        .on_hover_text(prof.display_name);
                                    ui.label(
                                        RichText::new(prof.image_tag)
                                            .monospace()
                                            .color(p.readable_accent(p.primary)),
                                    );
                                    ui.label(RichText::new(prof.short_desc).size(11.5).color(p.fg_muted));
                                    if installed {
                                        status_dot_pill(ui, p, "Ready", p.accent, true);
                                    } else {
                                        status_dot_pill(ui, p, "Not Built", p.warn, false);
                                    }
                                    let btn_lbl = if installed { "Rebuild" } else { "Build Default" };
                                    let can_build = docker.host.daemon_ready && !docker.image_op.active;
                                    ui.add_enabled_ui(can_build, |ui| {
                                        let kind = if installed { BtnKind::Ghost } else { BtnKind::Primary };
                                        if action_button(ui, p, btn_lbl, kind, false).clicked() {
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
                    },
                );

                ui.add_space(SP_M);

                page_section_card(
                    ui,
                    p,
                    "Pull from Registry or Import Local .tar",
                    Some("Pull any container image from Docker Hub or load an offline saved archive."),
                    |_| {},
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut custom_img.docker_pull_ref)
                                    .hint_text("e.g. nginx:alpine, ubuntu:24.04, frrouting/frr:latest")
                                    .desired_width(340.0),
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
                                if action_button(ui, p, "Upload / Import .tar...", BtnKind::Neutral, false).clicked() {
                                    if let Err(e) = file_picker.open(FilePickerContext::DockerTarImagesPage) {
                                        *toast = Some(e);
                                    }
                                }
                            });
                        });
                    },
                );

                ui.add_space(SP_M);

                page_section_card(
                    ui,
                    p,
                    "Suggested Lab Images",
                    Some("Curated networking and server containers relevant to lab topologies."),
                    |_| {},
                    |ui| {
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
                            .spacing([20.0, 7.0])
                            .show(ui, |ui| {
                                table_header_row(ui, p, &["Image", "Description", "Status", "Action"]);
                                for (img_ref, desc) in suggested_all {
                                    let ready = docker.host.has_image(img_ref);
                                    ui.label(RichText::new(*img_ref).monospace().size(12.0).color(p.fg));
                                    ui.label(RichText::new(*desc).size(11.5).color(p.fg_muted));
                                    if ready {
                                        status_dot_pill(ui, p, "Ready", p.accent, true);
                                        ui.label(RichText::new("Installed").size(11.5).color(p.fg_dim));
                                    } else {
                                        status_dot_pill(ui, p, "Not Pulled", p.fg_dim, false);
                                        ui.add_enabled_ui(can_pull, |ui| {
                                            if action_button(ui, p, "Pull", BtnKind::Neutral, false).clicked() {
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
                                    ui.label(RichText::new(custom_ref).monospace().size(12.0).color(p.fg));
                                    ui.label(RichText::new("Added via Lab-ing").size(11.5).color(p.fg_muted));
                                    if ready {
                                        status_dot_pill(ui, p, "Ready", p.accent, true);
                                    } else {
                                        status_dot_pill(ui, p, "Missing", p.warn, true);
                                    }
                                    ui.label(RichText::new("—").color(p.fg_dim));
                                    ui.end_row();
                                }
                            });
                    },
                );
            }
            ImagesTab::HostRuntime => {
                let overlays_dir = qemu.host.data_dir.join("vms").display().to_string();
                let term_name = qemu.host.detected_terminal.as_deref().unwrap_or("Not detected");
                let vnc_name = qemu.host.detected_vnc_viewer.as_deref().unwrap_or("Not detected");

                ui.columns(2, |cols| {
                    page_section_card(
                        &mut cols[0],
                        p,
                        "QEMU / KVM Hypervisor",
                        Some("Detected virtualization capabilities on this machine."),
                        |ui| {
                            status_dot_pill(ui, p, hypervisor_val, hypervisor_col, qemu.host.qemu_bin.is_some());
                        },
                        |ui| {
                            kv_grid(ui, "host_qemu_kv", |ui| {
                                kv_row(ui, p, "Version", RichText::new(&qemu.host.qemu_version).size(12.0).color(p.fg));
                                kv_row(
                                    ui,
                                    p,
                                    "Acceleration",
                                    RichText::new(qemu.host.accel_label())
                                        .monospace()
                                        .strong()
                                        .color(p.readable_accent(hypervisor_col)),
                                );
                                kv_row(
                                    ui,
                                    p,
                                    "Nested KVM",
                                    RichText::new(if qemu.host.nested_kvm_enabled {
                                        "Enabled (Proxmox nested VMs ready)"
                                    } else {
                                        "Off (LXC works; enable kvm nested=1 for nested VMs)"
                                    })
                                    .size(11.5)
                                    .color(if qemu.host.nested_kvm_enabled {
                                        p.readable_accent(p.accent)
                                    } else {
                                        p.fg_muted
                                    }),
                                );
                                kv_row(
                                    ui,
                                    p,
                                    "Running VMs",
                                    RichText::new(qemu.running_count().to_string()).monospace().color(p.fg),
                                );
                            });
                            ui.add_space(SP_S);
                            ui.label(RichText::new("VM OVERLAYS FOLDER").size(10.0).strong().color(p.fg_dim));
                            ui.add_space(SP_XS);
                            if copy_chip(ui, p, &overlays_dir, p.violet) {
                                *toast = Some("Copied VM overlays path".to_string());
                            }
                        },
                    );

                    page_section_card(
                        &mut cols[1],
                        p,
                        "Docker & Desktop Integrations",
                        Some("External runtime daemons and native viewers discovered automatically."),
                        |ui| {
                            status_dot_pill(ui, p, docker_val, docker_col, docker.host.daemon_ready);
                        },
                        |ui| {
                            kv_grid(ui, "host_tools_kv", |ui| {
                                kv_row(ui, p, "Docker Engine", RichText::new(&docker.host.version_label).size(12.0).color(p.fg));
                                kv_row(
                                    ui,
                                    p,
                                    "Active Containers",
                                    RichText::new(docker.running_count().to_string()).monospace().color(p.fg),
                                );
                                kv_row(ui, p, "Native Terminal", RichText::new(term_name).monospace().color(p.fg));
                                kv_row(ui, p, "Default Shell", RichText::new(&qemu.host.detected_shell).monospace().color(p.fg));
                                kv_row(ui, p, "Desktop Viewer", RichText::new(vnc_name).monospace().color(p.fg));
                            });
                        },
                    );
                });
            }
        }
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
            .collapsible(false)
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
                        if ui.small_button(qc).clicked()
                            && run_console_line(lab, cons, &node_info.0, node_info.1, qc) {
                                *workspace_dirty = true;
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
                    ui.label(RichText::new(&prompt).monospace().strong().color(p.readable_accent(p.primary)));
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
    qemu: &mut QemuRuntimeManager,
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
    let matching_imgs: Vec<crate::qemu_engine::DiscoveredImage> = if modal.kind.supports_real_vm_office() {
        qemu.host.images_for_office_vm(modal.kind).into_iter().cloned().collect()
    } else {
        qemu.host.images_for_kind(modal.kind).into_iter().cloned().collect()
    };
    let is_docker_mode = is_real_vm && modal.kind.supports_docker() && modal.engine_mode == DeviceEngineMode::Docker;
    if modal.kind == NodeKind::Switch {
        modal.use_fabric_switch = modal.engine_mode == DeviceEngineMode::BuiltIn;
    }
    let is_pure_fabric = matches!(modal.kind, NodeKind::Hub | NodeKind::Internet)
        || modal.kind.is_fiber_device()
        || (modal.kind == NodeKind::Switch && modal.engine_mode == DeviceEngineMode::BuiltIn)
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
        ("WORKSTATIONS & SERVERS", &[NodeKind::Pc, NodeKind::Server, NodeKind::Proxmox]),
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
                    // 1. Segmented Engine Mode selector for hybrid devices (Switch/Printer/NAS: 3-way; Router/Server/PC: Docker vs QEMU; Other Office: Built-in vs QEMU)
                    if modal.kind.supports_docker() || modal.kind.supports_real_vm_office() {
                        ui.label("Engine Mode:");
                        ui.horizontal(|ui| {
                            if (modal.kind.is_office_device() || modal.kind == NodeKind::Switch)
                                && subtle_button(
                                    ui,
                                    p,
                                    "Built-in (0 MB)",
                                    modal.engine_mode == DeviceEngineMode::BuiltIn,
                                )
                                .clicked()
                            {
                                modal.engine_mode = DeviceEngineMode::BuiltIn;
                                modal.use_fabric_switch = modal.kind == NodeKind::Switch;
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
                                modal.use_fabric_switch = false;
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
                                modal.use_fabric_switch = false;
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
                    } else if modal.kind == NodeKind::Switch && modal.engine_mode == DeviceEngineMode::BuiltIn {
                        ui.label("Runtime:");
                        soft_badge(ui, p, "Managed 802.1Q Virtual Switch (0 MB, Instant)", p.accent);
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
                                        .color(p.readable_accent(p.warn)),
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
                                                let lower_lbl = img.label.to_ascii_lowercase();
                                                modal.selected_image_path = Some(pstr);
                                                modal.ram_mb = img.recommended_ram_mb.max(256);
                                                modal.cpus = img.recommended_cpus;
                                                modal.ports = if modal.kind.is_office_device() {
                                                    modal.kind.default_ports()
                                                } else {
                                                    img.recommended_ports
                                                };
                                                if lower_lbl.contains("proxmox") || lower_lbl.contains("pve") {
                                                    modal.qemu_mgmt_mode = QemuMgmtNicMode::Trailing;
                                                    modal.qemu_nic_model = Some("virtio-net-pci".into());
                                                    modal.qemu_disk_if = Some("virtio".into());
                                                    modal.qemu_machine = Some("q35".into());
                                                    modal.qemu_cpu_model = Some("host".into());
                                                    modal.qemu_display = Some("vnc-std".into());
                                                    modal.ram_mb = 4096;
                                                    modal.cpus = 2;
                                                    modal.ports = 4;
                                                } else if lower_lbl.contains("veos") || lower_lbl.contains("arista") {
                                                    modal.qemu_mgmt_mode = QemuMgmtNicMode::Leading;
                                                    modal.qemu_nic_model = Some("e1000".into());
                                                    modal.qemu_disk_if = Some("ide".into());
                                                    modal.qemu_cpu_model = Some("qemu64".into());
                                                } else if lower_lbl.contains("vyos")
                                                    || lower_lbl.contains("frr")
                                                    || lower_lbl.contains("alpine")
                                                {
                                                    modal.qemu_mgmt_mode = QemuMgmtNicMode::Trailing;
                                                    modal.qemu_nic_model = Some("virtio-net-pci".into());
                                                    modal.qemu_disk_if = Some("virtio".into());
                                                }
                                            }
                                        }
                                    });
                            }
                            ui.horizontal_wrapped(|ui| {
                                if subtle_button(ui, p, "Upload / Browse .qcow2…", file_picker.active).clicked() {
                                    if let Err(e) = file_picker.open(FilePickerContext::AddNodeModal) {
                                        *toast = Some(e);
                                    }
                                }
                                let official_dls: &[(&str, &str)] = match modal.kind {
                                    NodeKind::Router => &[
                                        ("CHR…", "https://mikrotik.com/download"),
                                        ("VyOS…", "https://github.com/vyos/vyos-rolling-nightly-builds/releases"),
                                        ("Alpine…", "https://alpinelinux.org/downloads/"),
                                    ],
                                    NodeKind::Switch => &[
                                        ("Arista vEOS/cEOS…", "https://www.arista.com/en/support/software-download"),
                                        ("Alpine…", "https://alpinelinux.org/downloads/"),
                                    ],
                                    NodeKind::WifiAp => &[("OpenWrt…", "https://downloads.openwrt.org/")],
                                    NodeKind::Firewall => &[("OPNsense…", "https://opnsense.org/download/")],
                                    NodeKind::Server => &[
                                        ("Proxmox VE…", "https://www.proxmox.com/en/downloads/proxmox-virtual-environment/iso"),
                                        ("Ubuntu Cloud…", "https://cloud-images.ubuntu.com/"),
                                        ("Alpine…", "https://alpinelinux.org/downloads/"),
                                    ],
                                    NodeKind::Proxmox => &[
                                        ("Proxmox VE ISO…", "https://www.proxmox.com/en/downloads/proxmox-virtual-environment/iso"),
                                    ],
                                    NodeKind::Printer
                                    | NodeKind::Nas
                                    | NodeKind::IpCamera
                                    | NodeKind::IpPhone
                                    | NodeKind::Fingerprint => &[
                                        ("Ubuntu Cloud…", "https://cloud-images.ubuntu.com/"),
                                        ("Alpine…", "https://alpinelinux.org/downloads/"),
                                    ],
                                    NodeKind::Pc => &[("Kali Linux…", "https://www.kali.org/get-kali/#kali-virtual-machines")],
                                    _ => &[],
                                };
                                for (lbl, url) in official_dls {
                                    if subtle_button(ui, p, lbl, false)
                                        .on_hover_text(format!("Open official download page: {url}"))
                                        .clicked()
                                    {
                                        ui.ctx().open_url(egui::OpenUrl::new_tab(*url));
                                        *toast = Some(format!("Opened {url}"));
                                    }
                                }
                            });
                            ui.label(
                                RichText::new("Installing from an .iso? Create a Blank .qcow2 in Images → VM Disks, select it above, then attach the .iso in QEMU Hardware below.")
                                    .size(10.5)
                                    .color(p.fg_dim),
                            );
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

                if is_real_vm && !is_pure_fabric && !is_docker_mode {
                    let mut hw = QemuHwEditFields {
                        nic_model: &mut modal.qemu_nic_model,
                        machine: &mut modal.qemu_machine,
                        mgmt_mode: &mut modal.qemu_mgmt_mode,
                        disk_if: &mut modal.qemu_disk_if,
                        cpu_model: &mut modal.qemu_cpu_model,
                        display: &mut modal.qemu_display,
                        iso_path: &mut modal.qemu_iso_path,
                        extra_args: &mut modal.qemu_extra_args,
                        ram_mb: &mut modal.ram_mb,
                        cpus: &mut modal.cpus,
                        ports: &mut modal.ports,
                    };
                    render_qemu_hw_profile_rows(
                        ui,
                        p,
                        "add_node",
                        &mut hw,
                        file_picker,
                        FilePickerContext::AddNodeIso,
                        toast,
                    );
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
                                    n.qemu_nic_model = modal.qemu_nic_model.clone();
                                    n.qemu_machine = modal.qemu_machine.clone();
                                    n.qemu_mgmt_mode = Some(modal.qemu_mgmt_mode);
                                    n.qemu_oob_mgmt = modal.qemu_mgmt_mode != QemuMgmtNicMode::Disabled;
                                    n.qemu_disk_if = modal.qemu_disk_if.clone();
                                    n.qemu_cpu_model = modal.qemu_cpu_model.clone();
                                    n.qemu_display = modal.qemu_display.clone();
                                    n.qemu_iso_path = (!modal.qemu_iso_path.trim().is_empty())
                                        .then(|| modal.qemu_iso_path.trim().to_string());
                                    n.qemu_extra_args = modal.qemu_extra_args.trim().to_string();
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
    lab: &Lab,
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
    if modal.kind == NodeKind::Switch {
        modal.use_fabric_switch = modal.engine_mode == DeviceEngineMode::BuiltIn;
    }
    let is_builtin_mode = (modal.kind == NodeKind::Switch && modal.engine_mode == DeviceEngineMode::BuiltIn)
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
    let win_title = format!("Engine & QEMU Hardware Profile — {}", modal.node_name);
    egui::Window::new(win_title)
        .id(egui::Id::new(("edit_engine_modal", modal.node_id)))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(true)
        .default_width(540.0)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(500.0);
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
                        if (modal.kind.is_office_device() || modal.kind == NodeKind::Switch)
                            && subtle_button(
                                ui,
                                p,
                                "Built-in (0 MB)",
                                modal.engine_mode == DeviceEngineMode::BuiltIn,
                            )
                            .clicked()
                        {
                            modal.engine_mode = DeviceEngineMode::BuiltIn;
                            modal.use_fabric_switch = modal.kind == NodeKind::Switch;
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
                            modal.use_fabric_switch = false;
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
                            modal.use_fabric_switch = false;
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

                if is_builtin_mode {
                    ui.label("Runtime:");
                    let lbl = if modal.kind == NodeKind::Switch {
                        "Managed 802.1Q Virtual Switch (0 MB, Instant)"
                    } else {
                        "Built-in Protocol Engine (0 MB, Instant)"
                    };
                    soft_badge(ui, p, lbl, p.accent);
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
                                    .color(p.readable_accent(p.warn)),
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

                if !is_builtin_mode {
                    ui.label("Ports (1–16):");
                    ui.add(egui::DragValue::new(&mut modal.ports).range(1..=16));
                    ui.end_row();
                }

                if !is_builtin_mode && !is_docker_mode {
                    let mut hw = QemuHwEditFields {
                        nic_model: &mut modal.qemu_nic_model,
                        machine: &mut modal.qemu_machine,
                        mgmt_mode: &mut modal.qemu_mgmt_mode,
                        disk_if: &mut modal.qemu_disk_if,
                        cpu_model: &mut modal.qemu_cpu_model,
                        display: &mut modal.qemu_display,
                        iso_path: &mut modal.qemu_iso_path,
                        extra_args: &mut modal.qemu_extra_args,
                        ram_mb: &mut modal.ram_mb,
                        cpus: &mut modal.cpus,
                        ports: &mut modal.ports,
                    };
                    render_qemu_hw_profile_rows(
                        ui,
                        p,
                        "edit_eng",
                        &mut hw,
                        file_picker,
                        FilePickerContext::EditEngineIso,
                        toast,
                    );
                }
            });

            if !is_builtin_mode && !is_docker_mode {
                if let Some(orig) = lab.node(modal.node_id) {
                    let mut preview = orig.clone();
                    preview.qemu_nic_model = modal.qemu_nic_model.clone();
                    preview.qemu_machine = modal.qemu_machine.clone();
                    preview.qemu_mgmt_mode = Some(modal.qemu_mgmt_mode);
                    preview.qemu_oob_mgmt = modal.qemu_mgmt_mode != QemuMgmtNicMode::Disabled;
                    let _ = preview.resize_ports(modal.ports, &[]);
                    let def_nic = modal
                        .selected_image_path
                        .as_deref()
                        .and_then(|ps| {
                            qemu.host
                                .images
                                .iter()
                                .find(|i| i.path.to_string_lossy() == ps)
                                .map(|i| i.nic_model.as_str())
                        })
                        .unwrap_or("virtio-net-pci");
                    let rows = compute_guest_port_mapping(lab, &preview, def_nic);
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("GUEST PORT MAPPING PREVIEW")
                            .size(10.0)
                            .strong()
                            .color(p.fg_dim),
                    );
                    egui::ScrollArea::vertical()
                        .id_salt("edit_eng_port_preview")
                        .max_height(130.0)
                        .show(ui, |ui| {
                            egui::Grid::new("edit_eng_pmap")
                                .striped(true)
                                .spacing([10.0, 2.0])
                                .show(ui, |ui| {
                                    for h in ["PCI", "CANVAS", "GUEST OS", "ROLE"] {
                                        ui.label(RichText::new(h).size(9.5).strong().color(p.fg_dim));
                                    }
                                    ui.end_row();
                                    for row in rows {
                                        ui.label(RichText::new(format!("#{}", row.pci_index)).monospace().size(10.5));
                                        ui.label(RichText::new(&row.canvas_port).monospace().size(10.5));
                                        ui.label(
                                            RichText::new(&row.guest_name)
                                                .monospace()
                                                .strong()
                                                .size(10.5)
                                                .color(if row.is_mgmt {
                                                    p.readable_accent(p.warn)
                                                } else if row.is_wan_slirp {
                                                    p.readable_accent(p.info)
                                                } else {
                                                    p.readable_accent(p.primary)
                                                }),
                                        );
                                        ui.label(RichText::new(&row.role).size(10.5).color(p.fg_muted));
                                        ui.end_row();
                                    }
                                });
                        });
                }
            }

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
                            ports: modal.ports.clamp(1, 16),
                            ram_mb: 0,
                            cpus: 1,
                            qemu_nic_model: None,
                            qemu_machine: None,
                            qemu_mgmt_mode: QemuMgmtNicMode::Trailing,
                            qemu_disk_if: None,
                            qemu_cpu_model: None,
                            qemu_display: None,
                            qemu_iso_path: None,
                            qemu_extra_args: String::new(),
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
                                ports: modal.ports.clamp(1, 16),
                                ram_mb: modal.ram_mb.max(64),
                                cpus: modal.cpus.max(1),
                                qemu_nic_model: None,
                                qemu_machine: None,
                                qemu_mgmt_mode: QemuMgmtNicMode::Trailing,
                                qemu_disk_if: None,
                                qemu_cpu_model: None,
                                qemu_display: None,
                                qemu_iso_path: None,
                                qemu_extra_args: String::new(),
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
                            ports: modal.ports.clamp(1, 16),
                            ram_mb: modal.ram_mb.max(128),
                            cpus: modal.cpus.max(1),
                            qemu_nic_model: modal.qemu_nic_model.clone(),
                            qemu_machine: modal.qemu_machine.clone(),
                            qemu_mgmt_mode: modal.qemu_mgmt_mode,
                            qemu_disk_if: modal.qemu_disk_if.clone(),
                            qemu_cpu_model: modal.qemu_cpu_model.clone(),
                            qemu_display: modal.qemu_display.clone(),
                            qemu_iso_path: (!modal.qemu_iso_path.trim().is_empty())
                                .then(|| modal.qemu_iso_path.trim().to_string()),
                            qemu_extra_args: modal.qemu_extra_args.trim().to_string(),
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

struct QemuHwEditFields<'a> {
    nic_model: &'a mut Option<String>,
    machine: &'a mut Option<String>,
    mgmt_mode: &'a mut QemuMgmtNicMode,
    disk_if: &'a mut Option<String>,
    cpu_model: &'a mut Option<String>,
    display: &'a mut Option<String>,
    iso_path: &'a mut String,
    extra_args: &'a mut String,
    ram_mb: &'a mut u32,
    cpus: &'a mut u8,
    ports: &'a mut usize,
}

/// Shared QEMU hardware profile rows (Vendor Presets, NIC Mapping, NIC Driver, Disk Bus,
/// Chipset, CPU Model, Display/VNC, Boot ISO, Extra CLI Args) for Add/Edit modals.
fn render_qemu_hw_profile_rows(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    id_prefix: &str,
    hw: &mut QemuHwEditFields<'_>,
    file_picker: &mut AsyncFilePicker,
    iso_picker_ctx: FilePickerContext,
    toast: &mut Option<String>,
) {
    ui.label("HW Preset:");
    ui.horizontal_wrapped(|ui| {
        for preset in QemuHardwarePreset::ALL {
            let spec = preset.spec();
            if subtle_button(ui, p, spec.short_label, false).clicked() {
                *hw.nic_model = Some(spec.nic_model.to_string());
                *hw.disk_if = Some(spec.disk_if.to_string());
                *hw.machine = spec.machine.map(ToString::to_string);
                *hw.cpu_model = spec.cpu_model.map(ToString::to_string);
                *hw.display = spec.display.map(ToString::to_string);
                *hw.mgmt_mode = spec.mgmt_mode;
                *hw.ram_mb = spec.ram_mb;
                *hw.cpus = spec.cpus;
                *hw.ports = spec.ports.max(*hw.ports);
                *toast = Some(format!("Applied {} QEMU hardware preset", spec.short_label));
            }
        }
    });
    ui.end_row();

    ui.label("NIC Mapping:");
    egui::ComboBox::from_id_salt(format!("{id_prefix}_qemu_mgmt"))
        .selected_text(hw.mgmt_mode.label())
        .width(270.0)
        .show_ui(ui, |ui| {
            for mode in [
                QemuMgmtNicMode::Trailing,
                QemuMgmtNicMode::Disabled,
                QemuMgmtNicMode::Leading,
            ] {
                ui.selectable_value(hw.mgmt_mode, mode, mode.label());
            }
        });
    ui.end_row();

    ui.label("NIC Driver:");
    let nic_lbl = match hw.nic_model.as_deref() {
        Some("virtio-net-pci") => "virtio-net-pci (Fast)",
        Some("e1000") => "e1000 (Intel GbE)",
        Some("vmxnet3") => "vmxnet3 (VMware)",
        Some("rtl8139") => "rtl8139 (Legacy)",
        _ => "Auto (Image Default)",
    };
    egui::ComboBox::from_id_salt(format!("{id_prefix}_qemu_nic"))
        .selected_text(nic_lbl)
        .width(270.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(hw.nic_model, None, "Auto (Image Default)");
            ui.selectable_value(hw.nic_model, Some("virtio-net-pci".to_string()), "virtio-net-pci (Fast)");
            ui.selectable_value(hw.nic_model, Some("e1000".to_string()), "e1000 (Intel GbE)");
            ui.selectable_value(hw.nic_model, Some("vmxnet3".to_string()), "vmxnet3 (VMware)");
            ui.selectable_value(hw.nic_model, Some("rtl8139".to_string()), "rtl8139 (Legacy)");
        });
    ui.end_row();

    ui.label("Disk Bus:");
    let disk_lbl = match hw.disk_if.as_deref() {
        Some("virtio") => "virtio (Fast Paravirt)",
        Some("ide") => "ide (Legacy / vEOS)",
        Some("sata") => "sata (AHCI / FreeBSD)",
        Some("scsi") => "scsi",
        _ => "Auto (Image Default)",
    };
    egui::ComboBox::from_id_salt(format!("{id_prefix}_qemu_disk"))
        .selected_text(disk_lbl)
        .width(270.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(hw.disk_if, None, "Auto (Image Default)");
            ui.selectable_value(hw.disk_if, Some("virtio".to_string()), "virtio (Fast Paravirt)");
            ui.selectable_value(hw.disk_if, Some("ide".to_string()), "ide (Legacy / vEOS)");
            ui.selectable_value(hw.disk_if, Some("sata".to_string()), "sata (AHCI / FreeBSD)");
            ui.selectable_value(hw.disk_if, Some("scsi".to_string()), "scsi");
        });
    ui.end_row();

    ui.label("Chipset / PCI:");
    let mach_lbl = match hw.machine.as_deref() {
        Some("pc") => "pc (i440FX Legacy)",
        Some("q35") => "q35 (PCIe, up to 16 NICs)",
        _ => "Auto (pc <=6p, q35 >6p)",
    };
    egui::ComboBox::from_id_salt(format!("{id_prefix}_qemu_mach"))
        .selected_text(mach_lbl)
        .width(270.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(hw.machine, None, "Auto (pc <=6p, q35 >6p)");
            ui.selectable_value(hw.machine, Some("pc".to_string()), "pc (i440FX Legacy)");
            ui.selectable_value(hw.machine, Some("q35".to_string()), "q35 (PCIe, up to 16 NICs)");
        });
    ui.end_row();

    ui.label("CPU Model:");
    let cpu_lbl = match hw.cpu_model.as_deref() {
        Some("host") => "host (Passthrough / KVM)",
        Some("qemu64") => "qemu64 (Compatible)",
        Some("max") => "max",
        Some("Westmere") => "Westmere (Cisco IOSv)",
        Some("SandyBridge") => "SandyBridge",
        _ => "Auto (host on KVM)",
    };
    egui::ComboBox::from_id_salt(format!("{id_prefix}_qemu_cpu"))
        .selected_text(cpu_lbl)
        .width(270.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(hw.cpu_model, None, "Auto (host on KVM)");
            ui.selectable_value(hw.cpu_model, Some("host".to_string()), "host (Passthrough / KVM)");
            ui.selectable_value(hw.cpu_model, Some("qemu64".to_string()), "qemu64 (Compatible)");
            ui.selectable_value(hw.cpu_model, Some("max".to_string()), "max");
            ui.selectable_value(hw.cpu_model, Some("Westmere".to_string()), "Westmere (Cisco IOSv)");
            ui.selectable_value(hw.cpu_model, Some("SandyBridge".to_string()), "SandyBridge");
        });
    ui.end_row();

    ui.label("Display / Console:");
    let disp_lbl = match hw.display.as_deref() {
        Some("serial") => "Serial Only (Headless)",
        Some("vnc-virtio") => "VNC VirtIO VGA (GUI)",
        Some("vnc-std") => "VNC Std VGA (BIOS / ISO)",
        _ => "Auto (Image Default)",
    };
    egui::ComboBox::from_id_salt(format!("{id_prefix}_qemu_disp"))
        .selected_text(disp_lbl)
        .width(270.0)
        .show_ui(ui, |ui| {
            ui.selectable_value(hw.display, None, "Auto (Image Default)");
            ui.selectable_value(hw.display, Some("serial".to_string()), "Serial Only (Headless)");
            ui.selectable_value(hw.display, Some("vnc-virtio".to_string()), "VNC VirtIO VGA (GUI)");
            ui.selectable_value(hw.display, Some("vnc-std".to_string()), "VNC Std VGA (BIOS / ISO)");
        });
    ui.end_row();

    ui.label("Boot ISO:");
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(hw.iso_path)
                .hint_text("Optional installer .iso…")
                .desired_width(160.0),
        );
        if subtle_button(ui, p, "Browse…", file_picker.active).clicked() {
            if let Err(e) = file_picker.open(iso_picker_ctx) {
                *toast = Some(e);
            }
        }
        if !hw.iso_path.is_empty() && ui.small_button("Clear").clicked() {
            hw.iso_path.clear();
        }
    });
    ui.end_row();

    ui.label("Extra QEMU Args:");
    ui.add(
        egui::TextEdit::singleline(hw.extra_args)
            .font(egui::TextStyle::Monospace)
            .hint_text("e.g. -rtc base=utc")
            .desired_width(270.0),
    );
    ui.end_row();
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
    egui::Window::new("Link Quality (Delay / Jitter / Loss / MTU)")
        .id(egui::Id::new("impair_modal"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(370.0);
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
                ui.label("Link MTU (bytes):");
                ui.add(egui::Slider::new(&mut modal.mtu, 576..=9000));
                ui.end_row();
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("MTU Presets:").size(11.0).color(p.fg_dim));
                for (lbl, val) in [("1400 VPN", 1400u16), ("1492 PPPoE", 1492), ("1500 Std", 1500), ("9000 Jumbo", 9000)] {
                    if subtle_button(ui, p, lbl, modal.mtu == val).clicked() {
                        modal.mtu = val;
                    }
                }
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
                            mtu: modal.mtu.clamp(576, 9216),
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
    let is_virtual_switch_real = lab.mode == LabMode::RealQemu
        && lab
            .node(modal.node_id)
            .is_some_and(|n| n.kind == NodeKind::Switch && n.vm_image_path.is_none());
    let mut is_open = modal.open;
    let win_title = if is_virtual_switch_real {
        format!("Configure {} — 802.1Q VLAN & Ports", node_name)
    } else {
        format!("Configure {} — IP & Routing", node_name)
    };

    egui::Window::new(win_title)
        .id(egui::Id::new("quick_cfg_modal"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(true)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(if is_virtual_switch_real { 360.0 } else { 540.0 });
            ui.label(RichText::new("INTERFACES").size(11.0).strong().color(p.fg_dim));
            ui.separator();
            let cols = if is_virtual_switch_real { 4 } else { 5 };
            egui::Grid::new("qcfg_ifs").num_columns(cols).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label(RichText::new("PORT").size(10.0).strong().color(p.fg_dim));
                if !is_virtual_switch_real {
                    ui.label(RichText::new("IP / CIDR").size(10.0).strong().color(p.fg_dim));
                }
                ui.label(RichText::new("VLAN").size(10.0).strong().color(p.fg_dim));
                ui.label(RichText::new("MODE").size(10.0).strong().color(p.fg_dim));
                ui.label(RichText::new("LINK").size(10.0).strong().color(p.fg_dim));
                ui.end_row();
                for row in &mut modal.port_ips {
                    ui.label(RichText::new(row.port.as_str()).monospace().strong());
                    if !is_virtual_switch_real {
                        ui.add(
                            egui::TextEdit::singleline(&mut row.ip)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("e.g. 10.10.0.1/30")
                                .desired_width(170.0),
                        );
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut row.vlan)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("1")
                            .desired_width(56.0),
                    );
                    ui.checkbox(&mut row.tagged, "Trunk")
                        .on_hover_text("Checked = 802.1Q Tagged/Trunk port (empty VLAN carries all VLANs). Unchecked = Access port.");
                    ui.checkbox(&mut row.enabled, "UP");
                    ui.end_row();
                }
            });

            if !is_virtual_switch_real {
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
            }

            if let Some(err) = &modal.error {
                ui.add_space(6.0);
                notice_banner(ui, p, err, p.danger);
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if primary_button(ui, p, "Save Changes").clicked() {
                    let mut bad = None;
                    let mut parsed_vlans: Vec<Option<u16>> = Vec::with_capacity(modal.port_ips.len());
                    for row in &modal.port_ips {
                        if !row.ip.trim().is_empty() && Ipv4Cidr::parse(&row.ip).is_none() {
                            bad = Some(format!("Invalid IPv4/CIDR on {}: '{}'", row.port, row.ip));
                            break;
                        }
                        let v_trim = row.vlan.trim();
                        if v_trim.is_empty() {
                            parsed_vlans.push(None);
                        } else {
                            match v_trim.parse::<u16>() {
                                Ok(v) if (1..=4094).contains(&v) => parsed_vlans.push(Some(v)),
                                _ => {
                                    bad = Some(format!("Invalid VLAN ID on {}: '{}' (use 1-4094)", row.port, v_trim));
                                    break;
                                }
                            }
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
                        for (row, vid) in modal.port_ips.iter().zip(parsed_vlans) {
                            if let Some(iface) = n.interface_mut(&row.port) {
                                iface.ip_cidr = if row.ip.trim().is_empty() {
                                    None
                                } else {
                                    Some(row.ip.trim().to_string())
                                };
                                iface.vlan_id = vid;
                                iface.vlan_tagged = row.tagged;
                                iface.enabled = row.enabled;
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
