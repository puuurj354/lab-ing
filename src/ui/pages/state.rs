//! Shared UI state structs for pages, modals, and sniffer windows.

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
    pub ztp_enabled: bool,
    pub startup_script: String,
    pub show_ztp_preview: bool,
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
            ztp_enabled: false,
            startup_script: String::new(),
            show_ztp_preview: false,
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
