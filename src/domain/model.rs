use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Logical 2D/RF footprint width of a topology node in canvas units.
pub const NODE_W: f32 = 198.0;
/// Logical 2D/RF footprint height of a topology node in canvas units.
pub const NODE_H: f32 = 58.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeMode {
    Day,
    Night,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeKind {
    Router,
    Switch,
    Hub,
    Pc,
    Server,
    Proxmox,
    Firewall,
    WifiAp,
    Internet,
    Printer,
    Nas,
    IpCamera,
    IpPhone,
    Fingerprint,
    Olt,
    Onu,
    Splitter,
}

impl NodeKind {
    #[allow(dead_code)]
    pub const ALL: &'static [NodeKind] = &[
        NodeKind::Router,
        NodeKind::Switch,
        NodeKind::Hub,
        NodeKind::Firewall,
        NodeKind::WifiAp,
        NodeKind::Internet,
        NodeKind::Pc,
        NodeKind::Server,
        NodeKind::Proxmox,
        NodeKind::Printer,
        NodeKind::Nas,
        NodeKind::IpCamera,
        NodeKind::IpPhone,
        NodeKind::Fingerprint,
        NodeKind::Olt,
        NodeKind::Onu,
        NodeKind::Splitter,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Router => "Router",
            Self::Switch => "Switch",
            Self::Hub => "Hub",
            Self::Pc => "Virtual PC",
            Self::Server => "Linux Server",
            Self::Proxmox => "Proxmox VE",
            Self::Firewall => "Firewall",
            Self::WifiAp => "Wi-Fi AP",
            Self::Internet => "Internet",
            Self::Printer => "Network Printer",
            Self::Nas => "NAS Storage",
            Self::IpCamera => "CCTV / IP Camera",
            Self::IpPhone => "IP Phone (VoIP)",
            Self::Fingerprint => "Attendance / Access",
            Self::Olt => "FTTH OLT",
            Self::Onu => "FTTH ONU",
            Self::Splitter => "Splitter (FTTH)",
        }
    }

    pub fn short_prefix(&self) -> &'static str {
        match self {
            Self::Router => "R",
            Self::Switch => "SW",
            Self::Hub => "HUB",
            Self::Pc => "PC",
            Self::Server => "SRV",
            Self::Proxmox => "PVE",
            Self::Firewall => "FW",
            Self::WifiAp => "AP",
            Self::Internet => "Internet",
            Self::Printer => "PRN",
            Self::Nas => "NAS",
            Self::IpCamera => "CAM",
            Self::IpPhone => "VOIP",
            Self::Fingerprint => "ABS",
            Self::Olt => "OLT",
            Self::Onu => "ONU",
            Self::Splitter => "SPL",
        }
    }

    pub fn default_ports(&self) -> usize {
        match self {
            Self::Router => 4,
            Self::Switch => 8,
            Self::Hub => 6,
            Self::Pc | Self::Printer | Self::IpCamera | Self::Fingerprint => 1,
            Self::Server | Self::Nas | Self::IpPhone => 2,
            Self::Proxmox => 4,
            Self::Firewall => 4,
            Self::WifiAp => 2,
            Self::Internet => 4,
            Self::Olt => 4,
            Self::Onu => 2,
            Self::Splitter => 4,
        }
    }

    pub fn default_ram_mb(&self) -> u32 {
        match self {
            Self::Router => 256,
            Self::Switch => 192,
            Self::Hub => 16,
            Self::Pc => 64,
            Self::Server => 512,
            Self::Proxmox => 4096,
            Self::Firewall => 512,
            Self::WifiAp => 128,
            Self::Internet => 32,
            Self::Printer | Self::IpCamera => 64,
            Self::Nas => 256,
            Self::IpPhone | Self::Fingerprint => 32,
            Self::Olt => 256,
            Self::Onu => 64,
            Self::Splitter => 0,
        }
    }

    pub fn port_prefix(&self) -> &'static str {
        match self {
            Self::Router | Self::Switch | Self::Firewall | Self::WifiAp => "ether",
            Self::Pc
            | Self::Server
            | Self::Printer
            | Self::Nas
            | Self::IpCamera
            | Self::IpPhone
            | Self::Fingerprint => "eth",
            Self::Proxmox => "eno",
            Self::Hub => "port",
            Self::Internet => "wan",
            Self::Olt => "pon",
            Self::Onu => "lan",
            Self::Splitter => "opt",
        }
    }

    pub fn is_l3_router(&self) -> bool {
        matches!(self, Self::Router | Self::Firewall | Self::WifiAp | Self::Olt)
    }

    pub fn is_l2_transparent(&self) -> bool {
        matches!(self, Self::Switch | Self::Hub | Self::Splitter | Self::Onu)
    }

    pub fn is_endpoint(&self) -> bool {
        matches!(
            self,
            Self::Pc
                | Self::Server
                | Self::Proxmox
                | Self::Printer
                | Self::Nas
                | Self::IpCamera
                | Self::IpPhone
                | Self::Fingerprint
        )
    }

    pub fn is_office_device(&self) -> bool {
        matches!(
            self,
            Self::Printer | Self::Nas | Self::IpCamera | Self::IpPhone | Self::Fingerprint
        )
    }

    /// Office devices that support optional Real QEMU VM mode (hybrid Built-in 0 MB vs Real Linux VM).
    pub fn supports_real_vm_office(&self) -> bool {
        self.is_office_device()
    }

    /// Devices that support the lightweight Docker Container engine mode
    /// (Router, Switch, Server, PC, Printer, NAS) alongside Built-in / Real QEMU.
    pub fn supports_docker(&self) -> bool {
        matches!(
            self,
            Self::Router | Self::Switch | Self::Server | Self::Pc | Self::Printer | Self::Nas
        )
    }

    pub fn is_fiber_device(&self) -> bool {
        matches!(self, Self::Olt | Self::Onu | Self::Splitter)
    }

    pub fn has_console(&self) -> bool {
        !matches!(self, Self::Hub | Self::Splitter | Self::Internet)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeState {
    Stopped,
    Booting,
    Running,
    Fault,
}

impl NodeState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Stopped => "Stopped",
            Self::Booting => "Booting…",
            Self::Running => "Running",
            Self::Fault => "Fault",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceConfig {
    pub name: String,
    pub ip_cidr: Option<String>,
    pub enabled: bool,
    pub vlan_id: Option<u16>,
    pub vlan_tagged: bool,
    pub mac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticRoute {
    pub dst_cidr: String,
    pub gateway: String,
    pub distance: u8,
    pub comment: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[derive(Default)]
pub enum LabMode {
    #[default]
    Simulation,
    RealQemu,
}


#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PrintJob {
    pub id: u32,
    pub title: String,
    pub source: String,
    pub pages: u32,
    pub content: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NasFile {
    pub folder: String,
    pub name: String,
    pub size_kb: u32,
    pub content: String,
    pub uploaded_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NasDrive {
    pub bay: u8,
    pub model: String,
    pub capacity_gb: u32,
    pub temp_c: u8,
    pub healthy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttendanceEmployee {
    pub emp_id: String,
    pub name: String,
    pub dept: String,
    pub rfid_tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttendanceRecord {
    pub seq: u32,
    pub time_label: String,
    pub emp_id: String,
    pub emp_name: String,
    pub method: String,
    pub direction: String,
}

/// Persisted office device state stored in account workspace & snapshots.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PersistedOfficeData {
    pub dhcp_enabled: bool,
    // Printer
    pub toner_pct: u8,
    pub paper_sheets: u16,
    pub paper_jam: bool,
    pub print_jobs: Vec<PrintJob>,
    pub next_job_id: u32,
    pub last_printed_preview: String,
    // NAS
    pub nas_drives: Vec<NasDrive>,
    pub nas_files: Vec<NasFile>,
    pub active_folder: String,
    // CCTV
    pub cctv_recording: bool,
    pub cctv_night_vision: bool,
    pub cctv_motion_detect: bool,
    pub cctv_motion_alerts: u32,
    pub cctv_pan: f32,
    pub cctv_tilt: f32,
    pub cctv_zoom: f32,
    pub cctv_resolution: String,
    pub cctv_fps: u8,
    #[serde(default)]
    pub cctv_auto_nas: bool,
    #[serde(default)]
    pub cctv_target_nas_id: Option<u32>,
    // VoIP
    pub voip_extension: String,
    pub voip_sip_server: String,
    pub voip_call_history: Vec<String>,
    // Biometric Attendance
    pub employees: Vec<AttendanceEmployee>,
    pub attendance_records: Vec<AttendanceRecord>,
    pub hr_server_url: String,
    pub last_hr_sync: String,
}

/// RF Wall material for Wi-Fi signal attenuation (SILAB Pro RF Radio World).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RfWallMaterial {
    Drywall,
    Glass,
    Wood,
    Brick,
    Concrete,
    Metal,
    Foliage,
}

impl RfWallMaterial {
    pub const ALL: &'static [RfWallMaterial] = &[
        Self::Drywall,
        Self::Glass,
        Self::Wood,
        Self::Brick,
        Self::Concrete,
        Self::Metal,
        Self::Foliage,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Drywall => "Drywall",
            Self::Glass => "Glass",
            Self::Wood => "Wood",
            Self::Brick => "Brick",
            Self::Concrete => "Concrete",
            Self::Metal => "Metal",
            Self::Foliage => "Trees",
        }
    }

    /// Attenuation in dB for 2.4 GHz vs 5 GHz vs 6 GHz.
    pub fn loss_db(&self, band: RfBand) -> f32 {
        let base_2g = match self {
            Self::Drywall => 3.0,
            Self::Glass => 3.5,
            Self::Wood => 4.5,
            Self::Brick => 9.0,
            Self::Concrete => 13.0,
            Self::Metal => 22.0,
            Self::Foliage => 5.0,
        };
        match band {
            RfBand::Band24 => base_2g,
            RfBand::Band5 => base_2g * 1.25,
            RfBand::Band6 => base_2g * 1.45,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[derive(Default)]
pub enum RfBand {
    Band24,
    #[default]
    Band5,
    Band6,
}


impl RfBand {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Band24 => "2.4 GHz",
            Self::Band5 => "5 GHz",
            Self::Band6 => "6 GHz",
        }
    }

    pub fn freq_mhz(&self) -> f32 {
        match self {
            Self::Band24 => 2437.0,
            Self::Band5 => 5180.0,
            Self::Band6 => 6155.0,
        }
    }

    pub fn noise_floor_dbm(&self) -> f32 {
        match self {
            Self::Band24 => -92.0,
            Self::Band5 => -95.0,
            Self::Band6 => -96.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[derive(Default)]
pub enum RfAntennaType {
    #[default]
    Omni,
    Sector,
    Panel,
    Dish,
}


impl RfAntennaType {
    pub const ALL: &'static [RfAntennaType] = &[Self::Omni, Self::Sector, Self::Panel, Self::Dish];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Omni => "Omni (360°)",
            Self::Sector => "Sector (120°)",
            Self::Panel => "Panel (60°)",
            Self::Dish => "Dish (18° PtP)",
        }
    }

    pub fn default_gain_dbi(&self) -> f32 {
        match self {
            Self::Omni => 4.0,
            Self::Sector => 14.0,
            Self::Panel => 16.0,
            Self::Dish => 24.0,
        }
    }

    pub fn default_beamwidth(&self) -> f32 {
        match self {
            Self::Omni => 360.0,
            Self::Sector => 120.0,
            Self::Panel => 60.0,
            Self::Dish => 18.0,
        }
    }

    pub fn front_to_back_db(&self) -> f32 {
        match self {
            Self::Omni => 0.0,
            Self::Sector => 22.0,
            Self::Panel => 25.0,
            Self::Dish => 32.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfWall {
    pub id: u32,
    pub x1: f32,
    pub y1: f32,
    pub x2: f32,
    pub y2: f32,
    pub material: RfWallMaterial,
    #[serde(default)]
    pub floor: u8,
}

/// Building floor level for 2D floor filtering and 3D multi-floor perspective topology view.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FloorLevel {
    pub index: u8,
    pub name: String,
    #[serde(default = "default_floor_height_m")]
    pub height_m: f32,
}

fn default_floor_height_m() -> f32 {
    3.5
}

pub fn default_floors() -> Vec<FloorLevel> {
    vec![FloorLevel {
        index: 0,
        name: "Floor 1".to_string(),
        height_m: 3.5,
    }]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfLabConfig {
    pub enabled: bool,
    pub show_heatmap: bool,
    pub heatmap_node_id: Option<u32>,
    pub band: RfBand,
    pub path_loss_exp: f32, // 2.0 free space, 2.7 open office, 3.0 office, 3.5 dense
    pub scale_m_per_100px: f32,
    pub walls: Vec<RfWall>,
    pub next_wall_id: u32,
}

impl Default for RfLabConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            show_heatmap: false,
            heatmap_node_id: None,
            band: RfBand::Band5,
            path_loss_exp: 3.0,
            scale_m_per_100px: 2.0,
            walls: Vec::new(),
            next_wall_id: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfNodeConfig {
    pub radio_enabled: bool,
    pub band: RfBand,
    pub antenna: RfAntennaType,
    pub gain_dbi: f32,
    pub azimuth_deg: f32,
    pub beamwidth_deg: f32,
    pub tx_power_dbm: f32,
    pub walk_mode: bool,
}

impl Default for RfNodeConfig {
    fn default() -> Self {
        Self {
            radio_enabled: false,
            band: RfBand::Band5,
            antenna: RfAntennaType::Omni,
            gain_dbi: 4.0,
            azimuth_deg: 0.0,
            beamwidth_deg: 360.0,
            tx_power_dbm: 20.0,
            walk_mode: false,
        }
    }
}

/// OLT vendor CLI/UI flavor for FTTH GPON labs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PonOltVendor {
    #[default]
    Huawei,
    Zte,
    Vsol,
    Generic,
}

impl PonOltVendor {
    pub const ALL: &'static [PonOltVendor] = &[
        Self::Huawei,
        Self::Zte,
        Self::Vsol,
        Self::Generic,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Huawei => "Huawei MA5608T / MA5800",
            Self::Zte => "ZTE C320 / C600",
            Self::Vsol => "VSOL V1600G",
            Self::Generic => "Generic GPON OLT",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Huawei => "Huawei",
            Self::Zte => "ZTE",
            Self::Vsol => "VSOL",
            Self::Generic => "Generic",
        }
    }
}

/// ONU operating mode on the subscriber side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PonOnuMode {
    #[default]
    Bridge,
    RouterPppoe,
}

impl PonOnuMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Bridge => "Bridge (Transparent / VLAN Tagging)",
            Self::RouterPppoe => "Router / PPPoE Client",
        }
    }
}

fn default_pon_rate_mbps() -> u32 {
    1000
}

fn default_pon_line_profile() -> String {
    "1G-FTTH".to_string()
}

/// Single authorized ONU / GPON service-port mapping provisioned on an OLT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PonOnuProvision {
    pub ont_id: u16,
    pub serial_number: String,
    #[serde(default)]
    pub description: String,
    /// Optional 802.1Q Service VLAN (1..=4094). Upstream frames from ONU LAN get tagged with this VID
    /// and downstream frames matching this VID get stripped on egress to the customer port (unless `vlan_tagged_lan` is true).
    #[serde(default)]
    pub service_vlan: Option<u16>,
    /// When false (default, Access/Bridge VLAN mode), ONU tags untagged customer frames upstream and strips downstream.
    /// When true (Trunk mode), customer port carries 802.1Q tags transparently.
    #[serde(default)]
    pub vlan_tagged_lan: bool,
    #[serde(default = "default_pon_line_profile")]
    pub line_profile: String,
    #[serde(default = "default_pon_rate_mbps")]
    pub rate_limit_mbps: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// FTTH / GPON optical settings on OLT / Splitter / ONU nodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PonNodeConfig {
    pub splitter_ratio: String, // "1:2", "1:4", "1:8", "1:16", "1:32", "1:64"
    pub tx_power_dbm: f32,      // OLT +4.0 dBm, ONU +2.0 dBm
    pub serial_number: String,  // e.g. LBNG0001A2B3
    pub gpon_password: String,
    pub loid: String,
    pub power_adapter_on: bool, // false = dying gasp / offline
    #[serde(default)]
    pub vendor_profile: PonOltVendor,
    /// When true on an OLT, only ONUs listed & enabled in `provisioned_onus` can pass L2/PPPoE/VLAN traffic.
    #[serde(default)]
    pub enforce_provisioning: bool,
    #[serde(default)]
    pub provisioned_onus: Vec<PonOnuProvision>,
    #[serde(default)]
    pub onu_mode: PonOnuMode,
    /// Optional local VLAN override on an ONU when OLT provisioning does not specify one.
    #[serde(default)]
    pub lan_vlan: Option<u16>,
    #[serde(default)]
    pub pppoe_user: String,
    #[serde(default)]
    pub pppoe_pass: String,
    #[serde(default)]
    pub pppoe_service: String,
}

impl Default for PonNodeConfig {
    fn default() -> Self {
        Self {
            splitter_ratio: "1:8".to_string(),
            tx_power_dbm: 4.0,
            serial_number: "LBNG00000001".to_string(),
            gpon_password: String::new(),
            loid: String::new(),
            power_adapter_on: true,
            vendor_profile: PonOltVendor::Huawei,
            enforce_provisioning: false,
            provisioned_onus: Vec::new(),
            onu_mode: PonOnuMode::Bridge,
            lan_vlan: None,
            pppoe_user: String::new(),
            pppoe_pass: String::new(),
            pppoe_service: String::new(),
        }
    }
}

impl PonNodeConfig {
    pub fn splitter_loss_db(&self) -> f32 {
        match self.splitter_ratio.as_str() {
            "1:2" => 3.6,
            "1:4" => 7.2,
            "1:8" => 10.5,
            "1:16" => 13.8,
            "1:32" => 17.2,
            "1:64" => 20.5,
            _ => 10.5,
        }
    }

    pub fn next_ont_id(&self) -> u16 {
        self.provisioned_onus
            .iter()
            .map(|p| p.ont_id)
            .max()
            .map(|m| m.saturating_add(1))
            .unwrap_or(0)
    }

    pub fn find_provision_by_sn(&self, sn: &str) -> Option<&PonOnuProvision> {
        let needle = sn.trim();
        self.provisioned_onus
            .iter()
            .find(|p| p.serial_number.eq_ignore_ascii_case(needle))
    }

    pub fn find_provision_mut(&mut self, sn_or_id: &str) -> Option<&mut PonOnuProvision> {
        let needle = sn_or_id.trim();
        if let Ok(id) = needle.parse::<u16>() {
            if let Some(idx) = self.provisioned_onus.iter().position(|p| p.ont_id == id) {
                return self.provisioned_onus.get_mut(idx);
            }
        }
        self.provisioned_onus
            .iter_mut()
            .find(|p| p.serial_number.eq_ignore_ascii_case(needle))
    }
}

/// Optical fiber cable properties (SILAB Pro FTTH).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FiberLinkConfig {
    pub length_km: f32,
    pub connectors: u8,
    pub splices: u8,
    pub tight_bends: u8,
    pub bend_insensitive_g657: bool,
    pub dirty_connector: bool,
}

impl Default for FiberLinkConfig {
    fn default() -> Self {
        Self {
            length_km: 1.2,
            connectors: 2,
            splices: 1,
            tight_bends: 0,
            bend_insensitive_g657: false,
            dirty_connector: false,
        }
    }
}

impl FiberLinkConfig {
    /// Calculates total insertion loss in dB at the given wavelength (1310 / 1490 / 1550 / 1625 / 1650 nm).
    pub fn total_loss_db(&self, wavelength_nm: u16) -> f32 {
        let db_per_km = match wavelength_nm {
            1310 => 0.35,
            1490 => 0.25,
            1550 => 0.22,
            1625 => 0.25,
            _ => 0.28, // 1650 nm OTDR live test
        };
        let bend_unit = if self.bend_insensitive_g657 {
            0.15
        } else if wavelength_nm >= 1550 {
            2.4
        } else {
            0.5
        };
        let mut loss = self.length_km.max(0.01) * db_per_km;
        loss += self.connectors as f32 * 0.30;
        loss += self.splices as f32 * 0.05;
        loss += self.tight_bends as f32 * bend_unit;
        if self.dirty_connector {
            loss += 1.8;
        }
        loss
    }
}

/// Room or network zone box drawn behind nodes on the topology canvas.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanvasZone {
    pub id: u32,
    pub label: String,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub color_idx: u8,
    #[serde(default)]
    pub floor: u8,
}

fn default_next_zone_id() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: u32,
    pub name: String,
    pub kind: NodeKind,
    pub x: f32,
    pub y: f32,
    #[serde(default)]
    pub floor: u8,
    pub state: NodeState,
    pub ram_mb: u32,
    pub cpus: u8,
    pub os_version: String,
    #[serde(default)]
    pub vm_image_path: Option<String>,
    #[serde(default)]
    pub vm_image_label: Option<String>,
    #[serde(default)]
    pub docker_image: Option<String>,
    pub interfaces: Vec<InterfaceConfig>,
    pub loopback_ip: Option<String>,
    pub static_routes: Vec<StaticRoute>,
    pub default_gateway: Option<String>,
    pub ospf_enabled: bool,
    pub ospf_area: String,
    /// Reserved for future BGP multi-AS simulation (not yet active in the sim engine).
    #[serde(default)]
    pub bgp_as: Option<u32>,
    #[serde(default)]
    pub bgp_router_id: Option<String>,
    #[serde(default)]
    pub bgp_neighbors: Vec<BgpNeighbor>,
    #[serde(default)]
    pub bgp_networks: Vec<String>,
    pub nat_masquerade: bool,
    pub dhcp_server: bool,
    #[serde(default)]
    pub dhcp_pool_start: Option<String>,
    #[serde(default)]
    pub dhcp_pool_end: Option<String>,
    #[serde(default)]
    pub dhcp_dns_server: Option<String>,
    #[serde(default = "default_dhcp_lease_sec")]
    pub dhcp_lease_sec: u32,
    #[serde(default)]
    pub dhcp_leases: Vec<DhcpLease>,
    #[serde(default)]
    pub dns_enabled: bool,
    #[serde(default)]
    pub dns_records: Vec<DnsRecord>,
    #[serde(default)]
    pub firewall_rules: Vec<FirewallRule>,
    #[serde(default)]
    pub firewall_default_drop: bool,
    pub wifi_ssid: Option<String>,
    pub wifi_channel: u8,
    pub cpu_pct: f32,
    pub mem_used_mb: u32,
    pub boot_progress: f32,
    pub logs: Vec<String>,
    #[serde(default)]
    pub office_data: Option<PersistedOfficeData>,
    #[serde(default)]
    pub rf: RfNodeConfig,
    #[serde(default)]
    pub pon: PonNodeConfig,
    #[serde(default)]
    pub proxmox: ProxmoxNodeConfig,
    #[serde(default)]
    pub qemu_nic_model: Option<String>,
    #[serde(default)]
    pub qemu_machine: Option<String>,
    #[serde(default = "default_true")]
    pub qemu_oob_mgmt: bool,
    #[serde(default)]
    pub qemu_mgmt_mode: Option<QemuMgmtNicMode>,
    #[serde(default)]
    pub qemu_disk_if: Option<String>,
    #[serde(default)]
    pub qemu_cpu_model: Option<String>,
    #[serde(default)]
    pub qemu_display: Option<String>,
    #[serde(default)]
    pub qemu_iso_path: Option<String>,
    #[serde(default)]
    pub qemu_extra_args: String,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub boot_after: Option<u32>,
    /// When true, Lab-ing injects interface IPs, gateway, routing, and `startup_script`
    /// automatically into Real QEMU / Docker guests on boot (Zero-Touch Provisioning).
    #[serde(default)]
    pub ztp_enabled: bool,
    /// Optional custom startup commands (POSIX shell for Linux/Docker/FRR or RouterOS `.rsc`).
    #[serde(default)]
    pub startup_script: String,
}

/// Type of virtualized workload running inside a simulated Proxmox VE node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxmoxGuestKind {
    QemuVm,
    LxcContainer,
}

impl ProxmoxGuestKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::QemuVm => "KVM VM",
            Self::LxcContainer => "LXC CT",
        }
    }

    pub fn short_badge(self) -> &'static str {
        match self {
            Self::QemuVm => "VM",
            Self::LxcContainer => "CT",
        }
    }
}

/// Single QEMU VM or LXC Container hosted inside a Proxmox VE hypervisor node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxmoxGuest {
    pub vmid: u32,
    pub name: String,
    pub kind: ProxmoxGuestKind,
    pub os_template: String,
    pub running: bool,
    pub cpus: u8,
    pub ram_mb: u32,
    pub disk_gb: u32,
    pub bridge: String,
    #[serde(default)]
    pub vlan_tag: Option<u16>,
    #[serde(default)]
    pub ip_cidr: Option<String>,
    #[serde(default)]
    pub gateway: Option<String>,
    pub mac: String,
    pub storage: String,
}

/// Linux Bridge (`vmbr0`, `vmbr1`, ...) managed by a Proxmox VE hypervisor node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxmoxBridge {
    pub name: String,
    #[serde(default)]
    pub bridge_ports: String,
    #[serde(default = "default_true")]
    pub vlan_aware: bool,
    #[serde(default)]
    pub ip_cidr: Option<String>,
    #[serde(default)]
    pub gateway: Option<String>,
    #[serde(default)]
    pub comment: String,
}

/// Storage pool (`local`, `local-lvm`, `local-zfs`, ...) inside a Proxmox VE node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxmoxStoragePool {
    pub name: String,
    pub kind: String,
    pub total_gb: u32,
    pub base_used_gb: u32,
    pub content: String,
}

/// Persisted Simulation-mode Proxmox VE hypervisor state.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxmoxNodeConfig {
    #[serde(default)]
    pub cluster_name: Option<String>,
    #[serde(default)]
    pub bridges: Vec<ProxmoxBridge>,
    #[serde(default)]
    pub storages: Vec<ProxmoxStoragePool>,
    #[serde(default)]
    pub guests: Vec<ProxmoxGuest>,
}

impl ProxmoxNodeConfig {
    pub fn default_for_node(node_id: u32) -> Self {
        Self {
            cluster_name: None,
            bridges: vec![ProxmoxBridge {
                name: "vmbr0".to_string(),
                bridge_ports: "eno1".to_string(),
                vlan_aware: true,
                ip_cidr: None,
                gateway: None,
                comment: "Management & VM Bridge".to_string(),
            }],
            storages: vec![
                ProxmoxStoragePool {
                    name: "local".to_string(),
                    kind: "dir".to_string(),
                    total_gb: 64,
                    base_used_gb: 4,
                    content: "iso,vztmpl,backup".to_string(),
                },
                ProxmoxStoragePool {
                    name: "local-lvm".to_string(),
                    kind: "lvmthin".to_string(),
                    total_gb: 256,
                    base_used_gb: 0,
                    content: "images,rootdir".to_string(),
                },
            ],
            guests: vec![
                ProxmoxGuest {
                    vmid: 100,
                    name: "ubuntu-web".to_string(),
                    kind: ProxmoxGuestKind::QemuVm,
                    os_template: "Ubuntu 24.04".to_string(),
                    running: false,
                    cpus: 2,
                    ram_mb: 1024,
                    disk_gb: 32,
                    bridge: "vmbr0".to_string(),
                    vlan_tag: None,
                    ip_cidr: None,
                    gateway: None,
                    mac: Self::generate_mac(node_id, 100),
                    storage: "local-lvm".to_string(),
                },
                ProxmoxGuest {
                    vmid: 101,
                    name: "alpine-app".to_string(),
                    kind: ProxmoxGuestKind::LxcContainer,
                    os_template: "Alpine 3.20".to_string(),
                    running: false,
                    cpus: 1,
                    ram_mb: 256,
                    disk_gb: 8,
                    bridge: "vmbr0".to_string(),
                    vlan_tag: None,
                    ip_cidr: None,
                    gateway: None,
                    mac: Self::generate_mac(node_id, 101),
                    storage: "local-lvm".to_string(),
                },
            ],
        }
    }

    pub fn generate_mac(node_id: u32, vmid: u32) -> String {
        format!(
            "BC:24:11:{:02X}:{:02X}:{:02X}",
            (node_id & 0xFF),
            ((vmid >> 8) & 0xFF),
            (vmid & 0xFF)
        )
    }

    pub fn next_vmid(&self) -> u32 {
        self.guests
            .iter()
            .map(|g| g.vmid)
            .max()
            .map(|m| m.saturating_add(1).max(100))
            .unwrap_or(100)
    }

    pub fn running_guest_count(&self) -> usize {
        self.guests.iter().filter(|g| g.running).count()
    }

    pub fn used_ram_mb(&self) -> u32 {
        let guests_ram: u32 = self
            .guests
            .iter()
            .filter(|g| g.running)
            .map(|g| g.ram_mb)
            .sum();
        512u32.saturating_add(guests_ram)
    }

    pub fn allocated_vcpus(&self) -> u32 {
        self.guests
            .iter()
            .filter(|g| g.running)
            .map(|g| g.cpus as u32)
            .sum()
    }

    pub fn storage_used_gb(&self, pool_name: &str) -> u32 {
        let base = self
            .storages
            .iter()
            .find(|s| s.name == pool_name)
            .map(|s| s.base_used_gb)
            .unwrap_or(0);
        let guest_gb: u32 = self
            .guests
            .iter()
            .filter(|g| g.storage == pool_name)
            .map(|g| g.disk_gb)
            .sum();
        base.saturating_add(guest_gb)
    }

    pub fn bridge(&self, name: &str) -> Option<&ProxmoxBridge> {
        self.bridges.iter().find(|b| b.name.eq_ignore_ascii_case(name))
    }

    pub fn guest(&self, vmid: u32) -> Option<&ProxmoxGuest> {
        self.guests.iter().find(|g| g.vmid == vmid)
    }

    pub fn guest_mut(&mut self, vmid: u32) -> Option<&mut ProxmoxGuest> {
        self.guests.iter_mut().find(|g| g.vmid == vmid)
    }
}

/// Reusable QEMU hardware preset that can be saved to the host library and applied to other VM nodes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub name: String,
    pub ram_mb: u32,
    pub cpus: u8,
    pub nic_model: Option<String>,
    pub machine: Option<String>,
    pub cpu_model: Option<String>,
    pub disk_if: Option<String>,
    pub display: Option<String>,
    pub mgmt_mode: Option<QemuMgmtNicMode>,
}

impl HardwareProfile {
    pub const MAX_NAME_LEN: usize = 40;

    pub fn from_node(name: &str, n: &Node) -> Self {
        Self {
            name: name.trim().to_string(),
            ram_mb: n.ram_mb,
            cpus: n.cpus,
            nic_model: n.qemu_nic_model.clone(),
            machine: n.qemu_machine.clone(),
            cpu_model: n.qemu_cpu_model.clone(),
            disk_if: n.qemu_disk_if.clone(),
            display: n.qemu_display.clone(),
            mgmt_mode: Some(n.effective_qemu_mgmt_mode()),
        }
    }

    /// Copies only hardware fields; identity, links, images, and network configuration stay untouched.
    pub fn apply_to(&self, n: &mut Node) {
        n.ram_mb = self.ram_mb;
        n.cpus = self.cpus;
        n.qemu_nic_model = self.nic_model.clone();
        n.qemu_machine = self.machine.clone();
        n.qemu_cpu_model = self.cpu_model.clone();
        n.qemu_disk_if = self.disk_if.clone();
        n.qemu_display = self.display.clone();
        n.qemu_mgmt_mode = self.mgmt_mode;
    }

    pub fn validate(&self) -> Result<(), String> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > Self::MAX_NAME_LEN || name.chars().any(char::is_control) {
            return Err(format!("Profile name must be 1-{} printable characters", Self::MAX_NAME_LEN));
        }
        if !(64..=262_144).contains(&self.ram_mb) {
            return Err("Profile RAM must be between 64 MiB and 256 GiB".into());
        }
        if !(1..=64).contains(&self.cpus) {
            return Err("Profile CPU count must be between 1 and 64".into());
        }
        Ok(())
    }
}

/// Controls where QEMU attaches the OOB management SLIRP NIC relative to Canvas data ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QemuMgmtNicMode {
    /// Canvas data NICs 1..N come first (ether1 = guest ether1), OOB Mgmt NIC sits last.
    Trailing,
    /// No OOB Mgmt NIC attached (air-gapped topology; Internet only via Canvas Internet cloud).
    Disabled,
    /// OOB Mgmt NIC sits first (PCI slot 0 = Management1 / ether1 = 10.0.2.15; data ports follow).
    Leading,
}

impl QemuMgmtNicMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Trailing => "Trailing (Zero-Shift: ether1=ether1)",
            Self::Disabled => "Disabled (Air-gapped)",
            Self::Leading => "Leading (Mgmt First / vEOS)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Trailing => "Trailing (Zero-Shift)",
            Self::Disabled => "Disabled (Air-gapped)",
            Self::Leading => "Leading (Mgmt First)",
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_link_mtu() -> u16 {
    1500
}

fn default_dhcp_lease_sec() -> u32 {
    3600
}

fn default_dns_type() -> String {
    "A".to_string()
}

fn default_bgp_local_pref() -> u32 {
    100
}

/// Action taken when a [`FirewallRule`] matches a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallAction {
    Allow,
    Deny,
}

impl FirewallAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Deny => "DENY",
        }
    }
}

/// Protocol filter supported by Simulation-mode Firewall ACL rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallProto {
    Any,
    Icmp,
    Tcp,
    Udp,
}

impl FirewallProto {
    pub fn label(self) -> &'static str {
        match self {
            Self::Any => "ANY",
            Self::Icmp => "ICMP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    pub fn from_str_lossy(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "any" | "all" | "*" => Some(Self::Any),
            "icmp" => Some(Self::Icmp),
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }
}

/// Single ordered Firewall ACL rule evaluated top-to-bottom on a router/firewall/server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub action: FirewallAction,
    pub protocol: FirewallProto,
    #[serde(default)]
    pub src_cidr: Option<String>,
    #[serde(default)]
    pub dst_cidr: Option<String>,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub comment: String,
}

/// Active DHCP lease tracked by a Simulation-mode DHCP server node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpLease {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    #[serde(default)]
    pub node_id: u32,
    #[serde(default = "default_dhcp_lease_sec")]
    pub expires_sec: u32,
    #[serde(default)]
    pub static_reservation: bool,
}

/// Static DNS record hosted by an internal DNS server node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    pub hostname: String,
    pub ip: String,
    #[serde(default = "default_dns_type")]
    pub record_type: String,
}

/// BGP peering neighbor configuration attached to an L3 router or firewall.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BgpNeighbor {
    pub peer_ip: String,
    pub remote_as: u32,
    #[serde(default = "default_bgp_local_pref")]
    pub local_pref: u32,
    #[serde(default)]
    pub med: u32,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Live computed status of a single BGP peering session.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct BgpSessionStatus {
    pub local_node: u32,
    pub local_as: u32,
    pub peer_node: Option<u32>,
    pub peer_ip: String,
    pub remote_as: u32,
    pub is_ebgp: bool,
    pub state: String,
    pub established: bool,
    pub prefixes_received: usize,
}

/// Entry in a BGP speaker's Loc-RIB table.
#[derive(Debug, Clone)]
pub struct BgpRibEntry {
    pub prefix: String,
    pub next_hop: String,
    pub interface: String,
    pub as_path: Vec<u32>,
    pub local_pref: u32,
    pub med: u32,
    pub is_ebgp: bool,
    pub is_local: bool,
    pub best: bool,
    pub peer_router_id: String,
}

/// Transport protocol used by Packet Flow Debugger and ACL evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PacketProto {
    Icmp,
    Tcp,
    Udp,
}

impl PacketProto {
    pub fn label(self) -> &'static str {
        match self {
            Self::Icmp => "ICMP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

/// Outcome of evaluating a packet against a node's Firewall ACL policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallVerdict {
    AllowImplicit,
    AllowRule { rule_id: u32, comment: String },
    DenyRule { rule_id: u32, comment: String },
    DenyDefault,
}

impl FirewallVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::AllowImplicit | Self::AllowRule { .. })
    }

    pub fn summary(&self) -> String {
        match self {
            Self::AllowImplicit => "ALLOW (implicit)".to_string(),
            Self::AllowRule { rule_id, comment } => {
                if comment.is_empty() {
                    format!("ALLOW (rule #{rule_id})")
                } else {
                    format!("ALLOW (rule #{rule_id}: {comment})")
                }
            }
            Self::DenyRule { rule_id, comment } => {
                if comment.is_empty() {
                    format!("DENY (rule #{rule_id})")
                } else {
                    format!("DENY (rule #{rule_id}: {comment})")
                }
            }
            Self::DenyDefault => "DENY (default policy)".to_string(),
        }
    }
}

/// Single step in the Packet Flow Debugger hop-by-hop trace timeline.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct PacketFlowStep {
    pub hop_index: usize,
    pub node_id: u32,
    pub node_name: String,
    pub stage: String,
    pub detail: String,
    pub route_info: Option<String>,
    pub acl_verdict: Option<FirewallVerdict>,
    pub nat_note: Option<String>,
    pub rtt_ms: f32,
    pub is_drop: bool,
}

/// Complete hop-by-hop Packet Flow Debugger report.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct PacketFlowReport {
    pub src_node_id: u32,
    pub src_name: String,
    pub src_ip: String,
    pub raw_target: String,
    pub resolved_ip: Option<String>,
    pub proto: PacketProto,
    pub dst_port: Option<u16>,
    pub delivered: bool,
    pub reverse_ok: bool,
    pub verdict_title: String,
    pub verdict_detail: String,
    pub total_rtt_ms: f32,
    pub path_links: Vec<u32>,
    pub steps: Vec<PacketFlowStep>,
}

/// Result of resolving a hostname via an internal DNS server (honoring UDP/53 ACLs).
#[derive(Debug, Clone)]
pub struct DnsResolutionResult {
    pub query: String,
    pub resolved_ip: Option<String>,
    pub server_name: Option<String>,
    pub server_ip: Option<String>,
    pub cname_chain: Vec<String>,
    pub error: Option<String>,
}

impl Node {
    pub fn new(id: u32, name: String, kind: NodeKind, x: f32, y: f32, port_count: usize) -> Self {
        let mut interfaces = Vec::with_capacity(port_count);
        let prefix = kind.port_prefix();
        for idx in 1..=port_count {
            let mac = format!("02:4C:AB:{:02X}:{:02X}:{:02X}", (id >> 8) & 0xFF, id & 0xFF, idx & 0xFF);
            interfaces.push(InterfaceConfig {
                name: format!("{prefix}{idx}"),
                ip_cidr: None,
                enabled: true,
                vlan_id: None,
                vlan_tagged: false,
                mac,
            });
        }
        let os_version = match kind {
            NodeKind::Router | NodeKind::Switch | NodeKind::WifiAp => "7.24.4".to_string(),
            NodeKind::Firewall => "24.7.1".to_string(),
            NodeKind::Server => "Ubuntu 24.04".to_string(),
            NodeKind::Proxmox => "Proxmox VE 8.3".to_string(),
            NodeKind::Pc => "LabPC 2.1".to_string(),
            NodeKind::Printer => "JetDirect 4.0".to_string(),
            NodeKind::Nas => "LabNAS RAID-5".to_string(),
            NodeKind::IpCamera => "ONVIF 2.4 / RTSP".to_string(),
            NodeKind::IpPhone => "SIP VoIP 3.2".to_string(),
            NodeKind::Fingerprint => "BioTime 5.0".to_string(),
            NodeKind::Olt | NodeKind::Onu => "PON-OS 4.2".to_string(),
            _ => String::new(),
        };
        let wifi_ssid = if kind == NodeKind::WifiAp {
            Some(format!("LabWiFi-{name}"))
        } else {
            None
        };
        let rf = RfNodeConfig {
            radio_enabled: kind == NodeKind::WifiAp,
            tx_power_dbm: if kind == NodeKind::WifiAp { 20.0 } else { 15.0 },
            ..Default::default()
        };
        let pon = PonNodeConfig {
            splitter_ratio: "1:8".to_string(),
            tx_power_dbm: if kind == NodeKind::Olt { 3.0 } else { 2.0 },
            serial_number: format!("LBNG{:04X}{:04X}", id, (id.wrapping_mul(2654435761)) & 0xFFFF),
            gpon_password: String::new(),
            loid: format!("ONU-{id:03}"),
            power_adapter_on: true,
            ..Default::default()
        };
        let proxmox = if kind == NodeKind::Proxmox {
            ProxmoxNodeConfig::default_for_node(id)
        } else {
            ProxmoxNodeConfig::default()
        };
        Self {
            id,
            name,
            kind,
            x,
            y,
            floor: 0,
            state: NodeState::Stopped,
            ram_mb: kind.default_ram_mb(),
            cpus: if kind == NodeKind::Proxmox { 4 } else { 1 },
            os_version,
            vm_image_path: None,
            vm_image_label: None,
            docker_image: None,
            interfaces,
            loopback_ip: None,
            static_routes: Vec::new(),
            default_gateway: None,
            ospf_enabled: false,
            ospf_area: "0.0.0.0".to_string(),
            bgp_as: None,
            bgp_router_id: None,
            bgp_neighbors: Vec::new(),
            bgp_networks: Vec::new(),
            nat_masquerade: kind == NodeKind::Internet,
            dhcp_server: false,
            dhcp_pool_start: None,
            dhcp_pool_end: None,
            dhcp_dns_server: None,
            dhcp_lease_sec: default_dhcp_lease_sec(),
            dhcp_leases: Vec::new(),
            dns_enabled: false,
            dns_records: Vec::new(),
            firewall_rules: Vec::new(),
            firewall_default_drop: false,
            wifi_ssid,
            wifi_channel: 6,
            cpu_pct: 0.0,
            mem_used_mb: 0,
            boot_progress: 0.0,
            logs: vec!["system: node initialized".to_string()],
            office_data: None,
            rf,
            pon,
            proxmox,
            qemu_nic_model: None,
            qemu_machine: None,
            qemu_oob_mgmt: true,
            qemu_mgmt_mode: None,
            qemu_disk_if: None,
            qemu_cpu_model: None,
            qemu_display: None,
            qemu_iso_path: None,
            qemu_extra_args: String::new(),
            boot_after: None,
            ztp_enabled: false,
            startup_script: String::new(),
        }
    }

    pub fn interface_mut(&mut self, port_name: &str) -> Option<&mut InterfaceConfig> {
        self.interfaces.iter_mut().find(|i| i.name == port_name)
    }

    pub fn interface(&self, port_name: &str) -> Option<&InterfaceConfig> {
        self.interfaces.iter().find(|i| i.name == port_name)
    }

    pub fn first_ip(&self) -> Option<String> {
        for iface in &self.interfaces {
            if let Some(cidr) = &iface.ip_cidr {
                if let Some(ip) = cidr.split('/').next() {
                    return Some(ip.to_string());
                }
            }
        }
        self.loopback_ip
            .as_ref()
            .and_then(|c| c.split('/').next().map(|s| s.to_string()))
    }

    pub fn set_ip(&mut self, port_name: &str, cidr: &str) {
        if let Some(iface) = self.interface_mut(port_name) {
            iface.ip_cidr = Some(cidr.to_string());
        }
    }

    /// Resolves the effective OOB management NIC placement, preserving backwards compatibility with `qemu_oob_mgmt`.
    pub fn effective_qemu_mgmt_mode(&self) -> QemuMgmtNicMode {
        match self.qemu_mgmt_mode {
            Some(m) => m,
            None if self.qemu_oob_mgmt => QemuMgmtNicMode::Trailing,
            None => QemuMgmtNicMode::Disabled,
        }
    }

    /// Resizes this node's interface count (clamped 1..=16), refusing to remove any port with an attached cable.
    pub fn resize_ports(&mut self, new_count: usize, links: &[Link]) -> Result<usize, String> {
        let target = new_count.clamp(1, 16);
        let mut highest_cabled = 0usize;
        for (idx, iface) in self.interfaces.iter().enumerate() {
            let cabled = links.iter().any(|l| {
                (l.a_node == self.id && l.a_port == iface.name)
                    || (l.b_node == self.id && l.b_port == iface.name)
            });
            if cabled {
                highest_cabled = idx + 1;
            }
        }
        if target < highest_cabled {
            return Err(format!(
                "Cannot shrink below port {} while a cable is still attached.",
                highest_cabled
            ));
        }
        let prefix = self.kind.port_prefix();
        while self.interfaces.len() < target {
            let idx = self.interfaces.len() + 1;
            let mac = format!(
                "02:4C:AB:{:02X}:{:02X}:{:02X}",
                (self.id >> 8) & 0xFF,
                self.id & 0xFF,
                idx & 0xFF
            );
            self.interfaces.push(InterfaceConfig {
                name: format!("{prefix}{idx}"),
                ip_cidr: None,
                enabled: true,
                vlan_id: None,
                vlan_tagged: false,
                mac,
            });
        }
        if target < self.interfaces.len() {
            self.interfaces.truncate(target);
        }
        Ok(target)
    }

    pub fn management_port(&self) -> u16 {
        // Keep port strictly bounded in 20000..=59990 so +1..+9 never overflow u16.
        let slot = (self.id % 4000) as u16;
        20000u16 + slot * 10
    }

    /// True when this node runs as a lightweight Docker container wired into the L2 fabric.
    pub fn is_docker_node(&self) -> bool {
        self.docker_image.is_some()
    }

    /// True when this Office IT device is configured to boot as a Real QEMU VM instead of the built-in engine.
    pub fn is_real_vm_office(&self) -> bool {
        self.kind.supports_real_vm_office() && self.vm_image_path.is_some() && !self.is_docker_node()
    }

    /// True when this Office IT device runs on the built-in 0 MB protocol engine.
    pub fn is_builtin_office(&self) -> bool {
        self.kind.is_office_device() && !self.is_real_vm_office() && !self.is_docker_node()
    }

    /// Dedicated localhost forwarded ports for Real-VM or Docker Office devices (Printer, NAS, CCTV, IP Phone, Fingerprint).
    pub fn office_vm_ports(&self) -> Option<OfficeVmPorts> {
        if !self.is_real_vm_office() && !(self.kind.is_office_device() && self.is_docker_node()) {
            return None;
        }
        let base = self.management_port();
        Some(OfficeVmPorts {
            ssh: base + 1,
            web: base + 2,
            service_primary: base + 3,
            service_secondary: base + 4,
        })
    }
}

/// Host port mappings for Real-VM Office devices:
/// - Printer:     `ssh` (:22), `web` (CUPS/IPP :631), `service_primary` (JetDirect :9100), `service_secondary` (HTTP :80)
/// - NAS:         `ssh` (:22), `web` (Web UI :80),    `service_primary` (Samba SMB :445),  `service_secondary` (NFS :2049)
/// - IP Camera:   `ssh` (:22), `web` (Web UI :80),    `service_primary` (RTSP :554),       `service_secondary` (ONVIF/HTTP :8080)
/// - IP Phone:    `ssh` (:22), `web` (Web UI :80),    `service_primary` (SIP TCP/UDP :5060), `service_secondary` (SIP TLS :5061)
/// - Fingerprint: `ssh` (:22), `web` (Web UI :80),    `service_primary` (Biometric :4370), `service_secondary` (API/HTTP :8080)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfficeVmPorts {
    pub ssh: u16,
    pub web: u16,
    pub service_primary: u16,
    pub service_secondary: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkImpairment {
    pub delay_ms: u32,
    pub jitter_ms: u32,
    pub loss_pct: f32,
    pub bandwidth_mbps: u32,
    #[serde(default = "default_link_mtu")]
    pub mtu: u16,
}

impl Default for LinkImpairment {
    fn default() -> Self {
        Self {
            delay_ms: 0,
            jitter_ms: 0,
            loss_pct: 0.0,
            bandwidth_mbps: 1000,
            mtu: 1500,
        }
    }
}

impl LinkImpairment {
    pub fn is_impaired(&self) -> bool {
        self.delay_ms > 0
            || self.jitter_ms > 0
            || self.loss_pct > 0.0
            || self.bandwidth_mbps < 1000
            || self.mtu != 1500
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if self.delay_ms > 0 {
            if self.jitter_ms > 0 {
                parts.push(format!("{}±{}ms", self.delay_ms, self.jitter_ms));
            } else {
                parts.push(format!("{}ms", self.delay_ms));
            }
        }
        if self.loss_pct > 0.0 {
            parts.push(format!("{:.1}% loss", self.loss_pct));
        }
        if self.bandwidth_mbps < 1000 {
            parts.push(format!("{}M", self.bandwidth_mbps));
        }
        if self.mtu != 1500 {
            parts.push(format!("MTU {}", self.mtu));
        }
        parts.join(" · ")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Link {
    pub id: u32,
    pub a_node: u32,
    pub a_port: String,
    pub b_node: u32,
    pub b_port: String,
    pub up: bool,
    pub fiber: bool,
    pub impairment: LinkImpairment,
    pub traffic_kbps: f32,
    #[serde(skip)]
    pub live_pps: f32,
    #[serde(skip)]
    pub live_bytes_total: u64,
    #[serde(skip)]
    pub live_packets_total: u64,
    #[serde(skip)]
    pub live_drops_total: u64,
    #[serde(default)]
    pub fiber_cfg: FiberLinkConfig,
}

impl Link {
    /// Returns instantaneous utilization in `[0.0, 1.0+]` relative to `impairment.bandwidth_mbps`.
    pub fn utilization_ratio(&self) -> f32 {
        let cap_kbps = (self.impairment.bandwidth_mbps.max(1) as f32) * 1000.0;
        (self.traffic_kbps.max(0.0) / cap_kbps).max(0.0)
    }

    /// Formats a concise throughput (+ optional drop count) label for 2D/3D cable badges.
    pub fn format_rate_label(&self) -> String {
        let rate = if self.traffic_kbps >= 1000.0 {
            format!("{:.1} Mbps", self.traffic_kbps / 1000.0)
        } else if self.traffic_kbps >= 10.0 {
            format!("{:.0} Kbps", self.traffic_kbps)
        } else if self.traffic_kbps > 0.05 {
            format!("{:.1} Kbps", self.traffic_kbps)
        } else {
            "0 Kbps".to_string()
        };
        if self.live_drops_total > 0 {
            format!("{rate} · {} drop", self.live_drops_total)
        } else {
            rate
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LabOriginKind {
    Custom,
    Learning,
    Diagnosis,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabCheckSpec {
    pub id: String,
    pub title: String,
    pub kind: CheckKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CheckKind {
    NodeRunning(String),
    AllLinksUp,
    LinkUp { a: String, b: String },
    PingReachable { from: String, to: String },
    PingBlocked { from: String, to: String },
    ServicePortReachable { from: String, to: String, proto: PacketProto, port: u16 },
    ServicePortBlocked { from: String, to: String, proto: PacketProto, port: u16 },
    MinThroughputMbps { from: String, to: String, min_mbps: f32 },
    PonOnuOnline { onu: String },
    NatEnabled(String),
    OspfNeighbors { node: String, min_neighbors: usize },
    BgpEstablished { node: String, min_sessions: usize },
    DnsResolves { from: String, query: String, expected_ip: String },
    ProxmoxGuestRunning { node: String, vmid: u32 },
    ProxmoxGuestPing { node: String, vmid: u32, to: String },
    HasDefaultRoute(String),
    HasIpOnPort { node: String, port: String },
    NoAddressErrors,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TicketPriority {
    P1Critical,
    P2High,
    P3Normal,
}

impl TicketPriority {
    pub fn code(self) -> &'static str {
        match self {
            Self::P1Critical => "P1",
            Self::P2High => "P2",
            Self::P3Normal => "P3",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::P1Critical => "P1 · Critical",
            Self::P2High => "P2 · High",
            Self::P3Normal => "P3 · Normal",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketMetadata {
    pub ticket_id: String,
    pub catalog_id: String,
    pub priority: TicketPriority,
    pub department: String,
    pub requester_name: String,
    pub requester_role: String,
    pub symptom_tag: String,
    pub user_complaint: String,
    #[serde(default)]
    pub constraints: Vec<String>,
    pub sla_minutes: u16,
    #[serde(default)]
    pub recommended_tools: Vec<String>,
    #[serde(default)]
    pub root_cause_options: Vec<String>,
    pub correct_root_cause_idx: usize,
    #[serde(default)]
    pub resolved: bool,
    #[serde(default)]
    pub selected_root_cause_idx: Option<usize>,
    #[serde(default)]
    pub revealed_hints: usize,
    #[serde(default)]
    pub elapsed_secs: f32,
    #[serde(default)]
    pub verify_attempts: u32,
    #[serde(default)]
    pub wrong_root_causes: u32,
    #[serde(default)]
    pub final_score: Option<u8>,
}

/// Persisted resolution scorecard recorded per account whenever a user closes an Incident Ticket.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketResolutionRecord {
    pub catalog_id: String,
    pub ticket_id: String,
    pub title: String,
    pub department: String,
    pub resolved_at: String,
    pub elapsed_secs: u32,
    pub sla_minutes: u16,
    pub within_sla: bool,
    pub hints_used: usize,
    pub verify_attempts: u32,
    pub wrong_root_causes: u32,
    pub score: u8,
}

/// Computes a fair, deterministic 40..=100 helpdesk resolution score based on SLA adherence,
/// progressive hints opened, wrong root-cause submissions, and excessive verify retries.
pub fn compute_ticket_score(
    elapsed_secs: u32,
    sla_minutes: u16,
    hints_used: usize,
    wrong_root_causes: u32,
    verify_attempts: u32,
) -> u8 {
    let mut score: i32 = 100;
    let sla_secs = (sla_minutes.max(1) as u32) * 60;
    if elapsed_secs > sla_secs {
        score -= 15;
    }
    score -= ((hints_used as i32) * 8).min(24);
    score -= ((wrong_root_causes as i32) * 10).min(20);
    score -= ((verify_attempts.saturating_sub(3) as i32) * 2).min(10);
    score.clamp(40, 100) as u8
}

/// Letter grade badge corresponding to a ticket resolution score.
pub fn ticket_score_grade(score: u8) -> &'static str {
    if score >= 95 {
        "S"
    } else if score >= 85 {
        "A"
    } else if score >= 70 {
        "B"
    } else {
        "C"
    }
}

/// Formats elapsed/remaining seconds as `MM:SS` (or `H:MM:SS` when >= 1 hour).
pub fn format_duration_mmss(total_secs: u32) -> String {
    let h = total_secs / 3600;
    let m = (total_secs % 3600) / 60;
    let s = total_secs % 60;
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CourseMetadata {
    pub catalog_id: String,
    pub code: String,
    pub title: String,
    pub level: String,
    pub summary: String,
    pub guide_steps: Vec<String>,
    pub hints: Vec<String>,
    pub checks: Vec<LabCheckSpec>,
    pub faults_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lab {
    pub id: String,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub mode: LabMode,
    pub origin: LabOriginKind,
    pub running: bool,
    pub nodes: Vec<Node>,
    pub links: Vec<Link>,
    pub next_node_id: u32,
    pub next_link_id: u32,
    pub course: Option<CourseMetadata>,
    #[serde(default)]
    pub ticket: Option<TicketMetadata>,
    #[serde(default)]
    pub zones: Vec<CanvasZone>,
    #[serde(default = "default_next_zone_id")]
    pub next_zone_id: u32,
    #[serde(default)]
    pub rf_cfg: RfLabConfig,
    #[serde(default = "default_floors")]
    pub floors: Vec<FloorLevel>,
}

impl Lab {
    pub fn empty(id: String, name: String, description: String) -> Self {
        Self {
            id,
            name,
            description,
            mode: LabMode::Simulation,
            origin: LabOriginKind::Custom,
            running: false,
            nodes: Vec::new(),
            links: Vec::new(),
            next_node_id: 1,
            next_link_id: 1,
            course: None,
            ticket: None,
            zones: Vec::new(),
            next_zone_id: 1,
            rf_cfg: RfLabConfig::default(),
            floors: default_floors(),
        }
    }

    pub fn ensure_floors(&mut self) {
        if self.floors.is_empty() {
            self.floors = default_floors();
        }
        let max_used = self
            .nodes
            .iter()
            .map(|n| n.floor)
            .chain(self.zones.iter().map(|z| z.floor))
            .chain(self.rf_cfg.walls.iter().map(|w| w.floor))
            .max()
            .unwrap_or(0);
        while (self.floors.len() as u8) <= max_used {
            let idx = self.floors.len() as u8;
            self.floors.push(FloorLevel {
                index: idx,
                name: format!("Floor {}", idx + 1),
                height_m: 3.5,
            });
        }
    }

    pub fn floor_count(&self) -> u8 {
        self.floors.len().clamp(1, 12) as u8
    }

    pub fn floor_label(&self, idx: u8) -> String {
        self.floors
            .iter()
            .find(|f| f.index == idx)
            .map(|f| f.name.clone())
            .unwrap_or_else(|| format!("Floor {}", idx + 1))
    }

    pub fn add_floor(&mut self, custom_name: Option<String>) -> Result<u8, String> {
        self.ensure_floors();
        if self.floors.len() >= 8 {
            return Err("Maximum of 8 floors supported per building.".to_string());
        }
        let idx = self.floors.len() as u8;
        let name = custom_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Floor {}", idx + 1));
        self.floors.push(FloorLevel {
            index: idx,
            name,
            height_m: 3.5,
        });
        Ok(idx)
    }

    pub fn remove_top_floor(&mut self) -> Result<String, String> {
        self.ensure_floors();
        if self.floors.len() <= 1 {
            return Err("Cannot remove the last remaining floor.".to_string());
        }
        let removed = self.floors.pop().unwrap();
        let fallback = (self.floors.len() - 1) as u8;
        for n in &mut self.nodes {
            if n.floor >= removed.index {
                n.floor = fallback;
            }
        }
        for z in &mut self.zones {
            if z.floor >= removed.index {
                z.floor = fallback;
            }
        }
        for w in &mut self.rf_cfg.walls {
            if w.floor >= removed.index {
                w.floor = fallback;
            }
        }
        Ok(removed.name)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_zone_on_floor(
        &mut self,
        label: String,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        color_idx: u8,
        floor: u8,
    ) -> u32 {
        let id = self.next_zone_id.max(1);
        self.next_zone_id = id + 1;
        self.zones.push(CanvasZone {
            id,
            label,
            x,
            y,
            w: w.max(160.0),
            h: h.max(110.0),
            color_idx,
            floor,
        });
        id
    }

    pub fn zone_mut(&mut self, id: u32) -> Option<&mut CanvasZone> {
        self.zones.iter_mut().find(|z| z.id == id)
    }

    pub fn delete_zone(&mut self, id: u32) {
        self.zones.retain(|z| z.id != id);
    }

    pub fn node(&self, id: u32) -> Option<&Node> {
        self.nodes.iter().find(|n| n.id == id)
    }

    pub fn node_mut(&mut self, id: u32) -> Option<&mut Node> {
        self.nodes.iter_mut().find(|n| n.id == id)
    }

    pub fn node_by_name(&self, name: &str) -> Option<&Node> {
        self.nodes.iter().find(|n| n.name.eq_ignore_ascii_case(name))
    }

    #[allow(dead_code)]
    pub fn node_by_name_mut(&mut self, name: &str) -> Option<&mut Node> {
        self.nodes.iter_mut().find(|n| n.name.eq_ignore_ascii_case(name))
    }

    pub fn link(&self, id: u32) -> Option<&Link> {
        self.links.iter().find(|l| l.id == id)
    }

    pub fn link_mut(&mut self, id: u32) -> Option<&mut Link> {
        self.links.iter_mut().find(|l| l.id == id)
    }

    pub fn is_port_connected(&self, node_id: u32, port_name: &str) -> bool {
        self.links.iter().any(|l| {
            (l.a_node == node_id && l.a_port == port_name)
                || (l.b_node == node_id && l.b_port == port_name)
        })
    }

    pub fn free_ports(&self, node_id: u32) -> Vec<String> {
        let Some(node) = self.node(node_id) else {
            return Vec::new();
        };
        node.interfaces
            .iter()
            .filter(|i| !self.is_port_connected(node_id, &i.name))
            .map(|i| i.name.clone())
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_node(&mut self, name: String, kind: NodeKind, x: f32, y: f32, ports: usize, ram_mb: u32, cpus: u8) -> u32 {
        let id = self.next_node_id;
        self.next_node_id += 1;
        let mut node = Node::new(id, name, kind, x, y, ports.max(1));
        node.ram_mb = ram_mb;
        node.cpus = cpus.max(1);
        if self.running && self.mode == LabMode::Simulation {
            node.state = NodeState::Running;
            node.boot_progress = 1.0;
            node.cpu_pct = if kind.is_l3_router() { 4.2 } else { 1.1 };
            node.mem_used_mb = (ram_mb as f32 * 0.62) as u32;
        }
        self.nodes.push(node);
        id
    }

    pub fn add_link(&mut self, a_node: u32, a_port: String, b_node: u32, b_port: String) -> Option<u32> {
        if a_node == b_node {
            return None;
        }
        if self.is_port_connected(a_node, &a_port) || self.is_port_connected(b_node, &b_port) {
            return None;
        }
        let fiber = self
            .node(a_node)
            .map(|n| n.kind.is_fiber_device())
            .unwrap_or(false)
            || self
                .node(b_node)
                .map(|n| n.kind.is_fiber_device())
                .unwrap_or(false);
        let id = self.next_link_id;
        self.next_link_id += 1;
        self.links.push(Link {
            id,
            a_node,
            a_port,
            b_node,
            b_port,
            up: true,
            fiber,
            impairment: LinkImpairment::default(),
            traffic_kbps: 0.0,
            live_pps: 0.0,
            live_bytes_total: 0,
            live_packets_total: 0,
            live_drops_total: 0,
            fiber_cfg: FiberLinkConfig::default(),
        });
        Some(id)
    }

    pub fn delete_node(&mut self, node_id: u32) {
        for n in &mut self.nodes {
            if n.boot_after == Some(node_id) {
                n.boot_after = None;
            }
        }
        self.links.retain(|l| l.a_node != node_id && l.b_node != node_id);
        self.nodes.retain(|n| n.id != node_id);
        if self.nodes.is_empty() {
            self.running = false;
        }
    }

    /// Returns true if setting `node_id.boot_after = Some(candidate_dep)` creates a dependency cycle.
    pub fn boot_after_creates_cycle(&self, node_id: u32, candidate_dep: u32) -> bool {
        if node_id == candidate_dep {
            return true;
        }
        let mut cursor = Some(candidate_dep);
        let mut hops = 0usize;
        while let Some(cur) = cursor {
            if cur == node_id {
                return true;
            }
            hops += 1;
            if hops > self.nodes.len() {
                return true;
            }
            cursor = self.node(cur).and_then(|n| n.boot_after);
        }
        false
    }

    pub fn delete_link(&mut self, link_id: u32) {
        self.links.retain(|l| l.id != link_id);
    }

    pub fn start_all(&mut self) {
        self.running = !self.nodes.is_empty();
        for n in &mut self.nodes {
            n.state = NodeState::Running;
            n.boot_progress = 1.0;
            n.cpu_pct = match n.kind {
                NodeKind::Router | NodeKind::Firewall => 4.8,
                NodeKind::Server => 6.2,
                NodeKind::Proxmox => 8.5,
                NodeKind::Switch | NodeKind::WifiAp | NodeKind::Olt => 2.4,
                NodeKind::Pc | NodeKind::Onu => 1.2,
                _ => 0.2,
            };
            n.mem_used_mb = (n.ram_mb as f32 * 0.64) as u32;
            n.logs.push("power: started cleanly".to_string());
        }
    }

    pub fn stop_all(&mut self) {
        self.running = false;
        for n in &mut self.nodes {
            n.state = NodeState::Stopped;
            n.boot_progress = 0.0;
            n.cpu_pct = 0.0;
            n.mem_used_mb = 0;
            n.logs.push("power: stopped".to_string());
        }
        for l in &mut self.links {
            l.traffic_kbps = 0.0;
            l.live_pps = 0.0;
            l.live_bytes_total = 0;
            l.live_packets_total = 0;
            l.live_drops_total = 0;
        }
    }

    pub fn next_auto_name(&self, kind: NodeKind, custom_prefix: &str) -> String {
        let base = if custom_prefix.trim().is_empty() {
            kind.short_prefix()
        } else {
            custom_prefix.trim()
        };
        if kind == NodeKind::Internet && self.node_by_name(base).is_none() {
            return base.to_string();
        }
        for idx in 1..=999 {
            let candidate = format!("{base}{idx}");
            if self.node_by_name(&candidate).is_none() {
                return candidate;
            }
        }
        format!("{base}{}", self.next_node_id)
    }

    pub fn total_ram_mb(&self) -> u32 {
        self.nodes.iter().map(|n| n.ram_mb).sum()
    }

    pub fn running_count(&self) -> usize {
        self.nodes.iter().filter(|n| n.state == NodeState::Running).count()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabSnapshot {
    pub id: u32,
    pub name: String,
    pub timestamp: String,
    pub lab_state: Lab,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct DeviceImage {
    pub name: String,
    pub kind: NodeKind,
    pub version: String,
    pub size_mb: u32,
    pub verified: bool,
    pub installed: bool,
    pub is_default: bool,
}

#[derive(Debug, Clone)]
pub struct CanvasShowFlags {
    pub ports: bool,
    pub ipv4: bool,
    pub subnets: bool,
    pub cpu_ram: bool,
    pub traffic_flow: bool,
    pub wifi_waves: bool,
}

impl Default for CanvasShowFlags {
    fn default() -> Self {
        Self {
            ports: true,
            ipv4: true,
            subnets: true,
            cpu_ram: true,
            traffic_flow: true,
            wifi_waves: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CanvasInsightFlags {
    pub address_check: bool,
    pub protocol_neighbors: bool,
    pub vlan_tags: bool,
    pub traffic_heatmap: bool,
}

#[derive(Debug, Clone)]
pub struct ConsoleWindowState {
    pub node_id: u32,
    pub open: bool,
    pub input: String,
    pub output_lines: Vec<String>,
    pub history: Vec<String>,
    pub history_idx: Option<usize>,
}

impl ConsoleWindowState {
    pub fn new(node: &Node) -> Self {
        let banner = if node.kind.is_endpoint() {
            vec![
                format!("Lab-ing Virtual PC Console — {} ({})", node.name, node.os_version),
                "Type 'help' for commands (ip, show ip, ping, trace, arp, route, web, clear).".to_string(),
                String::new(),
            ]
        } else {
            vec![
                format!("Lab-ing Network OS {} — {}", node.os_version, node.name),
                format!("Management port: localhost:{} | User: admin", node.management_port()),
                "Type 'help' for commands (ip address print, ip route print, ospf, ping, trace, export).".to_string(),
                String::new(),
            ]
        };
        Self {
            node_id: node.id,
            open: true,
            input: String::new(),
            output_lines: banner,
            history: Vec::new(),
            history_idx: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PingHop {
    pub node_id: u32,
    pub node_name: String,
    pub ip: String,
    pub rtt_ms: f32,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct PingResult {
    pub from_node: u32,
    pub from_name: String,
    pub to_name: String,
    pub target_ip: String,
    pub sent: usize,
    pub received: usize,
    pub avg_rtt_ms: f32,
    pub lines: Vec<String>,
    pub path_links: Vec<u32>,
    pub success: bool,
}

#[derive(Debug, Clone)]
pub struct TraceResult {
    pub from_name: String,
    pub to_name: String,
    pub target_ip: String,
    pub hops: Vec<PingHop>,
    pub path_links: Vec<u32>,
    pub reached: bool,
}

#[derive(Debug, Clone)]
pub struct PacketFrame {
    pub seq: u32,
    pub time_s: f32,
    pub src: String,
    pub dst: String,
    pub proto: String,
    pub length: u16,
    pub info: String,
}

#[derive(Debug, Clone)]
pub struct AddressIssue {
    pub link_id: u32,
    pub severity: IssueSeverity,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueSeverity {
    Warning,
    Error,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct CheckResult {
    pub id: String,
    pub title: String,
    pub passed: bool,
    pub detail: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct OspfAdjacency {
    pub node_a: u32,
    pub node_b: u32,
    pub link_id: u32,
    pub area: String,
    pub state: &'static str,
    pub up: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ComputedRoute {
    pub dst_cidr: String,
    pub gateway: String,
    pub interface: String,
    pub protocol: &'static str,
    pub distance: u8,
    pub active: bool,
    pub as_path: Vec<u32>,
    pub local_pref: u32,
    pub med: u32,
}

#[derive(Debug, Clone)]
pub struct RoutingSummary {
    pub routes_by_node: BTreeMap<u32, Vec<ComputedRoute>>,
    pub ospf_adjacencies: Vec<OspfAdjacency>,
    pub bgp_sessions: Vec<BgpSessionStatus>,
    pub bgp_rib: BTreeMap<u32, Vec<BgpRibEntry>>,
    pub address_issues: Vec<AddressIssue>,
}

#[derive(Debug, Clone)]
pub struct DeviceLoginInfo {
    pub os_family: String,
    pub username: String,
    pub password: String,
    pub enable_or_sudo: Option<String>,
    pub notes: String,
}

impl DeviceLoginInfo {
    pub fn for_node(node: &Node, is_real_vm: bool) -> Self {
        let img = node
            .vm_image_label
            .as_deref()
            .unwrap_or("")
            .to_lowercase();
        let path = node
            .vm_image_path
            .as_deref()
            .unwrap_or("")
            .to_lowercase();
        let hay = format!(
            "{img} {path} {} {} {}",
            node.os_version.to_lowercase(),
            node.name.to_lowercase(),
            node.qemu_iso_path.as_deref().unwrap_or("").to_lowercase()
        );

        if is_real_vm && node.is_docker_node() {
            let img_name = node
                .docker_image
                .as_deref()
                .unwrap_or("alpine:latest");
            let img_low = img_name.to_lowercase();
            if img_low.contains("labing/frr-router") {
                return Self {
                    os_family: format!("Docker FRR / Alpine Router ({img_name})"),
                    username: "root".to_string(),
                    password: "frr".to_string(),
                    enable_or_sudo: Some("Run 'vtysh' for Cisco-style BGP / OSPF / IS-IS CLI · IPv4 forwarding ON".to_string()),
                    notes: "Lightweight Alpine + FRRouting container wired into L2Fabric (ether1..etherN). Runs real zebra, bgpd, ospfd, isisd, iptables NAT, dnsmasq, and SSH (:22).".to_string(),
                };
            }
            if img_low.contains("labing/alpine-switch") {
                return Self {
                    os_family: format!("Docker Alpine L2/L3 Switch ({img_name})"),
                    username: "root".to_string(),
                    password: "switch".to_string(),
                    enable_or_sudo: Some("VLAN-aware Linux bridge 'br0' + STP + LLDP + FRR 'vtysh'".to_string()),
                    notes: "Lightweight Alpine L2/L3 switch container wired into L2Fabric (ether1..etherN). Use 'bridge vlan show', 'lldpctl', or 'vtysh'.".to_string(),
                };
            }
            if img_low.contains("ceos") || img_low.contains("arista") {
                return Self {
                    os_family: format!("Arista cEOS-lab ({img_name})"),
                    username: "admin".to_string(),
                    password: "(blank — press Enter)".to_string(),
                    enable_or_sudo: Some("Run 'Cli' then 'enable' for EOS CLI".to_string()),
                    notes: "Arista cEOS-lab Docker container. Attach shell and execute 'Cli' to configure EOS switching, VLANs, BGP, and EVPN.".to_string(),
                };
            }
            if img_low.contains("frrouting") || img_low.contains("frr") {
                return Self {
                    os_family: format!("Docker FRRouting ({img_name})"),
                    username: "root".to_string(),
                    password: "(docker exec — no password)".to_string(),
                    enable_or_sudo: Some("Run 'vtysh' for BGP / OSPF / IS-IS routing CLI".to_string()),
                    notes: "Official FRRouting container wired to L2Fabric. Enable protocols in /etc/frr/daemons or configure directly via 'vtysh'.".to_string(),
                };
            }
            if img_low.contains("labing/printer") {
                return Self {
                    os_family: format!("Docker Printer ({img_name})"),
                    username: "root".to_string(),
                    password: "printer".to_string(),
                    enable_or_sudo: Some("Real CUPS (:631) · JetDirect (:9100) · Status Web (:80)".to_string()),
                    notes: "Lightweight Docker Network Printer wired into the L2 Ethernet fabric (eth1). Runs real CUPS/IPP, TCP 9100 raw print spooler, and Web status page. Double-click to open an instant container shell.".to_string(),
                };
            }
            if img_low.contains("labing/nas") {
                return Self {
                    os_family: format!("Docker NAS Storage ({img_name})"),
                    username: "root".to_string(),
                    password: "nasadmin".to_string(),
                    enable_or_sudo: Some("Real Samba SMB (:445) · HTTP File Manager (:80) · Persistent /srv/nas".to_string()),
                    notes: "Lightweight Docker NAS wired into the L2 Ethernet fabric (eth1/eth2). Runs real Samba SMB shares (/public, /backups, /office-docs), HTTP upload/browse UI, and persistent storage volume.".to_string(),
                };
            }
            if img_low.contains("labing/server") {
                return Self {
                    os_family: format!("Docker Linux Server ({img_name})"),
                    username: "root".to_string(),
                    password: "server".to_string(),
                    enable_or_sudo: Some("Real Nginx (:80) · OpenSSH (:22) · dnsmasq / tcpdump / iperf3".to_string()),
                    notes: "Lightweight Docker Linux Server wired into the L2 Ethernet fabric (eth1/eth2). Boots in <1s with real Nginx, SSH, and full networking utilities.".to_string(),
                };
            }
            if img_low.contains("labing/pc") {
                return Self {
                    os_family: format!("Docker Workstation PC ({img_name})"),
                    username: "root".to_string(),
                    password: "pc".to_string(),
                    enable_or_sudo: Some("CLI Tools: udhcpc · ping · curl · nmap · smbclient · lp · nc".to_string()),
                    notes: "Lightweight Docker Linux Workstation wired into the L2 Ethernet fabric (eth1). Ready for DHCP, ping, Nmap, Samba client, and JetDirect/CUPS printing.".to_string(),
                };
            }
            return Self {
                os_family: format!("Docker Container ({img_name})"),
                username: "root".to_string(),
                password: "(docker exec — no password)".to_string(),
                enable_or_sudo: Some("L2 Fabric bridge via eth1 (when python3 is present in image)".to_string()),
                notes: "Custom Docker container runtime. Double-click to attach an interactive shell via 'docker exec'. Host management ports are forwarded automatically on localhost.".to_string(),
            };
        }

        if node.is_builtin_office() {
            return match node.kind {
                NodeKind::Printer => Self {
                    os_family: "Network Printer (Real Protocol Engine)".to_string(),
                    username: "admin".to_string(),
                    password: "admin".to_string(),
                    enable_or_sudo: Some("Live Ports: TCP 9100 (RAW Print) · TCP 80 (HTTP Status)".to_string()),
                    notes: "Built-in real Ethernet office printer. Replies to ARP/ICMP/DHCP and accepts live TCP 9100 print jobs from real Linux/Kali VMs (e.g., echo 'Hello' | nc <ip> 9100). Double-click to open the Printer Control Panel.".to_string(),
                },
                NodeKind::Nas => Self {
                    os_family: "NAS Storage Server (Real Protocol Engine)".to_string(),
                    username: "admin".to_string(),
                    password: "nasadmin".to_string(),
                    enable_or_sudo: Some("Live Ports: TCP 80 (HTTP File API) · SMB 445 · RAID-5".to_string()),
                    notes: "Built-in real Ethernet NAS with 3-bay RAID-5 monitor and live HTTP file upload/download (POST /upload/<name>, GET /file/<name>). Double-click to open the NAS Manager.".to_string(),
                },
                NodeKind::IpCamera => Self {
                    os_family: "CCTV / IP Camera (Real Protocol Engine)".to_string(),
                    username: "admin".to_string(),
                    password: "admin123".to_string(),
                    enable_or_sudo: Some("Live Ports: TCP 554 (RTSP) · TCP 80 (JSON Status)".to_string()),
                    notes: "Built-in real Ethernet security camera with live animated feed, PTZ pan/tilt/zoom, IR night vision, motion alerts, and RTSP responder. Double-click to view Live Feed.".to_string(),
                },
                NodeKind::IpPhone => Self {
                    os_family: "VoIP IP Phone (Real SIP Protocol Engine)".to_string(),
                    username: "admin".to_string(),
                    password: "1234".to_string(),
                    enable_or_sudo: Some("Live Ports: UDP 5060 (SIP) · TCP 80 (Web Status)".to_string()),
                    notes: "Built-in real Ethernet VoIP desk phone with dialpad and live phone-to-phone SIP calling across the lab! Add two IP Phones and dial the other's extension. Double-click to open the Desk Phone.".to_string(),
                },
                NodeKind::Fingerprint => Self {
                    os_family: "Biometric Attendance & Access Terminal".to_string(),
                    username: "admin".to_string(),
                    password: "12345".to_string(),
                    enable_or_sudo: Some("Live Ports: TCP 4370 / TCP 80 (Attendance JSON & /unlock)".to_string()),
                    notes: "Built-in real Ethernet biometric attendance & door access controller. Supports fingerprint/RFID punches, live door lock relay, employee enrollment, and HTTP attendance export.".to_string(),
                },
                other => Self {
                    os_family: format!("{} (Office Device)", other.label()),
                    username: "admin".to_string(),
                    password: "admin".to_string(),
                    enable_or_sudo: None,
                    notes: "Built-in real Ethernet office device.".to_string(),
                },
            };
        }

        if !is_real_vm {
            return match node.kind {
                NodeKind::Pc => Self {
                    os_family: "LabPC Workstation (Simulated)".to_string(),
                    username: "(no login required)".to_string(),
                    password: "(none)".to_string(),
                    enable_or_sudo: None,
                    notes: "Opens directly into the Virtual PC prompt or Desktop. Type 'help', 'show ip', 'ip dhcp', or 'ping <target>'.".to_string(),
                },
                NodeKind::Server => Self {
                    os_family: format!("{} (Simulated)", node.os_version),
                    username: "ubuntu".to_string(),
                    password: "ubuntu".to_string(),
                    enable_or_sudo: Some("sudo -i".to_string()),
                    notes: "Simulated Linux Server console is pre-authenticated for instant lab commands.".to_string(),
                },
                NodeKind::Proxmox => Self {
                    os_family: format!("{} Hypervisor (Simulated)", node.os_version),
                    username: "root@pam".to_string(),
                    password: "(no login required in sim)".to_string(),
                    enable_or_sudo: None,
                    notes: "Open the Proxmox VE Web UI (:8006) panel from Inspector or double-click for the CLI ('qm', 'pct', 'pvesh', 'pvesm', 'brctl'). Running VMs/LXCs on vmbr0 are reachable across the simulated network.".to_string(),
                },
                _ => Self {
                    os_family: format!("{} (Simulated)", node.kind.label()),
                    username: "admin".to_string(),
                    password: "admin".to_string(),
                    enable_or_sudo: None,
                    notes: "Built-in RouterOS-style simulator CLI. Double-click the device to run commands directly.".to_string(),
                },
            };
        }

        if hay.contains("chr") || hay.contains("routeros") || hay.contains("mikrotik") {
            Self {
                os_family: "MikroTik RouterOS (CHR)".to_string(),
                username: "admin".to_string(),
                password: "(blank — press Enter)".to_string(),
                enable_or_sudo: None,
                notes: "On a fresh disk overlay, login as 'admin' with an empty password (press Enter). RouterOS will prompt you to set a new password. Also reachable via WinBox, SSH, and WebFig on the forwarded host ports.".to_string(),
            }
        } else if hay.contains("openwrt") {
            Self {
                os_family: "OpenWrt Linux Router".to_string(),
                username: "root".to_string(),
                password: "(blank — press Enter)".to_string(),
                enable_or_sudo: None,
                notes: "Press Enter on the serial console to enter the root shell immediately. Run 'passwd' if you want to set a password for SSH or LuCI web interface.".to_string(),
            }
        } else if hay.contains("opnsense") {
            Self {
                os_family: "OPNsense Firewall".to_string(),
                username: "root".to_string(),
                password: "opnsense".to_string(),
                enable_or_sudo: None,
                notes: "Wait for boot to finish, then sign in as root / opnsense on serial console or the forwarded HTTP web UI.".to_string(),
            }
        } else if hay.contains("pfsense") {
            Self {
                os_family: "pfSense Firewall".to_string(),
                username: "admin".to_string(),
                password: "pfsense".to_string(),
                enable_or_sudo: None,
                notes: "Serial console opens the pfSense menu automatically. WebConfigurator uses admin / pfsense.".to_string(),
            }
        } else if hay.contains("kali") {
            Self {
                os_family: "Kali Linux".to_string(),
                username: "kali".to_string(),
                password: "kali".to_string(),
                enable_or_sudo: Some("sudo su (password: kali)".to_string()),
                notes: "Default Kali Linux credentials are kali / kali. Use 'sudo su' for root privileges.".to_string(),
            }
        } else if hay.contains("truenas") || hay.contains("openmediavault") || hay.contains("omv") {
            Self {
                os_family: if hay.contains("truenas") {
                    "TrueNAS Appliance (Real QEMU VM)".to_string()
                } else {
                    "OpenMediaVault NAS (Real QEMU VM)".to_string()
                },
                username: "admin / root".to_string(),
                password: if hay.contains("truenas") { "truenas / root" } else { "openmediavault" }.to_string(),
                enable_or_sudo: Some("3× 2 GB Virtual RAID Disks attached (/dev/vdb–vdd)".to_string()),
                notes: "Real QEMU NAS appliance with 3 virtual RAID disk bays attached. Access Web UI or SMB share on the forwarded host ports, or manage storage directly via SSH/serial console.".to_string(),
            }
        } else if hay.contains("proxmox") || hay.contains("pve-") || hay.contains("-pve") || hay.contains("/pve") {
            let web_port = node.management_port() + 2;
            Self {
                os_family: "Proxmox VE Hypervisor (Real QEMU VM)".to_string(),
                username: "root".to_string(),
                password: "(set during ISO install)".to_string(),
                enable_or_sudo: Some(format!("Web UI: https://127.0.0.1:{web_port} (:8006) · SSH (:22) · VNC Console")),
                notes: "Real QEMU Proxmox VE hypervisor. Create a blank 32 GB .qcow2 disk, attach the Proxmox VE ISO in Boot ISO, and install via VNC. Supports VLAN-aware vmbr0, LXC containers, and nested KVM VMs (when host nested KVM is enabled).".to_string(),
            }
        } else if hay.contains("vyos") {
            Self {
                os_family: "VyOS Network OS".to_string(),
                username: "vyos".to_string(),
                password: "vyos".to_string(),
                enable_or_sudo: Some("configure -> set interfaces ... -> commit -> save".to_string()),
                notes: "VyOS enterprise router (JunOS-style CLI). Supports BGP, OSPF, WireGuard, VRRP, NAT, and firewall zones. Default credentials are vyos / vyos.".to_string(),
            }
        } else if hay.contains("veos") || hay.contains("arista") {
            Self {
                os_family: "Arista vEOS-lab".to_string(),
                username: "admin".to_string(),
                password: "(blank — press Enter)".to_string(),
                enable_or_sudo: Some("enable · Uses Leading Mgmt1 (PCI #0) + Aboot ISO".to_string()),
                notes: "Arista vEOS virtual switch/router. Requires Aboot-veos-serial ISO (auto-detected if placed beside the vEOS image, or set via Boot ISO in Hardware Profile). Login as 'admin' with blank password.".to_string(),
            }
        } else if hay.contains("frr") {
            Self {
                os_family: "FRRouting Linux Router".to_string(),
                username: "root".to_string(),
                password: "(blank or frr)".to_string(),
                enable_or_sudo: Some("Run 'vtysh' for Cisco-style BGP / OSPF / IS-IS CLI".to_string()),
                notes: "Lightweight FRRouting VM. Open serial console and run 'vtysh' to configure BGP, OSPF, IS-IS, static routes, and prefix-lists.".to_string(),
            }
        } else if hay.contains("alpine") {
            let role_suffix = match node.kind {
                NodeKind::Router => " Router",
                NodeKind::Switch => " Switch",
                NodeKind::Printer => " · Real QEMU Printer",
                NodeKind::Nas => " · Real QEMU NAS",
                NodeKind::IpCamera => " · Real QEMU IP Camera",
                NodeKind::IpPhone => " · Real QEMU IP Phone / PBX",
                NodeKind::Fingerprint => " · Real QEMU Biometric Terminal",
                _ => "",
            };
            let extra = match node.kind {
                NodeKind::Router => "Lightweight Alpine Linux Router VM (~60 MB). Log in as root (blank password), configure interfaces with 'ip addr' / 'sysctl net.ipv4.ip_forward=1', or install FRRouting via 'apk add frr'.",
                NodeKind::Switch => "Lightweight Alpine Linux Switch VM. Log in as root (blank password) and configure VLAN-aware bridges with 'ip link add br0 type bridge vlan_filtering 1'.",
                NodeKind::Printer => "Auto-forwarded ports: CUPS/IPP (:631), JetDirect RAW (:9100), HTTP (:80). Run the Lab-ing provision script if CUPS/9100 is not yet installed in this image.",
                NodeKind::Nas => "3× 2 GB virtual RAID disks (/dev/vdb–vdd) are attached automatically. Forwarded ports: Web (:80), Samba SMB (:445), NFS (:2049).",
                NodeKind::IpCamera => "Auto-forwarded ports: Web (:80), RTSP (:554), ONVIF/HTTP (:8080). Run the Lab-ing provision script to start the RTSP stream and status API.",
                NodeKind::IpPhone => "Auto-forwarded ports: Web (:80), SIP TCP/UDP (:5060), SIP TLS (:5061). Ideal for Asterisk / FreePBX / SIP lab testing.",
                NodeKind::Fingerprint => "Auto-forwarded ports: Web (:80), Biometric TCP (:4370), Attendance API (:8080). Run the Lab-ing provision script to launch the attendance & door-relay API.",
                _ => "Lightweight Alpine Linux VM. Log in as root (empty password by default) on the serial console.",
            };
            Self {
                os_family: format!("Alpine Linux{role_suffix}"),
                username: "root".to_string(),
                password: "(blank — press Enter)".to_string(),
                enable_or_sudo: None,
                notes: extra.to_string(),
            }
        } else if hay.contains("ubuntu") || hay.contains("debian") || node.kind == NodeKind::Server || node.is_real_vm_office() {
            let base_os = if hay.contains("debian") { "Debian Linux" } else { "Ubuntu Server Linux" };
            let (os_family, notes) = match node.kind {
                NodeKind::Printer => (
                    format!("{base_os} · Real QEMU Printer"),
                    "Real QEMU Linux Printer VM with cloud-init provisioning (CUPS/IPP :631 + JetDirect RAW :9100 + HTTP :80). Send real print jobs via nc/lp or open CUPS Web Admin on the forwarded host port.".to_string(),
                ),
                NodeKind::Nas => (
                    format!("{base_os} · Real QEMU NAS"),
                    "Real QEMU Linux NAS VM with 3× 2 GB virtual RAID disk bays (/dev/vdb, /dev/vdc, /dev/vdd) and cloud-init provisioning (mdadm RAID-5 + Samba SMB :445 + HTTP :80 + NFS :2049).".to_string(),
                ),
                NodeKind::IpCamera => (
                    format!("{base_os} · Real QEMU IP Camera"),
                    "Real QEMU Linux CCTV/IP Camera VM with cloud-init provisioning (RTSP :554 + Web :80 + ONVIF/HTTP :8080). Test streams via ffplay/vlc or curl the camera status endpoint.".to_string(),
                ),
                NodeKind::IpPhone => (
                    format!("{base_os} · Real QEMU IP Phone / PBX"),
                    "Real QEMU Linux VoIP/SIP VM with cloud-init provisioning (Asterisk / SIP TCP & UDP :5060 + SIP TLS :5061 + Web :80).".to_string(),
                ),
                NodeKind::Fingerprint => (
                    format!("{base_os} · Real QEMU Biometric Terminal"),
                    "Real QEMU Linux Attendance & Access Controller VM with cloud-init provisioning (Biometric TCP :4370 + Attendance JSON & /unlock HTTP API :8080 / :80).".to_string(),
                ),
                _ => (
                    base_os.to_string(),
                    "Standard lab Linux credentials (ubuntu / ubuntu, or root if configured in image). Use SSH on the forwarded host port or direct serial console.".to_string(),
                ),
            };
            Self {
                os_family,
                username: "ubuntu".to_string(),
                password: "ubuntu".to_string(),
                enable_or_sudo: Some("sudo -i".to_string()),
                notes,
            }
        } else if hay.contains("ios") || hay.contains("cisco") {
            Self {
                os_family: "Cisco IOSv / IOSvL2".to_string(),
                username: "cisco (or press Enter on console)".to_string(),
                password: "cisco".to_string(),
                enable_or_sudo: Some("enable (password: cisco)".to_string()),
                notes: "Press Enter on the serial console to reach the Router> prompt, then type 'enable' to enter privileged EXEC mode.".to_string(),
            }
        } else if node.kind.is_l2_transparent() && node.vm_image_path.is_none() {
            Self {
                os_family: "Built-in Virtual Switch / Hub".to_string(),
                username: "(no login required)".to_string(),
                password: "(none)".to_string(),
                enable_or_sudo: None,
                notes: "Forwards real Ethernet frames automatically between connected VMs with no setup needed.".to_string(),
            }
        } else {
            Self {
                os_family: node.vm_image_label.clone().unwrap_or_else(|| node.kind.label().to_string()),
                username: "admin / root".to_string(),
                password: "admin (or blank)".to_string(),
                enable_or_sudo: None,
                notes: "Custom VM image: check the image vendor's default credentials if 'admin' or 'root' is not accepted.".to_string(),
            }
        }
    }
}

#[cfg(test)]
mod login_tests {
    use super::*;

    #[test]
    fn login_credentials_match_each_os_family() {
        let mut r = Node::new(1, "R1-CHR".into(), NodeKind::Router, 0.0, 0.0, 4);
        r.vm_image_label = Some("RouterOS CHR 7.25.3".into());
        let rc = DeviceLoginInfo::for_node(&r, true);
        assert_eq!(rc.username, "admin");
        assert!(rc.os_family.contains("MikroTik"));

        let mut u = Node::new(2, "Ubuntu-1".into(), NodeKind::Server, 0.0, 0.0, 2);
        u.vm_image_label = Some("Ubuntu Server 24.04".into());
        let uc = DeviceLoginInfo::for_node(&u, true);
        assert_eq!(uc.username, "ubuntu");
        assert_eq!(uc.password, "ubuntu");

        let mut ow = Node::new(3, "AP1".into(), NodeKind::WifiAp, 0.0, 0.0, 2);
        ow.vm_image_label = Some("OpenWrt Router".into());
        let owc = DeviceLoginInfo::for_node(&ow, true);
        assert_eq!(owc.username, "root");

        let mut vy = Node::new(4, "R-VyOS".into(), NodeKind::Router, 0.0, 0.0, 4);
        vy.vm_image_label = Some("VyOS Router".into());
        let vyc = DeviceLoginInfo::for_node(&vy, true);
        assert_eq!(vyc.username, "vyos");
        assert_eq!(vyc.password, "vyos");

        let mut veos = Node::new(5, "SW-vEOS".into(), NodeKind::Switch, 0.0, 0.0, 8);
        veos.vm_image_label = Some("Arista vEOS Switch".into());
        let veosc = DeviceLoginInfo::for_node(&veos, true);
        assert_eq!(veosc.username, "admin");
        assert!(veosc.os_family.contains("Arista vEOS"));

        let mut dk_frr = Node::new(6, "R-FRR".into(), NodeKind::Router, 0.0, 0.0, 4);
        dk_frr.docker_image = Some("labing/frr-router:latest".into());
        let frrc = DeviceLoginInfo::for_node(&dk_frr, true);
        assert_eq!(frrc.username, "root");
        assert_eq!(frrc.password, "frr");

        let mut dk_sw = Node::new(7, "SW-ALP".into(), NodeKind::Switch, 0.0, 0.0, 8);
        dk_sw.docker_image = Some("labing/alpine-switch:latest".into());
        let swc = DeviceLoginInfo::for_node(&dk_sw, true);
        assert_eq!(swc.password, "switch");

        let mut pve = Node::new(8, "PVE1".into(), NodeKind::Server, 0.0, 0.0, 4);
        pve.vm_image_label = Some("Proxmox VE Hypervisor".into());
        let pvec = DeviceLoginInfo::for_node(&pve, true);
        assert_eq!(pvec.username, "root");
        assert!(pvec.os_family.contains("Proxmox VE"));
        assert!(pvec.enable_or_sudo.as_deref().unwrap_or("").contains("8006"));
    }

    #[test]
    fn hybrid_office_printer_and_nas_credentials_and_ports() {
        // Built-in Printer (no vm_image_path) keeps built-in engine creds and no VM ports
        let builtin_prt = Node::new(10, "PRT1".into(), NodeKind::Printer, 0.0, 0.0, 1);
        assert!(builtin_prt.is_builtin_office());
        assert!(!builtin_prt.is_real_vm_office());
        assert!(builtin_prt.office_vm_ports().is_none());
        let b_creds = DeviceLoginInfo::for_node(&builtin_prt, true);
        assert!(b_creds.os_family.contains("Real Protocol Engine"));

        // Real-VM Printer with Ubuntu image switches to Linux credentials & dedicated ports
        let mut vm_prt = Node::new(11, "PRT-QEMU".into(), NodeKind::Printer, 0.0, 0.0, 1);
        vm_prt.vm_image_path = Some("/var/lib/silab/images/ubuntu/ubuntu.qcow2".into());
        vm_prt.vm_image_label = Some("Ubuntu Server 24.04".into());
        assert!(vm_prt.is_real_vm_office());
        assert!(!vm_prt.is_builtin_office());
        let p_ports = vm_prt.office_vm_ports().expect("Real-VM Printer should allocate dedicated ports");
        let base = vm_prt.management_port();
        assert_eq!(p_ports.ssh, base + 1);
        assert_eq!(p_ports.web, base + 2);
        assert_eq!(p_ports.service_primary, base + 3);
        assert_eq!(p_ports.service_secondary, base + 4);
        let p_creds = DeviceLoginInfo::for_node(&vm_prt, true);
        assert_eq!(p_creds.username, "ubuntu");
        assert!(p_creds.os_family.contains("Real QEMU Printer"));

        // Real-VM NAS with Alpine image switches to Alpine root creds & RAID notes
        let mut vm_nas = Node::new(12, "NAS-QEMU".into(), NodeKind::Nas, 0.0, 0.0, 2);
        vm_nas.vm_image_path = Some("/tmp/alpine-nas.qcow2".into());
        vm_nas.vm_image_label = Some("Alpine Linux NAS".into());
        assert!(vm_nas.is_real_vm_office());
        assert!(vm_nas.office_vm_ports().is_some());
        let n_creds = DeviceLoginInfo::for_node(&vm_nas, true);
        assert_eq!(n_creds.username, "root");
        assert!(n_creds.os_family.contains("Real QEMU NAS"));
        assert!(n_creds.notes.contains("/dev/vdb"));

        // Docker Printer & NAS are mutually exclusive with Built-in & Real-VM modes
        let mut dk_prt = Node::new(13, "PRT-DK".into(), NodeKind::Printer, 0.0, 0.0, 1);
        dk_prt.docker_image = Some("labing/printer:latest".into());
        assert!(dk_prt.is_docker_node());
        assert!(!dk_prt.is_builtin_office());
        assert!(!dk_prt.is_real_vm_office());
        assert!(dk_prt.office_vm_ports().is_some());
        let dpc = DeviceLoginInfo::for_node(&dk_prt, true);
        assert_eq!(dpc.username, "root");
        assert_eq!(dpc.password, "printer");
        assert!(dpc.os_family.contains("Docker Printer"));

        let mut dk_nas = Node::new(14, "NAS-DK".into(), NodeKind::Nas, 0.0, 0.0, 2);
        dk_nas.docker_image = Some("labing/nas:latest".into());
        let dnc = DeviceLoginInfo::for_node(&dk_nas, true);
        assert_eq!(dnc.password, "nasadmin");
        assert!(dnc.os_family.contains("Docker NAS"));
    }
}
