//! External YAML Catalog & Ticket Pack Store + Interactive Ticket / Blueprint Builder.
//!
//! Loads custom blueprints and incident tickets from `<data_dir>/catalog/*.yaml`, supports
//! single-entry, multi-entry pack bundles, and raw `Lab` YAML imports with atomic writes,
//! and provides an interactive modal to turn the currently open topology into a shareable
//! YAML ticket or blueprint without touching Rust code.

use crate::domain::catalog_data::{
    catalog_items, CatalogKind, DifficultyLevel, ProblemDomain, TopologyScale,
};
use crate::domain::model::{
    CheckKind, CheckResult, CourseMetadata, Lab, LabCheckSpec, LabMode, LabOriginKind, NodeKind,
    PacketProto, TicketMetadata, TicketPriority,
};
#[cfg(test)]
use crate::domain::model::{compute_ticket_score, ticket_score_grade};
use crate::infra::qemu_engine::{AsyncFilePicker, FilePickerContext};
use crate::domain::sim::evaluate_lab_checks;
use crate::ui::theme::{danger_button, primary_button, soft_badge, subtle_button, ThemePalette};
use crate::ui::ui_kit::{notice_banner, segmented_tabs, SP_M, SP_S, SP_XS};
use egui::{Align2, CornerRadius, Margin, RichText, Stroke};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

fn default_scale() -> TopologyScale {
    TopologyScale::SingleRoom
}

fn default_sla_minutes() -> u16 {
    20
}

/// One custom external blueprint or incident ticket stored in `<data_dir>/catalog/<id>.yaml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalCatalogEntry {
    pub id: String,
    pub code: String,
    pub title: String,
    pub kind: CatalogKind,
    pub difficulty: DifficultyLevel,
    pub domain: ProblemDomain,
    #[serde(default)]
    pub department: String,
    #[serde(default)]
    pub requester: String,
    #[serde(default)]
    pub symptom: String,
    #[serde(default = "default_scale")]
    pub scale: TopologyScale,
    #[serde(default = "default_sla_minutes")]
    pub sla_minutes: u16,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub recommended_tools: Vec<String>,
    #[serde(default)]
    pub prefers_3d: bool,
    pub lab: Lab,
}

impl ExternalCatalogEntry {
    /// Collects the deduplicated list of device kinds present in this entry's topology.
    pub fn device_kinds(&self) -> Vec<NodeKind> {
        let mut out = Vec::new();
        for n in &self.lab.nodes {
            if !out.contains(&n.kind) {
                out.push(n.kind);
            }
        }
        out
    }

    pub fn priority(&self) -> Option<TicketPriority> {
        self.lab.ticket.as_ref().map(|t| t.priority)
    }

    pub fn complaint_preview(&self) -> Option<&str> {
        self.lab
            .ticket
            .as_ref()
            .map(|t| t.user_complaint.as_str())
            .filter(|s| !s.trim().is_empty())
    }
}

/// Multi-entry shareable YAML pack format (`entries: [...]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalCatalogPackFile {
    pub pack_name: String,
    #[serde(default)]
    pub author: String,
    pub entries: Vec<ExternalCatalogEntry>,
}

/// Disk-backed store for custom YAML catalog entries located under `<data_dir>/catalog/`.
pub struct ExternalCatalogStore {
    pub catalog_dir: PathBuf,
    pub entries: Vec<ExternalCatalogEntry>,
    pub load_warnings: Vec<String>,
}

impl ExternalCatalogStore {
    pub fn load(data_dir: &Path) -> Self {
        let catalog_dir = data_dir.join("catalog");
        let _ = fs::create_dir_all(&catalog_dir);
        let mut store = Self {
            catalog_dir,
            entries: Vec::new(),
            load_warnings: Vec::new(),
        };
        store.reload();
        store
    }

    /// Scans `<data_dir>/catalog/*.yaml` and `*.yml`, parsing both single entries and multi-entry packs.
    pub fn reload(&mut self) {
        self.entries.clear();
        self.load_warnings.clear();
        let _ = fs::create_dir_all(&self.catalog_dir);

        let Ok(read_dir) = fs::read_dir(&self.catalog_dir) else {
            return;
        };

        let mut paths: Vec<PathBuf> = read_dir
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|s| s.to_str())
                        .map(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
                        .unwrap_or(false)
            })
            .collect();
        paths.sort();

        for path in paths {
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("pack.yaml")
                .to_string();
            let raw = match fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => {
                    self.load_warnings.push(format!("{fname}: read failed ({e})"));
                    continue;
                }
            };
            match parse_catalog_yaml(&raw) {
                Ok(parsed) => {
                    for mut entry in parsed {
                        entry.id = sanitize_catalog_id(&entry.id);
                        if entry.id.is_empty() {
                            continue;
                        }
                        if !self.entries.iter().any(|e| e.id == entry.id) {
                            self.entries.push(entry);
                        }
                    }
                }
                Err(e) => {
                    self.load_warnings.push(format!("{fname}: {e}"));
                }
            }
        }
    }

    pub fn entry(&self, id: &str) -> Option<&ExternalCatalogEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn build_lab(&self, id: &str) -> Option<Lab> {
        let entry = self.entry(id)?;
        let mut lab = entry.lab.clone();
        lab.mode = LabMode::Simulation;
        lab.ensure_floors();
        if let Some(tkt) = &mut lab.ticket {
            tkt.resolved = false;
            tkt.selected_root_cause_idx = None;
            tkt.revealed_hints = 0;
            tkt.elapsed_secs = 0.0;
            tkt.verify_attempts = 0;
            tkt.wrong_root_causes = 0;
            tkt.final_score = None;
        }
        lab.start_all();
        Some(lab)
    }

    /// Saves a single custom entry atomically to `<catalog_dir>/<id>.yaml` and reloads the store.
    pub fn save_entry(&mut self, mut entry: ExternalCatalogEntry) -> Result<PathBuf, String> {
        entry.id = ensure_unique_custom_id(&entry.id, &self.entries, true);
        if let Some(tkt) = &mut entry.lab.ticket {
            tkt.catalog_id = entry.id.clone();
        }
        if let Some(course) = &mut entry.lab.course {
            course.catalog_id = entry.id.clone();
        }
        fs::create_dir_all(&self.catalog_dir)
            .map_err(|e| format!("Failed to create catalog directory: {e}"))?;
        let dest = self.catalog_dir.join(format!("{}.yaml", entry.id));
        let yaml = serde_yaml::to_string(&entry)
            .map_err(|e| format!("Failed to serialize catalog YAML: {e}"))?;
        write_text_atomic(&dest, &yaml)?;
        self.reload();
        Ok(dest)
    }

    /// Imports one or more entries from raw YAML (single entry, pack bundle, or raw `Lab` YAML).
    pub fn import_yaml_str(&mut self, raw: &str) -> Result<Vec<String>, String> {
        let parsed = parse_catalog_yaml(raw)?;
        if parsed.is_empty() {
            return Err("YAML file contains no catalog entries.".to_string());
        }
        let mut imported_codes = Vec::new();
        for mut entry in parsed {
            let unique_id = ensure_unique_custom_id(&entry.id, &self.entries, false);
            entry.id = unique_id;
            let code = entry.code.clone();
            self.save_entry(entry)?;
            imported_codes.push(code);
        }
        Ok(imported_codes)
    }

    pub fn import_yaml_file(&mut self, path: &Path) -> Result<Vec<String>, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
        self.import_yaml_str(&raw)
    }

    pub fn delete_entry(&mut self, id: &str) -> Result<(), String> {
        let safe = sanitize_catalog_id(id);
        let candidate = self.catalog_dir.join(format!("{safe}.yaml"));
        if candidate.exists() {
            fs::remove_file(&candidate)
                .map_err(|e| format!("Failed to remove '{}': {e}", candidate.display()))?;
            self.reload();
            return Ok(());
        }
        let candidate_yml = self.catalog_dir.join(format!("{safe}.yml"));
        if candidate_yml.exists() {
            fs::remove_file(&candidate_yml)
                .map_err(|e| format!("Failed to remove '{}': {e}", candidate_yml.display()))?;
            self.reload();
            return Ok(());
        }
        Err(format!("Custom catalog file for '{id}' was not found on disk."))
    }

    pub fn export_entry_yaml(&self, id: &str) -> Result<String, String> {
        let entry = self
            .entry(id)
            .ok_or_else(|| format!("Custom entry '{id}' not found."))?;
        serde_yaml::to_string(entry).map_err(|e| format!("YAML serialization error: {e}"))
    }

    pub fn export_all_pack_yaml(&self, author: &str) -> Result<String, String> {
        if self.entries.is_empty() {
            return Err("No custom catalog entries to export yet.".to_string());
        }
        let pack = ExternalCatalogPackFile {
            pack_name: "Lab-ing Custom Ticket & Blueprint Pack".to_string(),
            author: author.to_string(),
            entries: self.entries.clone(),
        };
        serde_yaml::to_string(&pack).map_err(|e| format!("YAML serialization error: {e}"))
    }
}

/// Parses YAML defensively supporting 3 formats:
/// 1) Multi-entry `ExternalCatalogPackFile` (`entries: [...]`)
/// 2) Single `ExternalCatalogEntry`
/// 3) Raw `Lab` YAML exported from My Labs (auto-wrapped as a Custom Blueprint/Ticket)
pub fn parse_catalog_yaml(raw: &str) -> Result<Vec<ExternalCatalogEntry>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("YAML content is empty.".to_string());
    }
    if let Ok(pack) = serde_yaml::from_str::<ExternalCatalogPackFile>(trimmed) {
        if !pack.entries.is_empty() {
            return Ok(pack.entries);
        }
    }
    if let Ok(single) = serde_yaml::from_str::<ExternalCatalogEntry>(trimmed) {
        return Ok(vec![single]);
    }
    if let Ok(lab) = serde_yaml::from_str::<Lab>(trimmed) {
        let is_ticket = lab.ticket.is_some();
        let code = lab
            .ticket
            .as_ref()
            .map(|t| t.ticket_id.clone())
            .or_else(|| lab.course.as_ref().map(|c| c.code.clone()))
            .unwrap_or_else(|| "CUS-01".to_string());
        let department = lab
            .ticket
            .as_ref()
            .map(|t| t.department.clone())
            .unwrap_or_else(|| "Custom YAML".to_string());
        let requester = lab
            .ticket
            .as_ref()
            .map(|t| format!("{} — {}", t.requester_name, t.requester_role))
            .unwrap_or_else(|| "Imported Lab".to_string());
        let symptom = lab
            .ticket
            .as_ref()
            .map(|t| t.symptom_tag.clone())
            .unwrap_or_else(|| "Custom Blueprint".to_string());
        let sla = lab.ticket.as_ref().map(|t| t.sla_minutes).unwrap_or(20);
        let tools = lab
            .ticket
            .as_ref()
            .map(|t| t.recommended_tools.clone())
            .unwrap_or_default();
        let scale = if lab.floor_count() > 1 {
            TopologyScale::MultiFloor3D
        } else {
            TopologyScale::SingleRoom
        };
        let entry = ExternalCatalogEntry {
            id: sanitize_catalog_id(&lab.id),
            code,
            title: lab.name.clone(),
            kind: if is_ticket {
                CatalogKind::Ticket
            } else {
                CatalogKind::Blueprint
            },
            difficulty: DifficultyLevel::Medium,
            domain: ProblemDomain::OfficeAndPrinter,
            department,
            requester,
            symptom,
            scale,
            sla_minutes: sla,
            summary: if lab.description.trim().is_empty() {
                "Imported custom topology pack.".to_string()
            } else {
                lab.description.clone()
            },
            recommended_tools: tools,
            prefers_3d: lab.floor_count() > 1,
            lab,
        };
        return Ok(vec![entry]);
    }
    Err("Invalid YAML: expected a Lab-ing Ticket Pack, Catalog Entry, or Lab YAML.".to_string())
}

pub fn sanitize_catalog_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if (ch == '-' || ch == '_' || ch == ' ') && !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "custom-lab".to_string()
    } else {
        out
    }
}

fn ensure_unique_custom_id(
    raw_id: &str,
    existing: &[ExternalCatalogEntry],
    allow_overwrite_custom: bool,
) -> String {
    let mut base = sanitize_catalog_id(raw_id);
    // Never collide with built-in catalog IDs
    let builtin_ids: Vec<&str> = catalog_items().into_iter().map(|i| i.id).collect();
    if builtin_ids.contains(&base.as_str()) {
        base = format!("custom-{base}");
    }
    if allow_overwrite_custom {
        return base;
    }
    if !existing.iter().any(|e| e.id == base) {
        return base;
    }
    let mut n = 2u32;
    loop {
        let cand = format!("{base}-{n}");
        if !existing.iter().any(|e| e.id == cand) && !builtin_ids.contains(&cand.as_str()) {
            return cand;
        }
        n += 1;
    }
}

fn write_text_atomic(path: &Path, content: &str) -> Result<(), String> {
    let tmp = path.with_extension("yaml.tmp");
    fs::write(&tmp, content).map_err(|e| format!("Failed to write temp file: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Failed to finalize '{}': {e}", path.display())
    })
}

// =============================================================================
// Interactive Ticket / Blueprint Builder Modal + YAML Pack Import/Export Modal
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuilderCheckType {
    PingReachable,
    PingBlocked,
    ServicePortReachable,
    ServicePortBlocked,
    NoAddressErrors,
    AllLinksUp,
    NodeRunning,
    OspfNeighbors,
    BgpEstablished,
    DnsResolves,
    ProxmoxGuestRunning,
    ProxmoxGuestPing,
    HasDefaultRoute,
    NatEnabled,
    MinThroughputMbps,
    PonOnuOnline,
}

impl BuilderCheckType {
    pub const ALL: &'static [Self] = &[
        Self::PingReachable,
        Self::PingBlocked,
        Self::ServicePortReachable,
        Self::ServicePortBlocked,
        Self::NoAddressErrors,
        Self::AllLinksUp,
        Self::NodeRunning,
        Self::OspfNeighbors,
        Self::BgpEstablished,
        Self::DnsResolves,
        Self::ProxmoxGuestRunning,
        Self::ProxmoxGuestPing,
        Self::HasDefaultRoute,
        Self::NatEnabled,
        Self::MinThroughputMbps,
        Self::PonOnuOnline,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::PingReachable => "Ping Reachable (A -> B)",
            Self::PingBlocked => "Ping Blocked / Isolated (A -/-> B)",
            Self::ServicePortReachable => "ACL Port Reachable (TCP/UDP)",
            Self::ServicePortBlocked => "ACL Port Blocked (TCP/UDP)",
            Self::NoAddressErrors => "Zero IP / Subnet Conflicts",
            Self::AllLinksUp => "All Cables Plugged In (UP)",
            Self::NodeRunning => "Device Running",
            Self::OspfNeighbors => "OSPF Neighbors >= N",
            Self::BgpEstablished => "BGP Established Sessions >= N",
            Self::DnsResolves => "Internal DNS Resolves Hostname",
            Self::ProxmoxGuestRunning => "Proxmox VM/LXC Guest Running",
            Self::ProxmoxGuestPing => "Proxmox VM/LXC Guest Ping",
            Self::HasDefaultRoute => "Has Default Route (0.0.0.0/0)",
            Self::NatEnabled => "NAT Masquerade Enabled",
            Self::MinThroughputMbps => "Min Throughput >= Mbps",
            Self::PonOnuOnline => "FTTH ONU Online & Authorized",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BuilderCheckDraft {
    pub title: String,
    pub check_type: BuilderCheckType,
    pub node_a: String,
    pub node_b: String,
    pub threshold: f32,
    pub proto: PacketProto,
    pub port: u16,
    pub vmid: u32,
    pub dns_query: String,
    pub expected_ip: String,
}

impl BuilderCheckDraft {
    pub fn new(title: String, check_type: BuilderCheckType, node_a: String, node_b: String) -> Self {
        Self {
            title,
            check_type,
            node_a,
            node_b,
            threshold: 1.0,
            proto: PacketProto::Tcp,
            port: 80,
            vmid: 100,
            dns_query: "portal.corp.local".to_string(),
            expected_ip: String::new(),
        }
    }

    pub fn from_spec(spec: &LabCheckSpec) -> Option<Self> {
        let mut d = Self::new(spec.title.clone(), BuilderCheckType::NoAddressErrors, String::new(), String::new());
        match &spec.kind {
            CheckKind::PingReachable { from, to } => {
                d.check_type = BuilderCheckType::PingReachable;
                d.node_a = from.clone();
                d.node_b = to.clone();
            }
            CheckKind::PingBlocked { from, to } => {
                d.check_type = BuilderCheckType::PingBlocked;
                d.node_a = from.clone();
                d.node_b = to.clone();
            }
            CheckKind::ServicePortReachable { from, to, proto, port } => {
                d.check_type = BuilderCheckType::ServicePortReachable;
                d.node_a = from.clone();
                d.node_b = to.clone();
                d.proto = *proto;
                d.port = *port;
            }
            CheckKind::ServicePortBlocked { from, to, proto, port } => {
                d.check_type = BuilderCheckType::ServicePortBlocked;
                d.node_a = from.clone();
                d.node_b = to.clone();
                d.proto = *proto;
                d.port = *port;
            }
            CheckKind::NoAddressErrors => d.check_type = BuilderCheckType::NoAddressErrors,
            CheckKind::AllLinksUp => d.check_type = BuilderCheckType::AllLinksUp,
            CheckKind::NodeRunning(a) => {
                d.check_type = BuilderCheckType::NodeRunning;
                d.node_a = a.clone();
            }
            CheckKind::OspfNeighbors { node, min_neighbors } => {
                d.check_type = BuilderCheckType::OspfNeighbors;
                d.node_a = node.clone();
                d.threshold = (*min_neighbors).max(1) as f32;
            }
            CheckKind::BgpEstablished { node, min_sessions } => {
                d.check_type = BuilderCheckType::BgpEstablished;
                d.node_a = node.clone();
                d.threshold = (*min_sessions).max(1) as f32;
            }
            CheckKind::DnsResolves { from, query, expected_ip } => {
                d.check_type = BuilderCheckType::DnsResolves;
                d.node_a = from.clone();
                d.dns_query = query.clone();
                d.expected_ip = expected_ip.clone();
            }
            CheckKind::ProxmoxGuestRunning { node, vmid } => {
                d.check_type = BuilderCheckType::ProxmoxGuestRunning;
                d.node_a = node.clone();
                d.vmid = *vmid;
            }
            CheckKind::ProxmoxGuestPing { node, vmid, to } => {
                d.check_type = BuilderCheckType::ProxmoxGuestPing;
                d.node_a = node.clone();
                d.node_b = to.clone();
                d.vmid = *vmid;
            }
            CheckKind::HasDefaultRoute(a) => {
                d.check_type = BuilderCheckType::HasDefaultRoute;
                d.node_a = a.clone();
            }
            CheckKind::NatEnabled(a) => {
                d.check_type = BuilderCheckType::NatEnabled;
                d.node_a = a.clone();
            }
            CheckKind::MinThroughputMbps { from, to, min_mbps } => {
                d.check_type = BuilderCheckType::MinThroughputMbps;
                d.node_a = from.clone();
                d.node_b = to.clone();
                d.threshold = *min_mbps;
            }
            CheckKind::PonOnuOnline { onu } => {
                d.check_type = BuilderCheckType::PonOnuOnline;
                d.node_a = onu.clone();
            }
            CheckKind::LinkUp { .. } | CheckKind::HasIpOnPort { .. } => return None,
        }
        Some(d)
    }

    pub fn to_spec(&self, idx: usize) -> LabCheckSpec {
        let a = self.node_a.trim().to_string();
        let b = self.node_b.trim().to_string();
        let kind = match self.check_type {
            BuilderCheckType::PingReachable => CheckKind::PingReachable { from: a, to: b },
            BuilderCheckType::PingBlocked => CheckKind::PingBlocked { from: a, to: b },
            BuilderCheckType::ServicePortReachable => CheckKind::ServicePortReachable {
                from: a,
                to: b,
                proto: self.proto,
                port: self.port.max(1),
            },
            BuilderCheckType::ServicePortBlocked => CheckKind::ServicePortBlocked {
                from: a,
                to: b,
                proto: self.proto,
                port: self.port.max(1),
            },
            BuilderCheckType::NoAddressErrors => CheckKind::NoAddressErrors,
            BuilderCheckType::AllLinksUp => CheckKind::AllLinksUp,
            BuilderCheckType::NodeRunning => CheckKind::NodeRunning(a),
            BuilderCheckType::OspfNeighbors => CheckKind::OspfNeighbors {
                node: a,
                min_neighbors: (self.threshold.round() as usize).max(1),
            },
            BuilderCheckType::BgpEstablished => CheckKind::BgpEstablished {
                node: a,
                min_sessions: (self.threshold.round() as usize).max(1),
            },
            BuilderCheckType::DnsResolves => CheckKind::DnsResolves {
                from: a,
                query: self.dns_query.trim().to_string(),
                expected_ip: self.expected_ip.trim().to_string(),
            },
            BuilderCheckType::ProxmoxGuestRunning => CheckKind::ProxmoxGuestRunning {
                node: a,
                vmid: self.vmid.max(100),
            },
            BuilderCheckType::ProxmoxGuestPing => CheckKind::ProxmoxGuestPing {
                node: a,
                vmid: self.vmid.max(100),
                to: b,
            },
            BuilderCheckType::HasDefaultRoute => CheckKind::HasDefaultRoute(a),
            BuilderCheckType::NatEnabled => CheckKind::NatEnabled(a),
            BuilderCheckType::MinThroughputMbps => CheckKind::MinThroughputMbps {
                from: a,
                to: b,
                min_mbps: self.threshold.max(1.0),
            },
            BuilderCheckType::PonOnuOnline => CheckKind::PonOnuOnline { onu: a },
        };
        let title = if self.title.trim().is_empty() {
            format!("Check #{}: {}", idx + 1, self.check_type.label())
        } else {
            self.title.trim().to_string()
        };
        LabCheckSpec {
            id: format!("chk-{}", idx + 1),
            title,
            kind,
        }
    }
}

pub struct TicketBuilderState {
    pub open: bool,
    pub kind: CatalogKind,
    pub code: String,
    pub title: String,
    pub difficulty: DifficultyLevel,
    pub domain: ProblemDomain,
    pub scale: TopologyScale,
    pub priority: TicketPriority,
    pub sla_minutes: u16,
    pub department: String,
    pub requester_name: String,
    pub requester_role: String,
    pub symptom: String,
    pub summary: String,
    pub complaint: String,
    pub constraints_text: String,
    pub tools_text: String,
    pub hints: [String; 3],
    pub root_causes: [String; 3],
    pub correct_root_cause_idx: usize,
    pub checks: Vec<BuilderCheckDraft>,
    pub preview_results: Vec<CheckResult>,
    pub error: Option<String>,
}

impl Default for TicketBuilderState {
    fn default() -> Self {
        Self {
            open: false,
            kind: CatalogKind::Ticket,
            code: "CUS-101".to_string(),
            title: String::new(),
            difficulty: DifficultyLevel::Medium,
            domain: ProblemDomain::OfficeAndPrinter,
            scale: TopologyScale::SingleRoom,
            priority: TicketPriority::P2High,
            sla_minutes: 20,
            department: "IT Operations".to_string(),
            requester_name: "Andi".to_string(),
            requester_role: "Staff".to_string(),
            symptom: "Connectivity Issue".to_string(),
            summary: String::new(),
            complaint: String::new(),
            constraints_text: String::new(),
            tools_text: "Ping, Quick Config, Address Check".to_string(),
            hints: [String::new(), String::new(), String::new()],
            root_causes: [
                "Root cause utama (benar)".to_string(),
                "Opsi pengecoh 1".to_string(),
                "Opsi pengecoh 2".to_string(),
            ],
            correct_root_cause_idx: 0,
            checks: Vec::new(),
            preview_results: Vec::new(),
            error: None,
        }
    }
}

impl TicketBuilderState {
    /// Populates the Ticket / Blueprint Builder from the currently open `Lab`.
    pub fn open_from_lab(&mut self, lab: &Lab, next_seq: usize) {
        *self = Self::default();
        self.open = true;
        self.title = lab.name.clone();
        self.summary = lab.description.clone();
        self.scale = if lab.floor_count() > 1 {
            TopologyScale::MultiFloor3D
        } else {
            TopologyScale::SingleRoom
        };
        if let Some(tkt) = &lab.ticket {
            self.kind = CatalogKind::Ticket;
            self.code = format!("CUS-{}", 100 + next_seq);
            self.priority = tkt.priority;
            self.sla_minutes = tkt.sla_minutes;
            self.department = tkt.department.clone();
            self.requester_name = tkt.requester_name.clone();
            self.requester_role = tkt.requester_role.clone();
            self.symptom = tkt.symptom_tag.clone();
            self.complaint = tkt.user_complaint.clone();
            self.constraints_text = tkt.constraints.join("\n");
            self.tools_text = tkt.recommended_tools.join(", ");
            for (i, rc) in tkt.root_cause_options.iter().take(3).enumerate() {
                self.root_causes[i] = rc.clone();
            }
            self.correct_root_cause_idx = tkt.correct_root_cause_idx.min(2);
        } else {
            self.code = format!("CUS-{}", 100 + next_seq);
            self.complaint = format!(
                "Halo IT, jaringan pada topologi '{}' bermasalah — mohon bantu periksa dan pulihkan konektivitasnya.",
                lab.name
            );
        }
        if let Some(course) = &lab.course {
            for (i, h) in course.hints.iter().take(3).enumerate() {
                self.hints[i] = h.clone();
            }
            self.checks = course
                .checks
                .iter()
                .filter_map(BuilderCheckDraft::from_spec)
                .collect();
        }
        if self.checks.is_empty() {
            // Seed smart default checks using the first two endpoints (or nodes) in the lab
            let endpoints: Vec<String> = lab
                .nodes
                .iter()
                .filter(|n| n.kind.is_endpoint())
                .map(|n| n.name.clone())
                .collect();
            let all_names: Vec<String> = lab.nodes.iter().map(|n| n.name.clone()).collect();
            let a = endpoints
                .first()
                .or_else(|| all_names.first())
                .cloned()
                .unwrap_or_else(|| "PC1".to_string());
            let b = endpoints
                .get(1)
                .or_else(|| all_names.get(1))
                .cloned()
                .unwrap_or_else(|| "SRV1".to_string());
            let mut ping_chk = BuilderCheckDraft::new(
                format!("{a} dapat ping {b}"),
                BuilderCheckType::PingReachable,
                a.clone(),
                b.clone(),
            );
            ping_chk.threshold = 40.0;
            self.checks = vec![
                BuilderCheckDraft::new(
                    "Zero IP/subnet addressing errors".to_string(),
                    BuilderCheckType::NoAddressErrors,
                    a,
                    b,
                ),
                ping_chk,
            ];
        }
    }

    pub fn build_entry(&self, base_lab: &Lab) -> Result<ExternalCatalogEntry, String> {
        let code = self.code.trim();
        let title = self.title.trim();
        if code.is_empty() {
            return Err("Code is required (e.g. CUS-101 or TPL-CUSTOM).".to_string());
        }
        if title.is_empty() {
            return Err("Title is required.".to_string());
        }
        if base_lab.nodes.is_empty() {
            return Err("Current lab has no devices — add at least one device first.".to_string());
        }
        let id = sanitize_catalog_id(&format!("custom-{code}-{title}"));
        let tools: Vec<String> = self
            .tools_text
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let checks: Vec<LabCheckSpec> = self
            .checks
            .iter()
            .enumerate()
            .map(|(i, c)| c.to_spec(i))
            .collect();
        let hints: Vec<String> = self
            .hints
            .iter()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .collect();

        let mut lab = base_lab.clone();
        lab.id = id.clone();
        lab.name = format!("{code} · {title}");
        lab.description = if self.summary.trim().is_empty() {
            title.to_string()
        } else {
            self.summary.trim().to_string()
        };
        lab.mode = LabMode::Simulation;
        lab.origin = match self.kind {
            CatalogKind::Ticket => LabOriginKind::Diagnosis,
            CatalogKind::Blueprint => LabOriginKind::Learning,
        };

        lab.course = Some(CourseMetadata {
            catalog_id: id.clone(),
            code: code.to_string(),
            title: title.to_string(),
            level: self.difficulty.label().to_string(),
            summary: lab.description.clone(),
            guide_steps: vec![
                "1. Inspect the topology, IPs, VLANs, and cable states.".to_string(),
                "2. Diagnose the problem using Ping, Traceroute, IPAM, RF Heatmap, or OTDR.".to_string(),
                "3. Apply the fix and click Verify Fix in the Ticket Window.".to_string(),
            ],
            hints,
            checks,
            faults_count: if self.kind == CatalogKind::Ticket { 1 } else { 0 },
        });

        if self.kind == CatalogKind::Ticket {
            if self.complaint.trim().is_empty() {
                return Err("User Complaint message is required for an Incident Ticket.".to_string());
            }
            let constraints: Vec<String> = self
                .constraints_text
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let rc_opts: Vec<String> = self
                .root_causes
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if rc_opts.is_empty() {
                return Err("Provide at least one Root Cause option.".to_string());
            }
            let correct_idx = self.correct_root_cause_idx.min(rc_opts.len() - 1);
            lab.ticket = Some(TicketMetadata {
                ticket_id: code.to_string(),
                catalog_id: id.clone(),
                priority: self.priority,
                department: self.department.trim().to_string(),
                requester_name: self.requester_name.trim().to_string(),
                requester_role: self.requester_role.trim().to_string(),
                symptom_tag: self.symptom.trim().to_string(),
                user_complaint: self.complaint.trim().to_string(),
                constraints,
                sla_minutes: self.sla_minutes.clamp(5, 180),
                recommended_tools: tools.clone(),
                root_cause_options: rc_opts,
                correct_root_cause_idx: correct_idx,
                resolved: false,
                selected_root_cause_idx: None,
                revealed_hints: 0,
                elapsed_secs: 0.0,
                verify_attempts: 0,
                wrong_root_causes: 0,
                final_score: None,
            });
        } else {
            lab.ticket = None;
        }

        let req_label = if self.kind == CatalogKind::Ticket {
            format!("{} — {}", self.requester_name.trim(), self.requester_role.trim())
        } else {
            "Custom Blueprint".to_string()
        };

        Ok(ExternalCatalogEntry {
            id,
            code: code.to_string(),
            title: title.to_string(),
            kind: self.kind,
            difficulty: self.difficulty,
            domain: self.domain,
            department: if self.department.trim().is_empty() {
                "Custom Pack".to_string()
            } else {
                self.department.trim().to_string()
            },
            requester: req_label,
            symptom: if self.symptom.trim().is_empty() {
                "Custom Scenario".to_string()
            } else {
                self.symptom.trim().to_string()
            },
            scale: self.scale,
            sla_minutes: self.sla_minutes.clamp(5, 180),
            summary: lab.description.clone(),
            recommended_tools: tools,
            prefers_3d: self.scale == TopologyScale::MultiFloor3D || lab.floor_count() > 1,
            lab,
        })
    }
}

#[derive(Default)]
pub struct CatalogYamlModalState {
    pub open: bool,
    pub is_import: bool,
    pub title: String,
    pub text: String,
    pub error: Option<String>,
}

/// Renders the interactive Ticket / Blueprint Builder modal to save the active Lab as a YAML pack.
pub fn render_ticket_builder_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    active_lab: Option<&Lab>,
    state: &mut TicketBuilderState,
    store: &mut ExternalCatalogStore,
    toast: &mut Option<String>,
) {
    if !state.open {
        return;
    }
    let Some(lab) = active_lab else {
        state.open = false;
        return;
    };

    let mut is_open = state.open;
    let node_names: Vec<String> = lab.nodes.iter().map(|n| n.name.clone()).collect();

    egui::Window::new("Ticket & Blueprint Builder (Save to External YAML Catalog)")
        .id(egui::Id::new("labing_ticket_builder_modal"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(true)
        .default_size(egui::vec2(680.0, 560.0))
        .min_width(520.0)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_max_width(ui.available_width() - 10.0);

                    // Mode switch: Incident Ticket vs Blueprint Template
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("PACKAGE AS:").size(10.5).strong().color(p.fg_dim));
                        segmented_tabs(
                            ui,
                            p,
                            &mut state.kind,
                            &[
                                (CatalogKind::Ticket, "Incident Ticket"),
                                (CatalogKind::Blueprint, "Blueprint Template"),
                            ],
                        );
                    });
                    ui.add_space(SP_S);

                    // Core Metadata Grid
                    egui::Grid::new("tkt_builder_meta")
                        .num_columns(2)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Code:");
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.code)
                                        .desired_width(120.0)
                                        .hint_text("CUS-101"),
                                );
                                ui.label("SLA (min):");
                                ui.add(egui::DragValue::new(&mut state.sla_minutes).range(5..=180));
                            });
                            ui.end_row();

                            ui.label("Title:");
                            ui.add(
                                egui::TextEdit::singleline(&mut state.title)
                                    .desired_width(420.0)
                                    .hint_text("e.g. Printer Gudang Tidak Dapat Dihubungi"),
                            );
                            ui.end_row();

                            ui.label("Difficulty:");
                            ui.horizontal_wrapped(|ui| {
                                for d in [DifficultyLevel::Easy, DifficultyLevel::Medium, DifficultyLevel::Hard] {
                                    if subtle_button(ui, p, d.label(), state.difficulty == d).clicked() {
                                        state.difficulty = d;
                                    }
                                }
                            });
                            ui.end_row();

                            ui.label("Problem Domain:");
                            egui::ComboBox::from_id_salt("tb_domain_cb")
                                .selected_text(state.domain.label())
                                .show_ui(ui, |ui| {
                                    for dom in ProblemDomain::all() {
                                        ui.selectable_value(&mut state.domain, *dom, dom.label());
                                    }
                                });
                            ui.end_row();

                            ui.label("Topology Scale:");
                            ui.horizontal_wrapped(|ui| {
                                for sc in TopologyScale::all() {
                                    if subtle_button(ui, p, sc.label(), state.scale == *sc).clicked() {
                                        state.scale = *sc;
                                    }
                                }
                            });
                            ui.end_row();

                            if state.kind == CatalogKind::Ticket {
                                ui.label("Priority:");
                                ui.horizontal(|ui| {
                                    for pr in [
                                        TicketPriority::P1Critical,
                                        TicketPriority::P2High,
                                        TicketPriority::P3Normal,
                                    ] {
                                        if subtle_button(ui, p, pr.label(), state.priority == pr).clicked() {
                                            state.priority = pr;
                                        }
                                    }
                                });
                                ui.end_row();

                                ui.label("Department:");
                                ui.add(egui::TextEdit::singleline(&mut state.department).desired_width(300.0));
                                ui.end_row();

                                ui.label("Requester:");
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut state.requester_name)
                                            .desired_width(140.0)
                                            .hint_text("Name"),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut state.requester_role)
                                            .desired_width(180.0)
                                            .hint_text("Role / Position"),
                                    );
                                });
                                ui.end_row();

                                ui.label("Symptom Tag:");
                                ui.add(egui::TextEdit::singleline(&mut state.symptom).desired_width(300.0));
                                ui.end_row();
                            }

                            ui.label("Summary:");
                            ui.add(egui::TextEdit::singleline(&mut state.summary).desired_width(420.0));
                            ui.end_row();

                            ui.label("Recommended Tools:");
                            ui.add(
                                egui::TextEdit::singleline(&mut state.tools_text)
                                    .desired_width(420.0)
                                    .hint_text("Comma separated: Ping, Quick Config, Wireshark"),
                            );
                            ui.end_row();
                        });

                    if state.kind == CatalogKind::Ticket {
                        ui.add_space(SP_S);
                        ui.label(RichText::new("USER COMPLAINT MESSAGE").size(10.5).strong().color(p.fg_dim));
                        ui.add(
                            egui::TextEdit::multiline(&mut state.complaint)
                                .desired_rows(3)
                                .desired_width(f32::INFINITY),
                        );

                        ui.add_space(SP_S);
                        ui.label(
                            RichText::new("CONSTRAINTS / RULES (one per line)")
                                .size(10.5)
                                .strong()
                                .color(p.fg_dim),
                        );
                        ui.add(
                            egui::TextEdit::multiline(&mut state.constraints_text)
                                .desired_rows(2)
                                .desired_width(f32::INFINITY),
                        );

                        ui.add_space(SP_S);
                        ui.label(RichText::new("PROGRESSIVE HINTS (optional, up to 3)").size(10.5).strong().color(p.fg_dim));
                        for (i, hint) in state.hints.iter_mut().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(format!("Hint {}:", i + 1));
                                ui.add(
                                    egui::TextEdit::singleline(hint)
                                        .desired_width(f32::INFINITY)
                                        .hint_text(format!("Level {} hint...", i + 1)),
                                );
                            });
                        }

                        ui.add_space(SP_S);
                        ui.label(
                            RichText::new("ROOT CAUSE OPTIONS (pick the correct answer)")
                                .size(10.5)
                                .strong()
                                .color(p.fg_dim),
                        );
                        for i in 0..3 {
                            ui.horizontal(|ui| {
                                if ui.radio(state.correct_root_cause_idx == i, "").clicked() {
                                    state.correct_root_cause_idx = i;
                                }
                                ui.add(
                                    egui::TextEdit::singleline(&mut state.root_causes[i])
                                        .desired_width(f32::INFINITY),
                                );
                            });
                        }
                    }

                    // Automated Checks Builder
                    ui.add_space(SP_M);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("AUTOMATED VERIFICATION CHECKS ({})", state.checks.len()))
                                .size(10.5)
                                .strong()
                                .color(p.fg_dim),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if subtle_button(ui, p, "+ Add Check", false).clicked() {
                                let a = node_names.first().cloned().unwrap_or_else(|| "PC1".into());
                                let b = node_names.get(1).cloned().unwrap_or_else(|| "SRV1".into());
                                let mut draft = BuilderCheckDraft::new(
                                    format!("{a} can reach {b}"),
                                    BuilderCheckType::PingReachable,
                                    a,
                                    b,
                                );
                                draft.threshold = 40.0;
                                state.checks.push(draft);
                            }
                            if subtle_button(ui, p, "Test Checks Now", false).clicked() {
                                if let Ok(preview_entry) = state.build_entry(lab) {
                                    state.preview_results = evaluate_lab_checks(&preview_entry.lab);
                                    state.error = None;
                                } else if let Err(e) = state.build_entry(lab) {
                                    state.error = Some(e);
                                }
                            }
                        });
                    });

                    let mut remove_idx: Option<usize> = None;
                    for (idx, chk) in state.checks.iter_mut().enumerate() {
                        ui.add_space(SP_XS);
                        egui::Frame::new()
                            .fill(p.surface)
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(10, 7))
                            .show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    egui::ComboBox::from_id_salt(("tb_chk_type", idx))
                                        .selected_text(chk.check_type.label())
                                        .width(210.0)
                                        .show_ui(ui, |ui| {
                                            for ct in BuilderCheckType::ALL {
                                                ui.selectable_value(&mut chk.check_type, *ct, ct.label());
                                            }
                                        });
                                    ui.add(
                                        egui::TextEdit::singleline(&mut chk.title)
                                            .desired_width(250.0)
                                            .hint_text("Check title"),
                                    );
                                    if danger_button(ui, p, "X").clicked() {
                                        remove_idx = Some(idx);
                                    }
                                });
                                let needs_a = !matches!(
                                    chk.check_type,
                                    BuilderCheckType::NoAddressErrors | BuilderCheckType::AllLinksUp
                                );
                                let needs_b = matches!(
                                    chk.check_type,
                                    BuilderCheckType::PingReachable
                                        | BuilderCheckType::PingBlocked
                                        | BuilderCheckType::ServicePortReachable
                                        | BuilderCheckType::ServicePortBlocked
                                        | BuilderCheckType::ProxmoxGuestPing
                                        | BuilderCheckType::MinThroughputMbps
                                );
                                let needs_thr = matches!(
                                    chk.check_type,
                                    BuilderCheckType::OspfNeighbors
                                        | BuilderCheckType::BgpEstablished
                                        | BuilderCheckType::MinThroughputMbps
                                );
                                let needs_port = matches!(
                                    chk.check_type,
                                    BuilderCheckType::ServicePortReachable
                                        | BuilderCheckType::ServicePortBlocked
                                );
                                let needs_dns = chk.check_type == BuilderCheckType::DnsResolves;
                                let needs_vmid = matches!(
                                    chk.check_type,
                                    BuilderCheckType::ProxmoxGuestRunning
                                        | BuilderCheckType::ProxmoxGuestPing
                                );
                                if needs_a {
                                    ui.horizontal_wrapped(|ui| {
                                        let a_lbl = match chk.check_type {
                                            BuilderCheckType::ProxmoxGuestRunning
                                            | BuilderCheckType::ProxmoxGuestPing => "Proxmox Host:",
                                            BuilderCheckType::PonOnuOnline => "ONU:",
                                            BuilderCheckType::BgpEstablished
                                            | BuilderCheckType::OspfNeighbors => "Router:",
                                            _ => "Node A:",
                                        };
                                        ui.label(a_lbl);
                                        egui::ComboBox::from_id_salt(("tb_na", idx))
                                            .selected_text(&chk.node_a)
                                            .width(130.0)
                                            .show_ui(ui, |ui| {
                                                for nm in &node_names {
                                                    ui.selectable_value(&mut chk.node_a, nm.clone(), nm);
                                                }
                                            });
                                        if needs_vmid {
                                            ui.label("VMID:");
                                            ui.add(egui::DragValue::new(&mut chk.vmid).range(100..=999999));
                                        }
                                        if needs_b {
                                            let b_lbl = if chk.check_type == BuilderCheckType::ProxmoxGuestPing {
                                                "Target:"
                                            } else {
                                                "Node B:"
                                            };
                                            ui.label(b_lbl);
                                            egui::ComboBox::from_id_salt(("tb_nb", idx))
                                                .selected_text(&chk.node_b)
                                                .width(130.0)
                                                .show_ui(ui, |ui| {
                                                    for nm in &node_names {
                                                        ui.selectable_value(&mut chk.node_b, nm.clone(), nm);
                                                    }
                                                });
                                        }
                                        if needs_port {
                                            egui::ComboBox::from_id_salt(("tb_proto", idx))
                                                .selected_text(chk.proto.label())
                                                .width(66.0)
                                                .show_ui(ui, |ui| {
                                                    ui.selectable_value(&mut chk.proto, PacketProto::Tcp, "TCP");
                                                    ui.selectable_value(&mut chk.proto, PacketProto::Udp, "UDP");
                                                });
                                            ui.label("Port:");
                                            ui.add(egui::DragValue::new(&mut chk.port).range(1..=65535));
                                        }
                                        if needs_dns {
                                            ui.label("Query:");
                                            ui.add(
                                                egui::TextEdit::singleline(&mut chk.dns_query)
                                                    .desired_width(140.0)
                                                    .hint_text("portal.corp.local"),
                                            );
                                            ui.label("Expected IP:");
                                            ui.add(
                                                egui::TextEdit::singleline(&mut chk.expected_ip)
                                                    .desired_width(110.0)
                                                    .hint_text("10.50.2.10"),
                                            );
                                        }
                                        if needs_thr {
                                            let lbl = match chk.check_type {
                                                BuilderCheckType::OspfNeighbors => "Min Neighbors:",
                                                BuilderCheckType::BgpEstablished => "Min Sessions:",
                                                _ => "Min Mbps:",
                                            };
                                            ui.label(lbl);
                                            ui.add(egui::DragValue::new(&mut chk.threshold).range(1.0..=1000.0));
                                        }
                                    });
                                }
                            });
                    }
                    if let Some(ri) = remove_idx {
                        state.checks.remove(ri);
                    }

                    if !state.preview_results.is_empty() {
                        ui.add_space(SP_S);
                        ui.label(
                            RichText::new("LIVE TEST PREVIEW ON CURRENT LAB (Tip: a broken ticket should FAIL at least 1 check!)")
                                .size(10.5)
                                .strong()
                                .color(p.fg_dim),
                        );
                        for r in &state.preview_results {
                            let col = if r.passed { p.accent } else { p.danger };
                            let tag = if r.passed { "PASS" } else { "FAIL" };
                            ui.label(
                                RichText::new(format!("[{tag}] {} — {}", r.title, r.detail))
                                    .size(11.5)
                                    .color(p.readable_accent(col)),
                            );
                        }
                    }

                    if let Some(err) = &state.error {
                        ui.add_space(SP_S);
                        notice_banner(ui, p, err, p.danger);
                    }

                    ui.add_space(SP_M);
                    ui.horizontal(|ui| {
                        if primary_button(ui, p, "Save to YAML Catalog").clicked() {
                            match state.build_entry(lab) {
                                Ok(entry) => {
                                    let code = entry.code.clone();
                                    match store.save_entry(entry) {
                                        Ok(path) => {
                                            *toast = Some(format!(
                                                "Saved custom catalog '{code}' to {}",
                                                path.file_name().and_then(|s| s.to_str()).unwrap_or("catalog")
                                            ));
                                            state.open = false;
                                        }
                                        Err(e) => state.error = Some(e),
                                    }
                                }
                                Err(e) => state.error = Some(e),
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            state.open = false;
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            soft_badge(
                                ui,
                                p,
                                &format!("Folder: {}", store.catalog_dir.display()),
                                p.fg_dim,
                            );
                        });
                    });
                });
        });

    if !is_open {
        state.open = false;
    }
}

/// Renders the Import / Export YAML Catalog Pack modal.
pub fn render_catalog_yaml_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    modal: &mut CatalogYamlModalState,
    store: &mut ExternalCatalogStore,
    file_picker: &mut AsyncFilePicker,
    toast: &mut Option<String>,
) {
    if !modal.open {
        return;
    }
    let mut is_open = modal.open;
    egui::Window::new(&modal.title)
        .id(egui::Id::new("labing_catalog_yaml_modal"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(true)
        .default_size(egui::vec2(620.0, 440.0))
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            if modal.is_import {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Paste a Ticket Pack, Catalog Entry, or Lab YAML — or pick a .yaml file:")
                            .size(12.0)
                            .color(p.fg_muted),
                    );
                    if subtle_button(ui, p, "Browse .yaml File...", false).clicked() {
                        if let Err(e) = file_picker.open(FilePickerContext::CatalogYamlImport) {
                            modal.error = Some(e);
                        }
                    }
                });
            } else {
                ui.label(
                    RichText::new("Share this YAML with teammates or drop it into any Lab-ing catalog/ folder:")
                        .size(12.0)
                        .color(p.fg_muted),
                );
            }
            ui.add_space(SP_S);
            egui::ScrollArea::vertical()
                .max_height(300.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut modal.text)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY)
                            .desired_rows(16),
                    );
                });
            if let Some(err) = &modal.error {
                ui.add_space(SP_XS);
                notice_banner(ui, p, err, p.danger);
            }
            ui.add_space(SP_S);
            ui.horizontal(|ui| {
                if modal.is_import {
                    if primary_button(ui, p, "Import into Catalog").clicked() {
                        match store.import_yaml_str(&modal.text) {
                            Ok(codes) => {
                                *toast = Some(format!(
                                    "Imported {} catalog item(s): {}",
                                    codes.len(),
                                    codes.join(", ")
                                ));
                                modal.open = false;
                            }
                            Err(e) => modal.error = Some(e),
                        }
                    }
                } else if primary_button(ui, p, "Copy YAML to Clipboard").clicked() {
                    ctx.copy_text(modal.text.clone());
                    *toast = Some("Catalog YAML copied to clipboard".to_string());
                }
                if ui.button("Close").clicked() {
                    modal.open = false;
                }
            });
        });
    if !is_open {
        modal.open = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::catalog_data::try_build_catalog_lab;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("labing_catpack_{label}_{nanos}"));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn external_yaml_store_roundtrips_custom_ticket_and_bundle_pack() {
        let dir = unique_temp_dir("roundtrip");
        let mut store = ExternalCatalogStore::load(&dir);
        assert!(store.entries.is_empty());

        let base = try_build_catalog_lab("inc-101-finance-printer", false).unwrap();
        let mut builder = TicketBuilderState::default();
        builder.open_from_lab(&base, 1);
        builder.code = "CUS-501".to_string();
        builder.title = "Custom Printer Drill".to_string();
        builder.complaint = "Printer gudang tidak merespons.".to_string();

        let entry = builder.build_entry(&base).expect("build custom ticket");
        let saved_path = store.save_entry(entry).expect("save yaml");
        assert!(saved_path.exists());
        assert_eq!(store.entries.len(), 1);
        assert_eq!(store.entries[0].code, "CUS-501");

        // Export bundle pack YAML & import into a fresh store
        let pack_yaml = store.export_all_pack_yaml("tester").expect("export pack");
        let dir2 = unique_temp_dir("reimport");
        let mut store2 = ExternalCatalogStore::load(&dir2);
        let imported = store2.import_yaml_str(&pack_yaml).expect("import pack");
        assert_eq!(imported, vec!["CUS-501".to_string()]);
        assert_eq!(store2.entries.len(), 1);
        let rebuilt = store2.build_lab(&store2.entries[0].id).expect("build lab");
        assert!(rebuilt.ticket.is_some());

        // Delete removes file cleanly
        let id = store2.entries[0].id.clone();
        store2.delete_entry(&id).expect("delete");
        assert!(store2.entries.is_empty());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn ticket_scoring_rewards_fast_hintless_resolution_and_penalizes_sla_breach() {
        let perfect = compute_ticket_score(300, 15, 0, 0, 1);
        assert_eq!(perfect, 100);
        assert_eq!(ticket_score_grade(perfect), "S");

        let breached_with_hints = compute_ticket_score(25 * 60, 15, 2, 1, 5);
        // 100 - 15 (SLA) - 16 (2 hints) - 10 (1 wrong rc) - 4 (2 extra verifies) = 55
        assert_eq!(breached_with_hints, 55);
        assert_eq!(ticket_score_grade(breached_with_hints), "C");
    }

    #[test]
    fn builder_check_draft_roundtrips_all_new_check_kinds_through_yaml() {
        let mut drafts = [
            BuilderCheckDraft::new("HTTP OK".into(), BuilderCheckType::ServicePortReachable, "PC1".into(), "SRV1".into()),
            BuilderCheckDraft::new("SSH Denied".into(), BuilderCheckType::ServicePortBlocked, "PC1".into(), "SRV1".into()),
            BuilderCheckDraft::new("BGP Up".into(), BuilderCheckType::BgpEstablished, "R-ISP".into(), String::new()),
            BuilderCheckDraft::new("DNS OK".into(), BuilderCheckType::DnsResolves, "PC1".into(), String::new()),
            BuilderCheckDraft::new("VM Running".into(), BuilderCheckType::ProxmoxGuestRunning, "PVE1".into(), String::new()),
            BuilderCheckDraft::new("VM Ping".into(), BuilderCheckType::ProxmoxGuestPing, "PVE1".into(), "PC1".into()),
        ];
        drafts[0].port = 443;
        drafts[1].port = 22;
        drafts[2].threshold = 2.0;
        drafts[3].dns_query = "portal.corp.local".into();
        drafts[3].expected_ip = "10.50.2.10".into();
        drafts[4].vmid = 100;
        drafts[5].vmid = 101;

        for (i, d) in drafts.iter().enumerate() {
            let spec = d.to_spec(i);
            let yaml = serde_yaml::to_string(&spec).expect("serialize CheckKind YAML");
            let parsed: LabCheckSpec = serde_yaml::from_str(&yaml).expect("deserialize CheckKind YAML");
            let back = BuilderCheckDraft::from_spec(&parsed).expect("from_spec roundtrip");
            assert_eq!(back.check_type, d.check_type);
            assert_eq!(back.node_a, d.node_a);
        }
    }
}
