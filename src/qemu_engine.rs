use crate::model::{Lab, Node, NodeKind, PacketFrame};
use crate::pcap_capture::{
    wrap_ethernet_as_wifi_radiotap, CaptureEncapsulation, CaptureTarget, FabricCaptureSink,
    RawCapturedPacket,
};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Sanitizes an account name or lab ID for safe use as a single filesystem path component.
pub fn sanitize_path_component(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "default".to_string()
    } else {
        cleaned
    }
}

fn backing_format_for_image(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "qcow2" | "qcow" => "qcow2",
        "vmdk" => "vmdk",
        "vdi" => "vdi",
        "vpc" | "vhd" => "vpc",
        "vhdx" => "vhdx",
        _ => "raw",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredImage {
    pub id: String,
    pub label: String,
    pub kind: NodeKind,
    pub version: String,
    pub path: PathBuf,
    pub size_mb: u64,
    pub nic_model: String,
    pub disk_if: String,
    pub recommended_ram_mb: u32,
    pub recommended_cpus: u8,
    pub recommended_ports: usize,
    pub source_note: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct HostQemuInfo {
    pub qemu_bin: Option<PathBuf>,
    pub qemu_img_bin: Option<PathBuf>,
    pub qemu_version: String,
    pub kvm_available: bool,
    pub detected_terminal: Option<String>,
    pub detected_vnc_viewer: Option<String>,
    pub detected_shell: String,
    pub has_socat: bool,
    pub has_file_picker: bool,
    pub images: Vec<DiscoveredImage>,
    pub data_dir: PathBuf,
}

impl HostQemuInfo {
    pub fn detect() -> Self {
        let qemu_bin = find_binary("qemu-system-x86_64", &["/opt/silab/qemu/bin/qemu-system-x86_64"]);
        let qemu_img_bin = find_binary("qemu-img", &["/opt/silab/qemu/bin/qemu-img"]);

        let qemu_version = qemu_bin
            .as_ref()
            .and_then(|bin| Command::new(bin).arg("--version").output().ok())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
            .unwrap_or_else(|| "Not installed".to_string());

        let kvm_available = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok();

        let detected_terminal = detect_terminal_emulator();
        let detected_vnc_viewer = detect_vnc_viewer();
        let detected_shell = std::env::var("SHELL")
            .ok()
            .filter(|s| Path::new(s).is_file())
            .or_else(|| find_binary("zsh", &[]).map(|p| p.to_string_lossy().to_string()))
            .unwrap_or_else(|| "/bin/sh".to_string());
        let has_socat = find_binary("socat", &[]).is_some();
        let has_file_picker =
            find_binary("zenity", &[]).is_some() || find_binary("kdialog", &[]).is_some();

        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let data_dir = PathBuf::from(&home).join(".local/share/lab-ing");
        let _ = fs::create_dir_all(data_dir.join("images"));
        let _ = fs::create_dir_all(data_dir.join("vms"));

        let mut images = Vec::new();
        load_persisted_custom_images(&data_dir, &mut images);
        scan_image_dir(&data_dir.join("images"), "Lab-ing local", &mut images);
        scan_silab_images(Path::new("/var/lib/silab/images"), &mut images);

        Self {
            qemu_bin,
            qemu_img_bin,
            qemu_version,
            kvm_available,
            detected_terminal,
            detected_vnc_viewer,
            detected_shell,
            has_socat,
            has_file_picker,
            images,
            data_dir,
        }
    }

    pub fn add_custom_image(&mut self, path_str: &str, kind: NodeKind) -> Result<DiscoveredImage, String> {
        let path = PathBuf::from(path_str.trim());
        if !path.is_file() {
            return Err(format!("File not found: {}", path.display()));
        }
        let meta = fs::metadata(&path).map_err(|e| format!("Cannot read file: {e}"))?;
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("custom.qcow2")
            .to_string();
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&fname)
            .to_string();

        // Avoid duplicates of same path
        if let Some(existing) = self.images.iter().find(|i| i.path == path).cloned() {
            return Ok(existing);
        }

        let (nic_model, disk_if, rec_ram, rec_cpus, rec_ports) = default_hw_for_kind(kind);
        let next_custom_num = self
            .images
            .iter()
            .filter_map(|i| i.id.strip_prefix("custom-").and_then(|n| n.parse::<u32>().ok()))
            .max()
            .unwrap_or(0)
            + 1;
        let entry = DiscoveredImage {
            id: format!("custom-{next_custom_num}"),
            label: format!("{} ({stem})", kind.label()),
            kind,
            version: "custom".to_string(),
            path,
            size_mb: (meta.len() / (1024 * 1024)).max(1),
            nic_model: nic_model.to_string(),
            disk_if: disk_if.to_string(),
            recommended_ram_mb: rec_ram,
            recommended_cpus: rec_cpus,
            recommended_ports: rec_ports,
            source_note: "Uploaded by user".to_string(),
        };
        self.images.insert(0, entry.clone());
        if let Err(err) = save_persisted_custom_images(&self.data_dir, &self.images) {
            self.images.remove(0);
            return Err(format!("Failed to persist custom image list: {err}"));
        }
        Ok(entry)
    }

    /// Strict image filter: returns ONLY images relevant to `kind`.
    pub fn images_for_kind(&self, kind: NodeKind) -> Vec<&DiscoveredImage> {
        self.images.iter().filter(|i| i.kind == kind).collect()
    }

    /// Returns disk images compatible with a Real-VM Office device (Printer/NAS):
    /// dedicated images tagged for `kind` appear first, followed by Linux `Server` base images.
    pub fn images_for_office_vm(&self, kind: NodeKind) -> Vec<&DiscoveredImage> {
        let mut out: Vec<&DiscoveredImage> = self.images.iter().filter(|i| i.kind == kind).collect();
        for img in &self.images {
            if img.kind == NodeKind::Server && !out.iter().any(|e| e.path == img.path) {
                out.push(img);
            }
        }
        out
    }

    pub fn default_image_for(&self, kind: NodeKind) -> Option<&DiscoveredImage> {
        self.images.iter().find(|i| i.kind == kind)
    }

    pub fn accel_label(&self) -> &'static str {
        if self.kvm_available {
            "KVM"
        } else {
            "TCG"
        }
    }
}

pub fn infer_kind_from_filename(path: &Path) -> NodeKind {
    let lower = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    if lower.contains("opnsense") || lower.contains("pfsense") || lower.contains("forti") || lower.contains("sophos") || lower.contains("fw") {
        NodeKind::Firewall
    } else if lower.contains("printer") || lower.contains("cups") || lower.contains("jetdirect") {
        NodeKind::Printer
    } else if lower.contains("truenas") || lower.contains("openmediavault") || lower.contains("omv") || lower.contains("samba") || lower.contains("nas") {
        NodeKind::Nas
    } else if lower.contains("cctv") || lower.contains("camera") || lower.contains("rtsp") || lower.contains("nvr") || lower.contains("zoneminder") {
        NodeKind::IpCamera
    } else if lower.contains("voip") || lower.contains("asterisk") || lower.contains("freepbx") || lower.contains("pbx") || lower.contains("sip") || lower.contains("phone") {
        NodeKind::IpPhone
    } else if lower.contains("fingerprint") || lower.contains("biometric") || lower.contains("zkteco") || lower.contains("attendance") {
        NodeKind::Fingerprint
    } else if lower.contains("openwrt") || lower.contains("wifi") || lower.contains("ap") {
        NodeKind::WifiAp
    } else if lower.contains("iosl2") || lower.contains("switch") || lower.contains("ce6800") {
        NodeKind::Switch
    } else if lower.contains("ubuntu") || lower.contains("debian") || lower.contains("alpine") || lower.contains("server") || lower.contains("centos") {
        NodeKind::Server
    } else if lower.contains("kali") || lower.contains("desktop") || lower.contains("win") || lower.contains("pc") {
        NodeKind::Pc
    } else {
        NodeKind::Router
    }
}

fn detect_terminal_emulator() -> Option<String> {
    let candidates = [
        "gnome-terminal",
        "ptyxis",
        "kgx",
        "konsole",
        "kitty",
        "alacritty",
        "wezterm",
        "xfce4-terminal",
        "tilix",
        "x-terminal-emulator",
        "xterm",
    ];
    for c in candidates {
        if find_binary(c, &[]).is_some() {
            return Some(c.to_string());
        }
    }
    None
}

fn detect_vnc_viewer() -> Option<String> {
    for c in ["xtigervncviewer", "vncviewer", "gvncviewer", "remmina"] {
        if find_binary(c, &[]).is_some() {
            return Some(c.to_string());
        }
    }
    None
}

pub(crate) fn find_binary(name: &str, extras: &[&str]) -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            let cand = Path::new(dir).join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for e in extras {
        let p = PathBuf::from(e);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn default_hw_for_kind(kind: NodeKind) -> (&'static str, &'static str, u32, u8, usize) {
    match kind {
        NodeKind::Router => ("virtio-net-pci", "virtio", 256, 1, 4),
        NodeKind::Switch => ("e1000", "virtio", 512, 1, 8),
        NodeKind::WifiAp => ("virtio-net-pci", "virtio", 128, 1, 2),
        NodeKind::Server => ("virtio-net-pci", "virtio", 512, 2, 2),
        NodeKind::Printer => ("virtio-net-pci", "virtio", 512, 1, 1),
        NodeKind::Nas => ("virtio-net-pci", "virtio", 512, 2, 2),
        NodeKind::IpCamera => ("virtio-net-pci", "virtio", 512, 1, 1),
        NodeKind::IpPhone => ("virtio-net-pci", "virtio", 512, 1, 1),
        NodeKind::Fingerprint => ("virtio-net-pci", "virtio", 512, 1, 1),
        NodeKind::Firewall => ("e1000", "virtio", 1024, 2, 4),
        NodeKind::Pc => ("virtio-net-pci", "virtio", 1024, 2, 1),
        _ => ("e1000", "virtio", 256, 1, 2),
    }
}

fn load_persisted_custom_images(data_dir: &Path, out: &mut Vec<DiscoveredImage>) {
    let file = data_dir.join("custom_images.yaml");
    let Ok(text) = fs::read_to_string(&file) else {
        return;
    };
    if let Ok(saved) = serde_yaml::from_str::<Vec<DiscoveredImage>>(&text) {
        for img in saved {
            if img.path.is_file() {
                out.push(img);
            }
        }
    }
}

fn save_persisted_custom_images(data_dir: &Path, all_images: &[DiscoveredImage]) -> Result<(), String> {
    let customs: Vec<&DiscoveredImage> = all_images
        .iter()
        .filter(|i| i.source_note == "Uploaded by user")
        .collect();
    let yaml = serde_yaml::to_string(&customs).map_err(|e| e.to_string())?;
    fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let target = data_dir.join("custom_images.yaml");
    let tmp = data_dir.join(format!("custom_images.yaml.tmp.{}", std::process::id()));
    fs::write(&tmp, yaml).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })
}

fn scan_image_dir(dir: &Path, source_note: &str, out: &mut Vec<DiscoveredImage>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if !p.is_file() || out.iter().any(|existing| existing.path == p) {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
        if !matches!(ext.as_str(), "qcow2" | "img" | "raw" | "vmdk") {
            continue;
        }
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("disk").to_string();
        let kind = infer_kind_from_filename(&p);
        let (nic, dif, ram, cpus, ports) = default_hw_for_kind(kind);
        let size_mb = ent.metadata().map(|m| (m.len() / (1024 * 1024)).max(1)).unwrap_or(1);
        out.push(DiscoveredImage {
            id: format!("local-{fname}"),
            label: format!("{} ({fname})", kind.label()),
            kind,
            version: fname,
            path: p,
            size_mb,
            nic_model: nic.to_string(),
            disk_if: dif.to_string(),
            recommended_ram_mb: ram,
            recommended_cpus: cpus,
            recommended_ports: ports,
            source_note: source_note.to_string(),
        });
    }
}

fn scan_silab_images(root: &Path, out: &mut Vec<DiscoveredImage>) {
    if !root.is_dir() {
        return;
    }
    if let Ok(entries) = fs::read_dir(root.join("x86_64")) {
        let mut ros_files: Vec<(String, PathBuf, u64)> = Vec::new();
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("qcow2") {
                let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("chr").to_string();
                let sz = ent.metadata().map(|m| m.len() / (1024 * 1024)).unwrap_or(0);
                ros_files.push((stem, p, sz));
            }
        }
        ros_files.sort_by(|a, b| b.0.cmp(&a.0));
        for (ver, p, sz) in ros_files {
            if out.iter().any(|existing| existing.path == p) {
                continue;
            }
            out.push(DiscoveredImage {
                id: format!("chr-{ver}"),
                label: format!("RouterOS CHR {ver}"),
                kind: NodeKind::Router,
                version: ver,
                path: p,
                size_mb: sz,
                nic_model: "virtio-net-pci".to_string(),
                disk_if: "virtio".to_string(),
                recommended_ram_mb: 256,
                recommended_cpus: 1,
                recommended_ports: 4,
                source_note: "Host image library".to_string(),
            });
        }
    }

    type KnownImageSpec = (
        &'static str,
        &'static str,
        NodeKind,
        &'static str,
        &'static str,
        &'static str,
        u32,
        u8,
        usize,
    );
    let known: &[KnownImageSpec] = &[
        ("openwrt/openwrt.qcow2", "OpenWrt Router", NodeKind::WifiAp, "25.12", "virtio-net-pci", "virtio", 128, 1, 2),
        ("ubuntu/ubuntu.qcow2", "Ubuntu Server 24.04", NodeKind::Server, "24.04 LTS", "virtio-net-pci", "virtio", 512, 2, 2),
        ("opnsense/opnsense.qcow2", "OPNsense Firewall", NodeKind::Firewall, "24.7", "e1000", "virtio", 1024, 2, 4),
        ("opnsense/pfsense.qcow2", "pfSense Firewall", NodeKind::Firewall, "CE", "e1000", "virtio", 1024, 2, 4),
        ("cisco/ios.qcow2", "Cisco IOSv Router", NodeKind::Router, "15.9", "e1000", "virtio", 512, 1, 4),
        ("cisco/iosl2.qcow2", "Cisco IOSvL2 Switch", NodeKind::Switch, "L2", "e1000", "virtio", 768, 1, 8),
        ("ubuntu/kali.qcow2", "Kali Linux Workstation", NodeKind::Pc, "Rolling", "virtio-net-pci", "virtio", 2048, 2, 1),
    ];
    for (rel, label, kind, ver, nic, disk_if, ram, cpus, ports) in known {
        let p = root.join(rel);
        if p.is_file() && !out.iter().any(|existing| existing.path == p) {
            let sz = fs::metadata(&p).map(|m| m.len() / (1024 * 1024)).unwrap_or(0);
            out.push(DiscoveredImage {
                id: rel.replace('/', "-"),
                label: (*label).to_string(),
                kind: *kind,
                version: (*ver).to_string(),
                path: p,
                size_mb: sz,
                nic_model: (*nic).to_string(),
                disk_if: (*disk_if).to_string(),
                recommended_ram_mb: *ram,
                recommended_cpus: *cpus,
                recommended_ports: *ports,
                source_note: "Host image library".to_string(),
            });
        }
    }
}

/// Non-blocking native OS file picker (Zenity / KDialog) so clicking the path field immediately
/// opens a file upload window without freezing the egui UI.
#[derive(Debug, Clone)]
pub enum FilePickResult {
    Selected(PathBuf),
    Cancelled,
    Error(String),
}

pub struct AsyncFilePicker {
    pub active: bool,
    pub target_context: FilePickerContext,
    result: Arc<Mutex<Option<FilePickResult>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePickerContext {
    ImagesPage,
    AddNodeModal,
    DockerTarImagesPage,
    DockerTarAddNodeModal,
    EditEngineQemu,
    EditEngineDockerTar,
    CatalogYamlImport,
}

impl Default for AsyncFilePicker {
    fn default() -> Self {
        Self {
            active: false,
            target_context: FilePickerContext::ImagesPage,
            result: Arc::new(Mutex::new(None)),
        }
    }
}

impl AsyncFilePicker {
    pub fn open(&mut self, context: FilePickerContext) -> Result<(), String> {
        if self.active {
            return Ok(());
        }
        let picker_cmd = if let Some(z) = find_binary("zenity", &[]) {
            (true, z)
        } else if let Some(k) = find_binary("kdialog", &[]) {
            (false, k)
        } else {
            return Err("No native file picker (zenity or kdialog) found on this system.".to_string());
        };

        self.active = true;
        self.target_context = context;
        if let Ok(mut r) = self.result.lock() {
            *r = None;
        }
        let slot = Arc::clone(&self.result);

        let is_docker_tar = matches!(
            context,
            FilePickerContext::DockerTarImagesPage
                | FilePickerContext::DockerTarAddNodeModal
                | FilePickerContext::EditEngineDockerTar
        );
        let is_catalog_yaml = matches!(context, FilePickerContext::CatalogYamlImport);
        thread::spawn(move || {
            let output = if picker_cmd.0 {
                if is_catalog_yaml {
                    Command::new(&picker_cmd.1)
                        .args([
                            "--file-selection",
                            "--title=Lab-ing — Import YAML Catalog / Ticket Pack",
                            "--file-filter=YAML Catalog Packs (*.yaml *.yml) | *.yaml *.yml",
                            "--file-filter=All files | *",
                        ])
                        .output()
                } else if is_docker_tar {
                    Command::new(&picker_cmd.1)
                        .args([
                            "--file-selection",
                            "--title=Lab-ing — Select Docker Image Archive (.tar)",
                            "--file-filter=Docker Image Archives (*.tar *.tar.gz *.tgz) | *.tar *.tar.gz *.tgz",
                            "--file-filter=All files | *",
                        ])
                        .output()
                } else {
                    Command::new(&picker_cmd.1)
                        .args([
                            "--file-selection",
                            "--title=Lab-ing — Select QEMU Disk Image",
                            "--file-filter=VM Disk Images (*.qcow2 *.img *.raw *.vmdk *.iso) | *.qcow2 *.img *.raw *.vmdk *.iso",
                            "--file-filter=All files | *",
                        ])
                        .output()
                }
            } else if is_catalog_yaml {
                Command::new(&picker_cmd.1)
                    .args([
                        "--getopenfilename",
                        ".",
                        "*.yaml *.yml | YAML Catalog Packs",
                    ])
                    .output()
            } else if is_docker_tar {
                Command::new(&picker_cmd.1)
                    .args([
                        "--getopenfilename",
                        ".",
                        "*.tar *.tar.gz *.tgz | Docker Image Archives",
                    ])
                    .output()
            } else {
                Command::new(&picker_cmd.1)
                    .args([
                        "--getopenfilename",
                        ".",
                        "*.qcow2 *.img *.raw *.vmdk *.iso | VM Disk Images",
                    ])
                    .output()
            };

            let res = match output {
                Ok(out) if out.status.success() => {
                    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if s.is_empty() {
                        FilePickResult::Cancelled
                    } else {
                        FilePickResult::Selected(PathBuf::from(s))
                    }
                }
                Ok(_) => FilePickResult::Cancelled,
                Err(e) => FilePickResult::Error(format!("File dialog failed: {e}")),
            };
            if let Ok(mut guard) = slot.lock() {
                *guard = Some(res);
            }
        });
        Ok(())
    }

    pub fn poll(&mut self) -> Option<(FilePickerContext, FilePickResult)> {
        if !self.active {
            return None;
        }
        let picked = self.result.lock().ok().and_then(|mut g| g.take());
        if let Some(res) = picked {
            self.active = false;
            return Some((self.target_context, res));
        }
        None
    }
}

/// Shared live topology snapshot consumed by the in-process L2 UDP Ethernet Fabric thread.
#[derive(Debug, Clone, Default)]
pub struct FabricLinkRule {
    pub link_id: u32,
    pub a_node: u32,
    pub a_port_idx: usize,
    pub b_node: u32,
    pub b_port_idx: usize,
    pub up: bool,
    pub delay_ms: u32,
    pub loss_pct: f32,
    /// Effective link bandwidth in Mbps (incorporates both manual Link Quality cap and live Wi-Fi RF MCS).
    pub bandwidth_mbps: f32,
}

#[derive(Default)]
pub struct FabricShared {
    pub links: Arc<Vec<FabricLinkRule>>,
    pub l2_bridge_nodes: Arc<HashSet<u32>>,
    pub capture_link_id: Option<u32>,
    pub captured_frames: VecDeque<PacketFrame>,
    pub captured_raw_packets: VecDeque<RawCapturedPacket>,
    pub live_captures: HashMap<CaptureTarget, FabricCaptureSink>,
    pub wifi_seq_counter: u16,
    pub frame_counter: u32,
    pub link_bytes: HashMap<u32, u64>,
}

pub fn vm_udp_port(node_id: u32, port_idx: usize) -> u16 {
    let slot = (node_id % 200) as u16;
    42000u16 + slot * 16 + (port_idx as u16).min(15)
}

pub fn fabric_udp_port(node_id: u32, port_idx: usize) -> u16 {
    let slot = (node_id % 200) as u16;
    46000u16 + slot * 16 + (port_idx as u16).min(15)
}

pub fn console_tcp_port(node_id: u32) -> u16 {
    let slot = (node_id % 90) as u16;
    24000u16 + slot * 10
}

/// Multi-client local serial proxy port that native terminals (gnome-terminal + socat) attach to!
pub fn console_proxy_port(node_id: u32) -> u16 {
    let slot = (node_id % 90) as u16;
    25000u16 + slot * 10
}

/// VNC display number and TCP port for GUI Desktop Virtual PCs (e.g. Kali Linux).
pub fn vnc_display_num(node_id: u32) -> u16 {
    10u16.saturating_add((node_id % 80) as u16)
}

#[allow(dead_code)]
pub fn vnc_tcp_port(node_id: u32) -> u16 {
    5900u16.saturating_add(vnc_display_num(node_id))
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct LiveVmHandleInfo {
    pub node_id: u32,
    pub pid: u32,
    pub image_path: PathBuf,
    pub overlay_path: PathBuf,
    pub qmp_sock: PathBuf,
    pub console_port: u16,
    pub proxy_port: u16,
    pub vnc_port: Option<u16>,
    pub winbox_port: u16,
    pub ssh_port: u16,
    pub web_port: u16,
    pub accel: String,
    pub cmdline_preview: String,
    pub rss_mb: u32,
    pub started_at: Instant,
}

#[allow(dead_code)]
pub struct SerialSession {
    pub output: Arc<Mutex<VecDeque<String>>>,
    pub partial_line: Arc<Mutex<String>>,
    pub tx_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    pub connected: Arc<AtomicBool>,
    pub stop_flag: Arc<AtomicBool>,
}

impl SerialSession {
    pub fn send_text(&self, text: &str) {
        if let Ok(mut q) = self.tx_queue.lock() {
            q.push_back(text.as_bytes().to_vec());
        }
    }

    #[allow(dead_code)]
    pub fn send_bytes(&self, bytes: &[u8]) {
        if let Ok(mut q) = self.tx_queue.lock() {
            q.push_back(bytes.to_vec());
        }
    }

    #[allow(dead_code)]
    pub fn lines_snapshot(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .output
            .lock()
            .map(|o| o.iter().cloned().collect())
            .unwrap_or_default();
        if let Ok(part) = self.partial_line.lock() {
            if !part.is_empty() {
                lines.push(part.clone());
            }
        }
        lines
    }

    #[allow(dead_code)]
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }
}

struct RunningVm {
    child: Child,
    info: LiveVmHandleInfo,
    serial: SerialSession,
    port_sockets_stop: Arc<AtomicBool>,
    relay_handles: Vec<JoinHandle<()>>,
}

pub struct QemuRuntimeManager {
    pub host: HostQemuInfo,
    pub active_account: String,
    vms: HashMap<u32, RunningVm>,
    pub fabric: Arc<Mutex<FabricShared>>,
    fabric_started_at: Instant,
}

impl QemuRuntimeManager {
    pub fn new() -> Self {
        Self {
            host: HostQemuInfo::detect(),
            active_account: "admin".to_string(),
            vms: HashMap::new(),
            fabric: Arc::new(Mutex::new(FabricShared::default())),
            fabric_started_at: Instant::now(),
        }
    }

    pub fn set_active_account(&mut self, username: &str) {
        let safe_acct = sanitize_path_component(username);
        if self.active_account != safe_acct {
            self.stop_all();
            self.active_account = safe_acct;
        }
    }

    pub fn vm_lab_dir(&self, lab_id: &str) -> PathBuf {
        let safe_acct = sanitize_path_component(&self.active_account);
        let safe_lab = sanitize_path_component(lab_id);
        self.host.data_dir.join("vms").join(safe_acct).join(safe_lab)
    }

    pub fn fabric_started_at(&self) -> Instant {
        self.fabric_started_at
    }

    pub fn is_running(&self, node_id: u32) -> bool {
        self.vms.contains_key(&node_id)
    }

    pub fn running_count(&self) -> usize {
        self.vms.len()
    }

    pub fn vm_info(&self, node_id: u32) -> Option<&LiveVmHandleInfo> {
        self.vms.get(&node_id).map(|v| &v.info)
    }

    #[allow(dead_code)]
    pub fn serial_lines(&self, node_id: u32) -> Option<(Vec<String>, bool)> {
        self.vms
            .get(&node_id)
            .map(|v| (v.serial.lines_snapshot(), v.serial.is_connected()))
    }

    pub fn send_serial_command(&self, node_id: u32, line: &str) -> bool {
        if let Some(vm) = self.vms.get(&node_id) {
            vm.serial.send_text(&format!("{line}\r\n"));
            true
        } else {
            false
        }
    }

    #[allow(dead_code)]
    pub fn send_serial_bytes(&self, node_id: u32, bytes: &[u8]) -> bool {
        if let Some(vm) = self.vms.get(&node_id) {
            vm.serial.send_bytes(bytes);
            true
        } else {
            false
        }
    }

    /// Launches the user's real laptop terminal (gnome-terminal / x-terminal-emulator with zsh + socat)
    /// attached directly to this VM's live raw serial console!
    pub fn open_native_terminal(&self, node_name: &str, node_id: u32, ssh_mode: bool) -> Result<String, String> {
        let vm = self
            .vms
            .get(&node_id)
            .ok_or_else(|| format!("{node_name} is not running. Boot the VM first."))?;

        let term = self
            .host
            .detected_terminal
            .as_deref()
            .ok_or_else(|| "No terminal emulator found (install gnome-terminal or xterm).".to_string())?;
        let shell = self.host.detected_shell.as_str();
        let safe_name: String = node_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();

        let (title, inner_cmd) = if ssh_mode {
            let ssh_p = vm.info.ssh_port;
            (
                format!("Lab-ing SSH — {safe_name} (:{ssh_p})"),
                format!(
                    "printf '\\033[1;36mLab-ing SSH Console -> {safe_name} (127.0.0.1:{ssh_p})\\033[0m\\n'; ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p {ssh_p} admin@127.0.0.1; printf '\\nPress Enter to close… '; read _dummy"
                ),
            )
        } else {
            let proxy_p = vm.info.proxy_port;
            let connect_cmd = if self.host.has_socat {
                format!("socat -,raw,echo=0,escape=0x1d TCP:127.0.0.1:{proxy_p}")
            } else {
                format!("nc 127.0.0.1 {proxy_p}")
            };
            (
                format!("Lab-ing Console — {safe_name} (QEMU Serial)"),
                format!(
                    "printf '\\033[1;34m╔══════════════════════════════════════════════════════════╗\\033[0m\\n'; \
                     printf '\\033[1;34m║\\033[0m  Lab-ing Live QEMU Serial Console: \\033[1;32m{safe_name}\\033[0m (PID {})  \\033[1;34m║\\033[0m\\n'; \
                     printf '\\033[1;34m║\\033[0m  Press \\033[1;33mEnter\\033[0m for prompt · \\033[1;33mCtrl+]\\033[0m to detach terminal      \\033[1;34m║\\033[0m\\n'; \
                     printf '\\033[1;34m╚══════════════════════════════════════════════════════════╝\\033[0m\\n'; \
                     {connect_cmd}",
                    vm.info.pid
                ),
            )
        };

        launch_terminal_emulator(term, shell, &title, &inner_cmd)?;

        Ok(format!(
            "Opened {} in {} ({})",
            node_name,
            term,
            if ssh_mode { "SSH" } else { "QEMU Serial" }
        ))
    }

    pub fn sync_fabric(&self, lab: &Lab) {
        let Ok(mut shared) = self.fabric.lock() else {
            return;
        };
        let bridges: HashSet<u32> = lab
            .nodes
            .iter()
            .filter(|n| n.kind.is_l2_transparent() && n.vm_image_path.is_none())
            .map(|n| n.id)
            .collect();
        shared.l2_bridge_nodes = Arc::new(bridges);

        let links: Vec<FabricLinkRule> = lab
            .links
            .iter()
            .filter_map(|l| {
                let na = lab.node(l.a_node)?;
                let nb = lab.node(l.b_node)?;
                let a_idx = na.interfaces.iter().position(|i| i.name == l.a_port)?;
                let b_idx = nb.interfaces.iter().position(|i| i.name == l.b_port)?;
                let eff = crate::pro_tools::effective_link_physics(lab, l);
                Some(FabricLinkRule {
                    link_id: l.id,
                    a_node: l.a_node,
                    a_port_idx: a_idx,
                    b_node: l.b_node,
                    b_port_idx: b_idx,
                    up: l.up && eff.bandwidth_mbps > 0.05 && eff.loss_pct < 99.9,
                    delay_ms: eff.delay_ms,
                    loss_pct: eff.loss_pct,
                    bandwidth_mbps: eff.bandwidth_mbps,
                })
            })
            .collect();
        shared.links = Arc::new(links);
    }

    pub fn set_capture_link(&self, link_id: Option<u32>) {
        if let Ok(mut shared) = self.fabric.lock() {
            if shared.capture_link_id != link_id {
                shared.capture_link_id = link_id;
                shared.captured_frames.clear();
                shared.captured_raw_packets.clear();
            }
        }
    }

    pub fn drain_captured_frames(&self) -> Vec<PacketFrame> {
        if let Ok(mut shared) = self.fabric.lock() {
            shared.captured_frames.drain(..).collect()
        } else {
            Vec::new()
        }
    }

    pub fn snapshot_raw_captured_packets(&self) -> Vec<RawCapturedPacket> {
        if let Ok(shared) = self.fabric.lock() {
            shared.captured_raw_packets.iter().cloned().collect()
        } else {
            Vec::new()
        }
    }

    pub fn clear_raw_captured_packets(&self) {
        if let Ok(mut shared) = self.fabric.lock() {
            shared.captured_raw_packets.clear();
        }
    }

    #[allow(dead_code)]
    pub fn link_traffic_bytes(&self, link_id: u32) -> u64 {
        self.fabric
            .lock()
            .ok()
            .and_then(|s| s.link_bytes.get(&link_id).copied())
            .unwrap_or(0)
    }

    pub fn poll_processes(&mut self, lab: &mut Lab) {
        let mut exited = Vec::new();
        for (&nid, vm) in &mut self.vms {
            match vm.child.try_wait() {
                Ok(Some(_status)) => exited.push(nid),
                Ok(None) => {
                    vm.info.rss_mb = read_proc_rss_mb(vm.info.pid);
                    if let Some(n) = lab.node_mut(nid) {
                        n.mem_used_mb = vm.info.rss_mb;
                        n.state = crate::model::NodeState::Running;
                    }
                }
                Err(_) => {}
            }
        }
        for nid in exited {
            if let Some(vm) = self.vms.remove(&nid) {
                vm.serial.stop();
                vm.port_sockets_stop.store(true, Ordering::Relaxed);
                let _ = fs::remove_file(&vm.info.qmp_sock);
            }
            if let Some(n) = lab.node_mut(nid) {
                n.state = crate::model::NodeState::Stopped;
                n.cpu_pct = 0.0;
                n.mem_used_mb = 0;
            }
        }
    }

    pub fn is_desktop_node(node: &Node) -> bool {
        if node.is_docker_node() {
            return false;
        }
        if node.kind == NodeKind::Pc {
            return true;
        }
        let hay = format!(
            "{} {}",
            node.vm_image_label.as_deref().unwrap_or("").to_lowercase(),
            node.vm_image_path.as_deref().unwrap_or("").to_lowercase()
        );
        hay.contains("kali") || hay.contains("desktop") || hay.contains("gui")
    }

    /// Launches a dedicated pop-up GUI Desktop window (TigerVNC / VNC Viewer) connected to a
    /// Virtual PC's live QEMU VirtIO-VGA + VNC display! Runs connection wait off-thread so the UI never freezes.
    pub fn open_desktop_window(&self, node_name: &str, node_id: u32) -> Result<String, String> {
        let vm = self
            .vms
            .get(&node_id)
            .ok_or_else(|| format!("{node_name} is not running. Boot the Virtual PC first."))?;
        let vnc_port = vm.info.vnc_port.ok_or_else(|| {
            format!("{node_name} was booted without GUI desktop display. Reboot it as a Desktop PC.")
        })?;
        let viewer = self
            .host
            .detected_vnc_viewer
            .clone()
            .ok_or_else(|| "No VNC viewer found (install tigervnc-viewer or remmina).".to_string())?;

        thread::spawn(move || {
            // Wait up to 3 seconds for QEMU's VNC port to accept connections (e.g., right after boot)
            for _ in 0..30 {
                if TcpStream::connect(("127.0.0.1", vnc_port)).is_ok() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }

            let mut cmd = Command::new(&viewer);
            match viewer.as_str() {
                "xtigervncviewer" | "vncviewer" => {
                    cmd.args([
                        "-RemoteResize=1",
                        "-DesktopSize=1280x800",
                        "-CursorType=System",
                        &format!("127.0.0.1::{vnc_port}"),
                    ]);
                }
                "remmina" => {
                    cmd.args(["-c", &format!("vnc://127.0.0.1:{vnc_port}")]);
                }
                _ => {
                    cmd.arg(format!("127.0.0.1::{vnc_port}"));
                }
            }
            let _ = cmd
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        });

        Ok(format!(
            "Opening Desktop GUI window for {} (VNC 127.0.0.1:{})",
            node_name, vnc_port
        ))
    }

    pub fn is_vm_node(node: &Node) -> bool {
        if node.is_docker_node() || !node.kind.has_console() || node.kind.is_fiber_device() {
            return false;
        }
        if node.kind.is_office_device() {
            return node.is_real_vm_office();
        }
        if node.kind.is_l2_transparent() && node.vm_image_path.is_none() {
            return false;
        }
        true
    }

    pub fn start_node(&mut self, lab: &Lab, node: &Node) -> Result<String, String> {
        if !Self::is_vm_node(node) {
            return Ok(format!("{} runs natively in the Lab-ing L2 fabric (no VM needed)", node.name));
        }
        if self.vms.contains_key(&node.id) {
            return Ok(format!("{} is already running", node.name));
        }
        let qemu_bin = self
            .host
            .qemu_bin
            .clone()
            .ok_or_else(|| "qemu-system-x86_64 was not found on this machine.".to_string())?;
        let qemu_img_bin = self
            .host
            .qemu_img_bin
            .clone()
            .ok_or_else(|| "qemu-img was not found on this machine.".to_string())?;

        let (image_path, nic_model, disk_if) = if let Some(explicit) = &node.vm_image_path {
            let p = PathBuf::from(explicit);
            if !p.is_file() {
                return Err(format!("Configured image not found: {}", p.display()));
            }
            let (nic, dif) = self
                .host
                .images
                .iter()
                .find(|i| i.path == p)
                .map(|i| (i.nic_model.clone(), i.disk_if.clone()))
                .unwrap_or_else(|| {
                    let (a, b, _, _, _) = default_hw_for_kind(node.kind);
                    (a.to_string(), b.to_string())
                });
            (p, nic, dif)
        } else if let Some(img) = self.host.default_image_for(node.kind) {
            (img.path.clone(), img.nic_model.clone(), img.disk_if.clone())
        } else {
            return Err(format!(
                "No disk image installed for {}. Upload one in Device Images.",
                node.kind.label()
            ));
        };

        let vm_dir = self.vm_lab_dir(&lab.id);
        fs::create_dir_all(&vm_dir).map_err(|e| format!("Failed to create VM dir: {e}"))?;
        let overlay_path = vm_dir.join(format!("node-{}.qcow2", node.id));
        let backing_meta = vm_dir.join(format!("node-{}.backing", node.id));
        let qmp_sock = vm_dir.join(format!("node-{}.qmp", node.id));
        let _ = fs::remove_file(&qmp_sock);

        let requested_base = image_path.to_string_lossy().to_string();
        let needs_new_overlay = if overlay_path.is_file() {
            match fs::read_to_string(&backing_meta) {
                Ok(recorded) => recorded.trim() != requested_base,
                Err(_) => {
                    // Legacy overlay created before sidecar tracking: verify via `qemu-img info`
                    let matches_base = Command::new(&qemu_img_bin)
                        .args(["info", &overlay_path.to_string_lossy()])
                        .output()
                        .ok()
                        .map(|o| String::from_utf8_lossy(&o.stdout).contains(&requested_base))
                        .unwrap_or(true);
                    !matches_base
                }
            }
        } else {
            true
        };

        if needs_new_overlay {
            let _ = fs::remove_file(&overlay_path);
            let fmt = backing_format_for_image(&image_path);
            let out = Command::new(&qemu_img_bin)
                .args([
                    "create",
                    "-f",
                    "qcow2",
                    "-F",
                    fmt,
                    "-b",
                    &requested_base,
                    &overlay_path.to_string_lossy(),
                ])
                .output()
                .map_err(|e| format!("Failed to run qemu-img: {e}"))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                return Err(format!("qemu-img overlay failed: {err}"));
            }
            let _ = fs::write(&backing_meta, &requested_base);
        }

        let con_port = console_tcp_port(node.id);
        let proxy_port = console_proxy_port(node.id);
        let has_desktop = Self::is_desktop_node(node);
        let used_vnc_ports: HashSet<u16> = self.vms.values().filter_map(|v| v.info.vnc_port).collect();
        let mut vnc_disp = vnc_display_num(node.id);
        while has_desktop && used_vnc_ports.contains(&(5900u16.saturating_add(vnc_disp))) {
            vnc_disp = 10 + ((vnc_disp - 10 + 1) % 80);
            if vnc_disp == vnc_display_num(node.id) {
                break;
            }
        }
        let vnc_port = if has_desktop { Some(5900u16.saturating_add(vnc_disp)) } else { None };
        let winbox_port = node.management_port();
        let ssh_port = winbox_port + 1;
        let web_port = winbox_port + 2;
        let ram = if has_desktop {
            node.ram_mb.max(1024)
        } else {
            node.ram_mb.max(128)
        };
        let cpus = node.cpus.max(1);
        let accel = if self.host.kvm_available { "kvm" } else { "tcg" };
        let machine_arg = if self.host.kvm_available {
            "pc,accel=kvm:tcg"
        } else {
            "pc,accel=tcg"
        };

        let mut args: Vec<String> = vec![
            "-name".into(),
            format!("labing-{}", node.name),
            "-machine".into(),
            machine_arg.into(),
            "-m".into(),
            ram.to_string(),
            "-smp".into(),
            cpus.to_string(),
        ];

        if has_desktop {
            // Virtual GPU + seamless USB tablet mouse + localhost VNC server for pop-up Desktop GUI!
            args.extend([
                "-vga".into(),
                "virtio".into(),
                "-usb".into(),
                "-device".into(),
                "usb-tablet".into(),
                "-vnc".into(),
                format!("127.0.0.1:{vnc_disp}"),
            ]);
        } else {
            args.extend(["-display".into(), "none".into()]);
        }

        let mgmt_netdev = build_mgmt_netdev_arg(node);
        args.extend([
            "-drive".into(),
            format!("file={},format=qcow2,if={}", overlay_path.display(), disk_if),
            "-chardev".into(),
            format!("socket,id=con0,host=127.0.0.1,port={con_port},server=on,wait=off"),
            "-serial".into(),
            "chardev:con0".into(),
            "-qmp".into(),
            format!("unix:{},server=on,wait=off", qmp_sock.display()),
            "-netdev".into(),
            mgmt_netdev,
            "-device".into(),
            format!(
                "{nic_model},netdev=mgmt,mac=02:4c:ab:{:02x}:{:02x}:00",
                (node.id >> 8) & 0xFF,
                node.id & 0xFF
            ),
        ]);

        // Real-VM Office Device extensions (Printer / NAS):
        // - Inject fw_cfg role metadata so guests can self-identify cleanly
        // - Attach 3 thin sparse 2 GB virtual RAID bays for NAS (/dev/vdb, /dev/vdc, /dev/vdd)
        // - Attach NoCloud (cidata) seed ISO when an ISO builder is available on host
        if node.is_real_vm_office() {
            let role = match node.kind {
                NodeKind::Printer => "printer",
                NodeKind::Nas => "nas",
                NodeKind::IpCamera => "camera",
                NodeKind::IpPhone => "phone",
                NodeKind::Fingerprint => "fingerprint",
                _ => "office",
            };
            args.push("-fw_cfg".into());
            args.push(format!("name=opt/labing/role,string={role}"));
            args.push("-fw_cfg".into());
            args.push(format!(
                "name=opt/labing/node,string={}",
                sanitize_path_component(&node.name)
            ));

            if node.kind == NodeKind::Nas {
                let bay_disks = ensure_nas_raid_disks(&qemu_img_bin, &vm_dir, node.id)?;
                for (bay_idx, disk_path) in bay_disks.iter().enumerate() {
                    args.push("-drive".into());
                    args.push(format!(
                        "file={},format=qcow2,if=virtio,serial=NAS-BAY{}",
                        disk_path.display(),
                        bay_idx + 1
                    ));
                }
            }

            if let Some(seed_iso) = ensure_office_seed_iso(&vm_dir, node) {
                args.push("-drive".into());
                args.push(format!(
                    "file={},media=cdrom,readonly=on",
                    seed_iso.display()
                ));
            }
        }

        if self.host.kvm_available {
            args.push("-cpu".into());
            args.push("host".into());
        }

        let data_ports = node.interfaces.len().min(8);
        for port_idx in 0..data_ports {
            let vm_p = vm_udp_port(node.id, port_idx);
            let fab_p = fabric_udp_port(node.id, port_idx);
            let mac = &node.interfaces[port_idx].mac;
            args.push("-netdev".into());
            args.push(format!(
                "socket,id=p{port_idx},udp=127.0.0.1:{fab_p},localaddr=127.0.0.1:{vm_p}"
            ));
            args.push("-device".into());
            args.push(format!("{nic_model},netdev=p{port_idx},mac={mac}"));
        }

        let cmdline_preview = format!("{} {}", qemu_bin.display(), args.join(" "));

        let port_stop = Arc::new(AtomicBool::new(false));
        let mut relay_handles = Vec::with_capacity(data_ports);
        for port_idx in 0..data_ports {
            if let Some(h) = spawn_fabric_port_relay(
                node.id,
                port_idx,
                Arc::clone(&self.fabric),
                Arc::clone(&port_stop),
                self.fabric_started_at,
            ) {
                relay_handles.push(h);
            }
        }

        let child = Command::new(&qemu_bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                port_stop.store(true, Ordering::Relaxed);
                for h in relay_handles.drain(..) {
                    let _ = h.join();
                }
                format!("Failed to launch QEMU: {e}")
            })?;

        let pid = child.id();
        let serial = spawn_serial_console_proxy(node.name.clone(), con_port, proxy_port);

        let info = LiveVmHandleInfo {
            node_id: node.id,
            pid,
            image_path,
            overlay_path,
            qmp_sock,
            console_port: con_port,
            proxy_port,
            vnc_port,
            winbox_port,
            ssh_port,
            web_port,
            accel: accel.to_uppercase(),
            cmdline_preview,
            rss_mb: 0,
            started_at: Instant::now(),
        };

        self.vms.insert(
            node.id,
            RunningVm {
                child,
                info,
                serial,
                port_sockets_stop: port_stop,
                relay_handles,
            },
        );
        self.sync_fabric(lab);

        Ok(format!(
            "Booted {} (PID {}, {}) — double-click to open terminal",
            node.name,
            pid,
            accel.to_uppercase()
        ))
    }

    pub fn stop_node(&mut self, node_id: u32, graceful: bool) -> String {
        let Some(mut vm) = self.vms.remove(&node_id) else {
            return "VM is already stopped".to_string();
        };
        if graceful {
            let _ = send_qmp_command(&vm.info.qmp_sock, r#"{"execute":"system_powerdown"}"#);
            let deadline = Instant::now() + Duration::from_millis(1800);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = vm.child.try_wait() {
                    break;
                }
                thread::sleep(Duration::from_millis(60));
            }
        }
        let _ = vm.child.kill();
        let _ = vm.child.wait();
        vm.serial.stop();
        vm.port_sockets_stop.store(true, Ordering::Relaxed);
        for handle in vm.relay_handles {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&vm.info.qmp_sock);
        format!("Stopped QEMU VM (PID {})", vm.info.pid)
    }

    pub fn reset_node(&self, node_id: u32) -> Result<String, String> {
        let Some(vm) = self.vms.get(&node_id) else {
            return Err("VM is not running".to_string());
        };
        send_qmp_command(&vm.info.qmp_sock, r#"{"execute":"system_reset"}"#)?;
        Ok(format!("Sent QMP hard reset to PID {}", vm.info.pid))
    }

    pub fn wipe_node_disk(&mut self, lab_id: &str, node_id: u32) -> Result<String, String> {
        if self.vms.contains_key(&node_id) {
            self.stop_node(node_id, false);
        }
        let vm_dir = self.vm_lab_dir(lab_id);
        let overlay = vm_dir.join(format!("node-{node_id}.qcow2"));
        let backing_meta = vm_dir.join(format!("node-{node_id}.backing"));
        if overlay.is_file() {
            fs::remove_file(&overlay).map_err(|e| format!("Failed to delete overlay: {e}"))?;
        }
        let _ = fs::remove_file(&backing_meta);
        // Clean up any Real-VM Office auxiliary storage (NAS RAID bays, cloud-init seed ISO/dir, provision script)
        for bay in 1..=3 {
            let bay_path = vm_dir.join(format!("node-{node_id}-bay{bay}.qcow2"));
            if bay_path.is_file() {
                let _ = fs::remove_file(&bay_path);
            }
        }
        let _ = fs::remove_file(vm_dir.join(format!("node-{node_id}-seed.iso")));
        let _ = fs::remove_file(vm_dir.join(format!("node-{node_id}-provision.sh")));
        let _ = fs::remove_dir_all(vm_dir.join(format!("seed-{node_id}")));
        Ok("Wiped VM disk overlay — next boot starts fresh from base image".to_string())
    }

    pub fn stop_all(&mut self) {
        let ids: Vec<u32> = self.vms.keys().copied().collect();
        for id in ids {
            self.stop_node(id, false);
        }
    }
}

impl Drop for QemuRuntimeManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn send_qmp_command(sock_path: &Path, json_cmd: &str) -> Result<(), String> {
    let mut stream = UnixStream::connect(sock_path).map_err(|e| format!("QMP connect failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut greeting = String::new();
    let _ = reader.read_line(&mut greeting);
    stream
        .write_all(b"{\"execute\":\"qmp_capabilities\"}\n")
        .map_err(|e| e.to_string())?;
    let mut ack = String::new();
    let _ = reader.read_line(&mut ack);
    stream
        .write_all(format!("{json_cmd}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn read_proc_rss_mb(pid: u32) -> u32 {
    // Prefer /proc/<pid>/status VmRSS (reported in kB, independent of host page size)
    if let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                    return (kb / 1024) as u32;
                }
            }
        }
    }
    let Ok(text) = fs::read_to_string(format!("/proc/{pid}/statm")) else {
        return 0;
    };
    let mut parts = text.split_whitespace();
    let _size = parts.next();
    let resident_pages: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    ((resident_pages * 4096) / (1024 * 1024)) as u32
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnsiStripState {
    Normal,
    EscSeen,
    Csi,
    Osc,
    OscEsc,
}

fn strip_ansi_into_lines(
    slice: &[u8],
    state: &mut AnsiStripState,
    out: &mut VecDeque<String>,
    part: &mut String,
) {
    for &b in slice {
        match *state {
            AnsiStripState::EscSeen => {
                *state = match b {
                    b'[' => AnsiStripState::Csi,
                    b']' => AnsiStripState::Osc,
                    // 2-byte escape sequence complete
                    _ => AnsiStripState::Normal,
                };
                continue;
            }
            AnsiStripState::Csi => {
                if (0x40..=0x7E).contains(&b) {
                    *state = AnsiStripState::Normal;
                }
                continue;
            }
            AnsiStripState::Osc => {
                if b == 0x07 {
                    *state = AnsiStripState::Normal;
                } else if b == 0x1B {
                    *state = AnsiStripState::OscEsc;
                }
                continue;
            }
            AnsiStripState::OscEsc => {
                *state = if b == b'\\' {
                    AnsiStripState::Normal
                } else {
                    AnsiStripState::Osc
                };
                continue;
            }
            AnsiStripState::Normal => {}
        }

        if b == 0x1B {
            *state = AnsiStripState::EscSeen;
            continue;
        }
        match b {
            b'\n' => {
                out.push_back(std::mem::take(part));
                while out.len() > 500 {
                    out.pop_front();
                }
            }
            b'\r' => {}
            0x08 | 0x7F => {
                part.pop();
            }
            b'\t' => part.push_str("    "),
            0x20..=0x7E => part.push(b as char),
            _ => {}
        }
    }
}

struct SerialClient {
    stream: TcpStream,
    tx_buf: VecDeque<u8>,
}

impl SerialClient {
    fn enqueue(&mut self, bytes: &[u8]) {
        const MAX_BUF: usize = 32 * 1024;
        if self.tx_buf.len() + bytes.len() > MAX_BUF {
            let overflow = (self.tx_buf.len() + bytes.len()).saturating_sub(MAX_BUF);
            let drop_n = overflow.min(self.tx_buf.len());
            self.tx_buf.drain(..drop_n);
        }
        self.tx_buf.extend(bytes.iter().copied());
    }

    /// Flushes buffered bytes to the non-blocking client socket. Returns `false` only on fatal I/O error.
    fn flush(&mut self) -> bool {
        while !self.tx_buf.is_empty() {
            let (head, _) = self.tx_buf.as_slices();
            if head.is_empty() {
                self.tx_buf.make_contiguous();
                continue;
            }
            match self.stream.write(head) {
                Ok(0) => return false,
                Ok(n) => {
                    self.tx_buf.drain(..n);
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {
                    return true;
                }
                Err(_) => return false,
            }
        }
        true
    }
}

/// Connects to QEMU's internal serial TCP socket AND exposes a multi-client local TCP Serial Proxy
/// on `proxy_port` so native laptop terminals (gnome-terminal + socat) can attach, detach,
/// and re-attach seamlessly at any time with full raw VT100/ANSI fidelity and scrollback replay!
fn spawn_serial_console_proxy(node_name: String, qemu_port: u16, proxy_port: u16) -> SerialSession {
    let output = Arc::new(Mutex::new(VecDeque::with_capacity(400)));
    let partial_line = Arc::new(Mutex::new(String::new()));
    let tx_queue: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
    let connected = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::new(AtomicBool::new(false));

    if let Ok(mut out) = output.lock() {
        out.push_back(format!(
            "[Lab-ing QEMU Serial] Connecting to {} (proxy :{})…",
            node_name, proxy_port
        ));
    }

    let out_c = Arc::clone(&output);
    let part_c = Arc::clone(&partial_line);
    let tx_c = Arc::clone(&tx_queue);
    let conn_c = Arc::clone(&connected);
    let stop_c = Arc::clone(&stop_flag);

    thread::spawn(move || {
        let proxy_listener = TcpListener::bind(("127.0.0.1", proxy_port)).ok();
        if let Some(ref l) = proxy_listener {
            let _ = l.set_nonblocking(true);
        }

        let mut stream_opt = None;
        for _ in 0..45 {
            if stop_c.load(Ordering::Relaxed) {
                return;
            }
            if let Ok(s) = TcpStream::connect(("127.0.0.1", qemu_port)) {
                let _ = s.set_nonblocking(true);
                stream_opt = Some(s);
                break;
            }
            thread::sleep(Duration::from_millis(120));
        }

        let Some(mut qemu_stream) = stream_opt else {
            if let Ok(mut out) = out_c.lock() {
                out.push_back("[Lab-ing QEMU Serial] Could not connect to VM serial socket.".to_string());
            }
            return;
        };

        conn_c.store(true, Ordering::Relaxed);
        if let Ok(mut out) = out_c.lock() {
            out.push_back("[Lab-ing QEMU Serial] Connected! Open in Laptop Terminal for full interactive CLI.".to_string());
        }

        let mut clients: Vec<SerialClient> = Vec::new();
        let mut raw_scrollback: VecDeque<u8> = VecDeque::with_capacity(8192);
        let mut buf = [0u8; 2048];
        let mut client_buf = [0u8; 1024];
        let mut ansi_state = AnsiStripState::Normal;

        'proxy: while !stop_c.load(Ordering::Relaxed) {
            // 1. Accept any newly opened laptop terminal connections and replay recent raw bytes
            if let Some(ref listener) = proxy_listener {
                while let Ok((stream, _)) = listener.accept() {
                    let _ = stream.set_nonblocking(true);
                    let mut sc = SerialClient {
                        stream,
                        tx_buf: VecDeque::new(),
                    };
                    if !raw_scrollback.is_empty() {
                        let replay: Vec<u8> = raw_scrollback.iter().copied().collect();
                        sc.enqueue(&replay);
                        sc.flush();
                    }
                    clients.push(sc);
                }
            }

            // 2. Forward keystrokes from built-in UI queue -> QEMU
            let pending: Vec<Vec<u8>> = tx_c
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain(..)
                .collect();
            for chunk in pending {
                if let Err(e) = qemu_stream.write_all(&chunk) {
                    if e.kind() != ErrorKind::WouldBlock && e.kind() != ErrorKind::Interrupted {
                        break 'proxy;
                    }
                }
            }

            // 3. Forward raw keystrokes from every connected laptop terminal -> QEMU
            let mut dead_clients = Vec::new();
            for (idx, client) in clients.iter_mut().enumerate() {
                match client.stream.read(&mut client_buf) {
                    Ok(0) => dead_clients.push(idx),
                    Ok(n) => {
                        if let Err(e) = qemu_stream.write_all(&client_buf[..n]) {
                            if e.kind() != ErrorKind::WouldBlock && e.kind() != ErrorKind::Interrupted {
                                break 'proxy;
                            }
                        }
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => dead_clients.push(idx),
                }
            }
            for idx in dead_clients.into_iter().rev() {
                clients.remove(idx);
            }

            // Flush any queued outbound bytes to slow non-blocking clients
            clients.retain_mut(|c| c.flush());

            // 4. Read raw bytes from QEMU -> broadcast to all laptop terminals + update built-in preview buffer
            match qemu_stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let slice = &buf[..n];
                    for &b in slice {
                        raw_scrollback.push_back(b);
                        while raw_scrollback.len() > 8192 {
                            raw_scrollback.pop_front();
                        }
                    }

                    // Broadcast raw ANSI/VT100 bytes directly to attached native terminals without dropping on WouldBlock
                    clients.retain_mut(|c| {
                        c.enqueue(slice);
                        c.flush()
                    });

                    // Update stripped text lines for optional in-app quick console
                    let mut out = out_c.lock().unwrap_or_else(|e| e.into_inner());
                    let mut part = part_c.lock().unwrap_or_else(|e| e.into_inner());
                    strip_ansi_into_lines(slice, &mut ansi_state, &mut out, &mut part);
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {
                    thread::sleep(Duration::from_millis(12));
                }
                Err(_) => break,
            }
        }
        conn_c.store(false, Ordering::Relaxed);
    });

    SerialSession {
        output,
        partial_line,
        tx_queue,
        connected,
        stop_flag,
    }
}

#[derive(Eq, PartialEq)]
struct ScheduledFrame {
    deliver_at: Instant,
    seq: u64,
    dst_udp: u16,
    payload: Vec<u8>,
}

impl Ord for ScheduledFrame {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deliver_at
            .cmp(&other.deliver_at)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

impl PartialOrd for ScheduledFrame {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

pub fn spawn_fabric_port_relay(
    src_node: u32,
    src_port_idx: usize,
    fabric: Arc<Mutex<FabricShared>>,
    stop: Arc<AtomicBool>,
    started_at: Instant,
) -> Option<JoinHandle<()>> {
    let bind_port = fabric_udp_port(src_node, src_port_idx);
    let sock = match UdpSocket::bind(("127.0.0.1", bind_port)) {
        Ok(s) => s,
        Err(err) => {
            eprintln!(
                "[lab-ing fabric] failed to bind UDP 127.0.0.1:{bind_port} for node {src_node} port {src_port_idx}: {err}"
            );
            return None;
        }
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(40)));

    let handle = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut delayed_queue: BinaryHeap<Reverse<ScheduledFrame>> = BinaryHeap::new();
        let mut loss_accum: HashMap<(u32, usize), f32> = HashMap::new();
        // Per-destination token bucket: (available_bytes, last_refill_instant)
        let mut rate_buckets: HashMap<(u32, usize), (f64, Instant)> = HashMap::new();
        let mut sched_seq: u64 = 0;

        while !stop.load(Ordering::Relaxed) {
            // Drain any due delayed/shaped frames without blocking the socket receive loop
            let now = Instant::now();
            while let Some(Reverse(top)) = delayed_queue.peek() {
                if top.deliver_at <= now {
                    if let Some(Reverse(item)) = delayed_queue.pop() {
                        let _ = sock.send_to(&item.payload, ("127.0.0.1", item.dst_udp));
                    }
                } else {
                    break;
                }
            }

            let timeout_ms = if delayed_queue.is_empty() { 40 } else { 4 };
            let _ = sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)));

            let Ok((len, _addr)) = sock.recv_from(&mut buf) else {
                continue;
            };
            if len < 14 {
                continue;
            }

            let targets: Vec<(u32, usize, u32, f32, f32)> = {
                let Ok(mut shared) = fabric.lock() else {
                    continue;
                };
                let mut dests = Vec::new();
                let mut visited_l2 = Vec::new();
                // O(1) Arc refcount clones — zero Vec/HashSet allocation per Ethernet frame!
                let links_snap = Arc::clone(&shared.links);
                let bridges_snap = Arc::clone(&shared.l2_bridge_nodes);
                let mut traversed_link_ids: Vec<u32> = Vec::new();

                for l in links_snap.iter() {
                    if !l.up {
                        continue;
                    }
                    let peer = if l.a_node == src_node && l.a_port_idx == src_port_idx {
                        Some((l.b_node, l.b_port_idx, l.link_id, l.delay_ms, l.loss_pct, l.bandwidth_mbps))
                    } else if l.b_node == src_node && l.b_port_idx == src_port_idx {
                        Some((l.a_node, l.a_port_idx, l.link_id, l.delay_ms, l.loss_pct, l.bandwidth_mbps))
                    } else {
                        None
                    };
                    if let Some((pn, pp, lid, dly, loss, bw)) = peer {
                        traversed_link_ids.push(lid);
                        if bridges_snap.contains(&pn) {
                            visited_l2.push((pn, pp, dly, loss, bw));
                        } else {
                            dests.push((pn, pp, dly, loss, bw));
                        }
                    }
                }

                // Multi-hop BFS through chained Virtual Switches / Hubs
                let mut seen_switches = HashSet::new();
                let mut queue = VecDeque::new();
                for item in visited_l2 {
                    if seen_switches.insert(item.0) {
                        queue.push_back(item);
                    }
                }
                while let Some((sw_id, in_port, d0, l0, bw0)) = queue.pop_front() {
                    for l in links_snap.iter() {
                        if !l.up {
                            continue;
                        }
                        let combined_loss =
                            100.0 * (1.0 - (1.0 - (l0 / 100.0).clamp(0.0, 1.0)) * (1.0 - (l.loss_pct / 100.0).clamp(0.0, 1.0)));
                        let min_bw = bw0.min(l.bandwidth_mbps);
                        let out = if l.a_node == sw_id && l.a_port_idx != in_port {
                            Some((l.b_node, l.b_port_idx, l.link_id, d0.saturating_add(l.delay_ms), combined_loss, min_bw))
                        } else if l.b_node == sw_id && l.b_port_idx != in_port {
                            Some((l.a_node, l.a_port_idx, l.link_id, d0.saturating_add(l.delay_ms), combined_loss, min_bw))
                        } else {
                            None
                        };
                        if let Some((pn, pp, lid, dly, loss, bw)) = out {
                            // Allow hairpinning between two different ports of the same node, block self-port loop
                            if pn == src_node && pp == src_port_idx {
                                continue;
                            }
                            traversed_link_ids.push(lid);
                            if bridges_snap.contains(&pn) {
                                if seen_switches.insert(pn) {
                                    queue.push_back((pn, pp, dly, loss, bw));
                                }
                            } else {
                                dests.push((pn, pp, dly, loss, bw));
                            }
                        }
                    }
                }

                // Update traffic counters, in-app sniffer, & live Wireshark capture sinks
                let mut sent_live_targets: HashSet<CaptureTarget> = HashSet::new();
                for lid in traversed_link_ids {
                    *shared.link_bytes.entry(lid).or_insert(0) += len as u64;
                    if shared.capture_link_id == Some(lid) {
                        shared.frame_counter = shared.frame_counter.wrapping_add(1);
                        let frame = decode_ethernet_frame(
                            shared.frame_counter,
                            started_at.elapsed().as_secs_f32(),
                            &buf[..len],
                        );
                        shared.captured_frames.push_back(frame);
                        while shared.captured_frames.len() > 120 {
                            shared.captured_frames.pop_front();
                        }
                        shared
                            .captured_raw_packets
                            .push_back(RawCapturedPacket::now(buf[..len].to_vec()));
                        while shared.captured_raw_packets.len() > 2048 {
                            shared.captured_raw_packets.pop_front();
                        }
                    }

                    if !shared.live_captures.is_empty() {
                        let matching: Vec<CaptureTarget> = shared
                            .live_captures
                            .iter()
                            .filter(|(t, sink)| {
                                !sent_live_targets.contains(t) && sink.link_ids.contains(&lid)
                            })
                            .map(|(&t, _)| t)
                            .collect();
                        for target in matching {
                            sent_live_targets.insert(target);
                            let seq = shared.wifi_seq_counter;
                            shared.wifi_seq_counter = shared.wifi_seq_counter.wrapping_add(1);
                            if let Some(sink) = shared.live_captures.get(&target) {
                                let payload = match sink.encapsulation {
                                    CaptureEncapsulation::Ethernet => Some(buf[..len].to_vec()),
                                    CaptureEncapsulation::WifiRadiotap => wrap_ethernet_as_wifi_radiotap(
                                        &buf[..len],
                                        sink.ap_bssid,
                                        sink.ap_channel,
                                        sink.ap_rssi_dbm,
                                        seq,
                                    ),
                                };
                                if let Some(bytes) = payload {
                                    if sink.tx.try_send(RawCapturedPacket::now(bytes)).is_err() {
                                        sink.dropped.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                    }
                }
                dests
            };

            let recv_now = Instant::now();
            for (dst_node, dst_port_idx, delay_ms, loss_pct, bandwidth_mbps) in targets {
                if bandwidth_mbps <= 0.05 || loss_pct >= 99.9 {
                    continue;
                }
                if loss_pct > 0.0 {
                    let acc = loss_accum.entry((dst_node, dst_port_idx)).or_insert(0.0);
                    *acc += (loss_pct / 100.0).clamp(0.0, 1.0);
                    if *acc >= 1.0 - 1e-4 {
                        *acc -= 1.0;
                        continue;
                    }
                }

                // Token-bucket bandwidth shaper (activates when link is capped < 999 Mbps or Wi-Fi RF-shaped)
                let mut pacing_delay_ms: u64 = 0;
                if bandwidth_mbps > 0.05 && bandwidth_mbps < 999.0 {
                    let rate_bps = (bandwidth_mbps as f64 * 1_000_000.0) / 8.0;
                    let burst_bytes = (rate_bps * 0.045).clamp(8.0 * 1518.0, 512.0 * 1024.0);
                    let entry = rate_buckets
                        .entry((dst_node, dst_port_idx))
                        .or_insert((burst_bytes, recv_now));
                    let elapsed = recv_now.saturating_duration_since(entry.1).as_secs_f64();
                    entry.0 = (entry.0 + elapsed * rate_bps).min(burst_bytes);
                    entry.1 = recv_now;
                    let frame_bytes = len as f64;
                    if entry.0 >= frame_bytes {
                        entry.0 -= frame_bytes;
                    } else {
                        let deficit = frame_bytes - entry.0;
                        let wait_s = deficit / rate_bps;
                        if wait_s > 0.35 {
                            // Tail-drop when virtual router queue exceeds 350ms -> authentic TCP congestion control!
                            continue;
                        }
                        entry.0 -= frame_bytes;
                        pacing_delay_ms = (wait_s * 1000.0).ceil() as u64;
                    }
                }

                let total_delay_ms = (delay_ms.min(2000) as u64).saturating_add(pacing_delay_ms);
                let dst_udp = vm_udp_port(dst_node, dst_port_idx);
                if total_delay_ms > 0 {
                    // Bound queue size to prevent unbounded memory growth under saturation
                    if delayed_queue.len() < 1024 {
                        sched_seq = sched_seq.wrapping_add(1);
                        delayed_queue.push(Reverse(ScheduledFrame {
                            deliver_at: recv_now + Duration::from_millis(total_delay_ms),
                            seq: sched_seq,
                            dst_udp,
                            payload: buf[..len].to_vec(),
                        }));
                    }
                } else {
                    let _ = sock.send_to(&buf[..len], ("127.0.0.1", dst_udp));
                }
            }
        }
    });
    Some(handle)
}

/// Injects a synthetic Ethernet frame (e.g. from the built-in `iperf3` traffic generator)
/// into the in-app packet sniffer and any active live Wireshark taps covering `link_ids`.
pub fn emit_synthetic_fabric_frames(
    fabric: &Arc<Mutex<FabricShared>>,
    started_at: Instant,
    link_ids: &[u32],
    eth_frame: &[u8],
) {
    if link_ids.is_empty() || eth_frame.len() < 14 {
        return;
    }
    let Ok(mut shared) = fabric.lock() else {
        return;
    };
    let mut sent_live_targets: HashSet<CaptureTarget> = HashSet::new();
    for &lid in link_ids {
        *shared.link_bytes.entry(lid).or_insert(0) += eth_frame.len() as u64;
        if shared.capture_link_id == Some(lid) {
            shared.frame_counter = shared.frame_counter.wrapping_add(1);
            let frame = decode_ethernet_frame(
                shared.frame_counter,
                started_at.elapsed().as_secs_f32(),
                eth_frame,
            );
            shared.captured_frames.push_back(frame);
            while shared.captured_frames.len() > 120 {
                shared.captured_frames.pop_front();
            }
            shared
                .captured_raw_packets
                .push_back(RawCapturedPacket::now(eth_frame.to_vec()));
            while shared.captured_raw_packets.len() > 2048 {
                shared.captured_raw_packets.pop_front();
            }
        }

        if !shared.live_captures.is_empty() {
            let matching: Vec<CaptureTarget> = shared
                .live_captures
                .iter()
                .filter(|(t, sink)| !sent_live_targets.contains(t) && sink.link_ids.contains(&lid))
                .map(|(&t, _)| t)
                .collect();
            for target in matching {
                sent_live_targets.insert(target);
                let seq = shared.wifi_seq_counter;
                shared.wifi_seq_counter = shared.wifi_seq_counter.wrapping_add(1);
                if let Some(sink) = shared.live_captures.get(&target) {
                    let payload = match sink.encapsulation {
                        CaptureEncapsulation::Ethernet => Some(eth_frame.to_vec()),
                        CaptureEncapsulation::WifiRadiotap => wrap_ethernet_as_wifi_radiotap(
                            eth_frame,
                            sink.ap_bssid,
                            sink.ap_channel,
                            sink.ap_rssi_dbm,
                            seq,
                        ),
                    };
                    if let Some(bytes) = payload {
                        if sink.tx.try_send(RawCapturedPacket::now(bytes)).is_err() {
                            sink.dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }
}

fn decode_ethernet_frame(seq: u32, time_s: f32, data: &[u8]) -> PacketFrame {
    let dst_mac = format_mac(&data[0..6]);
    let src_mac = format_mac(&data[6..12]);
    let ethertype = u16::from_be_bytes([data[12], data[13]]);

    match ethertype {
        0x0806 => PacketFrame {
            seq,
            time_s,
            src: src_mac.clone(),
            dst: dst_mac,
            proto: "ARP".to_string(),
            length: data.len() as u16,
            info: if data.len() >= 42 {
                let op = u16::from_be_bytes([data[20], data[21]]);
                let spa = format!("{}.{}.{}.{}", data[28], data[29], data[30], data[31]);
                let tpa = format!("{}.{}.{}.{}", data[38], data[39], data[40], data[41]);
                if op == 1 {
                    format!("Who has {tpa}? Tell {spa}")
                } else {
                    format!("{spa} is at {src_mac}")
                }
            } else {
                "ARP frame".to_string()
            },
        },
        0x0800 if data.len() >= 34 => {
            let ihl = ((data[14] & 0x0F) as usize) * 4;
            let proto_num = data[23];
            let sip = format!("{}.{}.{}.{}", data[26], data[27], data[28], data[29]);
            let dip = format!("{}.{}.{}.{}", data[30], data[31], data[32], data[33]);
            let l4_off = 14 + ihl;
            let l4 = if ihl >= 20 && data.len() >= l4_off {
                &data[l4_off..]
            } else {
                &[]
            };
            let (proto, info) = match proto_num {
                1 => {
                    let detail = if !l4.is_empty() {
                        match l4[0] {
                            8 => "ICMP Echo request".to_string(),
                            0 => "ICMP Echo reply".to_string(),
                            t => format!("ICMP type={t}"),
                        }
                    } else {
                        "ICMP message".to_string()
                    };
                    ("ICMP", detail)
                }
                6 => {
                    let detail = if l4.len() >= 4 {
                        let sp = u16::from_be_bytes([l4[0], l4[1]]);
                        let dp = u16::from_be_bytes([l4[2], l4[3]]);
                        format!("TCP {sp} → {dp}")
                    } else {
                        "TCP segment".to_string()
                    };
                    ("TCP", detail)
                }
                17 => {
                    let detail = if l4.len() >= 4 {
                        let sp = u16::from_be_bytes([l4[0], l4[1]]);
                        let dp = u16::from_be_bytes([l4[2], l4[3]]);
                        format!("UDP {sp} → {dp}")
                    } else {
                        "UDP datagram".to_string()
                    };
                    ("UDP", detail)
                }
                89 => ("OSPF", "OSPF routing packet".to_string()),
                _ => ("IPv4", format!("IP proto={proto_num}")),
            };
            PacketFrame {
                seq,
                time_s,
                src: sip,
                dst: dip,
                proto: proto.to_string(),
                length: data.len() as u16,
                info,
            }
        }
        0x86DD => PacketFrame {
            seq,
            time_s,
            src: src_mac,
            dst: dst_mac,
            proto: "IPv6".to_string(),
            length: data.len() as u16,
            info: "IPv6 packet".to_string(),
        },
        0x88CC => PacketFrame {
            seq,
            time_s,
            src: src_mac,
            dst: dst_mac,
            proto: "LLDP".to_string(),
            length: data.len() as u16,
            info: "Link Layer Discovery Protocol".to_string(),
        },
        0x8100 => PacketFrame {
            seq,
            time_s,
            src: src_mac,
            dst: dst_mac,
            proto: "802.1Q".to_string(),
            length: data.len() as u16,
            info: if data.len() >= 16 {
                let vid = u16::from_be_bytes([data[14], data[15]]) & 0x0FFF;
                format!("VLAN ID={vid}")
            } else {
                "VLAN tagged frame".to_string()
            },
        },
        _ => PacketFrame {
            seq,
            time_s,
            src: src_mac,
            dst: dst_mac,
            proto: format!("0x{ethertype:04X}"),
            length: data.len() as u16,
            info: "Raw Ethernet frame".to_string(),
        },
    }
}

fn format_mac(b: &[u8]) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", b[0], b[1], b[2], b[3], b[4], b[5])
}

/// Shared native terminal launcher reused by both QEMU Serial/SSH and Docker `exec` consoles.
pub(crate) fn launch_terminal_emulator(
    term: &str,
    shell: &str,
    title: &str,
    inner_cmd: &str,
) -> Result<(), String> {
    let mut cmd = Command::new(term);
    match term {
        "gnome-terminal" | "ptyxis" | "kgx" => {
            cmd.args(["--title", title, "--", shell, "-c", inner_cmd]);
        }
        "konsole" | "kitty" | "alacritty" | "xfce4-terminal" => {
            cmd.args(["--title", title, "-e", shell, "-c", inner_cmd]);
        }
        "wezterm" => {
            cmd.args(["start", "--", shell, "-c", inner_cmd]);
        }
        "tilix" => {
            cmd.args(["-t", title, "-e", &format!("{shell} -c \"{inner_cmd}\"")]);
        }
        "xterm" => {
            cmd.args(["-T", title, "-e", shell, "-c", inner_cmd]);
        }
        _ => {
            cmd.args(["-e", shell, "-c", inner_cmd]);
        }
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed to launch {term}: {e}"))?;
    Ok(())
}

/// Builds the QEMU `-netdev user,id=mgmt,...` host-forwarding argument for `node`.
/// Real-VM Printer & NAS nodes forward their dedicated service ports (CUPS/JetDirect or SMB/NFS)
/// alongside SSH and Web UI using `node.office_vm_ports()`.
pub fn build_mgmt_netdev_arg(node: &Node) -> String {
    if let Some(op) = node.office_vm_ports() {
        match node.kind {
            NodeKind::Printer => format!(
                "user,id=mgmt,hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:631,hostfwd=tcp:127.0.0.1:{}-:9100,hostfwd=tcp:127.0.0.1:{}-:80",
                op.ssh, op.web, op.service_primary, op.service_secondary
            ),
            NodeKind::Nas => format!(
                "user,id=mgmt,hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:445,hostfwd=tcp:127.0.0.1:{}-:2049",
                op.ssh, op.web, op.service_primary, op.service_secondary
            ),
            NodeKind::IpCamera => format!(
                "user,id=mgmt,hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:554,hostfwd=tcp:127.0.0.1:{}-:8080",
                op.ssh, op.web, op.service_primary, op.service_secondary
            ),
            NodeKind::IpPhone => format!(
                "user,id=mgmt,hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:5060,hostfwd=udp:127.0.0.1:{}-:5060,hostfwd=tcp:127.0.0.1:{}-:5061",
                op.ssh, op.web, op.service_primary, op.service_primary, op.service_secondary
            ),
            NodeKind::Fingerprint => format!(
                "user,id=mgmt,hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:4370,hostfwd=tcp:127.0.0.1:{}-:8080",
                op.ssh, op.web, op.service_primary, op.service_secondary
            ),
            _ => unreachable!("office_vm_ports only returns Some for Office devices"),
        }
    } else {
        let winbox_port = node.management_port();
        let ssh_port = winbox_port + 1;
        let web_port = winbox_port + 2;
        format!(
            "user,id=mgmt,hostfwd=tcp:127.0.0.1:{winbox_port}-:8291,hostfwd=tcp:127.0.0.1:{ssh_port}-:22,hostfwd=tcp:127.0.0.1:{web_port}-:80"
        )
    }
}

/// Generates an idempotent POSIX shell provisioning script for a Real-VM Printer or NAS guest.
/// Supports both Debian/Ubuntu (`apt-get`) and Alpine (`apk`) base images.
pub fn build_office_vm_provision_script(kind: NodeKind, node_name: &str) -> String {
    let host = sanitize_path_component(node_name).to_lowercase();
    match kind {
        NodeKind::Printer => format!(
            r#"#!/bin/sh
# Lab-ing Real-VM Network Printer Provisioning Script ({host})
set -eu
hostname "{host}" 2>/dev/null || true
mkdir -p /var/spool/lab-printer

if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y || true
    apt-get install -y cups cups-pdf socat python3 || true
    cupsctl --remote-admin --remote-any --share-printers 2>/dev/null || true
    systemctl enable --now cups 2>/dev/null || service cups start || true
    lpadmin -p LabPrinter -E -v cups-pdf:/ -m lsb/usr/cups-pdf/CUPS-PDF_opt.ppd 2>/dev/null || true
    lpoptions -d LabPrinter 2>/dev/null || true
elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache cups socat python3 || true
    rc-service cupsd start 2>/dev/null || cupsd || true
fi

# Start lightweight JetDirect RAW TCP 9100 spooler if port 9100 is not yet bound
if command -v socat >/dev/null 2>&1 && ! pgrep -f "TCP-LISTEN:9100" >/dev/null 2>&1; then
    nohup socat -u TCP-LISTEN:9100,reuseaddr,fork SYSTEM:'cat > /var/spool/lab-printer/job-$(date +%Y%m%d-%H%M%S)-$$.raw' >/var/log/jetdirect9100.log 2>&1 &
fi

# Expose a minimal HTTP status endpoint on port 80 if nothing is bound yet
if command -v python3 >/dev/null 2>&1 && ! pgrep -f "http.server 80" >/dev/null 2>&1; then
    nohup python3 -m http.server 80 --directory /var/spool/lab-printer >/var/log/printer-http.log 2>&1 &
fi
echo "[Lab-ing] Printer '{host}' ready: CUPS (:631), JetDirect RAW (:9100), Spool HTTP (:80)."
"#
        ),
        NodeKind::Nas => format!(
            r#"#!/bin/sh
# Lab-ing Real-VM NAS Storage Provisioning Script ({host})
set -eu
hostname "{host}" 2>/dev/null || true
mkdir -p /srv/nas

if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y || true
    apt-get install -y mdadm samba python3 || true
elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache mdadm e2fsprogs samba python3 || true
fi

# Auto-assemble 3-bay virtual RAID-5 (/dev/vdb, /dev/vdc, /dev/vdd) when attached by QEMU
if [ -b /dev/vdb ] && [ -b /dev/vdc ] && [ -b /dev/vdd ] && command -v mdadm >/dev/null 2>&1; then
    if [ ! -b /dev/md0 ]; then
        mdadm --assemble /dev/md0 /dev/vdb /dev/vdc /dev/vdd 2>/dev/null || \
        yes | mdadm --create /dev/md0 --level=5 --raid-devices=3 /dev/vdb /dev/vdc /dev/vdd
    fi
    if ! blkid /dev/md0 >/dev/null 2>&1; then
        mkfs.ext4 -F -L LABING_NAS /dev/md0
    fi
    mountpoint -q /srv/nas || mount /dev/md0 /srv/nas
fi

mkdir -p /srv/nas/public /srv/nas/backups /srv/nas/iso
chmod -R 0777 /srv/nas/public

# Configure Samba guest-accessible share on TCP 445
if [ -d /etc/samba ]; then
    cat > /etc/samba/smb.conf <<'EOF'
[global]
   workgroup = LABING
   server string = Lab-ing Real QEMU NAS
   security = user
   map to guest = Bad User
   dns proxy = no

[public]
   path = /srv/nas/public
   browsable = yes
   writable = yes
   guest ok = yes
   read only = no
   force user = root
EOF
    systemctl enable --now smbd 2>/dev/null || service smbd restart 2>/dev/null || smbd -D 2>/dev/null || true
fi

# Expose HTTP directory browser on port 80 if nothing is bound yet
if command -v python3 >/dev/null 2>&1 && ! pgrep -f "http.server 80" >/dev/null 2>&1; then
    nohup python3 -m http.server 80 --directory /srv/nas >/var/log/nas-http.log 2>&1 &
fi
echo "[Lab-ing] NAS '{host}' ready: RAID-5 (/srv/nas), Samba SMB (:445), HTTP (:80)."
"#
        ),
        NodeKind::IpCamera => format!(
            r#"#!/bin/sh
# Lab-ing Real-VM IP Camera / CCTV Provisioning Script ({host})
set -eu
hostname "{host}" 2>/dev/null || true
mkdir -p /srv/cctv

if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y || true
    apt-get install -y socat python3 ffmpeg || true
elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache socat python3 ffmpeg || true
fi

cat > /srv/cctv/status.json <<'EOF'
{{"device":"ip-camera","host":"{host}","rtsp_port":554,"onvif_port":8080,"status":"online"}}
EOF

if command -v socat >/dev/null 2>&1 && ! pgrep -f "TCP-LISTEN:554" >/dev/null 2>&1; then
    nohup socat -T 30 TCP-LISTEN:554,reuseaddr,fork EXEC:'/bin/sh -c "printf \"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY\r\n\r\n\""' >/var/log/cctv-rtsp.log 2>&1 &
fi

if command -v python3 >/dev/null 2>&1 && ! pgrep -f "http.server 8080" >/dev/null 2>&1; then
    nohup python3 -m http.server 8080 --directory /srv/cctv >/var/log/cctv-onvif.log 2>&1 &
fi
if command -v python3 >/dev/null 2>&1 && ! pgrep -f "http.server 80 " >/dev/null 2>&1; then
    nohup python3 -m http.server 80 --directory /srv/cctv >/var/log/cctv-http.log 2>&1 &
fi
echo "[Lab-ing] IP Camera '{host}' ready: RTSP (:554), ONVIF/HTTP (:8080), Web (:80)."
"#
        ),
        NodeKind::IpPhone => format!(
            r#"#!/bin/sh
# Lab-ing Real-VM VoIP / IP Phone Provisioning Script ({host})
set -eu
hostname "{host}" 2>/dev/null || true
mkdir -p /srv/voip

if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y || true
    apt-get install -y asterisk socat python3 || true
    systemctl enable --now asterisk 2>/dev/null || service asterisk start 2>/dev/null || true
elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache asterisk socat python3 || true
    rc-service asterisk start 2>/dev/null || true
fi

cat > /srv/voip/status.json <<'EOF'
{{"device":"ip-phone","host":"{host}","sip_port":5060,"sip_tls_port":5061,"status":"online"}}
EOF

if command -v socat >/dev/null 2>&1 && ! pgrep -f "UDP-LISTEN:5060" >/dev/null 2>&1 && ! pgrep -x asterisk >/dev/null 2>&1; then
    nohup socat -u UDP-LISTEN:5060,reuseaddr,fork SYSTEM:'cat >> /var/log/sip-rx.log' >/var/log/sip-udp.log 2>&1 &
fi

if command -v python3 >/dev/null 2>&1 && ! pgrep -f "http.server 80 " >/dev/null 2>&1; then
    nohup python3 -m http.server 80 --directory /srv/voip >/var/log/voip-http.log 2>&1 &
fi
echo "[Lab-ing] IP Phone '{host}' ready: SIP TCP/UDP (:5060), SIP TLS (:5061), Web (:80)."
"#
        ),
        NodeKind::Fingerprint => format!(
            r#"#!/bin/sh
# Lab-ing Real-VM Biometric Attendance Terminal Provisioning Script ({host})
set -eu
hostname "{host}" 2>/dev/null || true
mkdir -p /srv/attendance

if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y || true
    apt-get install -y python3 socat || true
elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache python3 socat || true
fi

cat > /srv/attendance/server.py <<'PYEOF'
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

LOGS = []

class Handler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/logs":
            return self._send(200, {{"logs": LOGS}})
        self._send(200, {{"device": "fingerprint", "host": "{host}", "port_biometric": 4370, "count": len(LOGS)}})

    def do_POST(self):
        if self.path == "/unlock":
            LOGS.append({{"event": "unlock"}})
            return self._send(200, {{"ok": True, "relay": "unlocked"}})
        self._send(404, {{"error": "not found"}})

HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
PYEOF

if command -v python3 >/dev/null 2>&1 && ! pgrep -f "/srv/attendance/server.py" >/dev/null 2>&1; then
    nohup python3 /srv/attendance/server.py >/var/log/attendance-api.log 2>&1 &
fi
if command -v socat >/dev/null 2>&1 && ! pgrep -f "TCP-LISTEN:4370" >/dev/null 2>&1; then
    nohup socat -u TCP-LISTEN:4370,reuseaddr,fork SYSTEM:'cat >> /var/log/biometric-4370.log' >/var/log/biometric.log 2>&1 &
fi
if command -v python3 >/dev/null 2>&1 && ! pgrep -f "http.server 80 " >/dev/null 2>&1; then
    nohup python3 -m http.server 80 --directory /srv/attendance >/var/log/attendance-http.log 2>&1 &
fi
echo "[Lab-ing] Fingerprint terminal '{host}' ready: Biometric (:4370), API (:8080), Web (:80)."
"#
        ),
        _ => format!("#!/bin/sh\necho 'Lab-ing Office VM ({host})'\n"),
    }
}

/// Generates NoCloud (`cidata`) `meta-data` and `user-data` files so Ubuntu/Alpine cloud images
/// automatically run the Lab-ing Printer or NAS provisioning script on first boot.
pub fn build_office_cloud_init_files(kind: NodeKind, node_name: &str, node_id: u32) -> (String, String) {
    let host = sanitize_path_component(node_name).to_lowercase();
    let script = build_office_vm_provision_script(kind, node_name);
    let indented_script: String = script
        .lines()
        .map(|l| format!("      {l}\n"))
        .collect();

    let meta_data = format!("instance-id: labing-{host}-{node_id}\nlocal-hostname: {host}\n");
    let user_data = format!(
        "#cloud-config\nhostname: {host}\nmanage_etc_hosts: true\nwrite_files:\n  - path: /usr/local/bin/labing-provision.sh\n    permissions: '0755'\n    content: |\n{indented_script}runcmd:\n  - [ sh, /usr/local/bin/labing-provision.sh ]\n"
    );
    (meta_data, user_data)
}

/// Ensures 3 thin sparse 2 GB qcow2 data disks exist for a Real-VM NAS (`bay1`..`bay3`).
fn ensure_nas_raid_disks(qemu_img_bin: &Path, vm_dir: &Path, node_id: u32) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::with_capacity(3);
    for bay in 1..=3 {
        let p = vm_dir.join(format!("node-{node_id}-bay{bay}.qcow2"));
        if !p.is_file() {
            let out = Command::new(qemu_img_bin)
                .args(["create", "-f", "qcow2", &p.to_string_lossy(), "2G"])
                .output()
                .map_err(|e| format!("Failed to create NAS virtual disk bay {bay}: {e}"))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                return Err(format!("qemu-img failed creating NAS bay {bay}: {err}"));
            }
        }
        paths.push(p);
    }
    Ok(paths)
}

/// Writes the provisioning script and attempts to build a NoCloud (`cidata`) seed ISO if
/// `xorriso`, `genisoimage`, `mkisofs`, or `cloud-localds` is installed on the host.
/// Returns `None` gracefully if no ISO tool is present so booting never fails.
fn ensure_office_seed_iso(vm_dir: &Path, node: &Node) -> Option<PathBuf> {
    let script_path = vm_dir.join(format!("node-{}-provision.sh", node.id));
    let script = build_office_vm_provision_script(node.kind, &node.name);
    let _ = fs::write(&script_path, script);

    let iso_path = vm_dir.join(format!("node-{}-seed.iso", node.id));
    if iso_path.is_file() {
        return Some(iso_path);
    }

    let seed_dir = vm_dir.join(format!("seed-{}", node.id));
    fs::create_dir_all(&seed_dir).ok()?;
    let (meta_data, user_data) = build_office_cloud_init_files(node.kind, &node.name, node.id);
    let meta_file = seed_dir.join("meta-data");
    let user_file = seed_dir.join("user-data");
    fs::write(&meta_file, meta_data).ok()?;
    fs::write(&user_file, user_data).ok()?;

    let status = if let Some(bin) = find_binary("xorriso", &[]) {
        Command::new(bin)
            .args([
                "-as",
                "mkisofs",
                "-output",
                &iso_path.to_string_lossy(),
                "-volid",
                "cidata",
                "-joliet",
                "-rock",
                &seed_dir.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()
    } else if let Some(bin) = find_binary("genisoimage", &[]).or_else(|| find_binary("mkisofs", &[])) {
        Command::new(bin)
            .args([
                "-output",
                &iso_path.to_string_lossy(),
                "-volid",
                "cidata",
                "-joliet",
                "-rock",
                &seed_dir.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()
    } else if let Some(bin) = find_binary("cloud-localds", &[]) {
        Command::new(bin)
            .args([
                iso_path.as_os_str(),
                user_file.as_os_str(),
                meta_file.as_os_str(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()
    } else {
        None
    };

    if status.map(|s| s.success()).unwrap_or(false) && iso_path.is_file() {
        Some(iso_path)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog_data::build_real_qemu_starter_lab;

    #[test]
    fn host_qemu_discovery_and_real_vm_boot() {
        let mut mgr = QemuRuntimeManager::new();
        assert!(mgr.host.qemu_bin.is_some(), "qemu-system-x86_64 should be detected");
        assert!(mgr.host.qemu_img_bin.is_some(), "qemu-img should be detected");
        assert!(!mgr.host.images.is_empty(), "at least one .qcow2 image should be discovered");

        // Strict image filtering check: PC should NEVER receive Firewall images
        for img in mgr.host.images_for_kind(NodeKind::Pc) {
            assert_eq!(img.kind, NodeKind::Pc);
        }
        for img in mgr.host.images_for_kind(NodeKind::Firewall) {
            assert_eq!(img.kind, NodeKind::Firewall);
        }

        // Desktop PC detection + VNC viewer detection
        let mut kali_pc = Node::new(9, "PC-Kali".into(), NodeKind::Pc, 0.0, 0.0, 1);
        kali_pc.vm_image_label = Some("Kali Linux Workstation".into());
        assert!(QemuRuntimeManager::is_desktop_node(&kali_pc));
        assert_eq!(vnc_tcp_port(9), 5919);
        assert!(mgr.host.detected_vnc_viewer.is_some());

        let mut lab = build_real_qemu_starter_lab(&mgr.host);
        lab.id = "unit-test-qemu-boot".to_string();
        // Use a dedicated high node ID so unit tests never collide with a user's live Lab-ing VM ports
        let mut node = lab.nodes[0].clone();
        node.id = 99;
        lab.nodes[0].id = 99;

        let msg = mgr.start_node(&lab, &node).expect("QEMU VM should start cleanly");
        assert!(msg.contains("Booted"), "unexpected start msg: {msg}");
        assert!(mgr.is_running(node.id));

        let mut connected = false;
        for _ in 0..20 {
            thread::sleep(Duration::from_millis(200));
            if let Some((lines, is_conn)) = mgr.serial_lines(node.id) {
                connected = is_conn;
                if connected && lines.len() > 2 {
                    break;
                }
            }
        }
        assert!(connected, "TCP serial proxy should connect to running QEMU VM");

        // Also verify multi-client serial proxy accepts external terminal connection
        let proxy_p = console_proxy_port(node.id);
        let client = TcpStream::connect(("127.0.0.1", proxy_p));
        assert!(client.is_ok(), "External terminal proxy port should accept connections");

        let _ = mgr.stop_node(node.id, false);
        assert!(!mgr.is_running(node.id));
        let _ = mgr.wipe_node_disk(&lab.id, node.id);
        let _ = fs::remove_dir_all(mgr.vm_lab_dir(&lab.id));
    }

    #[test]
    fn sanitize_path_and_backing_format() {
        assert_eq!(sanitize_path_component("../../etc/passwd"), "etcpasswd");
        assert_eq!(sanitize_path_component("   "), "default");
        assert_eq!(sanitize_path_component("lab-01_test"), "lab-01_test");
        assert_eq!(backing_format_for_image(Path::new("router.qcow2")), "qcow2");
        assert_eq!(backing_format_for_image(Path::new("vm.VMDK")), "vmdk");
        assert_eq!(backing_format_for_image(Path::new("disk.img")), "raw");
    }

    #[test]
    fn ansi_stripper_handles_csi_and_osc_bel_sequences() {
        let mut st = AnsiStripState::Normal;
        let mut out = VecDeque::new();
        let mut part = String::new();
        let input = b"\x1b]0;Window Title\x07\x1b[1;32m[admin@R1]\x1b[0m > \x1b]2;Title2\x1b\\ok\r\n";
        strip_ansi_into_lines(input, &mut st, &mut out, &mut part);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0], "[admin@R1] > ok");
    }

    #[test]
    fn decode_ipv4_respects_variable_ihl() {
        // Ethernet (14) + IPv4 with IHL=6 (24 bytes, 4 bytes options) + TCP header (4 bytes src/dst port)
        let mut pkt = vec![0u8; 14 + 24 + 4];
        pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        pkt[14] = 0x46; // version 4, IHL = 6 (24 bytes)
        pkt[23] = 6; // TCP
        pkt[26..30].copy_from_slice(&[10, 0, 0, 1]);
        pkt[30..34].copy_from_slice(&[10, 0, 0, 2]);
        // TCP src=44321, dst=80 starting at byte 14 + 24 = 38
        pkt[38..40].copy_from_slice(&44321u16.to_be_bytes());
        pkt[40..42].copy_from_slice(&80u16.to_be_bytes());

        let frame = decode_ethernet_frame(1, 0.5, &pkt);
        assert_eq!(frame.proto, "TCP");
        assert_eq!(frame.src, "10.0.0.1");
        assert_eq!(frame.dst, "10.0.0.2");
        assert!(frame.info.contains("44321") && frame.info.contains("80"));
    }

    #[test]
    fn real_vm_office_printer_and_nas_mode_ports_and_provisioning() {
        // Built-in Printer & NAS stay non-VM when vm_image_path is None
        let prt_builtin = Node::new(20, "PRT1".into(), NodeKind::Printer, 0.0, 0.0, 1);
        let nas_builtin = Node::new(21, "NAS1".into(), NodeKind::Nas, 0.0, 0.0, 2);
        let cam_builtin = Node::new(22, "CAM1".into(), NodeKind::IpCamera, 0.0, 0.0, 1);
        assert!(!QemuRuntimeManager::is_vm_node(&prt_builtin));
        assert!(!QemuRuntimeManager::is_vm_node(&nas_builtin));
        assert!(!QemuRuntimeManager::is_vm_node(&cam_builtin));

        // Real-VM Printer forwards :22, :631 (CUPS), :9100 (JetDirect), :80
        let mut prt_vm = prt_builtin.clone();
        prt_vm.vm_image_path = Some("/tmp/ubuntu.qcow2".into());
        assert!(QemuRuntimeManager::is_vm_node(&prt_vm));
        let prt_netdev = build_mgmt_netdev_arg(&prt_vm);
        assert!(prt_netdev.contains("-:22"));
        assert!(prt_netdev.contains("-:631"));
        assert!(prt_netdev.contains("-:9100"));
        assert!(prt_netdev.contains("-:80"));

        // Real-VM NAS forwards :22, :80, :445 (SMB), :2049 (NFS)
        let mut nas_vm = nas_builtin.clone();
        nas_vm.vm_image_path = Some("/tmp/ubuntu.qcow2".into());
        assert!(QemuRuntimeManager::is_vm_node(&nas_vm));
        let nas_netdev = build_mgmt_netdev_arg(&nas_vm);
        assert!(nas_netdev.contains("-:22"));
        assert!(nas_netdev.contains("-:80"));
        assert!(nas_netdev.contains("-:445"));
        assert!(nas_netdev.contains("-:2049"));

        // Provisioning script & cloud-init NoCloud files
        let prt_script = build_office_vm_provision_script(NodeKind::Printer, "Office-Printer 1");
        assert!(prt_script.contains("cups"));
        assert!(prt_script.contains("TCP-LISTEN:9100"));
        let nas_script = build_office_vm_provision_script(NodeKind::Nas, "Core-NAS");
        assert!(nas_script.contains("mdadm"));
        assert!(nas_script.contains("/dev/vdb /dev/vdc /dev/vdd"));
        assert!(nas_script.contains("smb.conf"));
        let (meta, user) = build_office_cloud_init_files(NodeKind::Nas, "Core-NAS", 21);
        assert!(meta.contains("local-hostname: core-nas"));
        assert!(user.starts_with("#cloud-config\n"));
        assert!(user.contains("/usr/local/bin/labing-provision.sh"));

        // Filename inference + images_for_office_vm compatibility ordering
        assert_eq!(infer_kind_from_filename(Path::new("cups-printer.qcow2")), NodeKind::Printer);
        assert_eq!(infer_kind_from_filename(Path::new("truenas-scale.qcow2")), NodeKind::Nas);
        assert_eq!(infer_kind_from_filename(Path::new("cctv-nvr.qcow2")), NodeKind::IpCamera);
        assert_eq!(infer_kind_from_filename(Path::new("asterisk-pbx.qcow2")), NodeKind::IpPhone);
        assert_eq!(infer_kind_from_filename(Path::new("zkteco-attendance.qcow2")), NodeKind::Fingerprint);

        // Real-VM IP Camera, IP Phone (TCP+UDP SIP), and Fingerprint port forwarding + scripts
        let mut cam_vm = cam_builtin.clone();
        cam_vm.vm_image_path = Some("/tmp/ubuntu.qcow2".into());
        assert!(QemuRuntimeManager::is_vm_node(&cam_vm));
        let cam_netdev = build_mgmt_netdev_arg(&cam_vm);
        assert!(cam_netdev.contains("-:554") && cam_netdev.contains("-:8080"));
        assert!(build_office_vm_provision_script(NodeKind::IpCamera, "CAM-Lobby").contains("TCP-LISTEN:554"));

        let mut phone_vm = Node::new(23, "SIP1".into(), NodeKind::IpPhone, 0.0, 0.0, 1);
        phone_vm.vm_image_path = Some("/tmp/ubuntu.qcow2".into());
        assert!(QemuRuntimeManager::is_vm_node(&phone_vm));
        let phone_netdev = build_mgmt_netdev_arg(&phone_vm);
        assert!(phone_netdev.contains("hostfwd=tcp:") && phone_netdev.contains("hostfwd=udp:") && phone_netdev.contains("-:5060"));
        assert!(build_office_vm_provision_script(NodeKind::IpPhone, "PBX1").contains("asterisk"));

        let mut fp_vm = Node::new(24, "FP1".into(), NodeKind::Fingerprint, 0.0, 0.0, 1);
        fp_vm.vm_image_path = Some("/tmp/ubuntu.qcow2".into());
        assert!(QemuRuntimeManager::is_vm_node(&fp_vm));
        let fp_netdev = build_mgmt_netdev_arg(&fp_vm);
        assert!(fp_netdev.contains("-:4370") && fp_netdev.contains("-:8080"));
        assert!(build_office_vm_provision_script(NodeKind::Fingerprint, "Door1").contains("/unlock"));

        let host = HostQemuInfo {
            qemu_bin: None,
            qemu_img_bin: None,
            qemu_version: String::new(),
            kvm_available: false,
            detected_terminal: None,
            detected_vnc_viewer: None,
            detected_shell: "/bin/sh".into(),
            has_socat: false,
            has_file_picker: false,
            data_dir: PathBuf::from("/tmp"),
            images: vec![
                DiscoveredImage {
                    id: "srv-1".into(),
                    label: "Ubuntu Server".into(),
                    kind: NodeKind::Server,
                    version: "24.04".into(),
                    path: PathBuf::from("/tmp/ubuntu.qcow2"),
                    size_mb: 600,
                    nic_model: "virtio-net-pci".into(),
                    disk_if: "virtio".into(),
                    recommended_ram_mb: 512,
                    recommended_cpus: 2,
                    recommended_ports: 2,
                    source_note: "test".into(),
                },
                DiscoveredImage {
                    id: "nas-1".into(),
                    label: "OpenMediaVault".into(),
                    kind: NodeKind::Nas,
                    version: "7".into(),
                    path: PathBuf::from("/tmp/omv.qcow2"),
                    size_mb: 900,
                    nic_model: "virtio-net-pci".into(),
                    disk_if: "virtio".into(),
                    recommended_ram_mb: 512,
                    recommended_cpus: 2,
                    recommended_ports: 2,
                    source_note: "test".into(),
                },
                DiscoveredImage {
                    id: "fw-1".into(),
                    label: "OPNsense".into(),
                    kind: NodeKind::Firewall,
                    version: "24".into(),
                    path: PathBuf::from("/tmp/opnsense.qcow2"),
                    size_mb: 1000,
                    nic_model: "e1000".into(),
                    disk_if: "virtio".into(),
                    recommended_ram_mb: 1024,
                    recommended_cpus: 2,
                    recommended_ports: 4,
                    source_note: "test".into(),
                },
            ],
        };
        let nas_imgs = host.images_for_office_vm(NodeKind::Nas);
        assert_eq!(nas_imgs.len(), 2);
        // Dedicated NAS image must come first, followed by Linux Server base image (Firewall excluded)
        assert_eq!(nas_imgs[0].id, "nas-1");
        assert_eq!(nas_imgs[1].id, "srv-1");
    }

    #[test]
    fn l2_fabric_sync_applies_rf_distance_shaping_to_wireless_links() {
        use crate::model::{LabMode, RfBand, RfWall, RfWallMaterial};
        let mgr = QemuRuntimeManager::new();
        let mut lab = Lab::empty("rf-fab".into(), "RF Fabric Test".into(), String::new());
        lab.mode = LabMode::RealQemu;
        lab.rf_cfg.enabled = true;
        lab.rf_cfg.scale_m_per_100px = 5.0;

        let ap = lab.add_node("AP1".into(), NodeKind::WifiAp, 0.0, 0.0, 2, 128, 1);
        let pc = lab.add_node("PC1".into(), NodeKind::Pc, 80.0, 0.0, 1, 256, 1);
        if let Some(n) = lab.node_mut(ap) {
            n.rf.radio_enabled = true;
            n.rf.band = RfBand::Band5;
            n.rf.tx_power_dbm = 20.0;
        }
        if let Some(n) = lab.node_mut(pc) {
            n.rf.radio_enabled = true;
            n.rf.band = RfBand::Band5;
        }
        let _lid = lab.add_link(ap, "ether1".into(), pc, "eth1".into()).unwrap();

        // Close range: high MCS bandwidth, UP
        mgr.sync_fabric(&lab);
        let close_rule = mgr.fabric.lock().unwrap().links[0].clone();
        assert!(close_rule.up);
        assert!(close_rule.bandwidth_mbps > 60.0);

        // Move PC far out of Wi-Fi range + Concrete walls -> link drops in L2Fabric!
        lab.node_mut(pc).unwrap().x = 3000.0;
        lab.rf_cfg.walls.push(RfWall {
            id: 1,
            x1: 500.0,
            y1: -100.0,
            x2: 500.0,
            y2: 100.0,
            material: RfWallMaterial::Concrete,
            floor: 0,
        });
        mgr.sync_fabric(&lab);
        let far_rule = mgr.fabric.lock().unwrap().links[0].clone();
        assert!(!far_rule.up, "Out-of-range Wi-Fi client should drop in L2Fabric");
        assert_eq!(far_rule.bandwidth_mbps, 0.0);
    }
}
