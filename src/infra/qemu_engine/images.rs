//! Host QEMU/KVM capability discovery, appliance image scanner, and async desktop file picker.

#[allow(unused_imports)]
use crate::domain::model::{Lab, Node, NodeKind, PacketFrame, QemuMgmtNicMode};
#[allow(unused_imports)]
use crate::infra::pcap_capture::{
    wrap_ethernet_as_wifi_radiotap, CaptureEncapsulation, CaptureTarget, FabricCaptureSink,
    RawCapturedPacket,
};
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use serde::{Deserialize, Serialize};
#[allow(unused_imports)]
use std::cmp::Reverse;
#[allow(unused_imports)]
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
#[allow(unused_imports)]
use std::fs;
#[allow(unused_imports)]
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
#[allow(unused_imports)]
use std::net::{TcpListener, TcpStream, UdpSocket};
#[allow(unused_imports)]
use std::os::unix::net::UnixStream;
#[allow(unused_imports)]
use std::path::{Path, PathBuf};
#[allow(unused_imports)]
use std::process::{Child, Command, Stdio};
#[allow(unused_imports)]
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
#[allow(unused_imports)]
use std::thread::{self, JoinHandle};
#[allow(unused_imports)]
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

pub(super) fn backing_format_for_image(path: &Path) -> &'static str {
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
    pub nested_kvm_enabled: bool,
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
        let nested_kvm_enabled = kvm_available && detect_nested_kvm();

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
            nested_kvm_enabled,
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
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("iso"))
        {
            return Err(
                "Installer .iso files are CD-ROMs, not VM hard disks. Create a Blank .qcow2 below and attach this .iso in the node's Installer ISO field."
                    .to_string(),
            );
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

        let (nic_model, disk_if, rec_ram, rec_cpus, rec_ports) = default_hw_for_image(&path, kind);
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

    /// Creates a brand-new thin-provisioned `.qcow2` disk in `~/.local/share/lab-ing/images/`
    /// using `qemu-img create -f qcow2` and immediately registers it for Real QEMU VMs (e.g. Proxmox VE / VyOS ISO install).
    pub fn create_blank_qcow2(
        &mut self,
        raw_name: &str,
        size_gb: u32,
        kind: NodeKind,
    ) -> Result<DiscoveredImage, String> {
        let qemu_img_bin = self
            .qemu_img_bin
            .clone()
            .ok_or_else(|| "qemu-img was not found on this machine.".to_string())?;
        let trimmed = raw_name.trim().trim_end_matches(".qcow2").trim_end_matches(".QCOW2");
        if trimmed.is_empty() {
            return Err("Enter a disk filename (e.g. proxmox-ve-32g).".to_string());
        }
        let safe = sanitize_path_component(trimmed);
        let gb = size_gb.clamp(1, 512);
        let images_dir = self.data_dir.join("images");
        fs::create_dir_all(&images_dir)
            .map_err(|e| format!("Failed creating images directory: {e}"))?;
        let target = images_dir.join(format!("{safe}.qcow2"));
        if target.exists() {
            return Err(format!(
                "Disk '{}' already exists. Choose a different name.",
                target.file_name().and_then(|s| s.to_str()).unwrap_or("disk.qcow2")
            ));
        }

        let out = Command::new(&qemu_img_bin)
            .args([
                "create",
                "-f",
                "qcow2",
                &target.to_string_lossy(),
                &format!("{gb}G"),
            ])
            .output()
            .map_err(|e| format!("Failed running qemu-img: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("qemu-img create failed: {err}"));
        }

        let added = self.add_custom_image(&target.to_string_lossy(), kind)?;
        Ok(added)
    }

    /// Returns true if `path` resides inside Lab-ing's own managed `~/.local/share/lab-ing/images/` directory.
    pub fn is_managed_local_image(&self, path: &Path) -> bool {
        path.starts_with(self.data_dir.join("images"))
    }

    /// Returns true if `img` can be removed from the catalog (everything except read-only `/var/lib/silab/images`).
    pub fn can_remove_image(&self, img: &DiscoveredImage) -> bool {
        img.source_note != "Host image library"
    }

    /// Removes a user-added or locally-created image from the catalog.
    /// Only deletes the underlying file when `delete_local_file` is true AND the file lives inside
    /// `~/.local/share/lab-ing/images/` — external uploaded files and `/var/lib/silab/images/` are never deleted.
    pub fn remove_image(&mut self, id: &str, delete_local_file: bool) -> Result<String, String> {
        let idx = self
            .images
            .iter()
            .position(|i| i.id == id)
            .ok_or_else(|| format!("Image '{id}' not found."))?;
        if !self.can_remove_image(&self.images[idx]) {
            return Err("Host image library (/var/lib/silab/images) entries are read-only.".to_string());
        }
        let removed = self.images.remove(idx);
        if let Err(err) = save_persisted_custom_images(&self.data_dir, &self.images) {
            self.images.insert(idx, removed);
            return Err(format!("Failed updating custom image list: {err}"));
        }
        if delete_local_file && self.is_managed_local_image(&removed.path) {
            if removed.path.is_file() {
                if let Err(err) = fs::remove_file(&removed.path) {
                    return Err(format!(
                        "Removed from list, but failed deleting file {}: {err}",
                        removed.path.display()
                    ));
                }
            }
            let fname = removed
                .path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&removed.label);
            Ok(format!("Deleted local disk '{fname}'."))
        } else {
            Ok(format!(
                "Removed '{}' from list (original file kept on disk).",
                removed.label
            ))
        }
    }

    /// Strict image filter: returns ONLY images relevant to `kind` (with Proxmox VE matching `Proxmox` or Proxmox-named `Server` disks).
    pub fn images_for_kind(&self, kind: NodeKind) -> Vec<&DiscoveredImage> {
        if kind == NodeKind::Proxmox {
            let mut out: Vec<&DiscoveredImage> = self
                .images
                .iter()
                .filter(|i| {
                    i.kind == NodeKind::Proxmox
                        || i.label.to_ascii_lowercase().contains("proxmox")
                        || i.label.to_ascii_lowercase().contains("pve")
                })
                .collect();
            for img in &self.images {
                if img.kind == NodeKind::Server && !out.iter().any(|e| e.path == img.path) {
                    out.push(img);
                }
            }
            return out;
        }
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
    } else if lower.contains("iosl2")
        || lower.contains("veos")
        || lower.contains("ceos")
        || lower.contains("arista")
        || lower.contains("switch")
        || lower.contains("ce6800")
    {
        NodeKind::Switch
    } else if lower.contains("vyos")
        || lower.contains("frr")
        || lower.contains("quagga")
        || lower.contains("bird")
        || lower.contains("junos")
        || lower.contains("chr")
        || lower.contains("routeros")
    {
        NodeKind::Router
    } else if lower.contains("openwrt")
        || lower.contains("wifi")
        || lower.contains("-ap")
        || lower.starts_with("ap")
    {
        NodeKind::WifiAp
    } else if lower.contains("proxmox")
        || lower.contains("pve")
        || lower.contains("ubuntu")
        || lower.contains("debian")
        || lower.contains("alpine")
        || lower.contains("server")
        || lower.contains("centos")
    {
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

fn detect_nested_kvm() -> bool {
    for p in [
        "/sys/module/kvm_intel/parameters/nested",
        "/sys/module/kvm_amd/parameters/nested",
    ] {
        if let Ok(val) = fs::read_to_string(p) {
            let t = val.trim();
            if t.eq_ignore_ascii_case("y") || t == "1" {
                return true;
            }
        }
    }
    false
}

/// Returns true when `node` is configured as a Real QEMU Proxmox VE hypervisor VM.
pub fn is_proxmox_node(node: &Node) -> bool {
    if node.is_docker_node() || node.is_builtin_office() {
        return false;
    }
    if node.kind == NodeKind::Proxmox {
        return true;
    }
    let hay = format!(
        "{} {} {} {} {}",
        node.name,
        node.os_version,
        node.vm_image_label.as_deref().unwrap_or(""),
        node.vm_image_path.as_deref().unwrap_or(""),
        node.qemu_iso_path.as_deref().unwrap_or("")
    )
    .to_ascii_lowercase();
    hay.contains("proxmox") || hay.contains("pve-") || hay.contains("-pve") || hay.contains("/pve")
}

/// Returns per-image smart QEMU hardware defaults (NIC, Disk Bus, RAM, vCPU, Ports) based on filename + kind.
pub fn default_hw_for_image(path: &Path, kind: NodeKind) -> (&'static str, &'static str, u32, u8, usize) {
    let lower = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if lower.contains("proxmox") || lower.contains("pve") {
        ("virtio-net-pci", "virtio", 4096, 2, 4)
    } else if lower.contains("veos") || lower.contains("arista") {
        ("e1000", "ide", 2048, 2, 8)
    } else if lower.contains("vyos") {
        ("virtio-net-pci", "virtio", 512, 1, 4)
    } else if lower.contains("frr") {
        ("virtio-net-pci", "virtio", 256, 1, 4)
    } else if lower.contains("alpine") {
        let ports = if kind == NodeKind::Router {
            4
        } else if kind == NodeKind::Switch {
            8
        } else {
            2
        };
        ("virtio-net-pci", "virtio", 256, 1, ports)
    } else {
        default_hw_for_kind(kind)
    }
}

/// Searches beside an Arista vEOS disk image and standard Lab-ing image directories for `Aboot*.iso`.
pub fn find_aboot_iso_near(image_path: &Path, data_dir: &Path) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(parent) = image_path.parent() {
        dirs.push(parent.to_path_buf());
    }
    dirs.push(data_dir.join("images"));
    dirs.push(PathBuf::from("/var/lib/silab/images/arista"));
    dirs.push(PathBuf::from("/var/lib/silab/images/veos"));

    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let lower = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if lower.ends_with(".iso") && lower.contains("aboot") {
                return Some(p);
            }
        }
    }
    None
}

pub(super) fn default_hw_for_kind(kind: NodeKind) -> (&'static str, &'static str, u32, u8, usize) {
    match kind {
        NodeKind::Router => ("virtio-net-pci", "virtio", 256, 1, 4),
        NodeKind::Switch => ("e1000", "virtio", 512, 1, 8),
        NodeKind::WifiAp => ("virtio-net-pci", "virtio", 128, 1, 2),
        NodeKind::Server => ("virtio-net-pci", "virtio", 512, 2, 2),
        NodeKind::Proxmox => ("virtio-net-pci", "virtio", 4096, 2, 4),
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
        let (nic, dif, ram, cpus, ports) = default_hw_for_image(&p, kind);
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
        ("vyos/vyos.qcow2", "VyOS Router", NodeKind::Router, "1.4 LTS", "virtio-net-pci", "virtio", 512, 1, 4),
        ("vyos/vyos.iso", "VyOS Rolling Live ISO", NodeKind::Router, "Rolling", "virtio-net-pci", "virtio", 512, 1, 4),
        ("frr/frr.qcow2", "FRRouting Appliance", NodeKind::Router, "10.0", "virtio-net-pci", "virtio", 256, 1, 4),
        ("arista/veos.qcow2", "Arista vEOS Switch", NodeKind::Switch, "4.31", "e1000", "ide", 2048, 2, 8),
        ("arista/vEOS-lab.vmdk", "Arista vEOS Switch", NodeKind::Switch, "4.31", "e1000", "ide", 2048, 2, 8),
        ("veos/vEOS-lab.vmdk", "Arista vEOS Switch", NodeKind::Switch, "4.31", "e1000", "ide", 2048, 2, 8),
        ("alpine/alpine-router.qcow2", "Alpine Linux Router", NodeKind::Router, "3.20", "virtio-net-pci", "virtio", 256, 1, 4),
        ("alpine/alpine.qcow2", "Alpine Linux Server", NodeKind::Server, "3.20", "virtio-net-pci", "virtio", 256, 1, 2),
        ("proxmox/proxmox.qcow2", "Proxmox VE Hypervisor", NodeKind::Server, "PVE 8", "virtio-net-pci", "virtio", 4096, 2, 4),
        ("proxmox/proxmox-ve.qcow2", "Proxmox VE Hypervisor", NodeKind::Server, "PVE 8", "virtio-net-pci", "virtio", 4096, 2, 4),
        ("proxmox/pve.qcow2", "Proxmox VE Hypervisor", NodeKind::Server, "PVE 8", "virtio-net-pci", "virtio", 4096, 2, 4),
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
    AddNodeIso,
    EditEngineIso,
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
        let is_iso_pick = matches!(
            context,
            FilePickerContext::AddNodeIso | FilePickerContext::EditEngineIso
        );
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
                } else if is_iso_pick {
                    Command::new(&picker_cmd.1)
                        .args([
                            "--file-selection",
                            "--title=Lab-ing — Select Boot / Installer ISO",
                            "--file-filter=ISO Images (*.iso) | *.iso",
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
            } else if is_iso_pick {
                Command::new(&picker_cmd.1)
                    .args([
                        "--getopenfilename",
                        ".",
                        "*.iso | ISO Images",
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
