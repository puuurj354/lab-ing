use crate::model::{Lab, Node, NodeKind, PacketFrame, QemuMgmtNicMode};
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

fn default_hw_for_kind(kind: NodeKind) -> (&'static str, &'static str, u32, u8, usize) {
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

/// Per-port VLAN & admin state for L2Fabric transparent bridges/switches.
#[derive(Debug, Clone)]
pub struct FabricPortVlan {
    pub name: String,
    pub enabled: bool,
    pub vlan_id: Option<u16>,
    pub tagged: bool,
}

/// GPON optical & provisioning data-plane role inside `L2Fabric`.
#[derive(Debug, Clone)]
pub enum FabricPonRole {
    /// OLT bridges uplink Ethernet (MikroTik CHR BNG / Router / Switch) <-> PON ports when powered on.
    Olt { running: bool },
    /// Passive Optical Splitter: forwards OLT <-> ONU without reflecting ONU1 directly to ONU2.
    Splitter { upstream_ports: Vec<usize> },
    /// GPON ONU OMCI Gate + IEEE 802.1Q Service VLAN Bridge.
    Onu {
        data_plane_up: bool,
        pon_port_idx: Option<usize>,
        service_vlan: Option<u16>,
        vlan_tagged_lan: bool,
        rate_limit_mbps: f32,
    },
}

/// L2Fabric node descriptor distinguishing Managed 802.1Q Switches, GPON OLT/Splitter/ONU, and dumb Hubs.
#[derive(Debug, Clone)]
pub struct FabricL2Node {
    pub is_managed_switch: bool,
    pub ports: Vec<FabricPortVlan>,
    pub pon_role: Option<FabricPonRole>,
}

/// Learned CAM/FDB entry inside a Managed Virtual Switch.
#[derive(Debug, Clone)]
pub struct FabricMacEntry {
    pub mac: [u8; 6],
    pub port_idx: usize,
    pub port_name: String,
    pub vlan_id: u16,
    pub last_seen_s: f32,
}

/// Resolved destination delivery emitted by `forward_l2_fabric_frame`.
#[derive(Debug, Clone)]
pub struct ResolvedFabricEgress {
    pub dst_node: u32,
    pub dst_port_idx: usize,
    pub delay_ms: u32,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    pub bandwidth_mbps: f32,
    pub payload: Vec<u8>,
}

const MAC_AGING_SECS: f32 = 300.0;
const MAC_TABLE_MAX_ENTRIES: usize = 512;
const DEFAULT_FABRIC_MTU: u16 = 1500;

/// Shared live topology snapshot consumed by the in-process L2 UDP Ethernet Fabric thread.
#[derive(Debug, Clone)]
pub struct FabricLinkRule {
    pub link_id: u32,
    pub a_node: u32,
    pub a_port_idx: usize,
    pub b_node: u32,
    pub b_port_idx: usize,
    pub up: bool,
    pub delay_ms: u32,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    /// Effective link bandwidth in Mbps (incorporates both manual Link Quality cap and live Wi-Fi RF MCS).
    pub bandwidth_mbps: f32,
    /// Maximum L3 payload size in bytes (excluding Ethernet/802.1Q header).
    pub mtu: u16,
}

impl Default for FabricLinkRule {
    fn default() -> Self {
        Self {
            link_id: 0,
            a_node: 0,
            a_port_idx: 0,
            b_node: 0,
            b_port_idx: 0,
            up: false,
            delay_ms: 0,
            jitter_ms: 0.0,
            loss_pct: 0.0,
            bandwidth_mbps: 1000.0,
            mtu: DEFAULT_FABRIC_MTU,
        }
    }
}

#[derive(Default)]
pub struct FabricShared {
    pub links: Arc<Vec<FabricLinkRule>>,
    pub l2_nodes: Arc<HashMap<u32, FabricL2Node>>,
    pub switch_mac_tables: HashMap<u32, HashMap<(u16, [u8; 6]), FabricMacEntry>>,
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
    carrier_states: Mutex<HashMap<(u32, usize), bool>>,
    fabric_started_at: Instant,
}

impl QemuRuntimeManager {
    pub fn new() -> Self {
        Self {
            host: HostQemuInfo::detect(),
            active_account: "admin".to_string(),
            vms: HashMap::new(),
            fabric: Arc::new(Mutex::new(FabricShared::default())),
            carrier_states: Mutex::new(HashMap::new()),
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

    pub fn has_node_overlay_disk(&self, lab_id: &str, node_id: u32) -> bool {
        self.vm_lab_dir(lab_id)
            .join(format!("node-{node_id}.qcow2"))
            .is_file()
    }

    /// Flattens a stopped VM's overlay disk (`node-<id>.qcow2`) into a standalone reusable base image
    /// in `~/.local/share/lab-ing/images/` and registers it in the VM Disk catalog.
    pub fn export_node_disk_as_base_image(
        &mut self,
        lab_id: &str,
        node: &Node,
    ) -> Result<DiscoveredImage, String> {
        if self.is_running(node.id) {
            return Err(format!(
                "Stop '{}' first before saving its disk as a reusable base image.",
                node.name
            ));
        }
        let qemu_img_bin = self
            .host
            .qemu_img_bin
            .clone()
            .ok_or_else(|| "qemu-img was not found on this machine.".to_string())?;
        let overlay = self.vm_lab_dir(lab_id).join(format!("node-{}.qcow2", node.id));
        if !overlay.is_file() {
            return Err(format!(
                "No installed disk found for '{}' yet. Boot the VM and install the OS first.",
                node.name
            ));
        }

        let images_dir = self.host.data_dir.join("images");
        fs::create_dir_all(&images_dir)
            .map_err(|e| format!("Failed creating images directory: {e}"))?;
        let base_stem = format!("{}-installed", sanitize_path_component(&node.name.to_ascii_lowercase()));
        let mut target = images_dir.join(format!("{base_stem}.qcow2"));
        let mut suffix = 2u32;
        while target.exists() {
            target = images_dir.join(format!("{base_stem}-{suffix}.qcow2"));
            suffix += 1;
        }

        let out = Command::new(&qemu_img_bin)
            .args([
                "convert",
                "-O",
                "qcow2",
                &overlay.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .output()
            .map_err(|e| format!("Failed running qemu-img convert: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let _ = fs::remove_file(&target);
            return Err(format!("qemu-img convert failed: {err}"));
        }

        self.host
            .add_custom_image(&target.to_string_lossy(), node.kind)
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
        {
            let Ok(mut shared) = self.fabric.lock() else {
                return;
            };
            let pon_paths = crate::pro_tools::compute_pon_paths_for_lab(lab, 1490);
            let splitter_upstreams = compute_splitter_upstream_ports(lab);

            let l2_nodes: HashMap<u32, FabricL2Node> = lab
                .nodes
                .iter()
                .filter(|n| {
                    (n.kind.is_l2_transparent() && n.vm_image_path.is_none())
                        || n.kind == NodeKind::Olt
                })
                .map(|n| {
                    let ports = n
                        .interfaces
                        .iter()
                        .map(|iface| FabricPortVlan {
                            name: iface.name.clone(),
                            enabled: iface.enabled,
                            vlan_id: iface.vlan_id,
                            tagged: iface.vlan_tagged,
                        })
                        .collect();
                    let pon_role = match n.kind {
                        NodeKind::Olt => Some(FabricPonRole::Olt {
                            running: n.state == crate::model::NodeState::Running,
                        }),
                        NodeKind::Splitter => Some(FabricPonRole::Splitter {
                            upstream_ports: splitter_upstreams
                                .get(&n.id)
                                .cloned()
                                .unwrap_or_default(),
                        }),
                        NodeKind::Onu => {
                            let matched = pon_paths
                                .iter()
                                .find(|pt| pt.onu_id == n.id && pt.data_plane_up)
                                .or_else(|| pon_paths.iter().find(|pt| pt.onu_id == n.id));
                            Some(match matched {
                                Some(pt) => FabricPonRole::Onu {
                                    data_plane_up: pt.data_plane_up,
                                    pon_port_idx: pt.onu_pon_port_idx,
                                    service_vlan: pt.service_vlan,
                                    vlan_tagged_lan: pt.vlan_tagged_lan,
                                    rate_limit_mbps: pt.rate_limit_mbps.max(1) as f32,
                                },
                                None => FabricPonRole::Onu {
                                    data_plane_up: false,
                                    pon_port_idx: None,
                                    service_vlan: n.pon.lan_vlan,
                                    vlan_tagged_lan: false,
                                    rate_limit_mbps: 1000.0,
                                },
                            })
                        }
                        _ => None,
                    };
                    (
                        n.id,
                        FabricL2Node {
                            is_managed_switch: n.kind == NodeKind::Switch,
                            ports,
                            pon_role,
                        },
                    )
                })
                .collect();
            shared
                .switch_mac_tables
                .retain(|sw_id, _| l2_nodes.get(sw_id).is_some_and(|n| n.is_managed_switch));
            shared.l2_nodes = Arc::new(l2_nodes);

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
                        up: l.up
                            && na.interfaces[a_idx].enabled
                            && nb.interfaces[b_idx].enabled
                            && eff.bandwidth_mbps > 0.05
                            && eff.loss_pct < 99.9,
                        delay_ms: eff.delay_ms,
                        jitter_ms: eff.jitter_ms,
                        loss_pct: eff.loss_pct,
                        bandwidth_mbps: eff.bandwidth_mbps,
                        mtu: l.impairment.mtu.clamp(576, 9216),
                    })
                })
                .collect();
            shared.links = Arc::new(links);
        }
        self.sync_qmp_carriers(lab);
    }

    /// Computes whether a QEMU guest data port should report physical link carrier UP.
    pub fn desired_port_carrier(lab: &Lab, node: &Node, port_idx: usize) -> bool {
        let Some(iface) = node.interfaces.get(port_idx) else {
            return false;
        };
        if !iface.enabled {
            return false;
        }
        let Some(link) = lab.links.iter().find(|l| {
            (l.a_node == node.id && l.a_port == iface.name)
                || (l.b_node == node.id && l.b_port == iface.name)
        }) else {
            return false;
        };
        if !link.up {
            return false;
        }
        let eff = crate::pro_tools::effective_link_physics(lab, link);
        if eff.bandwidth_mbps <= 0.05 || eff.loss_pct >= 99.9 {
            return false;
        }
        let (peer_id, peer_port) = if link.a_node == node.id && link.a_port == iface.name {
            (link.b_node, link.b_port.as_str())
        } else {
            (link.a_node, link.a_port.as_str())
        };
        let Some(peer) = lab.node(peer_id) else {
            return false;
        };
        if peer.interface(peer_port).is_some_and(|pi| !pi.enabled) {
            return false;
        }
        if peer.kind == NodeKind::Onu {
            return peer.state == crate::model::NodeState::Running && peer.pon.power_adapter_on;
        }
        if peer.kind == NodeKind::Olt {
            return peer.state == crate::model::NodeState::Running;
        }
        let peer_always_on = peer.kind == NodeKind::Internet
            || (peer.kind.is_l2_transparent() && peer.vm_image_path.is_none());
        peer_always_on || peer.state == crate::model::NodeState::Running
    }

    /// Reconciles live QEMU NIC carrier state (`set_link`) with Canvas link/port/peer state.
    /// Does zero filesystem/socket syscalls when no carrier boolean changed.
    pub fn sync_qmp_carriers(&self, lab: &Lab) {
        if self.vms.is_empty() {
            return;
        }
        let mut diffs: Vec<(u32, usize, bool, PathBuf)> = Vec::new();
        {
            let Ok(states) = self.carrier_states.lock() else {
                return;
            };
            for (&nid, vm) in &self.vms {
                if vm.info.started_at.elapsed() < Duration::from_millis(250) {
                    continue;
                }
                let Some(node) = lab.node(nid) else {
                    continue;
                };
                let port_count = node.interfaces.len().min(16);
                let mut any_diff = false;
                for port_idx in 0..port_count {
                    let desired = Self::desired_port_carrier(lab, node, port_idx);
                    if states.get(&(nid, port_idx)) != Some(&desired) {
                        any_diff = true;
                        diffs.push((nid, port_idx, desired, vm.info.qmp_sock.clone()));
                    }
                }
                if any_diff && !vm.info.qmp_sock.exists() {
                    diffs.retain(|d| d.0 != nid);
                }
            }
        }
        if diffs.is_empty() {
            return;
        }
        for (nid, port_idx, desired, sock) in diffs {
            let cmd = format!(
                r#"{{"execute":"set_link","arguments":{{"name":"nic_p{port_idx}","up":{desired}}}}}"#
            );
            if send_qmp_command(&sock, &cmd).is_ok() {
                if let Ok(mut states) = self.carrier_states.lock() {
                    states.insert((nid, port_idx), desired);
                }
            }
        }
    }

    /// Returns a snapshot of learned MAC entries on a Managed Virtual Switch paired with age in seconds.
    pub fn switch_mac_table(&self, switch_id: u32) -> Vec<(FabricMacEntry, f32)> {
        let now_s = self.fabric_started_at.elapsed().as_secs_f32();
        let Ok(shared) = self.fabric.lock() else {
            return Vec::new();
        };
        let Some(table) = shared.switch_mac_tables.get(&switch_id) else {
            return Vec::new();
        };
        let mut rows: Vec<(FabricMacEntry, f32)> = table
            .values()
            .filter_map(|e| {
                let age = (now_s - e.last_seen_s).max(0.0);
                if age <= MAC_AGING_SECS {
                    Some((e.clone(), age))
                } else {
                    None
                }
            })
            .collect();
        rows.sort_by_key(|(e, _)| (e.vlan_id, e.port_idx, e.mac));
        rows
    }

    /// Flushes all learned CAM/FDB entries on a Managed Virtual Switch.
    pub fn clear_switch_mac_table(&self, switch_id: u32) {
        if let Ok(mut shared) = self.fabric.lock() {
            shared.switch_mac_tables.remove(&switch_id);
        }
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
            if let Ok(mut states) = self.carrier_states.lock() {
                states.retain(|&(node_id, _), _| node_id != nid);
            }
            if let Some(n) = lab.node_mut(nid) {
                n.state = crate::model::NodeState::Stopped;
                n.cpu_pct = 0.0;
                n.mem_used_mb = 0;
            }
        }
        self.sync_qmp_carriers(lab);
    }

    pub fn is_desktop_node(node: &Node) -> bool {
        if node.is_docker_node() {
            return false;
        }
        match node.qemu_display.as_deref() {
            Some("serial") => return false,
            Some("vnc-virtio") | Some("vnc-std") => return true,
            _ => {}
        }
        if node.kind == NodeKind::Pc || is_proxmox_node(node) {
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
        if let Some(iso) = node
            .qemu_iso_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !Path::new(iso).is_file() {
                return Err(format!("Configured Boot ISO not found: {iso}"));
            }
        }

        let accel = if self.host.kvm_available { "kvm" } else { "tcg" };
        let (machine_arg, net_args, needs_udp_relay) =
            build_qemu_network_and_machine_args(lab, node, &nic_model, self.host.kvm_available);
        let chipset = machine_arg.split(',').next().unwrap_or("pc");

        let mut args: Vec<String> = vec![
            "-name".into(),
            format!("labing-{}", node.name),
            "-machine".into(),
            machine_arg.clone(),
            "-m".into(),
            ram.to_string(),
            "-smp".into(),
            cpus.to_string(),
        ];

        let hw_args = build_qemu_storage_cpu_display_args(
            node,
            &overlay_path,
            &disk_if,
            chipset,
            self.host.kvm_available,
            has_desktop.then_some(vnc_disp),
        );
        args.extend(hw_args);

        // Auto-attach Arista vEOS Aboot bootloader ISO when present beside the vEOS image
        let img_low = image_path.to_string_lossy().to_ascii_lowercase();
        let has_manual_iso = node
            .qemu_iso_path
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if !has_manual_iso && (img_low.contains("veos") || img_low.contains("arista")) {
            if let Some(aboot) = find_aboot_iso_near(&image_path, &self.host.data_dir) {
                args.extend([
                    "-drive".into(),
                    format!("file={},media=cdrom,readonly=on", aboot.display()),
                    "-boot".into(),
                    "order=dc".into(),
                ]);
            }
        }

        args.extend([
            "-chardev".into(),
            format!("socket,id=con0,host=127.0.0.1,port={con_port},server=on,wait=off"),
            "-serial".into(),
            "chardev:con0".into(),
            "-qmp".into(),
            format!("unix:{},server=on,wait=off", qmp_sock.display()),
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

        // Attach Canvas data NICs & optional OOB Mgmt NIC honoring `node.effective_qemu_mgmt_mode()`.
        args.extend(net_args);

        let cmdline_preview = format!("{} {}", qemu_bin.display(), args.join(" "));

        let port_stop = Arc::new(AtomicBool::new(false));
        let mut relay_handles = Vec::with_capacity(needs_udp_relay.len());
        for (port_idx, needs_relay) in needs_udp_relay.iter().enumerate() {
            if !*needs_relay {
                continue;
            }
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
        if let Ok(mut states) = self.carrier_states.lock() {
            states.retain(|&(nid, _), _| nid != node_id);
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
    let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(150)));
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
    let mut reply = String::new();
    let _ = reader.read_line(&mut reply);
    if reply.contains("\"error\"") {
        return Err(format!("QMP error: {}", reply.trim()));
    }
    Ok(())
}

/// Checks if `node`'s interface at `port_idx` is directly cabled to a `NodeKind::Internet` cloud node.
fn is_direct_internet_port(lab: &Lab, node: &Node, port_idx: usize) -> bool {
    let Some(iface) = node.interfaces.get(port_idx) else {
        return false;
    };
    lab.links.iter().any(|l| {
        if l.a_node == node.id && l.a_port == iface.name {
            lab.node(l.b_node).is_some_and(|n| n.kind == NodeKind::Internet)
        } else if l.b_node == node.id && l.b_port == iface.name {
            lab.node(l.a_node).is_some_and(|n| n.kind == NodeKind::Internet)
        } else {
            false
        }
    })
}

/// One-click QEMU vendor hardware preset profiles for realistic virtual appliances.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QemuHardwarePreset {
    MikrotikChr,
    CiscoIosv,
    OpnsenseFreebsd,
    AristaVeos,
    LinuxVyosFrr,
    ProxmoxVe,
    DesktopGui,
}

pub struct QemuHardwarePresetSpec {
    pub short_label: &'static str,
    pub nic_model: &'static str,
    pub disk_if: &'static str,
    pub machine: Option<&'static str>,
    pub cpu_model: Option<&'static str>,
    pub display: Option<&'static str>,
    pub mgmt_mode: QemuMgmtNicMode,
    pub ram_mb: u32,
    pub cpus: u8,
    pub ports: usize,
}

impl QemuHardwarePreset {
    pub const ALL: &'static [Self] = &[
        Self::MikrotikChr,
        Self::CiscoIosv,
        Self::OpnsenseFreebsd,
        Self::AristaVeos,
        Self::LinuxVyosFrr,
        Self::ProxmoxVe,
        Self::DesktopGui,
    ];

    pub fn spec(self) -> QemuHardwarePresetSpec {
        match self {
            Self::MikrotikChr => QemuHardwarePresetSpec {
                short_label: "CHR",
                nic_model: "virtio-net-pci",
                disk_if: "virtio",
                machine: None,
                cpu_model: Some("host"),
                display: Some("serial"),
                mgmt_mode: QemuMgmtNicMode::Trailing,
                ram_mb: 256,
                cpus: 1,
                ports: 4,
            },
            Self::CiscoIosv => QemuHardwarePresetSpec {
                short_label: "IOSv",
                nic_model: "e1000",
                disk_if: "virtio",
                machine: Some("pc"),
                cpu_model: Some("Westmere"),
                display: Some("serial"),
                mgmt_mode: QemuMgmtNicMode::Trailing,
                ram_mb: 512,
                cpus: 1,
                ports: 4,
            },
            Self::OpnsenseFreebsd => QemuHardwarePresetSpec {
                short_label: "OPNsense",
                nic_model: "e1000",
                disk_if: "sata",
                machine: Some("q35"),
                cpu_model: Some("host"),
                display: Some("vnc-std"),
                mgmt_mode: QemuMgmtNicMode::Trailing,
                ram_mb: 1024,
                cpus: 2,
                ports: 4,
            },
            Self::AristaVeos => QemuHardwarePresetSpec {
                short_label: "vEOS",
                nic_model: "e1000",
                disk_if: "ide",
                machine: Some("pc"),
                cpu_model: Some("qemu64"),
                display: Some("serial"),
                mgmt_mode: QemuMgmtNicMode::Leading,
                ram_mb: 2048,
                cpus: 2,
                ports: 8,
            },
            Self::LinuxVyosFrr => QemuHardwarePresetSpec {
                short_label: "Linux/VyOS",
                nic_model: "virtio-net-pci",
                disk_if: "virtio",
                machine: Some("q35"),
                cpu_model: Some("host"),
                display: Some("serial"),
                mgmt_mode: QemuMgmtNicMode::Trailing,
                ram_mb: 512,
                cpus: 1,
                ports: 4,
            },
            Self::ProxmoxVe => QemuHardwarePresetSpec {
                short_label: "Proxmox VE",
                nic_model: "virtio-net-pci",
                disk_if: "virtio",
                machine: Some("q35"),
                cpu_model: Some("host"),
                display: Some("vnc-std"),
                mgmt_mode: QemuMgmtNicMode::Trailing,
                ram_mb: 4096,
                cpus: 2,
                ports: 4,
            },
            Self::DesktopGui => QemuHardwarePresetSpec {
                short_label: "Desktop",
                nic_model: "virtio-net-pci",
                disk_if: "virtio",
                machine: Some("q35"),
                cpu_model: Some("host"),
                display: Some("vnc-virtio"),
                mgmt_mode: QemuMgmtNicMode::Trailing,
                ram_mb: 2048,
                cpus: 2,
                ports: 1,
            },
        }
    }
}

/// Exact mapping row between a QEMU PCI NIC slot, Canvas interface, and guest OS interface name.
#[derive(Debug, Clone)]
pub struct GuestPortMappingRow {
    pub pci_index: usize,
    pub canvas_port: String,
    pub guest_name: String,
    pub role: String,
    pub mac: String,
    pub is_mgmt: bool,
    pub is_wan_slirp: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuestOsFamily {
    MikroTik,
    Cisco,
    Arista,
    FreeBsd,
    Linux,
}

fn detect_guest_os_family(node: &Node) -> GuestOsFamily {
    let hay = format!(
        "{} {} {}",
        node.vm_image_label.as_deref().unwrap_or(""),
        node.vm_image_path.as_deref().unwrap_or(""),
        node.os_version
    )
    .to_ascii_lowercase();
    if hay.contains("opnsense") || hay.contains("pfsense") || hay.contains("freebsd") {
        GuestOsFamily::FreeBsd
    } else if hay.contains("veos") || hay.contains("arista") {
        GuestOsFamily::Arista
    } else if hay.contains("cisco") || hay.contains("ios") {
        GuestOsFamily::Cisco
    } else if hay.contains("mikrotik") || hay.contains("routeros") || hay.contains("chr") {
        GuestOsFamily::MikroTik
    } else if hay.contains("vyos")
        || hay.contains("frr")
        || hay.contains("ubuntu")
        || hay.contains("debian")
        || hay.contains("alpine")
        || hay.contains("kali")
        || hay.contains("openwrt")
        || hay.contains("linux")
    {
        GuestOsFamily::Linux
    } else if node.kind == NodeKind::Router {
        GuestOsFamily::MikroTik
    } else if node.kind == NodeKind::Firewall {
        GuestOsFamily::FreeBsd
    } else {
        GuestOsFamily::Linux
    }
}

fn format_guest_iface_name(
    family: GuestOsFamily,
    nic_model: &str,
    pci_index: usize,
    is_mgmt: bool,
    data_port_idx: usize,
) -> String {
    match family {
        GuestOsFamily::MikroTik => format!("ether{}", pci_index + 1),
        GuestOsFamily::Cisco => format!("Gi0/{pci_index}"),
        GuestOsFamily::Arista => {
            if is_mgmt {
                "Management1".to_string()
            } else {
                format!("Ethernet{}", data_port_idx + 1)
            }
        }
        GuestOsFamily::FreeBsd => {
            let prefix = if nic_model.contains("virtio") {
                "vtnet"
            } else if nic_model.contains("vmxnet3") {
                "vmx"
            } else if nic_model.contains("rtl8139") {
                "re"
            } else {
                "em"
            };
            format!("{prefix}{pci_index}")
        }
        GuestOsFamily::Linux => format!("eth{pci_index}"),
    }
}

/// Returns whether `node` exposes localhost host-forwarded ports (either via OOB Mgmt NIC or a direct `Internet` WAN SLIRP port).
pub fn node_has_host_port_forwards(lab: &Lab, node: &Node) -> bool {
    if node.effective_qemu_mgmt_mode() != QemuMgmtNicMode::Disabled {
        return true;
    }
    let data_ports = node.interfaces.len().min(16);
    (0..data_ports).any(|idx| is_direct_internet_port(lab, node, idx))
}

/// Computes the exact ordered PCI -> Canvas -> Guest OS interface table matching QEMU's launch arguments.
pub fn compute_guest_port_mapping(
    lab: &Lab,
    node: &Node,
    default_nic_model: &str,
) -> Vec<GuestPortMappingRow> {
    let eff_nic = node
        .qemu_nic_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_nic_model);
    let family = detect_guest_os_family(node);
    let mgmt_mode = node.effective_qemu_mgmt_mode();
    let data_ports = node.interfaces.len().min(16);
    let mgmt_mac = format!("02:4c:ab:{:02x}:{:02x}:00", (node.id >> 8) & 0xFF, node.id & 0xFF);
    let mut rows = Vec::with_capacity(data_ports + 1);

    let push_mgmt = |rows: &mut Vec<GuestPortMappingRow>, pci_idx: usize| {
        rows.push(GuestPortMappingRow {
            pci_index: pci_idx,
            canvas_port: "OOB Mgmt".to_string(),
            guest_name: format_guest_iface_name(family, eff_nic, pci_idx, true, 0),
            role: "OOB Mgmt (10.0.2.15)".to_string(),
            mac: mgmt_mac.clone(),
            is_mgmt: true,
            is_wan_slirp: false,
        });
    };

    let push_data = |rows: &mut Vec<GuestPortMappingRow>, pci_idx: usize, port_idx: usize| {
        let iface = &node.interfaces[port_idx];
        let is_wan = is_direct_internet_port(lab, node, port_idx);
        rows.push(GuestPortMappingRow {
            pci_index: pci_idx,
            canvas_port: iface.name.clone(),
            guest_name: format_guest_iface_name(family, eff_nic, pci_idx, false, port_idx),
            role: if is_wan {
                "WAN NAT (SLIRP)".to_string()
            } else {
                "L2Fabric".to_string()
            },
            mac: iface.mac.clone(),
            is_mgmt: false,
            is_wan_slirp: is_wan,
        });
    };

    let mut pci = 0usize;
    if mgmt_mode == QemuMgmtNicMode::Leading {
        push_mgmt(&mut rows, pci);
        pci += 1;
    }
    for port_idx in 0..data_ports {
        push_data(&mut rows, pci, port_idx);
        pci += 1;
    }
    if mgmt_mode == QemuMgmtNicMode::Trailing {
        push_mgmt(&mut rows, pci);
    }
    rows
}

/// Builds QEMU storage (disk bus + optional ISO), display/VNC, CPU model, and extra CLI arguments.
pub fn build_qemu_storage_cpu_display_args(
    node: &Node,
    overlay_path: &Path,
    default_disk_if: &str,
    chipset: &str,
    kvm_available: bool,
    vnc_disp: Option<u16>,
) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();

    if let Some(disp) = vnc_disp {
        let vga = match node.qemu_display.as_deref() {
            Some("vnc-std") => "std",
            Some("vnc-virtio") => "virtio",
            _ if is_proxmox_node(node) => "std",
            _ => "virtio",
        };
        args.extend([
            "-vga".into(),
            vga.into(),
            "-usb".into(),
            "-device".into(),
            "usb-tablet".into(),
            "-vnc".into(),
            format!("127.0.0.1:{disp}"),
        ]);
    } else {
        args.extend(["-display".into(), "none".into()]);
    }

    let eff_disk = node
        .qemu_disk_if
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_disk_if);
    if eff_disk == "sata" {
        if chipset == "q35" {
            args.extend([
                "-drive".into(),
                format!("file={},format=qcow2,if=none,id=disk0", overlay_path.display()),
                "-device".into(),
                "ide-hd,drive=disk0,bus=ide.0".into(),
            ]);
        } else {
            args.extend([
                "-device".into(),
                "ich9-ahci,id=ahci0".into(),
                "-drive".into(),
                format!("file={},format=qcow2,if=none,id=disk0", overlay_path.display()),
                "-device".into(),
                "ide-hd,drive=disk0,bus=ahci0.0".into(),
            ]);
        }
    } else {
        args.extend([
            "-drive".into(),
            format!("file={},format=qcow2,if={eff_disk}", overlay_path.display()),
        ]);
    }

    if let Some(iso) = node
        .qemu_iso_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.extend([
            "-drive".into(),
            format!("file={iso},media=cdrom,readonly=on"),
            "-boot".into(),
            "order=dc".into(),
        ]);
    }

    let eff_cpu = node
        .qemu_cpu_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(cpu) = eff_cpu {
        let safe_cpu = if cpu == "host" && !kvm_available {
            "qemu64"
        } else {
            cpu
        };
        args.push("-cpu".into());
        args.push(safe_cpu.into());
    } else if kvm_available {
        args.push("-cpu".into());
        args.push("host".into());
    }

    for tok in node.qemu_extra_args.split_whitespace() {
        args.push(tok.to_string());
    }

    args
}

/// Builds the `-machine` string and ordered `-netdev`/`-device` arguments for a QEMU VM.
/// Honors `node.effective_qemu_mgmt_mode()` (`Trailing` zero-shift, `Leading` mgmt-first, or `Disabled` air-gapped).
/// Returns `(machine_arg, net_args, needs_udp_relay_per_port)`.
pub fn build_qemu_network_and_machine_args(
    lab: &Lab,
    node: &Node,
    default_nic_model: &str,
    kvm_available: bool,
) -> (String, Vec<String>, Vec<bool>) {
    let effective_nic = node
        .qemu_nic_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_nic_model);
    let data_ports = node.interfaces.len().min(16);
    let chipset = match node.qemu_machine.as_deref() {
        Some("q35") => "q35",
        Some("pc") => "pc",
        _ if data_ports > 6 => "q35",
        _ => "pc",
    };
    let machine_arg = if kvm_available {
        format!("{chipset},accel=kvm:tcg")
    } else {
        format!("{chipset},accel=tcg")
    };

    let mgmt_mode = node.effective_qemu_mgmt_mode();
    let mut net_args = Vec::with_capacity((data_ports + 1) * 4);
    let mut needs_udp_relay = Vec::with_capacity(data_ports);
    let mut hostfwd_assigned = mgmt_mode != QemuMgmtNicMode::Disabled;

    let push_mgmt = |args: &mut Vec<String>| {
        args.push("-netdev".into());
        args.push(build_mgmt_netdev_arg(node));
        args.push("-device".into());
        args.push(format!(
            "{effective_nic},id=nic_mgmt,netdev=mgmt,mac=02:4c:ab:{:02x}:{:02x}:00",
            (node.id >> 8) & 0xFF,
            node.id & 0xFF
        ));
    };

    if mgmt_mode == QemuMgmtNicMode::Leading {
        push_mgmt(&mut net_args);
    }

    for port_idx in 0..data_ports {
        let mac = &node.interfaces[port_idx].mac;
        if is_direct_internet_port(lab, node, port_idx) {
            let include_hostfwd = !hostfwd_assigned;
            let netdev = build_wan_slirp_netdev_arg(node, port_idx, include_hostfwd);
            hostfwd_assigned = true;
            net_args.push("-netdev".into());
            net_args.push(netdev);
            net_args.push("-device".into());
            net_args.push(format!("{effective_nic},id=nic_p{port_idx},netdev=p{port_idx},mac={mac}"));
            needs_udp_relay.push(false);
        } else {
            let vm_p = vm_udp_port(node.id, port_idx);
            let fab_p = fabric_udp_port(node.id, port_idx);
            net_args.push("-netdev".into());
            net_args.push(format!(
                "socket,id=p{port_idx},udp=127.0.0.1:{fab_p},localaddr=127.0.0.1:{vm_p}"
            ));
            net_args.push("-device".into());
            net_args.push(format!("{effective_nic},id=nic_p{port_idx},netdev=p{port_idx},mac={mac}"));
            needs_udp_relay.push(true);
        }
    }

    if mgmt_mode == QemuMgmtNicMode::Trailing {
        push_mgmt(&mut net_args);
    }

    (machine_arg, net_args, needs_udp_relay)
}

/// Identifies OLT-facing upstream port indices for each optical `Splitter` via BFS from all OLTs,
/// ensuring passive splitters never reflect ONU-to-ONU frames directly (authentic GPON P2MP behavior).
fn compute_splitter_upstream_ports(lab: &Lab) -> HashMap<u32, Vec<usize>> {
    let mut out: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut queue: VecDeque<u32> = VecDeque::new();
    let mut visited: HashSet<u32> = HashSet::new();

    for n in &lab.nodes {
        if n.kind == NodeKind::Olt {
            visited.insert(n.id);
            queue.push_back(n.id);
        }
    }
    while let Some(cur) = queue.pop_front() {
        for l in &lab.links {
            let (next_id, next_port_name) = if l.a_node == cur {
                (l.b_node, l.b_port.as_str())
            } else if l.b_node == cur {
                (l.a_node, l.a_port.as_str())
            } else {
                continue;
            };
            let Some(next_node) = lab.node(next_id) else {
                continue;
            };
            if next_node.kind != NodeKind::Splitter {
                continue;
            }
            if let Some(pidx) = next_node.interfaces.iter().position(|i| i.name == next_port_name) {
                let vec = out.entry(next_id).or_default();
                if !vec.contains(&pidx) {
                    vec.push(pidx);
                }
            }
            if visited.insert(next_id) {
                queue.push_back(next_id);
            }
        }
    }
    out
}

/// Parses an Ethernet frame's optional IEEE 802.1Q VLAN header (`0x8100`).
/// Returns `(vlan_id_if_tagged, ethernet_header_len)`.
pub fn parse_frame_vlan(frame: &[u8]) -> (Option<u16>, usize) {
    if frame.len() >= 18 && frame[12] == 0x81 && frame[13] == 0x00 {
        let vid = u16::from_be_bytes([frame[14], frame[15]]) & 0x0FFF;
        (Some(vid), 18)
    } else {
        (None, 14)
    }
}

/// Returns the L3 payload length inside an Ethernet frame (excluding 14B header or 18B 802.1Q header).
pub fn ethernet_l3_payload_len(frame: &[u8]) -> usize {
    let (_, hdr_len) = parse_frame_vlan(frame);
    frame.len().saturating_sub(hdr_len)
}

/// Strips an IEEE 802.1Q VLAN tag (`0x8100`) if present.
pub fn strip_vlan_tag(frame: &[u8]) -> Vec<u8> {
    if frame.len() >= 18 && frame[12] == 0x81 && frame[13] == 0x00 {
        let mut out = Vec::with_capacity(frame.len() - 4);
        out.extend_from_slice(&frame[0..12]);
        out.extend_from_slice(&frame[16..]);
        out
    } else {
        frame.to_vec()
    }
}

/// Inserts or updates an IEEE 802.1Q VLAN tag (`0x8100`) preserving PCP/DEI bits when already tagged.
pub fn set_or_insert_vlan_tag(frame: &[u8], vid: u16) -> Vec<u8> {
    let v = vid & 0x0FFF;
    if frame.len() >= 18 && frame[12] == 0x81 && frame[13] == 0x00 {
        let mut out = frame.to_vec();
        out[14] = (out[14] & 0xF0) | ((v >> 8) as u8 & 0x0F);
        out[15] = (v & 0xFF) as u8;
        out
    } else if frame.len() >= 14 {
        let mut out = Vec::with_capacity(frame.len() + 4);
        out.extend_from_slice(&frame[0..12]);
        out.extend_from_slice(&[0x81, 0x00, ((v >> 8) as u8) & 0x0F, (v & 0xFF) as u8]);
        out.extend_from_slice(&frame[12..]);
        out
    } else {
        frame.to_vec()
    }
}

/// Evaluates one ingress Ethernet frame across the L2Fabric topology:
/// - Managed Virtual Switches perform MAC learning (CAM/FDB with aging), unicast filtering, and
///   real IEEE 802.1Q Access/Trunk tagging & stripping.
/// - Dumb bridges (Hub / Splitter / ONU) flood unchanged frames.
/// - Per-VLAN loop guard eliminates broadcast storms across cyclic switch triangles.
/// - Per-link L3 MTU drops oversized frames (with baby-giant allowance for 802.1Q 4-byte headers).
///
/// Returns `(egress_deliveries, traversed_wire_frames)` where each traversed item is `(link_id, wire_bytes)`.
pub fn forward_l2_fabric_frame(
    shared: &mut FabricShared,
    src_node: u32,
    src_port_idx: usize,
    raw_frame: &[u8],
    now_s: f32,
) -> (Vec<ResolvedFabricEgress>, Vec<(u32, Vec<u8>)>) {
    if raw_frame.len() < 14 {
        return (Vec::new(), Vec::new());
    }
    let mut dst_mac = [0u8; 6];
    let mut src_mac = [0u8; 6];
    dst_mac.copy_from_slice(&raw_frame[0..6]);
    src_mac.copy_from_slice(&raw_frame[6..12]);
    let is_unicast_src = (src_mac[0] & 0x01) == 0;
    let is_group_dst = (dst_mac[0] & 0x01) != 0;

    let links_snap = Arc::clone(&shared.links);
    let l2_snap = Arc::clone(&shared.l2_nodes);
    let mut dests: Vec<ResolvedFabricEgress> = Vec::new();
    let mut traversed_links: Vec<(u32, Vec<u8>)> = Vec::new();

    #[derive(Clone)]
    struct HopState {
        node_id: u32,
        in_port: usize,
        delay_ms: u32,
        jitter_ms: f32,
        loss_pct: f32,
        bw_mbps: f32,
        frame: Vec<u8>,
    }

    let mut queue: VecDeque<HopState> = VecDeque::new();
    let raw_l3_len = ethernet_l3_payload_len(raw_frame);

    for l in links_snap.iter() {
        if !l.up {
            continue;
        }
        let peer = if l.a_node == src_node && l.a_port_idx == src_port_idx {
            Some((l.b_node, l.b_port_idx))
        } else if l.b_node == src_node && l.b_port_idx == src_port_idx {
            Some((l.a_node, l.a_port_idx))
        } else {
            None
        };
        let Some((pn, pp)) = peer else {
            continue;
        };
        if raw_l3_len > l.mtu as usize {
            continue;
        }
        traversed_links.push((l.link_id, raw_frame.to_vec()));
        if l2_snap.contains_key(&pn) {
            queue.push_back(HopState {
                node_id: pn,
                in_port: pp,
                delay_ms: l.delay_ms,
                jitter_ms: l.jitter_ms,
                loss_pct: l.loss_pct,
                bw_mbps: l.bandwidth_mbps,
                frame: raw_frame.to_vec(),
            });
        } else {
            dests.push(ResolvedFabricEgress {
                dst_node: pn,
                dst_port_idx: pp,
                delay_ms: l.delay_ms,
                jitter_ms: l.jitter_ms,
                loss_pct: l.loss_pct,
                bandwidth_mbps: l.bandwidth_mbps,
                payload: raw_frame.to_vec(),
            });
        }
    }

    let mut visited_dumb: HashSet<u32> = HashSet::new();
    let mut visited_sw_vlan: HashSet<(u32, u16)> = HashSet::new();

    while let Some(hop) = queue.pop_front() {
        let Some(l2_node) = l2_snap.get(&hop.node_id) else {
            continue;
        };

        if let Some(pon_role) = &l2_node.pon_role {
            if !visited_dumb.insert(hop.node_id) {
                continue;
            }
            let (out_frame, cap_bw, upstream_filter) = match pon_role {
                    FabricPonRole::Olt { running } => {
                        if !*running {
                            continue;
                        }
                        (hop.frame.clone(), f32::INFINITY, None)
                    }
                    FabricPonRole::Splitter { upstream_ports } => {
                        if upstream_ports.is_empty() {
                            (hop.frame.clone(), f32::INFINITY, None)
                        } else {
                            let in_is_up = upstream_ports.contains(&hop.in_port);
                            (hop.frame.clone(), f32::INFINITY, Some((in_is_up, upstream_ports.as_slice())))
                        }
                    }
                    FabricPonRole::Onu {
                        data_plane_up,
                        pon_port_idx,
                        service_vlan,
                        vlan_tagged_lan,
                        rate_limit_mbps,
                    } => {
                        if !*data_plane_up {
                            continue;
                        }
                        let from_pon = *pon_port_idx == Some(hop.in_port);
                        let transformed = match *service_vlan {
                            None => hop.frame.clone(),
                            Some(vid) if from_pon => {
                                // Downstream (PON -> Customer LAN): match service VLAN, then untag for Access bridge
                                let (frame_vid, _) = parse_frame_vlan(&hop.frame);
                                if frame_vid != Some(vid) {
                                    continue;
                                }
                                if *vlan_tagged_lan {
                                    hop.frame.clone()
                                } else {
                                    strip_vlan_tag(&hop.frame)
                                }
                            }
                            Some(vid) => {
                                // Upstream (Customer LAN -> PON): insert service VLAN tag for Access bridge
                                if *vlan_tagged_lan {
                                    let (frame_vid, _) = parse_frame_vlan(&hop.frame);
                                    if frame_vid != Some(vid) {
                                        continue;
                                    }
                                    hop.frame.clone()
                                } else {
                                    set_or_insert_vlan_tag(&hop.frame, vid)
                                }
                            }
                        };
                        (transformed, *rate_limit_mbps, None)
                    }
                };

            let cur_l3_len = ethernet_l3_payload_len(&out_frame);
            for l in links_snap.iter() {
                if !l.up || cur_l3_len > l.mtu as usize {
                    continue;
                }
                let out = if l.a_node == hop.node_id && l.a_port_idx != hop.in_port {
                    Some((l.a_port_idx, l.b_node, l.b_port_idx))
                } else if l.b_node == hop.node_id && l.b_port_idx != hop.in_port {
                    Some((l.b_port_idx, l.a_node, l.a_port_idx))
                } else {
                    None
                };
                let Some((out_port, pn, pp)) = out else {
                    continue;
                };
                if let Some((in_is_up, up_ports)) = upstream_filter {
                    let out_is_up = up_ports.contains(&out_port);
                    // Downstream frames only go to ONU-side ports; upstream frames only go to OLT-side ports
                    if in_is_up == out_is_up {
                        continue;
                    }
                }
                if pn == src_node && pp == src_port_idx {
                    continue;
                }
                let combined_loss = 100.0
                    * (1.0
                        - (1.0 - (hop.loss_pct / 100.0).clamp(0.0, 1.0))
                            * (1.0 - (l.loss_pct / 100.0).clamp(0.0, 1.0)));
                let next_dly = hop.delay_ms.saturating_add(l.delay_ms);
                let next_jit = hop.jitter_ms + l.jitter_ms;
                let next_bw = hop.bw_mbps.min(l.bandwidth_mbps).min(cap_bw);
                traversed_links.push((l.link_id, out_frame.clone()));
                if l2_snap.contains_key(&pn) {
                    queue.push_back(HopState {
                        node_id: pn,
                        in_port: pp,
                        delay_ms: next_dly,
                        jitter_ms: next_jit,
                        loss_pct: combined_loss,
                        bw_mbps: next_bw,
                        frame: out_frame.clone(),
                    });
                } else {
                    dests.push(ResolvedFabricEgress {
                        dst_node: pn,
                        dst_port_idx: pp,
                        delay_ms: next_dly,
                        jitter_ms: next_jit,
                        loss_pct: combined_loss,
                        bandwidth_mbps: next_bw,
                        payload: out_frame.clone(),
                    });
                }
            }
            continue;
        }

        if !l2_node.is_managed_switch {
            if !visited_dumb.insert(hop.node_id) {
                continue;
            }
            let cur_l3_len = ethernet_l3_payload_len(&hop.frame);
            for l in links_snap.iter() {
                if !l.up || cur_l3_len > l.mtu as usize {
                    continue;
                }
                let out = if l.a_node == hop.node_id && l.a_port_idx != hop.in_port {
                    Some((l.b_node, l.b_port_idx))
                } else if l.b_node == hop.node_id && l.b_port_idx != hop.in_port {
                    Some((l.a_node, l.a_port_idx))
                } else {
                    None
                };
                let Some((pn, pp)) = out else {
                    continue;
                };
                if pn == src_node && pp == src_port_idx {
                    continue;
                }
                let combined_loss = 100.0
                    * (1.0
                        - (1.0 - (hop.loss_pct / 100.0).clamp(0.0, 1.0))
                            * (1.0 - (l.loss_pct / 100.0).clamp(0.0, 1.0)));
                let next_dly = hop.delay_ms.saturating_add(l.delay_ms);
                let next_jit = hop.jitter_ms + l.jitter_ms;
                let next_bw = hop.bw_mbps.min(l.bandwidth_mbps);
                traversed_links.push((l.link_id, hop.frame.clone()));
                if l2_snap.contains_key(&pn) {
                    queue.push_back(HopState {
                        node_id: pn,
                        in_port: pp,
                        delay_ms: next_dly,
                        jitter_ms: next_jit,
                        loss_pct: combined_loss,
                        bw_mbps: next_bw,
                        frame: hop.frame.clone(),
                    });
                } else {
                    dests.push(ResolvedFabricEgress {
                        dst_node: pn,
                        dst_port_idx: pp,
                        delay_ms: next_dly,
                        jitter_ms: next_jit,
                        loss_pct: combined_loss,
                        bandwidth_mbps: next_bw,
                        payload: hop.frame.clone(),
                    });
                }
            }
            continue;
        }

        // Managed IEEE 802.1Q Virtual Switch pipeline
        let in_cfg = l2_node.ports.get(hop.in_port);
        if in_cfg.is_some_and(|c| !c.enabled) {
            continue;
        }
        let (frame_vid, _) = parse_frame_vlan(&hop.frame);
        let vlan: u16 = if in_cfg.is_some_and(|c| c.tagged) {
            match in_cfg.and_then(|c| c.vlan_id) {
                None => frame_vid.unwrap_or(1),
                Some(allowed) => {
                    if frame_vid == Some(allowed) {
                        allowed
                    } else {
                        continue;
                    }
                }
            }
        } else {
            let pvid = in_cfg.and_then(|c| c.vlan_id).unwrap_or(1);
            if frame_vid.is_none() || frame_vid == Some(pvid) {
                pvid
            } else {
                continue;
            }
        };

        if !visited_sw_vlan.insert((hop.node_id, vlan)) {
            continue;
        }

        // Learn unicast source MAC into this switch's CAM/FDB table
        if is_unicast_src {
            let table = shared.switch_mac_tables.entry(hop.node_id).or_default();
            if table.len() > 64 {
                table.retain(|_, e| now_s - e.last_seen_s <= MAC_AGING_SECS);
            }
            if table.len() < MAC_TABLE_MAX_ENTRIES || table.contains_key(&(vlan, src_mac)) {
                let port_name = in_cfg
                    .map(|c| c.name.clone())
                    .unwrap_or_else(|| format!("swp{}", hop.in_port + 1));
                table.insert(
                    (vlan, src_mac),
                    FabricMacEntry {
                        mac: src_mac,
                        port_idx: hop.in_port,
                        port_name,
                        vlan_id: vlan,
                        last_seen_s: now_s,
                    },
                );
            }
        }

        let learned_port = if !is_group_dst {
            shared
                .switch_mac_tables
                .get(&hop.node_id)
                .and_then(|t| t.get(&(vlan, dst_mac)))
                .filter(|e| now_s - e.last_seen_s <= MAC_AGING_SECS)
                .map(|e| e.port_idx)
        } else {
            None
        };
        if learned_port == Some(hop.in_port) {
            continue;
        }

        for l in links_snap.iter() {
            if !l.up {
                continue;
            }
            let out = if l.a_node == hop.node_id && l.a_port_idx != hop.in_port {
                Some((l.a_port_idx, l.b_node, l.b_port_idx))
            } else if l.b_node == hop.node_id && l.b_port_idx != hop.in_port {
                Some((l.b_port_idx, l.a_node, l.a_port_idx))
            } else {
                None
            };
            let Some((out_port, pn, pp)) = out else {
                continue;
            };
            if learned_port.is_some_and(|lp| lp != out_port) {
                continue;
            }
            if pn == src_node && pp == src_port_idx {
                continue;
            }
            let out_cfg = l2_node.ports.get(out_port);
            if out_cfg.is_some_and(|c| !c.enabled) {
                continue;
            }
            let out_frame = if out_cfg.is_some_and(|c| c.tagged) {
                let allowed = match out_cfg.and_then(|c| c.vlan_id) {
                    None => true,
                    Some(v) => v == vlan,
                };
                if !allowed {
                    continue;
                }
                set_or_insert_vlan_tag(&hop.frame, vlan)
            } else {
                let pvid = out_cfg.and_then(|c| c.vlan_id).unwrap_or(1);
                if pvid != vlan {
                    continue;
                }
                strip_vlan_tag(&hop.frame)
            };
            if ethernet_l3_payload_len(&out_frame) > l.mtu as usize {
                continue;
            }
            let combined_loss = 100.0
                * (1.0
                    - (1.0 - (hop.loss_pct / 100.0).clamp(0.0, 1.0))
                        * (1.0 - (l.loss_pct / 100.0).clamp(0.0, 1.0)));
            let next_dly = hop.delay_ms.saturating_add(l.delay_ms);
            let next_jit = hop.jitter_ms + l.jitter_ms;
            let next_bw = hop.bw_mbps.min(l.bandwidth_mbps);
            traversed_links.push((l.link_id, out_frame.clone()));
            if l2_snap.contains_key(&pn) {
                queue.push_back(HopState {
                    node_id: pn,
                    in_port: pp,
                    delay_ms: next_dly,
                    jitter_ms: next_jit,
                    loss_pct: combined_loss,
                    bw_mbps: next_bw,
                    frame: out_frame,
                });
            } else {
                dests.push(ResolvedFabricEgress {
                    dst_node: pn,
                    dst_port_idx: pp,
                    delay_ms: next_dly,
                    jitter_ms: next_jit,
                    loss_pct: combined_loss,
                    bandwidth_mbps: next_bw,
                    payload: out_frame,
                });
            }
        }
    }

    (dests, traversed_links)
}

fn next_xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    if x == 0 {
        x = 0x9E37_79B9_7F4A_7C15;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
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
        let mut buf = [0u8; 9600];
        let mut delayed_queue: BinaryHeap<Reverse<ScheduledFrame>> = BinaryHeap::new();
        let mut loss_accum: HashMap<(u32, usize), f32> = HashMap::new();
        // Per-destination token bucket: (available_bytes, last_refill_instant)
        let mut rate_buckets: HashMap<(u32, usize), (f64, Instant)> = HashMap::new();
        let mut sched_seq: u64 = 0;
        let mut rng_state: u64 = 0x9E37_79B9_7F4A_7C15 ^ ((src_node as u64) << 16) ^ (src_port_idx as u64);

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

            let targets: Vec<ResolvedFabricEgress> = {
                let Ok(mut shared) = fabric.lock() else {
                    continue;
                };
                let now_s = started_at.elapsed().as_secs_f32();
                let (dests, traversed_links) =
                    forward_l2_fabric_frame(&mut shared, src_node, src_port_idx, &buf[..len], now_s);

                // Update traffic counters, in-app sniffer, & live Wireshark capture sinks
                // using the exact wire bytes present on each cable (e.g. 0x8100 tagged on trunks).
                let mut sent_live_targets: HashSet<CaptureTarget> = HashSet::new();
                for (lid, wire_bytes) in traversed_links {
                    *shared.link_bytes.entry(lid).or_insert(0) += wire_bytes.len() as u64;
                    if shared.capture_link_id == Some(lid) {
                        shared.frame_counter = shared.frame_counter.wrapping_add(1);
                        let frame = decode_ethernet_frame(shared.frame_counter, now_s, &wire_bytes);
                        shared.captured_frames.push_back(frame);
                        while shared.captured_frames.len() > 120 {
                            shared.captured_frames.pop_front();
                        }
                        shared
                            .captured_raw_packets
                            .push_back(RawCapturedPacket::now(wire_bytes.clone()));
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
                                    CaptureEncapsulation::Ethernet => Some(wire_bytes.clone()),
                                    CaptureEncapsulation::WifiRadiotap => wrap_ethernet_as_wifi_radiotap(
                                        &wire_bytes,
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
            for target in targets {
                if target.bandwidth_mbps <= 0.05 || target.loss_pct >= 99.9 {
                    continue;
                }
                if target.loss_pct > 0.0 {
                    let acc = loss_accum.entry((target.dst_node, target.dst_port_idx)).or_insert(0.0);
                    *acc += (target.loss_pct / 100.0).clamp(0.0, 1.0);
                    if *acc >= 1.0 - 1e-4 {
                        *acc -= 1.0;
                        continue;
                    }
                }

                // Token-bucket bandwidth shaper (activates when link is capped < 999 Mbps or Wi-Fi RF-shaped)
                let mut pacing_delay_ms: u64 = 0;
                if target.bandwidth_mbps > 0.05 && target.bandwidth_mbps < 999.0 {
                    let rate_bps = (target.bandwidth_mbps as f64 * 1_000_000.0) / 8.0;
                    let burst_bytes = (rate_bps * 0.045).clamp(8.0 * 1518.0, 512.0 * 1024.0);
                    let entry = rate_buckets
                        .entry((target.dst_node, target.dst_port_idx))
                        .or_insert((burst_bytes, recv_now));
                    let elapsed = recv_now.saturating_duration_since(entry.1).as_secs_f64();
                    entry.0 = (entry.0 + elapsed * rate_bps).min(burst_bytes);
                    entry.1 = recv_now;
                    let frame_bytes = target.payload.len() as f64;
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

                // Apply signed jitter (`delay_ms ± jitter_ms`) when configured.
                let jitter_offset_ms: i64 = if target.jitter_ms >= 0.5 {
                    let j_max = target.jitter_ms.round().clamp(1.0, 500.0) as i64;
                    let span = (j_max * 2 + 1) as u64;
                    ((next_xorshift64(&mut rng_state) % span) as i64) - j_max
                } else {
                    0
                };
                let base_delay_ms = ((target.delay_ms.min(2000) as i64) + jitter_offset_ms).max(0) as u64;
                let total_delay_ms = base_delay_ms.saturating_add(pacing_delay_ms);
                let dst_udp = vm_udp_port(target.dst_node, target.dst_port_idx);
                if total_delay_ms > 0 {
                    // Bound queue size to prevent unbounded memory growth under saturation
                    if delayed_queue.len() < 1024 {
                        sched_seq = sched_seq.wrapping_add(1);
                        delayed_queue.push(Reverse(ScheduledFrame {
                            deliver_at: recv_now + Duration::from_millis(total_delay_ms),
                            seq: sched_seq,
                            dst_udp,
                            payload: target.payload,
                        }));
                    }
                } else {
                    let _ = sock.send_to(&target.payload, ("127.0.0.1", dst_udp));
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
        0x8100 if data.len() >= 18 => {
            let vid = u16::from_be_bytes([data[14], data[15]]) & 0x0FFF;
            let untagged = strip_vlan_tag(data);
            let mut inner = decode_ethernet_frame(seq, time_s, &untagged);
            inner.length = data.len() as u16;
            inner.info = format!("[VLAN {vid}] {}", inner.info);
            inner
        }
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

/// Builds the host-forwarding list suffix for QEMU SLIRP `user` netdev.
fn build_hostfwd_suffix(node: &Node) -> String {
    if let Some(op) = node.office_vm_ports() {
        match node.kind {
            NodeKind::Printer => format!(
                "hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:631,hostfwd=tcp:127.0.0.1:{}-:9100,hostfwd=tcp:127.0.0.1:{}-:80",
                op.ssh, op.web, op.service_primary, op.service_secondary
            ),
            NodeKind::Nas => format!(
                "hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:445,hostfwd=tcp:127.0.0.1:{}-:2049",
                op.ssh, op.web, op.service_primary, op.service_secondary
            ),
            NodeKind::IpCamera => format!(
                "hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:554,hostfwd=tcp:127.0.0.1:{}-:8080",
                op.ssh, op.web, op.service_primary, op.service_secondary
            ),
            NodeKind::IpPhone => format!(
                "hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:5060,hostfwd=udp:127.0.0.1:{}-:5060,hostfwd=tcp:127.0.0.1:{}-:5061",
                op.ssh, op.web, op.service_primary, op.service_primary, op.service_secondary
            ),
            NodeKind::Fingerprint => format!(
                "hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:4370,hostfwd=tcp:127.0.0.1:{}-:8080",
                op.ssh, op.web, op.service_primary, op.service_secondary
            ),
            _ => unreachable!("office_vm_ports only returns Some for Office devices"),
        }
    } else if is_proxmox_node(node) {
        let base = node.management_port();
        let ssh_port = base + 1;
        let web_port = base + 2;
        format!(
            "hostfwd=tcp:127.0.0.1:{ssh_port}-:22,hostfwd=tcp:127.0.0.1:{web_port}-:8006,hostfwd=tcp:127.0.0.1:{base}-:80"
        )
    } else {
        let winbox_port = node.management_port();
        let ssh_port = winbox_port + 1;
        let web_port = winbox_port + 2;
        format!(
            "hostfwd=tcp:127.0.0.1:{winbox_port}-:8291,hostfwd=tcp:127.0.0.1:{ssh_port}-:22,hostfwd=tcp:127.0.0.1:{web_port}-:80"
        )
    }
}

/// Builds the QEMU `-netdev user,id=mgmt,...` host-forwarding argument for `node`.
/// Real-VM Printer & NAS nodes forward their dedicated service ports (CUPS/JetDirect or SMB/NFS)
/// alongside SSH and Web UI using `node.office_vm_ports()`.
pub fn build_mgmt_netdev_arg(node: &Node) -> String {
    format!("user,id=mgmt,{}", build_hostfwd_suffix(node))
}

/// Builds a SLIRP WAN `-netdev` when a QEMU data port is directly cabled to `NodeKind::Internet`.
/// Hands out DHCP `203.0.113.10/24` with gateway `203.0.113.2` and DNS `203.0.113.3`.
pub fn build_wan_slirp_netdev_arg(node: &Node, port_idx: usize, include_hostfwd: bool) -> String {
    let base = format!("user,id=p{port_idx},net=203.0.113.0/24,dhcpstart=203.0.113.10");
    if include_hostfwd {
        format!("{base},{}", build_hostfwd_suffix(node))
    } else {
        base
    }
}

/// Shell snippet ensuring multi-NIC Office VMs bring up the trailing OOB management NIC (`02:4c:ab:*:*:00`).
fn ensure_all_nics_dhcp_sh() -> &'static str {
    r#"# Ensure trailing OOB management NIC (MAC ending :00) requests DHCP even when it is not eth0
for iface_path in /sys/class/net/*; do
    iface="$(basename "$iface_path")"
    [ "$iface" = "lo" ] && continue
    ip link set "$iface" up 2>/dev/null || true
    mac="$(cat "$iface_path/address" 2>/dev/null || true)"
    case "$mac" in
        02:4c:ab:*:00)
            if ! ip -4 addr show "$iface" 2>/dev/null | grep -q "inet "; then
                (command -v dhclient >/dev/null 2>&1 && dhclient -1 "$iface" >/dev/null 2>&1) || \
                (command -v udhcpc >/dev/null 2>&1 && udhcpc -n -q -i "$iface" >/dev/null 2>&1) || true
            fi
            ;;
    esac
done
"#
}

/// Generates an idempotent POSIX shell provisioning script for a Real-VM Printer or NAS guest.
/// Supports both Debian/Ubuntu (`apt-get`) and Alpine (`apk`) base images.
pub fn build_office_vm_provision_script(kind: NodeKind, node_name: &str) -> String {
    let host = sanitize_path_component(node_name).to_lowercase();
    let nic_dhcp = ensure_all_nics_dhcp_sh();
    let body = match kind {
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
    };
    if let Some(rest) = body.strip_prefix("#!/bin/sh\n") {
        format!("#!/bin/sh\n{nic_dhcp}{rest}")
    } else {
        format!("#!/bin/sh\n{nic_dhcp}{body}")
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
    let network_file = seed_dir.join("network-config");
    let network_cfg = "version: 2\nethernets:\n  all-en:\n    match:\n      name: \"en*\"\n    dhcp4: true\n    optional: true\n  all-eth:\n    match:\n      name: \"eth*\"\n    dhcp4: true\n    optional: true\n";
    fs::write(&meta_file, meta_data).ok()?;
    fs::write(&user_file, user_data).ok()?;
    fs::write(&network_file, network_cfg).ok()?;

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
                "-N".as_ref(),
                network_file.as_os_str(),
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
            nested_kvm_enabled: false,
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
        use crate::model::{RfBand, RfWall, RfWallMaterial};
        let mgr = QemuRuntimeManager::new();
        let mut lab = Lab::empty("rf-fab".into(), "RF Fabric Test".into(), String::new());
        lab.mode = crate::model::LabMode::RealQemu;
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

    #[test]
    fn l2_managed_switch_8021q_tagging_mac_learning_and_loop_guard() {
        fn make_eth_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload_len: usize) -> Vec<u8> {
            let mut f = vec![0u8; 14 + payload_len];
            f[0..6].copy_from_slice(&dst);
            f[6..12].copy_from_slice(&src);
            f[12..14].copy_from_slice(&ethertype.to_be_bytes());
            f
        }

        let mut shared = FabricShared::default();
        // Topology: 3 Managed Switches wired in a triangle (10, 11, 12)
        //   SW1(10): p0=HostA(VLAN 10 access), p1=HostB(VLAN 10 access), p2=HostC(VLAN 20 access), p3=Trunk->SW2, p4=Trunk->SW3
        //   SW2(11): p0=Trunk->SW1, p1=Trunk->SW3, p2=Trunk->Router(20)
        //   SW3(12): p0=Trunk->SW1, p1=Trunk->SW2
        let sw_ports = |extra_access: bool| -> Vec<FabricPortVlan> {
            if extra_access {
                vec![
                    FabricPortVlan { name: "swp1".into(), enabled: true, vlan_id: Some(10), tagged: false },
                    FabricPortVlan { name: "swp2".into(), enabled: true, vlan_id: Some(10), tagged: false },
                    FabricPortVlan { name: "swp3".into(), enabled: true, vlan_id: Some(20), tagged: false },
                    FabricPortVlan { name: "swp4".into(), enabled: true, vlan_id: None, tagged: true },
                    FabricPortVlan { name: "swp5".into(), enabled: true, vlan_id: None, tagged: true },
                ]
            } else {
                vec![
                    FabricPortVlan { name: "swp1".into(), enabled: true, vlan_id: None, tagged: true },
                    FabricPortVlan { name: "swp2".into(), enabled: true, vlan_id: None, tagged: true },
                    FabricPortVlan { name: "swp3".into(), enabled: true, vlan_id: None, tagged: true },
                ]
            }
        };
        let mut l2_nodes = HashMap::new();
        l2_nodes.insert(10, FabricL2Node { is_managed_switch: true, ports: sw_ports(true), pon_role: None });
        l2_nodes.insert(11, FabricL2Node { is_managed_switch: true, ports: sw_ports(false), pon_role: None });
        l2_nodes.insert(12, FabricL2Node { is_managed_switch: true, ports: sw_ports(false), pon_role: None });
        shared.l2_nodes = Arc::new(l2_nodes);

        shared.links = Arc::new(vec![
            FabricLinkRule { link_id: 1, a_node: 1, a_port_idx: 0, b_node: 10, b_port_idx: 0, up: true, ..Default::default() }, // HostA
            FabricLinkRule { link_id: 2, a_node: 2, a_port_idx: 0, b_node: 10, b_port_idx: 1, up: true, ..Default::default() }, // HostB
            FabricLinkRule { link_id: 3, a_node: 3, a_port_idx: 0, b_node: 10, b_port_idx: 2, up: true, ..Default::default() }, // HostC (VLAN 20)
            FabricLinkRule { link_id: 4, a_node: 10, a_port_idx: 3, b_node: 11, b_port_idx: 0, up: true, ..Default::default() }, // SW1-SW2
            FabricLinkRule { link_id: 5, a_node: 10, a_port_idx: 4, b_node: 12, b_port_idx: 0, up: true, ..Default::default() }, // SW1-SW3
            FabricLinkRule { link_id: 6, a_node: 11, a_port_idx: 1, b_node: 12, b_port_idx: 1, up: true, ..Default::default() }, // SW2-SW3 (loop!)
            FabricLinkRule { link_id: 7, a_node: 11, a_port_idx: 2, b_node: 20, b_port_idx: 0, up: true, ..Default::default() }, // Router
        ]);

        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0A];
        let mac_r = [0x02, 0x00, 0x00, 0x00, 0x00, 0xFE];
        let bcast = [0xFF; 6];

        // 1. Untagged broadcast from HostA (Access VLAN 10)
        let frame_bcast = make_eth_frame(bcast, mac_a, 0x0806, 28);
        let (deliveries, _) = forward_l2_fabric_frame(&mut shared, 1, 0, &frame_bcast, 10.0);

        // Must reach HostB (untagged) and Router (tagged VLAN 10) EXACTLY once (loop guard), and NEVER HostC (VLAN 20)!
        let to_b: Vec<_> = deliveries.iter().filter(|d| d.dst_node == 2).collect();
        let to_c: Vec<_> = deliveries.iter().filter(|d| d.dst_node == 3).collect();
        let to_r: Vec<_> = deliveries.iter().filter(|d| d.dst_node == 20).collect();
        assert_eq!(to_b.len(), 1, "HostB on VLAN 10 must receive broadcast once");
        assert_eq!(parse_frame_vlan(&to_b[0].payload).0, None, "Access port must strip 802.1Q tag");
        assert!(to_c.is_empty(), "HostC on VLAN 20 must NOT receive VLAN 10 broadcast");
        assert_eq!(to_r.len(), 1, "Loop guard must prevent duplicate frames to Router");
        assert_eq!(parse_frame_vlan(&to_r[0].payload).0, Some(10), "Trunk port must emit 0x8100 VLAN 10 tag");

        // 2. MAC learning check: SW1 learned HostA on VLAN 10 port 0
        let learned = shared.switch_mac_tables.get(&10).unwrap().get(&(10, mac_a)).unwrap();
        assert_eq!(learned.port_idx, 0);
        assert_eq!(learned.port_name, "swp1");

        // 3. Tagged unicast reply from Router (VLAN 10) to HostA -> ONLY HostA receives it (untagged), NOT HostB!
        let reply_tagged = set_or_insert_vlan_tag(&make_eth_frame(mac_a, mac_r, 0x0800, 46), 10);
        let (reply_deliv, _) = forward_l2_fabric_frame(&mut shared, 20, 0, &reply_tagged, 11.0);
        assert_eq!(reply_deliv.len(), 1, "Known unicast must NOT flood to HostB");
        assert_eq!(reply_deliv[0].dst_node, 1);
        assert_eq!(parse_frame_vlan(&reply_deliv[0].payload).0, None, "Egress to HostA Access port must be untagged");
    }

    #[test]
    fn l2_fabric_enforces_per_link_mtu() {
        let mut shared = FabricShared {
            links: Arc::new(vec![FabricLinkRule {
                link_id: 1,
                a_node: 1,
                a_port_idx: 0,
                b_node: 2,
                b_port_idx: 0,
                up: true,
                mtu: 1500,
                ..Default::default()
            }]),
            ..Default::default()
        };

        let frame_1500 = vec![0x02u8; 14 + 1500];
        let (d_ok, _) = forward_l2_fabric_frame(&mut shared, 1, 0, &frame_1500, 1.0);
        assert_eq!(d_ok.len(), 1, "1500B L3 frame must pass 1500 MTU");

        let frame_1501 = vec![0x02u8; 14 + 1501];
        let (d_drop, _) = forward_l2_fabric_frame(&mut shared, 1, 0, &frame_1501, 1.0);
        assert!(d_drop.is_empty(), "1501B L3 frame must be dropped at 1500 MTU");

        let tagged_1500 = set_or_insert_vlan_tag(&frame_1500, 100);
        assert_eq!(tagged_1500.len(), 1518);
        let (d_vlan_ok, _) = forward_l2_fabric_frame(&mut shared, 1, 0, &tagged_1500, 1.0);
        assert_eq!(d_vlan_ok.len(), 1, "1518B 802.1Q-tagged frame (1500B L3) must pass 1500 MTU");

        shared.links = Arc::new(vec![FabricLinkRule {
            link_id: 1,
            a_node: 1,
            a_port_idx: 0,
            b_node: 2,
            b_port_idx: 0,
            up: true,
            mtu: 9000,
            ..Default::default()
        }]);
        let jumbo_4000 = vec![0x02u8; 14 + 4000];
        let (d_jumbo, _) = forward_l2_fabric_frame(&mut shared, 1, 0, &jumbo_4000, 1.0);
        assert_eq!(d_jumbo.len(), 1, "4000B Jumbo frame must pass 9000 MTU");
    }

    #[test]
    fn qemu_args_place_canvas_ports_before_mgmt_and_promote_q35() {
        let mut lab = Lab::empty("qemu-args".into(), "QEMU Args Test".into(), String::new());
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 4, 256, 1);
        let inet = lab.add_node("Internet".into(), NodeKind::Internet, 200.0, 0.0, 1, 0, 1);
        lab.add_link(r1, "ether1".into(), inet, "eth1".into()).unwrap();

        let node = lab.node(r1).unwrap();
        let (machine, args, relays) = build_qemu_network_and_machine_args(&lab, node, "virtio-net-pci", true);
        assert_eq!(machine, "pc,accel=kvm:tcg");
        assert_eq!(relays, vec![false, true, true, true], "Direct Internet port uses SLIRP, not UDP relay");

        let devices: Vec<&String> = args
            .windows(2)
            .filter_map(|w| if w[0] == "-device" { Some(&w[1]) } else { None })
            .collect();
        assert_eq!(devices.len(), 5, "4 canvas ports + 1 trailing OOB mgmt NIC");
        assert!(devices[0].contains("id=nic_p0"));
        assert!(devices[3].contains("id=nic_p3"));
        assert!(devices[4].contains("id=nic_mgmt"));

        let netdevs: Vec<&String> = args
            .windows(2)
            .filter_map(|w| if w[0] == "-netdev" { Some(&w[1]) } else { None })
            .collect();
        assert!(netdevs[0].starts_with("user,id=p0,net=203.0.113.0/24"));

        // Air-gapped mode (no OOB mgmt NIC) + >6 ports -> q35 auto-promotion!
        let sw = lab.add_node("CoreSW".into(), NodeKind::Switch, 0.0, 150.0, 10, 512, 1);
        lab.node_mut(sw).unwrap().qemu_oob_mgmt = false;
        lab.node_mut(sw).unwrap().qemu_nic_model = Some("e1000".into());
        let sw_node = lab.node(sw).unwrap();
        let (sw_machine, sw_args, sw_relays) =
            build_qemu_network_and_machine_args(&lab, sw_node, "virtio-net-pci", false);
        assert_eq!(sw_machine, "q35,accel=tcg");
        assert_eq!(sw_relays.len(), 10);
        assert!(!sw_args.iter().any(|a| a.contains("nic_mgmt")));
        assert!(sw_args.iter().any(|a| a.starts_with("e1000,id=nic_p0")));
    }

    #[test]
    fn decode_8021q_unwraps_inner_protocol_info() {
        let mut arp = vec![0u8; 42];
        arp[0..6].copy_from_slice(&[0xFF; 6]);
        arp[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        arp[20..22].copy_from_slice(&1u16.to_be_bytes()); // ARP request
        arp[28..32].copy_from_slice(&[10, 20, 0, 10]);
        arp[38..42].copy_from_slice(&[10, 20, 0, 1]);
        let tagged = set_or_insert_vlan_tag(&arp, 20);
        let frame = decode_ethernet_frame(1, 0.5, &tagged);
        assert_eq!(frame.proto, "ARP");
        assert_eq!(frame.length, 46);
        assert!(frame.info.starts_with("[VLAN 20] Who has 10.20.0.1"), "got: {}", frame.info);
    }

    #[test]
    fn infer_kind_recognizes_vyos_frr_veos_and_alpine() {
        assert_eq!(infer_kind_from_filename(Path::new("vyos-1.4-rolling.qcow2")), NodeKind::Router);
        assert_eq!(infer_kind_from_filename(Path::new("frr-router.qcow2")), NodeKind::Router);
        assert_eq!(infer_kind_from_filename(Path::new("vEOS-lab-4.31.qcow2")), NodeKind::Switch);
        assert_eq!(infer_kind_from_filename(Path::new("alpine-3.20.qcow2")), NodeKind::Server);
    }

    #[test]
    fn qemu_mgmt_nic_modes_and_guest_port_mapping() {
        let mut lab = Lab::empty("pmap".into(), "PortMap".into(), String::new());
        let chr = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 4, 256, 1);
        lab.node_mut(chr).unwrap().vm_image_label = Some("RouterOS CHR 7.16".into());
        lab.node_mut(chr).unwrap().qemu_mgmt_mode = Some(QemuMgmtNicMode::Trailing);

        // Trailing: Canvas ether1 -> guest ether1 (PCI 0), OOB Mgmt -> guest ether5 (PCI 4)
        let rows_t = compute_guest_port_mapping(&lab, lab.node(chr).unwrap(), "virtio-net-pci");
        assert_eq!(rows_t.len(), 5);
        assert_eq!(rows_t[0].canvas_port, "ether1");
        assert_eq!(rows_t[0].guest_name, "ether1");
        assert!(rows_t[4].is_mgmt);
        assert_eq!(rows_t[4].guest_name, "ether5");
        assert!(node_has_host_port_forwards(&lab, lab.node(chr).unwrap()));

        // Leading (Arista vEOS style): Management1 at PCI 0, Canvas ether1 -> Ethernet1 at PCI 1
        let veos = lab.add_node("Leaf1".into(), NodeKind::Switch, 100.0, 0.0, 4, 2048, 2);
        lab.node_mut(veos).unwrap().vm_image_label = Some("Arista vEOS Switch".into());
        lab.node_mut(veos).unwrap().qemu_mgmt_mode = Some(QemuMgmtNicMode::Leading);
        let (_, veos_args, _) = build_qemu_network_and_machine_args(&lab, lab.node(veos).unwrap(), "e1000", true);
        let first_dev = veos_args.windows(2).find_map(|w| (w[0] == "-device").then_some(&w[1])).unwrap();
        assert!(first_dev.contains("id=nic_mgmt"), "Leading mode must attach nic_mgmt first");
        let rows_v = compute_guest_port_mapping(&lab, lab.node(veos).unwrap(), "e1000");
        assert_eq!(rows_v[0].guest_name, "Management1");
        assert!(rows_v[0].is_mgmt);
        assert_eq!(rows_v[1].guest_name, "Ethernet1");

        // Disabled (Air-gapped): zero nic_mgmt, host forwards false unless wired to Internet
        lab.node_mut(chr).unwrap().qemu_mgmt_mode = Some(QemuMgmtNicMode::Disabled);
        assert!(!node_has_host_port_forwards(&lab, lab.node(chr).unwrap()));
        let rows_d = compute_guest_port_mapping(&lab, lab.node(chr).unwrap(), "virtio-net-pci");
        assert_eq!(rows_d.len(), 4);

        // Vendor guest names: Cisco IOSv -> Gi0/0, OPNsense e1000 -> em0, OPNsense virtio -> vtnet0
        let ios = lab.add_node("IOS1".into(), NodeKind::Router, 200.0, 0.0, 2, 512, 1);
        lab.node_mut(ios).unwrap().vm_image_label = Some("Cisco IOSv 15.9".into());
        let rows_ios = compute_guest_port_mapping(&lab, lab.node(ios).unwrap(), "e1000");
        assert_eq!(rows_ios[0].guest_name, "Gi0/0");

        let fw = lab.add_node("FW1".into(), NodeKind::Firewall, 300.0, 0.0, 2, 1024, 2);
        lab.node_mut(fw).unwrap().vm_image_label = Some("OPNsense 24.7".into());
        lab.node_mut(fw).unwrap().qemu_nic_model = Some("e1000".into());
        assert_eq!(compute_guest_port_mapping(&lab, lab.node(fw).unwrap(), "e1000")[0].guest_name, "em0");
        lab.node_mut(fw).unwrap().qemu_nic_model = Some("virtio-net-pci".into());
        assert_eq!(compute_guest_port_mapping(&lab, lab.node(fw).unwrap(), "e1000")[0].guest_name, "vtnet0");
    }

    #[test]
    fn qemu_custom_hardware_disk_cpu_display_iso_and_port_resize() {
        let mut lab = Lab::empty("hw".into(), "HW".into(), String::new());
        let fw = lab.add_node("FW1".into(), NodeKind::Firewall, 0.0, 0.0, 4, 1024, 2);
        let sw = lab.add_node("SW1".into(), NodeKind::Switch, 100.0, 0.0, 4, 0, 1);
        lab.add_link(fw, "ether3".into(), sw, "ether1".into()).unwrap();

        {
            let n = lab.node_mut(fw).unwrap();
            n.qemu_disk_if = Some("sata".into());
            n.qemu_cpu_model = Some("Westmere".into());
            n.qemu_display = Some("vnc-std".into());
            n.qemu_iso_path = Some("/tmp/installer.iso".into());
            n.qemu_extra_args = "-rtc base=utc -no-reboot".into();
        }
        let n = lab.node(fw).unwrap();
        assert!(QemuRuntimeManager::is_desktop_node(n), "vnc-std must enable desktop VNC display");

        let args_pc = build_qemu_storage_cpu_display_args(n, Path::new("/tmp/d.qcow2"), "virtio", "pc", true, Some(12));
        assert!(args_pc.iter().any(|a| a == "std"), "vnc-std must pass -vga std");
        assert!(args_pc.iter().any(|a| a.contains("ich9-ahci")), "SATA on pc chipset must add ich9-ahci");
        assert!(args_pc.iter().any(|a| a == "Westmere"));
        assert!(args_pc.iter().any(|a| a.contains("/tmp/installer.iso")));
        assert!(args_pc.iter().any(|a| a == "-no-reboot"));

        let args_q35 = build_qemu_storage_cpu_display_args(n, Path::new("/tmp/d.qcow2"), "virtio", "q35", false, None);
        assert!(args_q35.iter().any(|a| a.contains("bus=ide.0")), "SATA on q35 must bind to ide.0");

        // CPU host falls back safely to qemu64 when KVM is unavailable
        lab.node_mut(fw).unwrap().qemu_cpu_model = Some("host".into());
        let args_tcg = build_qemu_storage_cpu_display_args(lab.node(fw).unwrap(), Path::new("/tmp/d.qcow2"), "virtio", "q35", false, None);
        assert!(args_tcg.iter().any(|a| a == "qemu64"));

        // Port resizing: refuse shrinking below cabled ether3, allow growing to 10 with unique MACs
        let links = lab.links.clone();
        assert!(lab.node_mut(fw).unwrap().resize_ports(2, &links).is_err());
        assert_eq!(lab.node_mut(fw).unwrap().resize_ports(10, &links).unwrap(), 10);
        let macs: HashSet<_> = lab.node(fw).unwrap().interfaces.iter().map(|i| i.mac.clone()).collect();
        assert_eq!(macs.len(), 10, "All resized ports must have unique MAC addresses");
    }

    #[test]
    fn default_hw_for_image_sets_optimal_profiles_for_veos_vyos_frr_alpine() {
        assert_eq!(
            default_hw_for_image(Path::new("vEOS-lab-4.31.vmdk"), NodeKind::Switch),
            ("e1000", "ide", 2048, 2, 8)
        );
        assert_eq!(
            default_hw_for_image(Path::new("vyos-1.4-rolling.qcow2"), NodeKind::Router),
            ("virtio-net-pci", "virtio", 512, 1, 4)
        );
        assert_eq!(
            default_hw_for_image(Path::new("frr-10.qcow2"), NodeKind::Router),
            ("virtio-net-pci", "virtio", 256, 1, 4)
        );
        assert_eq!(
            default_hw_for_image(Path::new("alpine-router.qcow2"), NodeKind::Router),
            ("virtio-net-pci", "virtio", 256, 1, 4)
        );
        assert_eq!(
            default_hw_for_image(Path::new("proxmox-ve-32g.qcow2"), NodeKind::Server),
            ("virtio-net-pci", "virtio", 4096, 2, 4)
        );
    }

    #[test]
    fn proxmox_ve_detection_port8006_and_create_blank_qcow2() {
        let mut pve = Node::new(42, "PVE-Node1".into(), NodeKind::Server, 0.0, 0.0, 4);
        pve.vm_image_path = Some("/tmp/proxmox-ve-32g.qcow2".into());
        pve.vm_image_label = Some("Proxmox VE Hypervisor".into());
        assert!(is_proxmox_node(&pve));
        assert!(QemuRuntimeManager::is_desktop_node(&pve), "Proxmox VE defaults to VNC console");

        let netdev = build_mgmt_netdev_arg(&pve);
        let web_port = pve.management_port() + 2;
        assert!(
            netdev.contains(&format!("127.0.0.1:{web_port}-:8006")),
            "Proxmox VE must forward HTTPS :8006: {netdev}"
        );

        let args = build_qemu_storage_cpu_display_args(&pve, Path::new("/tmp/o.qcow2"), "virtio", "q35", true, Some(15));
        assert!(args.iter().any(|a| a == "std"), "Proxmox VE defaults to -vga std for Debian installer");

        let spec = QemuHardwarePreset::ProxmoxVe.spec();
        assert_eq!(spec.ram_mb, 4096);
        assert_eq!(spec.cpus, 2);
        assert_eq!(spec.machine, Some("q35"));

        // Verify create_blank_qcow2 creates a real thin qcow2 disk when qemu-img is available
        if let Some(qimg) = find_binary("qemu-img", &["/opt/silab/qemu/bin/qemu-img"]) {
            let tmp_dir = std::env::temp_dir().join(format!("labing-blank-test-{}", std::process::id()));
            let _ = fs::remove_dir_all(&tmp_dir);
            let mut host = HostQemuInfo {
                qemu_bin: None,
                qemu_img_bin: Some(qimg),
                qemu_version: String::new(),
                kvm_available: false,
                nested_kvm_enabled: false,
                detected_terminal: None,
                detected_vnc_viewer: None,
                detected_shell: "/bin/sh".into(),
                has_socat: false,
                has_file_picker: false,
                data_dir: tmp_dir.clone(),
                images: Vec::new(),
            };
            let img = host
                .create_blank_qcow2("proxmox-ve-32g", 32, NodeKind::Server)
                .expect("should create blank 32G qcow2");
            assert!(img.path.is_file());
            assert_eq!(img.recommended_ram_mb, 4096);
            assert_eq!(img.recommended_cpus, 2);
            // Must refuse overwriting an existing disk with the same name
            assert!(host.create_blank_qcow2("proxmox-ve-32g", 32, NodeKind::Server).is_err());
            // Must reject .iso files in add_custom_image so users don't confuse installers with VM disks
            let fake_iso = tmp_dir.join("proxmox-ve_9.3.iso");
            fs::write(&fake_iso, b"iso").expect("write fake iso");
            assert!(host.add_custom_image(&fake_iso.to_string_lossy(), NodeKind::Server).is_err());
            // Removing a managed local disk deletes the file and unregisters it
            let del_msg = host.remove_image(&img.id, true).expect("should delete local disk");
            assert!(del_msg.contains("Deleted"));
            assert!(!img.path.exists());
            assert!(host.images.is_empty());
            let _ = fs::remove_dir_all(&tmp_dir);
        }
    }

    #[test]
    fn l2_fabric_gpon_olt_splitter_onu_pppoe_vlan_and_los_gate() {
        let mut lab = Lab::empty("gpon-l2-test".into(), "GPON L2".into(), String::new());
        lab.mode = crate::model::LabMode::RealQemu;
        let bng = lab.add_node("BNG-CHR".into(), NodeKind::Router, 0.0, 0.0, 4, 256, 1);
        let olt = lab.add_node("OLT-1".into(), NodeKind::Olt, 150.0, 0.0, 4, 256, 1);
        let spl = lab.add_node("SPL-1x8".into(), NodeKind::Splitter, 300.0, 0.0, 4, 0, 1);
        let onu1 = lab.add_node("ONU-1".into(), NodeKind::Onu, 450.0, -80.0, 2, 64, 1);
        let onu2 = lab.add_node("ONU-2".into(), NodeKind::Onu, 450.0, 80.0, 2, 64, 1);
        let cpe1 = lab.add_node("CPE-1".into(), NodeKind::Pc, 600.0, -80.0, 1, 256, 1);
        let cpe2 = lab.add_node("CPE-2".into(), NodeKind::Pc, 600.0, 80.0, 1, 256, 1);

        lab.add_link(bng, "ether1".into(), olt, "pon1".into());
        let l_feeder = lab.add_link(olt, "pon2".into(), spl, "opt1".into()).unwrap();
        let l_drop1 = lab.add_link(spl, "opt2".into(), onu1, "lan1".into()).unwrap();
        lab.add_link(spl, "opt3".into(), onu2, "lan1".into());
        lab.add_link(onu1, "lan2".into(), cpe1, "eth1".into());
        lab.add_link(onu2, "lan2".into(), cpe2, "eth1".into());
        lab.start_all();

        let sn1 = lab.node(onu1).unwrap().pon.serial_number.clone();
        let sn2 = lab.node(onu2).unwrap().pon.serial_number.clone();

        // Build an authentic untagged PPPoE Discovery (PADI, EtherType 0x8863) frame from CPE-1
        let mut padi = vec![0u8; 60];
        padi[0..6].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]); // Broadcast
        padi[6..12].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x01]); // CPE-1 MAC
        padi[12..14].copy_from_slice(&0x8863u16.to_be_bytes()); // PPPoE Discovery

        // Enable strict OLT provisioning without authorizing ONU-1 yet -> MUST DROP!
        lab.node_mut(olt).unwrap().pon.enforce_provisioning = true;
        let mgr = QemuRuntimeManager::new();
        mgr.sync_fabric(&lab);
        {
            let mut sh = mgr.fabric.lock().unwrap();
            let (dests, _) = forward_l2_fabric_frame(&mut sh, cpe1, 0, &padi, 1.0);
            assert!(dests.is_empty(), "Unregistered ONU must drop PPPoE frames when OLT auth is strict");
        }

        // Provision ONU-1 (VLAN 100, 50 Mbps) & ONU-2 (VLAN 200, 100 Mbps) on OLT
        lab.node_mut(olt).unwrap().pon.provisioned_onus.push(crate::model::PonOnuProvision {
            ont_id: 0,
            serial_number: sn1,
            description: "Home-1".into(),
            service_vlan: Some(100),
            vlan_tagged_lan: false,
            line_profile: "50M-FTTH".into(),
            rate_limit_mbps: 50,
            enabled: true,
        });
        lab.node_mut(olt).unwrap().pon.provisioned_onus.push(crate::model::PonOnuProvision {
            ont_id: 1,
            serial_number: sn2,
            description: "Home-2".into(),
            service_vlan: Some(200),
            vlan_tagged_lan: false,
            line_profile: "100M-FTTH".into(),
            rate_limit_mbps: 100,
            enabled: true,
        });
        mgr.sync_fabric(&lab);

        // Upstream: CPE-1 sends untagged PPPoE PADI -> BNG-CHR receives it TAGGED VLAN 100, capped at 50 Mbps, and CPE-2 does NOT receive it!
        {
            let mut sh = mgr.fabric.lock().unwrap();
            let (dests, _) = forward_l2_fabric_frame(&mut sh, cpe1, 0, &padi, 2.0);
            assert_eq!(dests.len(), 1, "Only BNG-CHR should receive upstream PPPoE PADI, never CPE-2: {dests:?}");
            assert_eq!(dests[0].dst_node, bng);
            assert_eq!(parse_frame_vlan(&dests[0].payload), (Some(100), 18));
            assert_eq!(&dests[0].payload[16..18], &0x8863u16.to_be_bytes());
            assert!((dests[0].bandwidth_mbps - 50.0).abs() < 0.1, "Rate profile must cap at 50 Mbps");
        }

        // Downstream: BNG-CHR replies with VLAN 100 tagged PPPoE PADO -> CPE-1 receives it UNTAGGED, CPE-2 (VLAN 200) drops it!
        let mut pado_untagged = vec![0u8; 60];
        pado_untagged[0..6].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x01]);
        pado_untagged[6..12].copy_from_slice(&[0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01]);
        pado_untagged[12..14].copy_from_slice(&0x8863u16.to_be_bytes());
        let pado_v100 = set_or_insert_vlan_tag(&pado_untagged, 100);
        {
            let mut sh = mgr.fabric.lock().unwrap();
            let (dests, _) = forward_l2_fabric_frame(&mut sh, bng, 0, &pado_v100, 3.0);
            assert_eq!(dests.len(), 1, "Only CPE-1 (VLAN 100) should receive PADO: {dests:?}");
            assert_eq!(dests[0].dst_node, cpe1);
            assert_eq!(parse_frame_vlan(&dests[0].payload), (None, 14), "ONU must strip VLAN 100 on Access LAN");
            assert_eq!(&dests[0].payload[12..14], &0x8863u16.to_be_bytes());
        }

        // Fiber Cut (LOS) on drop1 -> CPE-1 immediately loses data-plane forwarding!
        lab.link_mut(l_drop1).unwrap().up = false;
        mgr.sync_fabric(&lab);
        {
            let mut sh = mgr.fabric.lock().unwrap();
            let (dests, _) = forward_l2_fabric_frame(&mut sh, cpe1, 0, &padi, 4.0);
            assert!(dests.is_empty(), "Fiber cut (LOS) must stop PPPoE traffic immediately");
        }
        lab.link_mut(l_drop1).unwrap().up = true;

        // Dying Gasp (ONU-1 power adapter off) -> QMP carrier drops on CPE-1 AND data plane stops!
        lab.node_mut(onu1).unwrap().pon.power_adapter_on = false;
        assert!(!QemuRuntimeManager::desired_port_carrier(&lab, lab.node(cpe1).unwrap(), 0));
        lab.node_mut(onu1).unwrap().pon.power_adapter_on = true;
        assert!(QemuRuntimeManager::desired_port_carrier(&lab, lab.node(cpe1).unwrap(), 0));

        // High optical attenuation (feeder 80 km + dirty connector + tight bends -> Rx < -28 dBm LOS) -> drops traffic!
        lab.link_mut(l_feeder).unwrap().fiber_cfg.length_km = 80.0;
        lab.link_mut(l_feeder).unwrap().fiber_cfg.dirty_connector = true;
        lab.link_mut(l_feeder).unwrap().fiber_cfg.tight_bends = 8;
        mgr.sync_fabric(&lab);
        {
            let mut sh = mgr.fabric.lock().unwrap();
            let (dests, _) = forward_l2_fabric_frame(&mut sh, cpe1, 0, &padi, 5.0);
            assert!(dests.is_empty(), "Weak optical signal (< -28 dBm LOS) must block data plane");
        }
    }
}
