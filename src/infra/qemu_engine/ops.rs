use super::qmp::Action;
use super::QemuRuntimeManager;
use super::{sanitize_path_component, DiscoveredImage};
use crate::domain::model::{HardwareProfile, Lab, Node, NodeKind};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

const MIB: u64 = 1024 * 1024;
pub const MAX_HARDWARE_PROFILES: usize = 64;

/// Memory the host can still hand to a new guest, in MiB, honoring a cgroup v2 limit when one is set.
pub fn host_memory_available_mb() -> Option<u64> {
    let meminfo = fs::read_to_string("/proc/meminfo").ok()?;
    let kib: u64 = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    let mut available = kib / 1024;
    let read = |name: &str| {
        fs::read_to_string(Path::new("/sys/fs/cgroup").join(name))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()
    };
    if let (Some(max), Some(cur)) = (read("memory.max"), read("memory.current")) {
        available = available.min(max.saturating_sub(cur) / MIB);
    }
    Some(available)
}

/// `untouched_mb` is RAM already promised to running guests but not yet resident on the host.
pub(super) fn admit_memory(
    request_mb: u64,
    available_mb: u64,
    untouched_mb: u64,
    reserve_mb: u64,
) -> Result<(), String> {
    let usable = available_mb.saturating_sub(untouched_mb).saturating_sub(reserve_mb);
    if request_mb > usable {
        return Err(format!(
            "Not enough host memory: VM needs {request_mb} MiB, about {usable} MiB is safely available \
             ({available_mb} MiB free, {untouched_mb} MiB already promised to running VMs, {reserve_mb} MiB kept for the host)."
        ));
    }
    Ok(())
}

/// A prepared offline disk export. It is `Send`, so the slow `qemu-img convert` can run off the UI thread.
#[derive(Debug, Clone)]
pub struct DiskExportJob {
    pub node_id: u32,
    pub kind: NodeKind,
    qemu_img: PathBuf,
    overlay: PathBuf,
    part: PathBuf,
    target: PathBuf,
}

impl DiskExportJob {
    pub fn run(&self) -> Result<PathBuf, String> {
        let out = Command::new(&self.qemu_img)
            .args(["convert", "-O", "qcow2"])
            .arg(&self.overlay)
            .arg(&self.part)
            .output()
            .map_err(|e| format!("Failed running qemu-img convert: {e}"))?;
        if !out.status.success() {
            let _ = fs::remove_file(&self.part);
            return Err(format!(
                "qemu-img convert failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        // Only a complete image ever appears under its final, scannable name.
        fs::rename(&self.part, &self.target).map_err(|e| {
            let _ = fs::remove_file(&self.part);
            format!("Failed to finalize exported disk: {e}")
        })?;
        Ok(self.target.clone())
    }
}

pub fn load_hardware_profiles(data_dir: &Path) -> Vec<HardwareProfile> {
    let mut list: Vec<HardwareProfile> = fs::read_to_string(data_dir.join("hardware-profiles.yaml"))
        .ok()
        .and_then(|t| serde_yaml::from_str(&t).ok())
        .unwrap_or_default();
    // A hand-edited or corrupt file must never feed invalid hardware into a VM launch.
    list.retain(|p| p.validate().is_ok());
    list.truncate(MAX_HARDWARE_PROFILES);
    list
}

fn store_hardware_profiles(data_dir: &Path, list: &[HardwareProfile]) -> Result<(), String> {
    let text = serde_yaml::to_string(list).map_err(|e| e.to_string())?;
    let path = data_dir.join("hardware-profiles.yaml");
    let tmp = data_dir.join(format!("hardware-profiles.yaml.tmp.{}", std::process::id()));
    fs::write(&tmp, text).map_err(|e| format!("Cannot write hardware profiles: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("Cannot save hardware profiles: {e}")
    })
}

#[derive(Debug, Clone, Default)]
pub struct Telemetry {
    pub cpu: f32,
    pub read_mb: f64,
    pub write_mb: f64,
    last: Option<(Instant, u64)>,
}
impl Telemetry {
    pub(super) fn sample(&mut self, pid: u32) {
        // Linux schedstat reports nanoseconds per thread, including each vCPU.
        if let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) {
            let ns = tasks
                .flatten()
                .filter_map(|t| {
                    fs::read_to_string(t.path().join("schedstat"))
                        .ok()?
                        .split_whitespace()
                        .next()?
                        .parse::<u64>()
                        .ok()
                })
                .sum();
            let now = Instant::now();
            if let Some((at, prev)) = self.last.replace((now, ns)) {
                self.cpu = ns.saturating_sub(prev) as f32 * 100. / (now - at).as_nanos().max(1) as f32;
            }
        }
        if let Ok(io) = fs::read_to_string(format!("/proc/{pid}/io")) {
            for line in io.lines() {
                if let Some((key, val)) = line.split_once(": ") {
                    let mb = val.parse::<f64>().unwrap_or_default() / 1048576.;
                    match key {
                        "read_bytes" => self.read_mb = mb,
                        "write_bytes" => self.write_mb = mb,
                        _ => {}
                    }
                }
            }
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreflightLevel {
    Ok,
    Warning,
    Error,
}

/// One line of a lab-wide preflight report.
#[derive(Debug, Clone)]
pub struct PreflightItem {
    pub level: PreflightLevel,
    pub subject: String,
    pub message: String,
}

impl PreflightItem {
    pub fn new(level: PreflightLevel, subject: impl Into<String>, message: impl Into<String>) -> Self {
        Self { level, subject: subject.into(), message: message.into() }
    }
}

impl QemuRuntimeManager {
    fn preflight_host(&self) -> Result<(), String> {
        if !self.host.qemu_bin.as_ref().is_some_and(|p| p.is_file()) {
            return Err("Missing qemu-system-x86_64".into());
        }
        if !self.host.qemu_img_bin.as_ref().is_some_and(|p| p.is_file()) {
            return Err("Missing qemu-img".into());
        }
        Ok(())
    }

    /// Checks every QEMU VM that is not yet running, so problems are reported together
    /// before any device is started. Returns nothing when the lab has no VMs to start.
    pub fn preflight_lab(&self, lab: &Lab) -> Vec<PreflightItem> {
        use PreflightLevel::{Error, Ok as Pass, Warning};
        let vms: Vec<&Node> = lab
            .nodes
            .iter()
            .filter(|n| Self::is_vm_node(n) && !self.is_running(n.id))
            .collect();
        let mut items = Vec::new();
        if vms.is_empty() {
            return items;
        }
        if let Err(e) = self.preflight_host() {
            items.push(PreflightItem::new(Error, "QEMU", format!("{e}; {} VM(s) cannot start", vms.len())));
            return items;
        }
        items.push(PreflightItem::new(Pass, "QEMU", "qemu-system-x86_64 and qemu-img found"));
        if self.host.kvm_available {
            items.push(PreflightItem::new(Pass, "KVM", "Hardware acceleration available"));
        } else {
            items.push(PreflightItem::new(
                Warning,
                "KVM",
                "Unavailable. VMs will use slow software emulation (TCG).",
            ));
        }
        let mut node_errors = 0;
        for n in &vms {
            if let Err(e) = self.preflight_node(n) {
                node_errors += 1;
                items.push(PreflightItem::new(Error, n.name.clone(), e));
            }
        }
        if node_errors == 0 {
            items.push(PreflightItem::new(Pass, "Disk images", format!("{} VM image(s) available", vms.len())));
        }
        let needed: u64 = vms.iter().map(|n| u64::from(n.ram_mb)).sum();
        let reserve = self.memory_reserve_mb;
        match host_memory_available_mb() {
            Some(avail) if needed + reserve > avail => items.push(PreflightItem::new(
                Warning,
                "Memory",
                format!(
                    "VMs are configured for {needed} MiB but about {} MiB is free ({reserve} MiB kept for the host). Some VMs may be refused at boot.",
                    avail.saturating_sub(reserve)
                ),
            )),
            Some(avail) => items.push(PreflightItem::new(
                Pass,
                "Memory",
                format!("{needed} MiB needed, {avail} MiB free"),
            )),
            None => {}
        }
        items
    }

    pub fn preflight(&self, node: &Node) -> Result<(), String> {
        self.preflight_host()?;
        self.preflight_node(node)
    }

    fn preflight_node(&self, node: &Node) -> Result<(), String> {
        if node.interfaces.len() > 16 {
            return Err("Maximum 16 canvas NICs".into());
        }
        let path = node
            .vm_image_path
            .as_deref()
            .map(Path::new)
            .or_else(|| self.host.default_image_for(node.kind).map(|i| i.path.as_path()))
            .ok_or("Select a disk image")?;
        if !path.is_file() {
            return Err(format!("Missing disk: {}", path.display()));
        }
        if node
            .qemu_iso_path
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty() && !Path::new(s.trim()).is_file())
        {
            return Err("Boot ISO missing".into());
        }
        Ok(())
    }
    pub fn disk_snapshot(&self, lab: &str, id: u32, op: &str, name: &str) -> Result<Vec<String>, String> {
        if self.is_running(id) || self.queued(id) || self.disk_jobs.contains(&id) {
            return Err("Stop the VM before editing disk snapshots".into());
        }
        let bin = self.host.qemu_img_bin.as_ref().ok_or("Missing qemu-img")?;
        let disk = self.vm_lab_dir(lab).join(format!("node-{id}.qcow2"));
        if !disk.is_file() {
            return Err("No overlay disk".into());
        }
        let run = |args: &[&str]| -> Result<Vec<u8>, String> {
            let out = Command::new(bin)
                .args(args)
                .arg(&disk)
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                Ok(out.stdout)
            } else {
                Err(String::from_utf8_lossy(&out.stderr).into_owned())
            }
        };
        let list = || -> Result<Vec<String>, String> {
            let v: serde_json::Value =
                serde_json::from_slice(&run(&["info", "--output=json"])?).map_err(|e| e.to_string())?;
            Ok(v["snapshots"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s["name"].as_str().map(String::from))
                .collect())
        };
        let names = list()?;
        if op == "List" {
            return Ok(names);
        }
        if name.is_empty()
            || name.len() > 48
            || !name.starts_with(|c: char| c.is_ascii_alphabetic())
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Use a letter first, then letters, digits, - or _ (max 48)".into());
        }
        let exists = names.iter().any(|n| n == name);
        let flag = match op {
            "Create" if !exists => "-c",
            "Restore" if exists => "-a",
            "Delete" if exists => "-d",
            _ => return Err("Check the snapshot name and refresh the list".into()),
        };
        run(&["snapshot", flag, name])?;
        list()
    }

    pub fn reload_hardware_profiles(&mut self) {
        self.profiles = load_hardware_profiles(&self.host.data_dir);
    }

    /// Saves or replaces (case-insensitive name match) a profile in the host library.
    pub fn save_hardware_profile(&mut self, mut profile: HardwareProfile) -> Result<(), String> {
        profile.name = profile.name.trim().to_string();
        profile.validate()?;
        let mut next = self.profiles.clone();
        match next.iter().position(|p| p.name.eq_ignore_ascii_case(&profile.name)) {
            Some(i) => next[i] = profile,
            None if next.len() >= MAX_HARDWARE_PROFILES => {
                return Err(format!(
                    "Profile library is full ({MAX_HARDWARE_PROFILES}); delete one first"
                ));
            }
            None => next.push(profile),
        }
        store_hardware_profiles(&self.host.data_dir, &next)?;
        self.profiles = next;
        Ok(())
    }

    pub fn delete_hardware_profile(&mut self, name: &str) -> Result<(), String> {
        let next: Vec<_> = self
            .profiles
            .iter()
            .filter(|p| !p.name.eq_ignore_ascii_case(name))
            .cloned()
            .collect();
        if next.len() == self.profiles.len() {
            return Err("Profile no longer exists".into());
        }
        store_hardware_profiles(&self.host.data_dir, &next)?;
        self.profiles = next;
        Ok(())
    }

    pub fn disk_job_active(&self, node_id: u32) -> bool {
        self.disk_jobs.contains(&node_id)
    }

    /// Validates and reserves a stopped VM's disk for export. Pair with [`Self::finish_disk_export`].
    pub fn prepare_disk_export(&mut self, lab_id: &str, node: &Node) -> Result<DiskExportJob, String> {
        if self.is_running(node.id) || self.queued(node.id) {
            return Err(format!(
                "Stop '{}' first before saving its disk as a reusable base image.",
                node.name
            ));
        }
        if self.disk_jobs.contains(&node.id) {
            return Err(format!("'{}' already has a disk operation in progress", node.name));
        }
        let qemu_img = self
            .host
            .qemu_img_bin
            .clone()
            .ok_or("qemu-img was not found on this machine.")?;
        let overlay = self.vm_lab_dir(lab_id).join(format!("node-{}.qcow2", node.id));
        if !overlay.is_file() {
            return Err(format!(
                "No installed disk found for '{}' yet. Boot the VM and install the OS first.",
                node.name
            ));
        }
        let images = self.host.data_dir.join("images");
        fs::create_dir_all(&images).map_err(|e| format!("Failed creating images directory: {e}"))?;
        let stem = format!("{}-installed", sanitize_path_component(&node.name.to_ascii_lowercase()));
        for n in 1u32.. {
            let name = if n == 1 { stem.clone() } else { format!("{stem}-{n}") };
            let target = images.join(format!("{name}.qcow2"));
            let part = images.join(format!("{name}.qcow2.part"));
            if target.exists() {
                continue;
            }
            // create_new atomically claims the name even if another export starts at the same moment.
            match fs::OpenOptions::new().write(true).create_new(true).open(&part) {
                Ok(_) => {
                    self.disk_jobs.insert(node.id);
                    return Ok(DiskExportJob {
                        node_id: node.id,
                        kind: node.kind,
                        qemu_img,
                        overlay,
                        part,
                        target,
                    });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("Cannot reserve export file: {e}")),
            }
        }
        unreachable!()
    }

    /// Releases the disk reservation and registers the image when the export succeeded.
    pub fn finish_disk_export(
        &mut self,
        job: &DiskExportJob,
        result: Result<PathBuf, String>,
    ) -> Result<DiscoveredImage, String> {
        self.disk_jobs.remove(&job.node_id);
        let path = result.inspect_err(|_| {
            let _ = fs::remove_file(&job.part);
        })?;
        self.host.add_custom_image(&path.to_string_lossy(), job.kind)
    }

    /// Asks every guest to power off, resuming paused ones first, and force-stops only what is left at `timeout`.
    /// Blocks; meant for application exit and sign-out, not for frame updates.
    pub fn shutdown_graceful_blocking(&mut self, timeout: std::time::Duration) {
        self.cancel_queue();
        for vm in self.vms.values() {
            let _ = vm.monitor.send(Action::Resume);
            let _ = vm.monitor.send(Action::PowerDown);
        }
        let deadline = Instant::now() + timeout;
        while !self.vms.is_empty() && Instant::now() < deadline {
            let exited: Vec<u32> = self
                .vms
                .iter_mut()
                .filter_map(|(id, vm)| matches!(vm.child.try_wait(), Ok(Some(_))).then_some(*id))
                .collect();
            for id in exited {
                self.record(id, "Guest shut down cleanly".into());
                self.cleanup(id);
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        for id in self.running_node_ids() {
            self.record(id, "Guest ignored shutdown request; forced off".into());
        }
        self.stop_all();
    }
}
