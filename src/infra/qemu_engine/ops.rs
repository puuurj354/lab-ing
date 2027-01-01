use super::QemuRuntimeManager;
use crate::domain::model::Node;
use std::{fs, path::Path, process::Command, time::Instant};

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
                self.cpu =
                    ns.saturating_sub(prev) as f32 * 100. / (now - at).as_nanos().max(1) as f32;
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
impl QemuRuntimeManager {
    pub fn preflight(&self, node: &Node) -> Result<(), String> {
        if !self.host.qemu_bin.as_ref().is_some_and(|p| p.is_file()) {
            return Err("Missing qemu-system-x86_64".into());
        }
        if !self.host.qemu_img_bin.as_ref().is_some_and(|p| p.is_file()) {
            return Err("Missing qemu-img".into());
        }
        if node.interfaces.len() > 16 {
            return Err("Maximum 16 canvas NICs".into());
        }
        let path = node
            .vm_image_path
            .as_deref()
            .map(Path::new)
            .or_else(|| {
                self.host
                    .default_image_for(node.kind)
                    .map(|i| i.path.as_path())
            })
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
    pub fn disk_snapshot(
        &self,
        lab: &str,
        id: u32,
        op: &str,
        name: &str,
    ) -> Result<Vec<String>, String> {
        if self.is_running(id) || self.queued(id) {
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
            let v: serde_json::Value = serde_json::from_slice(&run(&["info", "--output=json"])?)
                .map_err(|e| e.to_string())?;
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
}
