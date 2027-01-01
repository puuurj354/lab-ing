//! Live QEMU VM process lifecycle, QMP carrier sync, multi-client TCP serial proxy, and VNC launcher.

#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::domain::model::{HardwareProfile, Lab, Node, NodeKind, PacketFrame, QemuMgmtNicMode};
#[allow(unused_imports)]
use crate::infra::pcap_capture::{
    wrap_ethernet_as_wifi_radiotap, CaptureEncapsulation, CaptureTarget, FabricCaptureSink, RawCapturedPacket,
};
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
    pub state: String,
    pub telemetry: super::ops::Telemetry,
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
    pub ram_mb: u32,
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

    /// The last `n` output lines plus the unfinished line being typed (a prompt has no newline).
    pub fn tail_lines(&self, n: usize) -> Vec<String> {
        let mut lines: Vec<String> = self
            .output
            .lock()
            .map(|o| o.iter().rev().take(n).rev().cloned().collect())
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

use super::qmp::{Action, Monitor};
pub(super) struct RunningVm {
    pub(super) monitor: Monitor,
    pub(super) shutdown: Option<Instant>,
    pub(super) status_at: Instant,
    pub(super) slot: u32,
    pub(super) child: Child,
    pub(super) info: LiveVmHandleInfo,
    pub(super) serial: SerialSession,
    pub(super) port_sockets_stop: Arc<AtomicBool>,
    pub(super) relay_handles: Vec<JoinHandle<()>>,
    pub(super) readiness: super::readiness::ReadinessTracker,
}

pub struct QemuRuntimeManager {
    pub host: HostQemuInfo,
    pub active_account: String,
    pub(super) vms: HashMap<u32, RunningVm>,
    pub profiles: Vec<HardwareProfile>,
    pub memory_reserve_mb: u64,
    /// Hold back dependents (`boot_after`) until the guest prints a prompt, not just until QEMU runs.
    pub wait_for_guest_ready: bool,
    /// Seconds before a guest with no recognizable prompt is reported as unverified.
    pub guest_ready_timeout_secs: u64,
    pub(super) disk_jobs: HashSet<u32>,
    pub fabric: Arc<Mutex<FabricShared>>,
    pub events: VecDeque<String>,
    pub notice: Option<String>,
    pub shutdown_seconds: u64,
    pub boot_delay: u64,
    pub(super) queue: VecDeque<(String, u32)>,
    next_boot: Instant,
    fabric_started_at: Instant,
    prev_link_counters: HashMap<u32, FabricLinkCounters>,
    pub(super) last_telemetry_sample: Instant,
}

impl QemuRuntimeManager {
    pub fn new() -> Self {
        let mut me = Self {
            host: HostQemuInfo::detect(),
            active_account: "admin".to_string(),
            vms: HashMap::new(),
            fabric: Arc::new(Mutex::new(FabricShared::default())),
            notice: None,
            events: VecDeque::new(),
            shutdown_seconds: 45,
            boot_delay: 2,
            queue: VecDeque::new(),
            profiles: Vec::new(),
            memory_reserve_mb: 512,
            wait_for_guest_ready: false,
            guest_ready_timeout_secs: super::readiness::DEFAULT_TIMEOUT_SECS,
            disk_jobs: HashSet::new(),
            next_boot: Instant::now(),
            fabric_started_at: Instant::now(),
            prev_link_counters: HashMap::new(),
            last_telemetry_sample: Instant::now(),
        };
        me.reload_hardware_profiles();
        me
    }

    pub fn set_active_account(&mut self, username: &str) {
        let safe_acct = sanitize_path_component(username);
        if self.active_account != safe_acct {
            self.stop_all();
            self.events.clear();
            self.notice = None;
            self.active_account = safe_acct;
        }
    }

    pub fn vm_lab_dir(&self, lab_id: &str) -> PathBuf {
        let safe_acct = sanitize_path_component(&self.active_account);
        let safe_lab = sanitize_path_component(lab_id);
        self.host.data_dir.join("vms").join(safe_acct).join(safe_lab)
    }

    pub fn has_node_overlay_disk(&self, lab_id: &str, node_id: u32) -> bool {
        self.vm_lab_dir(lab_id).join(format!("node-{node_id}.qcow2")).is_file()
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

    pub fn running_node_ids(&self) -> Vec<u32> {
        self.vms.keys().copied().collect()
    }

    /// Guest readiness of a running VM, or `None` when it is not running.
    pub fn guest_status(&self, node_id: u32) -> Option<super::readiness::GuestStatus> {
        self.vms.get(&node_id).map(|v| v.readiness.status())
    }

    /// Running VMs whose guest has not shown a prompt yet.
    pub fn booting_node_ids(&self) -> std::collections::HashSet<u32> {
        self.vms
            .iter()
            .filter(|(_, v)| v.readiness.state() == super::readiness::GuestReadiness::Booting)
            .map(|(id, _)| *id)
            .collect()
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
            let pon_paths = crate::domain::physics::compute_pon_paths_for_lab(lab, 1490);
            let splitter_upstreams = compute_splitter_upstream_ports(lab);

            let l2_nodes: HashMap<u32, FabricL2Node> = lab
                .nodes
                .iter()
                .filter(|n| (n.kind.is_l2_transparent() && n.vm_image_path.is_none()) || n.kind == NodeKind::Olt)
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
                            running: n.state == crate::domain::model::NodeState::Running,
                        }),
                        NodeKind::Splitter => Some(FabricPonRole::Splitter {
                            upstream_ports: splitter_upstreams.get(&n.id).cloned().unwrap_or_default(),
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
                    let eff = crate::domain::physics::effective_link_physics(lab, l);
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
            (l.a_node == node.id && l.a_port == iface.name) || (l.b_node == node.id && l.b_port == iface.name)
        }) else {
            return false;
        };
        if !link.up {
            return false;
        }
        let eff = crate::domain::physics::effective_link_physics(lab, link);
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
            return peer.state == crate::domain::model::NodeState::Running && peer.pon.power_adapter_on;
        }
        if peer.kind == NodeKind::Olt {
            return peer.state == crate::domain::model::NodeState::Running;
        }
        let peer_always_on =
            peer.kind == NodeKind::Internet || (peer.kind.is_l2_transparent() && peer.vm_image_path.is_none());
        peer_always_on || peer.state == crate::domain::model::NodeState::Running
    }

    /// Reconciles live QEMU NIC carrier state (`set_link`) with Canvas link/port/peer state.
    /// Does zero filesystem/socket syscalls when no carrier boolean changed.
    pub fn sync_qmp_carriers(&self, lab: &Lab) {
        for (&id, vm) in &self.vms {
            if vm.shutdown.is_some() || !vm.info.qmp_sock.exists() {
                continue;
            }
            if let Some(node) = lab.node(id) {
                for i in 0..node.interfaces.len().min(16) {
                    vm.monitor.link(i, Self::desired_port_carrier(lab, node, i));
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

    /// Samples live L2Fabric byte/packet/drop deltas and projects smoothed `traffic_kbps`,
    /// `live_pps`, and cumulative counters onto every cable in `lab`.
    pub fn sample_fabric_telemetry(&mut self, lab: &mut Lab, skip_rate_links: &[u32]) {
        let dt = self.last_telemetry_sample.elapsed().as_secs_f32();
        if dt < 0.10 {
            return;
        }
        self.last_telemetry_sample = Instant::now();
        let snap: HashMap<u32, FabricLinkCounters> = match self.fabric.lock() {
            Ok(s) => s.link_counters.clone(),
            Err(_) => return,
        };
        let active_ids: HashSet<u32> = lab.links.iter().map(|l| l.id).collect();
        self.prev_link_counters.retain(|id, _| active_ids.contains(id));

        for link in &mut lab.links {
            let cur = snap.get(&link.id).copied().unwrap_or_default();
            let prev = self.prev_link_counters.insert(link.id, cur).unwrap_or(cur);
            let d_bytes = cur.total_bytes.saturating_sub(prev.total_bytes);
            let d_pkts = cur.total_packets.saturating_sub(prev.total_packets);

            link.live_bytes_total = cur.total_bytes;
            link.live_packets_total = cur.total_packets;
            link.live_drops_total = cur.dropped_packets;

            let inst_pps = (d_pkts as f32) / dt;
            link.live_pps = if inst_pps < 0.05 && link.live_pps < 0.2 {
                0.0
            } else {
                link.live_pps * 0.35 + inst_pps * 0.65
            };

            if !skip_rate_links.contains(&link.id) {
                let inst_kbps = ((d_bytes as f32) * 8.0) / (dt * 1000.0);
                let smoothed = link.traffic_kbps * 0.35 + inst_kbps * 0.65;
                link.traffic_kbps = if smoothed < 0.15 { 0.0 } else { smoothed };
            }
        }
    }

    /// Clears live L2Fabric traffic counters (e.g. when switching labs or stopping all VMs).
    pub fn reset_fabric_telemetry(&mut self) {
        self.prev_link_counters.clear();
        self.last_telemetry_sample = Instant::now();
        if let Ok(mut s) = self.fabric.lock() {
            s.link_bytes.clear();
            s.link_counters.clear();
        }
    }

    /// Returns `(is_connected, lines_snapshot)` for a running QEMU VM's integrated serial console.
    pub fn serial_lines_snapshot(&self, node_id: u32) -> Option<(bool, Vec<String>)> {
        let vm = self.vms.get(&node_id)?;
        Some((vm.serial.is_connected(), vm.serial.lines_snapshot()))
    }

    /// Sends raw bytes (keystrokes, command lines, Ctrl+C `0x03`, Enter `\r`) to a running QEMU VM serial console.
    pub fn send_serial_input(&self, node_id: u32, bytes: &[u8]) -> Result<(), String> {
        let vm = self
            .vms
            .get(&node_id)
            .ok_or_else(|| "QEMU VM is not running.".to_string())?;
        vm.serial.send_bytes(bytes);
        Ok(())
    }

    /// Clears the buffered output lines of a running QEMU VM's integrated serial console.
    pub fn clear_serial_output(&self, node_id: u32) {
        if let Some(vm) = self.vms.get(&node_id) {
            if let Ok(mut out) = vm.serial.output.lock() {
                out.clear();
            }
            if let Ok(mut part) = vm.serial.partial_line.lock() {
                part.clear();
            }
        }
    }

    pub fn poll_processes(&mut self, lab: &mut Lab) {
        let mut exited = Vec::new();
        let mut messages = Vec::new();
        for (&nid, vm) in &mut self.vms {
            match vm.child.try_wait() {
                Ok(Some(status)) => {
                    exited.push(nid);
                    messages.push((
                        nid,
                        format!("{}: {status}", if status.success() { "Exited" } else { "Crashed" }),
                    ));
                    continue;
                }
                Err(e) => {
                    messages.push((nid, format!("Process monitor: {e}")));
                    continue;
                }
                Ok(None) => {}
            }
            while let Some((action, result)) = vm.monitor.poll() {
                match result {
                    Ok(v) if action == Action::Status => {
                        if vm.shutdown.is_none() {
                            vm.info.state = v["status"].as_str().unwrap_or("unknown").to_owned();
                        }
                    }
                    Ok(_) => messages.push((nid, format!("{action:?} acknowledged"))),
                    Err(e) => {
                        if action == Action::PowerDown {
                            vm.shutdown = None;
                            vm.info.state = "Shutdown unconfirmed".into();
                        }
                        if action == Action::Status && vm.shutdown.is_none() {
                            vm.info.state = "QMP unavailable".into();
                        }
                        messages.push((nid, format!("{action:?}: {e}")));
                    }
                }
            }
            if vm.shutdown.is_some_and(|t| Instant::now() >= t) {
                vm.shutdown = None;
                vm.info.state = "Shutdown timeout".into();
                messages.push((
                    nid,
                    "Shutdown timed out; VM left powered on. Retry or choose Force Power Off.".into(),
                ));
            }
            if Instant::now() >= vm.status_at && vm.shutdown.is_none() {
                let _ = vm.monitor.send(Action::Status);
                vm.status_at = Instant::now() + Duration::from_secs(3);
            }
            let uptime = vm.readiness.uptime();
            let serial = &vm.serial;
            // Never press Enter on behalf of the user at an installer menu (boot ISO attached).
            let has_iso = lab
                .node(nid)
                .and_then(|n| n.qemu_iso_path.as_deref())
                .is_some_and(|s| !s.trim().is_empty());
            if let Some(msg) = vm.readiness.update(
                uptime,
                Duration::from_secs(self.guest_ready_timeout_secs),
                serial.is_connected(),
                || serial.tail_lines(40),
                || {
                    if !has_iso {
                        serial.send_bytes(b"\r");
                    }
                },
            ) {
                messages.push((nid, msg));
            }
            vm.info.rss_mb = read_proc_rss_mb(vm.info.pid);
            vm.info.telemetry.sample(vm.info.pid);
            if let Some(n) = lab.node_mut(nid) {
                n.cpu_pct = vm.info.telemetry.cpu;
                n.mem_used_mb = vm.info.rss_mb;
                n.state = crate::domain::model::NodeState::Running;
            }
        }
        let changed = !exited.is_empty();
        for nid in exited {
            self.cleanup(nid);
            if let Some(n) = lab.node_mut(nid) {
                n.state = crate::domain::model::NodeState::Stopped;
                n.cpu_pct = 0.;
                n.mem_used_mb = 0;
            }
        }
        for (nid, msg) in messages {
            self.record(nid, msg);
        }
        if changed {
            self.sync_fabric(lab);
        }
        if Instant::now() >= self.next_boot && !self.queue.is_empty() {
            // Start only when the prerequisite hypervisor is running (not guest service readiness).
            let ready = self.queue.iter().position(|(_, id)| {
                lab.node(*id).and_then(|n| n.boot_after).is_none_or(|dep| {
                    super::readiness::dependency_satisfied(
                        self.vm_info(dep).is_some_and(|v| v.state == "running"),
                        self.wait_for_guest_ready,
                        self.vms.get(&dep).map(|v| v.readiness.state()),
                    )
                })
            });
            if let Some(pos) = ready {
                self.queue.rotate_left(pos);
            } else if self.queue.iter().any(|(_, id)| {
                lab.node(*id)
                    .and_then(|n| n.boot_after)
                    .is_some_and(|dep| self.is_running(dep))
            }) {
                self.sync_qmp_carriers(lab);
                return;
            } else {
                while let Some((_, id)) = self.queue.pop_front() {
                    self.record(id, "Boot blocked: missing, failed or cyclic dependency".into());
                }
            }
            if let Some((id, nid)) = self.queue.pop_front() {
                if lab.id == id {
                    if let Some(node) = lab.node(nid).cloned() {
                        match self.start_node(lab, &node) {
                            Ok(_) => {
                                if let Some(nm) = lab.node_mut(nid) {
                                    nm.state = crate::domain::model::NodeState::Running;
                                }
                                self.sync_fabric(lab);
                            }
                            Err(e) => self.record(nid, format!("Start failed: {e}")),
                        }
                    }
                }
                self.next_boot = Instant::now() + Duration::from_secs(self.boot_delay);
            }
        }
        lab.running = !self.queue.is_empty()
            || !self.vms.is_empty()
            || lab
                .nodes
                .iter()
                .any(|n| n.state == crate::domain::model::NodeState::Running);
        self.sync_qmp_carriers(lab);
    }

    pub fn record(&mut self, id: u32, msg: String) {
        if msg.contains("timed out")
            || msg.starts_with("Crashed")
            || msg.starts_with("Start failed")
            || msg.starts_with("Boot blocked")
            || msg.starts_with("PowerDown:")
        {
            self.notice = Some(format!("VM #{id}: {msg}"));
        }
        if self.events.len() >= 300 {
            self.events.pop_front();
        }
        self.events.push_back(format!(
            "+{:>5}s  #{id}  {msg}",
            self.fabric_started_at.elapsed().as_secs()
        ));
    }
    pub fn queued(&self, id: u32) -> bool {
        self.queue.iter().any(|(_, n)| *n == id)
    }
    pub fn queued_count(&self) -> usize {
        self.queue.len()
    }
    pub fn has_queue(&self) -> bool {
        !self.queue.is_empty()
    }
    pub fn schedule(&mut self, lab: &Lab, n: &Node) -> bool {
        if !self.queued(n.id) && !self.is_running(n.id) && !self.disk_jobs.contains(&n.id) {
            self.queue.push_back((lab.id.clone(), n.id));
            return true;
        }
        false
    }
    pub fn cancel_queue(&mut self) {
        self.queue.clear();
        self.next_boot = Instant::now();
    }
    pub fn is_shutting_down(&self, id: u32) -> bool {
        self.vms.get(&id).is_some_and(|v| v.shutdown.is_some())
    }
    pub fn all_vms_shutting_down(&self) -> bool {
        !self.vms.is_empty() && self.vms.values().all(|v| v.shutdown.is_some())
    }
    pub fn pause(&self, id: u32, paused: bool) -> Result<(), String> {
        self.vms.get(&id).ok_or("VM not running")?.monitor.send(if paused {
            Action::Pause
        } else {
            Action::Resume
        })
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
            return Ok(format!(
                "{} runs natively in the Lab-ing L2 fabric (no VM needed)",
                node.name
            ));
        }
        if self.vms.contains_key(&node.id) {
            return Ok(format!("{} is already running", node.name));
        }
        self.preflight(node)?;
        if node_has_host_port_forwards(lab, node) {
            let ports = if let Some(op) = node.office_vm_ports() {
                vec![op.ssh, op.web, op.service_primary, op.service_secondary]
            } else {
                let p = node.management_port();
                vec![p, p + 1, p + 2]
            };
            for port in ports {
                if self.vms.values().any(|v| {
                    v.info.winbox_port == node.management_port()
                        && lab
                            .node(v.info.node_id)
                            .is_some_and(|n| node_has_host_port_forwards(lab, n))
                }) || TcpListener::bind(("127.0.0.1", port)).is_err()
                {
                    return Err(format!("Management port {port} unavailable; check existing VMs"));
                }
            }
        }
        self.queue.retain(|(_, id)| *id != node.id);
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
        if qmp_sock.exists() && UnixStream::connect(&qmp_sock).is_ok() {
            return Err("A monitor is already active for this disk".into());
        }
        let _ = fs::remove_file(&qmp_sock);

        let requested_base = image_path.to_string_lossy().to_string();
        if overlay_path.is_file() {
            let recorded = match fs::read_to_string(&backing_meta) {
                Ok(s) => s.trim().to_owned(),
                Err(_) => {
                    let output = Command::new(&qemu_img_bin)
                        .args(["info", "--output=json"])
                        .arg(&overlay_path)
                        .output()
                        .map_err(|e| e.to_string())?;
                    let info: serde_json::Value = serde_json::from_slice(&output.stdout)
                        .map_err(|_| "Cannot verify existing disk; overlay preserved")?;
                    info["backing-filename"].as_str().unwrap_or_default().to_owned()
                }
            };
            if recorded != requested_base {
                return Err("Base image differs. Existing disk preserved; export or explicitly wipe it before switching images.".into());
            }
        } else {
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
            fs::write(&backing_meta, &requested_base).map_err(|e| e.to_string())?;
        }

        let reserved = |port: u16| {
            self.vms
                .values()
                .any(|v| v.info.console_port == port || v.info.proxy_port == port || v.info.vnc_port == Some(port))
                || lab
                    .nodes
                    .iter()
                    .any(|n| (n.management_port()..n.management_port() + 10).contains(&port))
        };
        let con = reserve_tcp(console_tcp_port(node.id), 24000, 900, reserved)?;
        let con_port = con
            .local_addr()
            .map_err(|e| format!("Failed reading reserved serial port: {e}"))?
            .port();
        let proxy = reserve_tcp(console_proxy_port(node.id), 25000, 900, reserved)?;
        let proxy_port = proxy
            .local_addr()
            .map_err(|e| format!("Failed reading reserved proxy port: {e}"))?
            .port();
        let has_desktop = Self::is_desktop_node(node);
        let vnc = if has_desktop {
            Some(reserve_tcp(vnc_tcp_port(node.id), 5910, 80, reserved)?)
        } else {
            None
        };
        let vnc_port = match vnc.as_ref() {
            Some(l) => Some(
                l.local_addr()
                    .map_err(|e| format!("Failed reading reserved VNC port: {e}"))?
                    .port(),
            ),
            None => None,
        };
        let vnc_disp = vnc_port.unwrap_or(5910).saturating_sub(5900);
        let winbox_port = node.management_port();
        let ssh_port = winbox_port + 1;
        let web_port = winbox_port + 2;
        let ram = if has_desktop {
            node.ram_mb.max(1024)
        } else {
            node.ram_mb.max(128)
        };
        let cpus = node.cpus.max(1);
        if self.disk_jobs.contains(&node.id) {
            return Err(format!("'{}' has a disk operation in progress; wait for it to finish", node.name));
        }
        if let Some(available) = super::ops::host_memory_available_mb() {
            let untouched: u64 =
                self.vms.values().map(|v| u64::from(v.info.ram_mb.saturating_sub(v.info.rss_mb))).sum();
            super::ops::admit_memory(u64::from(ram), available, untouched, self.memory_reserve_mb)?;
        }
        if let Some(iso) = node.qemu_iso_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if !Path::new(iso).is_file() {
                return Err(format!("Configured Boot ISO not found: {iso}"));
            }
        }

        let accel = if self.host.kvm_available { "kvm" } else { "tcg" };
        let slot = (0..200)
            .map(|i| (node.id % 200 + i) % 200)
            .find(|&slot| {
                !self.vms.values().any(|v| v.slot == slot)
                    && !lab
                        .nodes
                        .iter()
                        .any(|n| (n.is_builtin_office() || n.is_docker_node()) && n.id % 200 == slot)
                    && (0..node.interfaces.len()).all(|i| {
                        [vm_udp_port(slot, i), fabric_udp_port(slot, i)]
                            .iter()
                            .all(|&p| UdpSocket::bind(("127.0.0.1", p)).is_ok())
                    })
            })
            .ok_or("No free fabric UDP port block")?;
        let (machine_arg, net_args, needs_udp_relay) =
            network_args_for_slot(lab, node, &nic_model, self.host.kvm_available, slot);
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
        let has_manual_iso = node.qemu_iso_path.as_deref().is_some_and(|s| !s.trim().is_empty());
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
                args.push(format!("file={},media=cdrom,readonly=on", seed_iso.display()));
            }
        } else if node.ztp_enabled {
            if let Some(seed_iso) = crate::infra::ztp::ensure_ztp_seed_iso(&vm_dir, node) {
                args.push("-drive".into());
                args.push(format!("file={},media=cdrom,readonly=on", seed_iso.display()));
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
            if let Some(h) = spawn_slotted_relay(
                slot,
                node.id,
                port_idx,
                Arc::clone(&self.fabric),
                Arc::clone(&port_stop),
                self.fabric_started_at,
            ) {
                relay_handles.push(h);
            } else {
                port_stop.store(true, Ordering::Relaxed);
                return Err(format!("Cannot bind fabric port {port_idx}"));
            }
        }

        drop((con, vnc));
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
        let serial = spawn_serial_console_proxy(node.name.clone(), con_port, proxy_port, proxy);

        let monitor = Monitor::new(qmp_sock.clone());
        let info = LiveVmHandleInfo {
            state: "Starting".into(),
            telemetry: Default::default(),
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
            ram_mb: ram,
            started_at: Instant::now(),
        };

        self.vms.insert(
            node.id,
            RunningVm {
                monitor,
                shutdown: None,
                status_at: Instant::now(),
                slot,
                child,
                info,
                serial,
                port_sockets_stop: port_stop,
                relay_handles,
                readiness: super::readiness::ReadinessTracker::new(),
            },
        );
        self.fabric
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .vm_slots
            .insert(node.id, slot);
        self.record(node.id, format!("Started PID {pid} ({accel})"));
        self.sync_fabric(lab);

        Ok(format!(
            "Launched {} (PID {}, {}) — double-click to open terminal",
            node.name,
            pid,
            accel.to_uppercase()
        ))
    }

    pub fn stop_node(&mut self, node_id: u32, graceful: bool) -> String {
        self.queue.retain(|(_, id)| *id != node_id);
        let Some(vm) = self.vms.get_mut(&node_id) else {
            return "VM already stopped".into();
        };
        if graceful {
            if vm.shutdown.is_some() {
                return "Shutdown already pending".into();
            }
            if let Err(e) = vm.monitor.send(Action::PowerDown) {
                return e;
            }
            vm.shutdown = Some(Instant::now() + Duration::from_secs(self.shutdown_seconds));
            vm.info.state = "Stopping".into();
            self.record(node_id, "Graceful shutdown requested".into());
            return "Shutdown requested; waiting for guest".into();
        }
        if let Err(e) = vm.child.kill() {
            if !matches!(vm.child.try_wait(), Ok(Some(_))) {
                return format!("Stop failed: {e}");
            }
        }
        let _ = vm.child.wait();
        self.cleanup(node_id);
        self.record(node_id, "Forced stop".into());
        "VM stopped".into()
    }
    pub(super) fn cleanup(&mut self, id: u32) {
        if let Some(vm) = self.vms.remove(&id) {
            vm.serial.stop();
            vm.port_sockets_stop.store(true, Ordering::Relaxed);
            self.fabric
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .vm_slots
                .remove(&id);
            let _ = fs::remove_file(vm.info.qmp_sock);
            thread::spawn(move || {
                for h in vm.relay_handles {
                    let _ = h.join();
                }
            });
        }
    }
    pub fn reset_node(&mut self, id: u32) -> Result<String, String> {
        let vm = self.vms.get_mut(&id).ok_or("VM is not running")?;
        vm.monitor.send(Action::Reset)?;
        vm.readiness.restart(); // the guest reboots, so it is booting again
        Ok("QMP reset queued".into())
    }

    pub fn wipe_node_disk(&mut self, lab_id: &str, node_id: u32) -> Result<String, String> {
        self.queue.retain(|(_, id)| *id != node_id);
        if self.disk_jobs.contains(&node_id) {
            return Err("A disk export is running; wait for it to finish".into());
        }
        if self.vms.contains_key(&node_id) {
            self.stop_node(node_id, false);
            if self.is_running(node_id) {
                return Err("Cannot wipe a running disk".into());
            }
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
        let _ = fs::remove_file(vm_dir.join(format!("node-{node_id}-ztp-seed.iso")));
        let _ = fs::remove_file(vm_dir.join(format!("node-{node_id}-ztp-seed.hash")));
        let _ = fs::remove_file(vm_dir.join(format!("node-{node_id}-ztp.sh")));
        let _ = fs::remove_dir_all(vm_dir.join(format!("ztp-seed-{node_id}")));
        Ok("Wiped VM disk overlay — next boot starts fresh from base image".to_string())
    }

    /// Injects generated Zero-Touch Provisioning commands directly into a running QEMU VM's
    /// serial console (`RouterOS .rsc` or Linux/FRR POSIX commands).
    pub fn push_ztp_via_serial(&self, node: &Node) -> Result<String, String> {
        let vm = self
            .vms
            .get(&node.id)
            .ok_or_else(|| format!("{} QEMU VM is not running.", node.name))?;
        let flavor = crate::infra::ztp::detect_ztp_flavor(node);
        let script = crate::infra::ztp::build_ztp_preview(node);
        let mut pushed = 0usize;
        for line in script.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            vm.serial.send_text(&format!("{trimmed}\r"));
            pushed += 1;
        }
        Ok(format!(
            "Injected {pushed} ZTP command(s) ({}) into {} serial console",
            flavor.label(),
            node.name
        ))
    }

    pub fn shutdown_all(&mut self) {
        self.cancel_queue();
        for id in self.running_node_ids() {
            self.stop_node(id, true);
        }
    }
    pub fn stop_all(&mut self) {
        self.cancel_queue();
        let ids: Vec<u32> = self.vms.keys().copied().collect();
        for id in ids {
            self.stop_node(id, false);
        }
        self.reset_fabric_telemetry();
    }
}

impl Drop for QemuRuntimeManager {
    fn drop(&mut self) {
        // Closing the app must not corrupt guest disks; the wait is bounded and only applies when VMs are running.
        self.shutdown_graceful_blocking(Duration::from_secs(8));
    }
}

fn reserve_tcp(preferred: u16, base: u16, count: u16, used: impl Fn(u16) -> bool) -> Result<TcpListener, String> {
    if count == 0 {
        return Err(format!("Empty TCP port pool starting at {base}"));
    }
    let offset = preferred.saturating_sub(base) % count;
    (0..count)
        .map(|i| base.saturating_add((offset + i) % count))
        .filter(|&p| !used(p))
        .find_map(|p| TcpListener::bind(("127.0.0.1", p)).ok())
        .ok_or_else(|| format!("No free TCP port in pool starting at {base}"))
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
pub enum AnsiStripState {
    Normal,
    EscSeen,
    Csi,
    Osc,
    OscEsc,
}

pub fn strip_ansi_into_lines(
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
fn spawn_serial_console_proxy(
    node_name: String,
    qemu_port: u16,
    proxy_port: u16,
    proxy: TcpListener,
) -> SerialSession {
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
        let proxy_listener = Some(proxy);
        if let Some(ref l) = proxy_listener {
            let _ = l.set_nonblocking(true);
        }

        while !stop_c.load(Ordering::Relaxed) {
            let mut qemu_stream = loop {
                if stop_c.load(Ordering::Relaxed) {
                    return;
                }
                if let Ok(s) = TcpStream::connect(("127.0.0.1", qemu_port)) {
                    let _ = s.set_nonblocking(true);
                    break s;
                }
                thread::sleep(Duration::from_millis(120));
            };
            conn_c.store(true, Ordering::Relaxed);
            if let Ok(mut out) = out_c.lock() {
                out.push_back(
                    "[Lab-ing QEMU Serial] Connected! Open in Laptop Terminal for full interactive CLI."
                        .to_string(),
                );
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
                let pending: Vec<Vec<u8>> = tx_c.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect();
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
            thread::sleep(Duration::from_millis(150));
        }
    });

    SerialSession {
        output,
        partial_line,
        tx_queue,
        connected,
        stop_flag,
    }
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
