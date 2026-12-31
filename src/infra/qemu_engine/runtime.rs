//! Live QEMU VM process lifecycle, QMP carrier sync, multi-client TCP serial proxy, and VNC launcher.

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
    prev_link_counters: HashMap<u32, FabricLinkCounters>,
    pub(super) last_telemetry_sample: Instant,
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
            prev_link_counters: HashMap::new(),
            last_telemetry_sample: Instant::now(),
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

    pub fn running_node_ids(&self) -> Vec<u32> {
        self.vms.keys().copied().collect()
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
                            running: n.state == crate::domain::model::NodeState::Running,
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
            (l.a_node == node.id && l.a_port == iface.name)
                || (l.b_node == node.id && l.b_port == iface.name)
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
        let peer_always_on = peer.kind == NodeKind::Internet
            || (peer.kind.is_l2_transparent() && peer.vm_image_path.is_none());
        peer_always_on || peer.state == crate::domain::model::NodeState::Running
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
        for (&nid, vm) in &mut self.vms {
            match vm.child.try_wait() {
                Ok(Some(_status)) => exited.push(nid),
                Ok(None) => {
                    vm.info.rss_mb = read_proc_rss_mb(vm.info.pid);
                    if let Some(n) = lab.node_mut(nid) {
                        n.mem_used_mb = vm.info.rss_mb;
                        n.state = crate::domain::model::NodeState::Running;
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
                n.state = crate::domain::model::NodeState::Stopped;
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
        } else if node.ztp_enabled {
            if let Some(seed_iso) = crate::infra::ztp::ensure_ztp_seed_iso(&vm_dir, node) {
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

    pub fn stop_all(&mut self) {
        let ids: Vec<u32> = self.vms.keys().copied().collect();
        for id in ids {
            self.stop_node(id, false);
        }
        self.reset_fabric_telemetry();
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
