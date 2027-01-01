//! Userspace L2 Ethernet Switch Fabric (802.1Q VLANs, FDB learning, GPON OLT/ONU PPPoE, link shaping & relays).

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
    pub last_link_id: u32,
    pub dst_node: u32,
    pub dst_port_idx: usize,
    pub delay_ms: u32,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    pub bandwidth_mbps: f32,
    pub payload: Vec<u8>,
}

/// Real-time cumulative L2Fabric packet, byte, and drop counters per canvas cable.
#[derive(Debug, Clone, Copy, Default)]
pub struct FabricLinkCounters {
    pub total_bytes: u64,
    pub total_packets: u64,
    pub dropped_packets: u64,
}

pub(super) const MAC_AGING_SECS: f32 = 300.0;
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
    pub vm_slots: HashMap<u32, u32>,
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
    pub link_counters: HashMap<u32, FabricLinkCounters>,
}

/// Identifies OLT-facing upstream port indices for each optical `Splitter` via BFS from all OLTs,
/// ensuring passive splitters never reflect ONU-to-ONU frames directly (authentic GPON P2MP behavior).
pub(super) fn compute_splitter_upstream_ports(lab: &Lab) -> HashMap<u32, Vec<usize>> {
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
            shared.link_counters.entry(l.link_id).or_default().dropped_packets += 1;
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
                last_link_id: l.link_id,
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
                if cur_l3_len > l.mtu as usize {
                    shared.link_counters.entry(l.link_id).or_default().dropped_packets += 1;
                    continue;
                }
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
                        last_link_id: l.link_id,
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
                if !l.up {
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
                if cur_l3_len > l.mtu as usize {
                    shared.link_counters.entry(l.link_id).or_default().dropped_packets += 1;
                    continue;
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
                        last_link_id: l.link_id,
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
                shared.link_counters.entry(l.link_id).or_default().dropped_packets += 1;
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
                    last_link_id: l.link_id,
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
    spawn_slotted_relay(src_node, src_node, src_port_idx, fabric, stop, started_at)
}

pub(super) fn spawn_slotted_relay(
    slot: u32,
    src_node: u32,
    src_port_idx: usize,
    fabric: Arc<Mutex<FabricShared>>,
    stop: Arc<AtomicBool>,
    started_at: Instant,
) -> Option<JoinHandle<()>> {
    let bind_port = fabric_udp_port(slot, src_port_idx);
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
                    let cnt = shared.link_counters.entry(lid).or_default();
                    cnt.total_bytes = cnt.total_bytes.saturating_add(wire_bytes.len() as u64);
                    cnt.total_packets = cnt.total_packets.saturating_add(1);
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
            let mut dropped_links: Vec<u32> = Vec::new();
            for target in targets {
                if target.bandwidth_mbps <= 0.05 || target.loss_pct >= 99.9 {
                    dropped_links.push(target.last_link_id);
                    continue;
                }
                if target.loss_pct > 0.0 {
                    let acc = loss_accum.entry((target.dst_node, target.dst_port_idx)).or_insert(0.0);
                    *acc += (target.loss_pct / 100.0).clamp(0.0, 1.0);
                    if *acc >= 1.0 - 1e-4 {
                        *acc -= 1.0;
                        dropped_links.push(target.last_link_id);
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
                            dropped_links.push(target.last_link_id);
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
                let slot = {
                    let Ok(shared) = fabric.lock() else { continue };
                    match shared.vm_slots.get(&target.dst_node) {
                        Some(&slot) => slot,
                        // Never deliver a stopped node's frames to a different VM reusing its slot.
                        None if shared.vm_slots.values().any(|&slot| slot == target.dst_node % 200) => continue,
                        None => target.dst_node,
                    }
                };
                let dst_udp = vm_udp_port(slot, target.dst_port_idx);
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
                    } else {
                        dropped_links.push(target.last_link_id);
                    }
                } else {
                    let _ = sock.send_to(&target.payload, ("127.0.0.1", dst_udp));
                }
            }
            if !dropped_links.is_empty() {
                if let Ok(mut shared) = fabric.lock() {
                    for lid in dropped_links {
                        let cnt = shared.link_counters.entry(lid).or_default();
                        cnt.dropped_packets = cnt.dropped_packets.saturating_add(1);
                    }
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
        let cnt = shared.link_counters.entry(lid).or_default();
        cnt.total_bytes = cnt.total_bytes.saturating_add(eth_frame.len() as u64);
        cnt.total_packets = cnt.total_packets.saturating_add(1);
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

pub(super) fn decode_ethernet_frame(seq: u32, time_s: f32, data: &[u8]) -> PacketFrame {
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
