//! Pure End-to-End Path Telemetry & TCP/UDP Throughput Physics Engine (headless domain physics).

use crate::domain::model::{Lab, LabMode, Node, NodeKind, NodeState, PacketProto};
use crate::domain::physics::pon::compute_pon_paths_for_lab;
use crate::domain::physics::rf::effective_link_physics;
use crate::domain::sim::{trace_packet_flow, Ipv4Cidr};
use std::collections::{HashMap, HashSet, VecDeque};

pub const IPERF_DEFAULT_PORT: u16 = 5201;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficProtocol {
    Tcp,
    Udp,
}

impl TrafficProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    pub fn to_packet_proto(self) -> PacketProto {
        match self {
            Self::Tcp => PacketProto::Tcp,
            Self::Udp => PacketProto::Udp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDirection {
    Upload,
    Reverse,
    Bidir,
}

impl TrafficDirection {
    pub fn label(self) -> &'static str {
        match self {
            Self::Upload => "Client -> Server",
            Self::Reverse => "Reverse (-R)",
            Self::Bidir => "Bidirectional",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpCongestion {
    Cubic,
    Bbr,
    Reno,
}

impl TcpCongestion {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cubic => "CUBIC",
            Self::Bbr => "BBR",
            Self::Reno => "Reno",
        }
    }

    pub fn cli_flag(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
            Self::Reno => "reno",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DscpClass {
    Be,
    Af21,
    Af41,
    Ef,
}

impl DscpClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::Be => "BE (0)",
            Self::Af21 => "AF21 (18)",
            Self::Af41 => "AF41 (34)",
            Self::Ef => "EF (46)",
        }
    }

    pub fn tos_byte(self) -> u8 {
        match self {
            Self::Be => 0x00,
            Self::Af21 => 18 << 2,
            Self::Af41 => 34 << 2,
            Self::Ef => 46 << 2,
        }
    }

    pub fn cli_val(self) -> Option<&'static str> {
        match self {
            Self::Be => None,
            Self::Af21 => Some("af21"),
            Self::Af41 => Some("af41"),
            Self::Ef => Some("ef"),
        }
    }
}

/// Real-time end-to-end physical/logical characteristics along the currently active path.
#[derive(Debug, Clone)]
pub struct PathTelemetry {
    pub reachable: bool,
    pub path_links: Vec<u32>,
    pub path_summary: String,
    pub bottleneck_mbps: f32,
    pub bottleneck_label: String,
    pub rtt_ms: f32,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    pub rf_summary: Option<String>,
    pub rf_dbm: Option<f32>,
    pub reason: Option<String>,
}

/// One 1-second reporting interval (matching `iperf3` output rows).
#[derive(Debug, Clone)]
pub struct TrafficIntervalSample {
    pub sec_idx: u32,
    pub tx_mbps: f32,
    pub rx_mbps: f32,
    pub transfer_mb: f32,
    pub bottleneck_mbps: f32,
    pub rtt_ms: f32,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    pub retransmits: u32,
    pub cwnd_kb: u32,
    pub lost_datagrams: u32,
    pub total_datagrams: u32,
    pub reachable: bool,
    pub path_changed: bool,
}

/// Pure transport-layer benchmark parameters decoupled from UI window state.
#[derive(Debug, Clone, Copy)]
pub struct TrafficSimParams {
    pub protocol: TrafficProtocol,
    pub direction: TrafficDirection,
    pub parallel_streams: u8,
    pub congestion: TcpCongestion,
    pub tcp_window_kb: u32,
    pub mss_bytes: u16,
    pub udp_target_mbps: f32,
    pub udp_datagram_bytes: u16,
}

impl Default for TrafficSimParams {
    fn default() -> Self {
        Self {
            protocol: TrafficProtocol::Tcp,
            direction: TrafficDirection::Upload,
            parallel_streams: 1,
            congestion: TcpCongestion::Cubic,
            tcp_window_kb: 0,
            mss_bytes: 1460,
            udp_target_mbps: 50.0,
            udp_datagram_bytes: 1472,
        }
    }
}

/// Computes Bandwidth-Delay Product in bytes: `BDP = (Mbps * 1e6 / 8) * (RTT_ms / 1000)`.
pub fn compute_bdp_bytes(bottleneck_mbps: f32, rtt_ms: f32) -> f64 {
    let bps = (bottleneck_mbps.max(0.0) as f64) * 1_000_000.0;
    let rtt_s = (rtt_ms.max(0.1) as f64) / 1000.0;
    (bps * rtt_s) / 8.0
}

fn resolve_direct_target_str(src: &Node, dst: &Node) -> String {
    if dst.kind == NodeKind::Internet {
        return "8.8.8.8".to_string();
    }
    for s_if in &src.interfaces {
        if !s_if.enabled {
            continue;
        }
        if let Some(sc) = s_if.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
            for d_if in &dst.interfaces {
                if !d_if.enabled {
                    continue;
                }
                if let Some(dc) = d_if.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                    if sc.same_subnet(&dc) {
                        return dc.ip_string();
                    }
                }
            }
        }
    }
    dst.first_ip().unwrap_or_else(|| dst.name.clone())
}

/// Resolves the live end-to-end forwarding path from `src_id` to `dst_id` using default iperf3
/// TCP/5201 service semantics.
pub fn analyze_lab_path(lab: &Lab, src_id: u32, dst_id: u32) -> PathTelemetry {
    analyze_lab_path_for_service(
        lab,
        src_id,
        dst_id,
        PacketProto::Tcp,
        Some(IPERF_DEFAULT_PORT),
    )
}

/// Resolves the live end-to-end forwarding path from `src_id` to `dst_id` for a specific L4
/// protocol and destination port, honoring Firewall ACLs in Simulation Mode and FTTH GPON
/// optical/OLT provisioning gates in both Simulation and Real QEMU/Docker modes.
pub fn analyze_lab_path_for_service(
    lab: &Lab,
    src_id: u32,
    dst_id: u32,
    proto: PacketProto,
    dst_port: Option<u16>,
) -> PathTelemetry {
    let (Some(src), Some(dst)) = (lab.node(src_id), lab.node(dst_id)) else {
        return unreachable_telemetry("Source or destination device missing");
    };
    if !lab.running {
        return unreachable_telemetry("Lab is stopped — click 'Start Lab' first");
    }
    if src.state != NodeState::Running || dst.state != NodeState::Running {
        return unreachable_telemetry("One or both endpoints are powered off");
    }

    let (path_links, path_summary, base_rtt_ms) = if lab.mode == LabMode::Simulation {
        let target_str = resolve_direct_target_str(src, dst);
        let report = trace_packet_flow(lab, src_id, &target_str, proto, dst_port);
        if !report.delivered || !report.reverse_ok {
            return unreachable_telemetry(&format!(
                "{} — {}",
                report.verdict_title, report.verdict_detail
            ));
        }
        let mut hops = vec![src.name.clone()];
        for step in &report.steps {
            if step.stage == "DNS" || step.stage == "Firewall ACL" {
                continue;
            }
            if hops.last().map(|s| s.as_str()) != Some(step.node_name.as_str()) {
                hops.push(step.node_name.clone());
            }
        }
        if hops.last().map(|s| s.as_str()) != Some(dst.name.as_str()) {
            hops.push(dst.name.clone());
        }
        (
            report.path_links,
            hops.join(" -> "),
            report.total_rtt_ms.max(0.4),
        )
    } else {
        let Some((links, names)) = bfs_operational_path(lab, src_id, dst_id) else {
            return unreachable_telemetry("No UP physical path between endpoints");
        };
        let mut rtt = 0.6_f32;
        for &lid in &links {
            if let Some(l) = lab.link(lid) {
                rtt += 0.5 + (l.impairment.delay_ms as f32 * 2.0);
            }
        }
        (links, names.join(" -> "), rtt)
    };

    if path_links.is_empty() {
        return unreachable_telemetry("Endpoints are not connected by any cable");
    }

    let mut bottleneck_mbps = f32::MAX;
    let mut bottleneck_label = String::new();
    let mut total_jitter = 0.15_f32;
    let mut extra_rf_rtt_ms = 0.0_f32;
    let mut survival_prob = 1.0_f64;
    let mut worst_rf_dbm: Option<f32> = None;
    let mut rf_summary: Option<String> = None;
    let mut traversed_nodes: HashSet<u32> = HashSet::from([src_id, dst_id]);

    for &lid in &path_links {
        let Some(link) = lab.link(lid) else {
            continue;
        };
        traversed_nodes.insert(link.a_node);
        traversed_nodes.insert(link.b_node);
        if !link.up || link.impairment.loss_pct >= 99.9 {
            return unreachable_telemetry("Active link is down or suffering 100% loss");
        }
        let eff = effective_link_physics(lab, link);
        if let Some(rf) = &eff.rf_budget {
            let is_worse = worst_rf_dbm.map(|d| rf.dbm < d).unwrap_or(true);
            if is_worse {
                worst_rf_dbm = Some(rf.dbm);
                let wall_note = if rf.walls_crossed == 0 {
                    "LOS".to_string()
                } else {
                    format!("{} wall(s)", rf.walls_crossed)
                };
                rf_summary = Some(if rf.in_range {
                    format!(
                        "Wi-Fi {:.0} dBm · {} · {:.1}m ({wall_note})",
                        rf.dbm,
                        rf.mcs_label.as_deref().unwrap_or("Weak"),
                        rf.distance_m
                    )
                } else {
                    format!(
                        "Wi-Fi OUT OF RANGE ({:.0} dBm · {:.1}m · {wall_note})",
                        rf.dbm, rf.distance_m
                    )
                });
            }
        }
        if eff.bandwidth_mbps <= 0.05 || eff.loss_pct >= 99.9 {
            let mut out = unreachable_telemetry(
                rf_summary
                    .as_deref()
                    .unwrap_or("Wireless signal out of range — move client closer to Wi-Fi AP"),
            );
            out.rf_summary = rf_summary;
            out.rf_dbm = worst_rf_dbm;
            return out;
        }

        if eff.delay_ms > link.impairment.delay_ms {
            extra_rf_rtt_ms += ((eff.delay_ms - link.impairment.delay_ms) as f32) * 2.0;
        }
        let cap = eff.bandwidth_mbps;
        if cap < bottleneck_mbps {
            bottleneck_mbps = cap;
            let a_n = lab.node(link.a_node).map(|n| n.name.as_str()).unwrap_or("?");
            let b_n = lab.node(link.b_node).map(|n| n.name.as_str()).unwrap_or("?");
            let medium = if eff.is_wireless { "Wi-Fi" } else { "Link" };
            bottleneck_label = format!(
                "{medium} {a_n}:{} <-> {b_n}:{} ({cap:.1} Mbps)",
                link.a_port, link.b_port
            );
        }
        total_jitter += eff.jitter_ms + 0.08;
        let loss_frac = (eff.loss_pct / 100.0).clamp(0.0, 1.0) as f64;
        survival_prob *= 1.0 - loss_frac;
    }

    let traversed_onus: Vec<u32> = traversed_nodes
        .iter()
        .copied()
        .filter(|&nid| lab.node(nid).is_some_and(|n| n.kind == NodeKind::Onu))
        .collect();
    if !traversed_onus.is_empty() {
        let pon_paths = compute_pon_paths_for_lab(lab, 1490);
        for onu_id in traversed_onus {
            let onu_name = lab
                .node(onu_id)
                .map(|n| n.name.clone())
                .unwrap_or_else(|| format!("ONU#{onu_id}"));
            let Some(pon) = pon_paths.iter().find(|p| p.onu_id == onu_id) else {
                return unreachable_telemetry(&format!(
                    "FTTH GPON blocked at {onu_name}: No OLT optical path detected"
                ));
            };
            if !pon.data_plane_up {
                return unreachable_telemetry(&format!(
                    "FTTH GPON blocked at {}: {}",
                    pon.onu_name, pon.state_label
                ));
            }
            let pon_cap = pon.rate_limit_mbps.max(1) as f32;
            if pon_cap < bottleneck_mbps {
                bottleneck_mbps = pon_cap;
                bottleneck_label = format!(
                    "GPON {} ({} · {} Mbps)",
                    pon.onu_name, pon.line_profile, pon.rate_limit_mbps
                );
            }
        }
    }

    if bottleneck_mbps == f32::MAX {
        bottleneck_mbps = 1000.0;
        bottleneck_label = "1000 Mbps".to_string();
    }

    let compound_loss_pct = ((1.0 - survival_prob) * 100.0).clamp(0.0, 100.0) as f32;

    PathTelemetry {
        reachable: true,
        path_links,
        path_summary,
        bottleneck_mbps,
        bottleneck_label,
        rtt_ms: base_rtt_ms + extra_rf_rtt_ms,
        jitter_ms: total_jitter,
        loss_pct: compound_loss_pct,
        rf_summary,
        rf_dbm: worst_rf_dbm,
        reason: None,
    }
}

fn unreachable_telemetry(reason: &str) -> PathTelemetry {
    PathTelemetry {
        reachable: false,
        path_links: Vec::new(),
        path_summary: "UNREACHABLE".to_string(),
        bottleneck_mbps: 0.0,
        bottleneck_label: "—".to_string(),
        rtt_ms: 0.0,
        jitter_ms: 0.0,
        loss_pct: 100.0,
        rf_summary: None,
        rf_dbm: None,
        reason: Some(reason.to_string()),
    }
}

fn bfs_operational_path(lab: &Lab, src_id: u32, dst_id: u32) -> Option<(Vec<u32>, Vec<String>)> {
    let mut visited: HashSet<u32> = HashSet::new();
    let mut parent: HashMap<u32, (u32, u32)> = HashMap::new();
    let mut queue = VecDeque::new();
    visited.insert(src_id);
    queue.push_back(src_id);

    let mut found = false;
    while let Some(cur) = queue.pop_front() {
        if cur == dst_id {
            found = true;
            break;
        }
        for l in &lab.links {
            if !l.up || l.impairment.loss_pct >= 99.5 {
                continue;
            }
            let next = if l.a_node == cur {
                Some(l.b_node)
            } else if l.b_node == cur {
                Some(l.a_node)
            } else {
                None
            };
            if let Some(nxt) = next {
                let nxt_ok = lab
                    .node(nxt)
                    .map(|n| n.state == NodeState::Running || n.kind.is_l2_transparent())
                    .unwrap_or(false);
                if nxt_ok && visited.insert(nxt) {
                    parent.insert(nxt, (cur, l.id));
                    queue.push_back(nxt);
                }
            }
        }
    }
    if !found {
        return None;
    }

    let mut links = Vec::new();
    let mut names = Vec::new();
    let mut cur = dst_id;
    if let Some(n) = lab.node(cur) {
        names.push(n.name.clone());
    }
    while let Some(&(prev, lid)) = parent.get(&cur) {
        links.push(lid);
        if let Some(n) = lab.node(prev) {
            names.push(n.name.clone());
        }
        cur = prev;
    }
    links.reverse();
    names.reverse();
    Some((links, names))
}

/// Deterministic, realistic per-second TCP/UDP throughput sample using BDP, Mathis/CUBIC/BBR
/// congestion control, slow-start ramp, and UDP queue-overflow physics.
pub fn compute_throughput_sample(
    cfg: &TrafficSimParams,
    telem: &PathTelemetry,
    sec_idx: u32,
    path_changed: bool,
) -> TrafficIntervalSample {
    if !telem.reachable || telem.bottleneck_mbps <= 0.0 {
        return TrafficIntervalSample {
            sec_idx,
            tx_mbps: 0.0,
            rx_mbps: 0.0,
            transfer_mb: 0.0,
            bottleneck_mbps: 0.0,
            rtt_ms: 0.0,
            jitter_ms: 0.0,
            loss_pct: 100.0,
            retransmits: 0,
            cwnd_kb: 0,
            lost_datagrams: 0,
            total_datagrams: 0,
            reachable: false,
            path_changed,
        };
    }

    let wave = ((sec_idx as f32 * 1.73).sin() * 0.016) + ((sec_idx as f32 * 3.11).cos() * 0.008);
    let rtt_s = (telem.rtt_ms.max(0.4) as f64) / 1000.0;
    let streams = cfg.parallel_streams.clamp(1, 16) as f64;
    let bottleneck = telem.bottleneck_mbps as f64;
    let framing_eff = (cfg.mss_bytes as f64) / ((cfg.mss_bytes as f64) + 66.0);
    let max_goodput = bottleneck * framing_eff;

    match cfg.protocol {
        TrafficProtocol::Tcp => {
            let ramp = if sec_idx == 1 || path_changed {
                0.76
            } else if sec_idx == 2 {
                0.94
            } else {
                1.0
            };

            let bdp_bytes = compute_bdp_bytes(telem.bottleneck_mbps, telem.rtt_ms);
            let win_bytes = if cfg.tcp_window_kb == 0 {
                (bdp_bytes * 2.2).clamp(256.0 * 1024.0, 8.0 * 1024.0 * 1024.0)
            } else {
                (cfg.tcp_window_kb as f64) * 1024.0
            };
            let window_cap_mbps = ((win_bytes * 8.0) / rtt_s / 1_000_000.0) * streams;

            let p_loss = (telem.loss_pct as f64) / 100.0;
            let loss_cap_mbps = if p_loss <= 1e-6 {
                max_goodput
            } else {
                let mss_bits = (cfg.mss_bytes as f64) * 8.0;
                let mathis_single = (mss_bits * 1.22) / (rtt_s * p_loss.sqrt()) / 1_000_000.0;
                match cfg.congestion {
                    TcpCongestion::Reno => mathis_single * streams,
                    TcpCongestion::Cubic => mathis_single * 1.45 * streams,
                    TcpCongestion::Bbr => {
                        let bbr_factor = if p_loss < 0.02 {
                            1.0 - (p_loss * 6.0)
                        } else {
                            (1.0 - (p_loss * 12.0)).max(0.08)
                        };
                        (max_goodput * bbr_factor).max(mathis_single * 1.6 * streams)
                    }
                }
            };

            let base_mbps = max_goodput.min(window_cap_mbps).min(loss_cap_mbps) * ramp;
            let tx_mbps = (base_mbps * (1.0 + wave as f64)).clamp(0.05, max_goodput) as f32;
            let rx_mbps = if cfg.direction == TrafficDirection::Bidir {
                (tx_mbps * 0.96).max(0.05)
            } else {
                0.0
            };

            let pkts_per_sec =
                ((tx_mbps as f64 * 1_000_000.0) / ((cfg.mss_bytes as f64) * 8.0)).max(1.0);
            let retransmits = if p_loss > 0.0 {
                (pkts_per_sec * p_loss).round() as u32
            } else if tx_mbps >= (max_goodput as f32) * 0.95 && sec_idx % 4 == 0 {
                1
            } else {
                0
            };

            let eff_cwnd_bytes = ((tx_mbps as f64 * 1_000_000.0 / 8.0) * rtt_s / streams)
                .clamp((cfg.mss_bytes as f64) * 10.0, win_bytes);
            let cwnd_kb = (eff_cwnd_bytes / 1024.0).round() as u32;
            let transfer_mb = (tx_mbps + rx_mbps) / 8.0;

            TrafficIntervalSample {
                sec_idx,
                tx_mbps,
                rx_mbps,
                transfer_mb,
                bottleneck_mbps: telem.bottleneck_mbps,
                rtt_ms: (telem.rtt_ms + (telem.jitter_ms * wave.abs())).max(0.2),
                jitter_ms: telem.jitter_ms,
                loss_pct: telem.loss_pct,
                retransmits,
                cwnd_kb,
                lost_datagrams: 0,
                total_datagrams: pkts_per_sec.round() as u32,
                reachable: true,
                path_changed,
            }
        }
        TrafficProtocol::Udp => {
            let target = (cfg.udp_target_mbps.max(0.5)) as f64;
            let dgram_bytes = cfg.udp_datagram_bytes.clamp(64, 1472) as f64;
            let total_dgrams = ((target * 1_000_000.0) / (dgram_bytes * 8.0))
                .round()
                .max(1.0) as u32;

            let overflow_loss = if target > bottleneck {
                ((target - bottleneck) / target).clamp(0.0, 0.99)
            } else {
                0.0
            };
            let link_loss = (telem.loss_pct as f64 / 100.0).clamp(0.0, 1.0);
            let total_loss_frac = 1.0 - ((1.0 - overflow_loss) * (1.0 - link_loss));
            let delivered_mbps = (target * (1.0 - total_loss_frac) * (1.0 + (wave as f64) * 0.4))
                .clamp(0.0, bottleneck) as f32;
            let rx_mbps = if cfg.direction == TrafficDirection::Bidir {
                delivered_mbps
            } else {
                0.0
            };
            let lost_dgrams = ((total_dgrams as f64) * total_loss_frac).round() as u32;
            let congestion_jitter = if target > bottleneck * 0.85 {
                ((target / bottleneck).min(4.0) as f32) * 1.4
            } else {
                0.0
            };

            TrafficIntervalSample {
                sec_idx,
                tx_mbps: delivered_mbps,
                rx_mbps,
                transfer_mb: (delivered_mbps + rx_mbps) / 8.0,
                bottleneck_mbps: telem.bottleneck_mbps,
                rtt_ms: telem.rtt_ms + congestion_jitter,
                jitter_ms: telem.jitter_ms + congestion_jitter,
                loss_pct: (total_loss_frac * 100.0) as f32,
                retransmits: 0,
                cwnd_kb: 0,
                lost_datagrams: lost_dgrams,
                total_datagrams: total_dgrams,
                reachable: true,
                path_changed,
            }
        }
    }
}
