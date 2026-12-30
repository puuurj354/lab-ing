//! Network Engineering Utilities for Lab-ing:
//! 1. VLSM / Subnet Planner, Binary CIDR Inspector & Live Lab IPAM Auditor
//! 2. Network Chaos & Failover Tester (Timed Link Cut, Flap Storm, WAN Brownout + Live Convergence Sparkline)

use crate::domain::model::{Lab, LabMode, LinkImpairment, Node, NodeKind, NodeState};
use crate::infra::office_engine::wall_clock_hms;
use crate::domain::sim::{format_ipv4, simulate_ping, simulate_traceroute, Ipv4Cidr};
use crate::ui::theme::{danger_button, primary_button, soft_badge, subtle_button, ThemePalette};
use egui::{Align2, Color32, CornerRadius, FontId, Margin, Pos2, Rect, RichText, Sense, Stroke, Vec2};
use std::collections::{HashMap, HashSet, VecDeque};

// =============================================================================
// 1. VLSM / SUBNET PLANNER & IPAM AUDITOR
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubnetToolTab {
    VlsmPlanner,
    CidrInspector,
    LabIpamAudit,
}

#[derive(Debug, Clone)]
pub struct VlsmRequirement {
    pub name: String,
    pub hosts_needed: u32,
}

#[derive(Debug, Clone)]
pub struct VlsmAllocation {
    pub name: String,
    pub hosts_requested: u32,
    pub network_ip: String,
    pub mask: String,
    pub wildcard: String,
    pub first_usable: String,
    pub last_usable: String,
    pub broadcast: String,
    pub usable_hosts: u64,
    pub utilization_pct: f32,
    pub overflow: bool,
    pub lab_conflicts: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VlsmPlanResult {
    pub parent: Ipv4Cidr,
    pub total_addresses: u64,
    pub allocated_addresses: u64,
    pub remaining_addresses: u64,
    pub allocations: Vec<VlsmAllocation>,
    pub remaining_blocks: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CidrDetails {
    pub input_ip: u32,
    pub cidr: Ipv4Cidr,
    pub mask_u32: u32,
    pub wildcard_u32: u32,
    pub network_u32: u32,
    pub broadcast_u32: u32,
    pub first_usable: u32,
    pub last_usable: u32,
    pub usable_hosts: u64,
    pub scope_label: &'static str,
}

#[derive(Debug, Clone)]
pub struct IpamAuditReport {
    pub total_assigned: usize,
    pub duplicates: Vec<String>,
    pub overlaps: Vec<String>,
    pub link_mismatches: Vec<String>,
    pub unassigned_connected: Vec<String>,
    pub entries: Vec<IpamEntry>,
}

#[derive(Debug, Clone)]
pub struct IpamEntry {
    pub node_name: String,
    pub iface_name: String,
    pub ip_cidr: String,
    pub subnet: String,
    pub status: String,
    pub is_issue: bool,
}

pub struct SubnetPlannerState {
    pub open: bool,
    pub tab: SubnetToolTab,
    pub parent_cidr: String,
    pub allow_rfc3021_p2p: bool,
    pub requirements: Vec<VlsmRequirement>,
    pub new_req_name: String,
    pub new_req_hosts: u32,
    // CIDR Inspector
    pub inspect_cidr: String,
    pub split_count: usize,
}

impl Default for SubnetPlannerState {
    fn default() -> Self {
        Self {
            open: false,
            tab: SubnetToolTab::VlsmPlanner,
            parent_cidr: "10.10.0.0/16".to_string(),
            allow_rfc3021_p2p: false,
            requirements: vec![
                VlsmRequirement { name: "Staff LAN".to_string(), hosts_needed: 100 },
                VlsmRequirement { name: "VoIP VLAN".to_string(), hosts_needed: 50 },
                VlsmRequirement { name: "Server / DMZ".to_string(), hosts_needed: 25 },
                VlsmRequirement { name: "Office Printers & NAS".to_string(), hosts_needed: 12 },
                VlsmRequirement { name: "WAN Link R1-R2".to_string(), hosts_needed: 2 },
                VlsmRequirement { name: "WAN Link R2-R3".to_string(), hosts_needed: 2 },
            ],
            new_req_name: String::new(),
            new_req_hosts: 30,
            inspect_cidr: "192.168.45.137/26".to_string(),
            split_count: 4,
        }
    }
}

pub fn prefix_to_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix)
    }
}

pub fn subnet_size(prefix: u8) -> u64 {
    if prefix >= 32 {
        1
    } else {
        1u64 << (32 - prefix)
    }
}

pub fn usable_hosts_for_prefix(prefix: u8) -> u64 {
    match prefix {
        32 => 1,
        31 => 2, // RFC 3021 point-to-point
        _ => subnet_size(prefix).saturating_sub(2),
    }
}

/// Computes the tightest IPv4 prefix length that accommodates `hosts_needed`.
pub fn required_prefix_for_hosts(hosts_needed: u32, allow_rfc3021_p2p: bool) -> u8 {
    if hosts_needed == 0 {
        return 30;
    }
    if hosts_needed == 1 {
        return 32;
    }
    if hosts_needed == 2 && allow_rfc3021_p2p {
        return 31;
    }
    let needed_total = (hosts_needed as u64).saturating_add(2);
    for host_bits in 2u8..=32 {
        if (1u64 << host_bits) >= needed_total {
            return 32 - host_bits;
        }
    }
    0
}

pub fn ip_scope_label(ip: u32) -> &'static str {
    let [a, b, _, _] = ip.to_be_bytes();
    if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
        "RFC 1918 Private"
    } else if a == 100 && (64..=127).contains(&b) {
        "RFC 6598 CGNAT"
    } else if a == 127 {
        "Loopback"
    } else if a == 169 && b == 254 {
        "RFC 3927 Link-Local"
    } else if (224..=239).contains(&a) {
        "Multicast"
    } else if a >= 240 {
        "Reserved"
    } else {
        "Public IPv4"
    }
}

pub fn inspect_ipv4_cidr(raw: &str) -> Result<CidrDetails, String> {
    let cidr = Ipv4Cidr::parse(raw.trim())
        .ok_or_else(|| "Invalid IPv4 CIDR (use e.g. 192.168.10.50/24)".to_string())?;
    let mask_u32 = prefix_to_mask(cidr.prefix);
    let wildcard_u32 = !mask_u32;
    let network_u32 = cidr.ip & mask_u32;
    let broadcast_u32 = network_u32 | wildcard_u32;
    let (first_usable, last_usable) = match cidr.prefix {
        32 => (network_u32, network_u32),
        31 => (network_u32, broadcast_u32),
        _ => (network_u32.saturating_add(1), broadcast_u32.saturating_sub(1)),
    };
    Ok(CidrDetails {
        input_ip: cidr.ip,
        cidr,
        mask_u32,
        wildcard_u32,
        network_u32,
        broadcast_u32,
        first_usable,
        last_usable,
        usable_hosts: usable_hosts_for_prefix(cidr.prefix),
        scope_label: ip_scope_label(cidr.ip),
    })
}

/// Splits a CIDR into `parts` equal power-of-two sub-blocks (2, 4, 8, or 16).
pub fn split_cidr_equal(raw: &str, parts: usize) -> Result<Vec<Ipv4Cidr>, String> {
    let det = inspect_ipv4_cidr(raw)?;
    let add_bits: u8 = match parts {
        2 => 1,
        4 => 2,
        8 => 3,
        16 => 4,
        _ => return Err("Split count must be 2, 4, 8, or 16.".to_string()),
    };
    let new_prefix = det.cidr.prefix.saturating_add(add_bits);
    if new_prefix > 32 {
        return Err(format!("Cannot split /{} into {parts} subnets (exceeds /32).", det.cidr.prefix));
    }
    let step = subnet_size(new_prefix);
    let mut out = Vec::with_capacity(parts);
    for i in 0..parts {
        let net = (det.network_u32 as u64) + (i as u64) * step;
        if net <= u32::MAX as u64 {
            out.push(Ipv4Cidr {
                ip: net as u32,
                prefix: new_prefix,
            });
        }
    }
    Ok(out)
}

/// Decomposes an arbitrary `[start, end_excl)` IPv4 range into exact minimal CIDR blocks.
pub fn range_to_cidrs(mut start: u64, end_excl: u64) -> Vec<String> {
    let mut blocks = Vec::new();
    while start < end_excl && blocks.len() < 16 {
        let remaining = end_excl - start;
        let max_align = if start == 0 {
            1u64 << 32
        } else {
            1u64 << start.trailing_zeros()
        };
        let mut blk = max_align;
        while blk > remaining {
            blk >>= 1;
        }
        let host_bits = blk.trailing_zeros() as u8;
        let prefix = 32u8.saturating_sub(host_bits);
        blocks.push(format!("{}/{}", format_ipv4(start as u32), prefix));
        start += blk;
    }
    blocks
}

fn cidrs_overlap(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    let a_start = (a.ip & prefix_to_mask(a.prefix)) as u64;
    let a_end = a_start + subnet_size(a.prefix);
    let b_start = (b.ip & prefix_to_mask(b.prefix)) as u64;
    let b_end = b_start + subnet_size(b.prefix);
    a_start < b_end && b_start < a_end
}

/// Collects non-mirrored Proxmox VE bridge (`vmbr*`) and VM/LXC guest CIDRs for IPAM & VLSM checks.
/// Skips a bridge whose IP is already mirrored 1:1 onto its enslaved physical port (e.g. `vmbr0` -> `eno1`)
/// to avoid reporting a false self-duplicate.
fn collect_proxmox_extra_cidrs(node: &Node) -> Vec<(String, String, String, String, Ipv4Cidr)> {
    let mut out = Vec::new();
    if node.kind != NodeKind::Proxmox {
        return out;
    }
    for br in &node.proxmox.bridges {
        let Some(raw) = br.ip_cidr.as_deref() else {
            continue;
        };
        let Some(c) = Ipv4Cidr::parse(raw) else {
            continue;
        };
        let mirrored_on_slave = br
            .bridge_ports
            .split(|ch: char| ch.is_whitespace() || ch == ',')
            .filter(|s| !s.is_empty())
            .any(|slave| {
                node.interface(slave)
                    .and_then(|i| i.ip_cidr.as_deref())
                    .and_then(Ipv4Cidr::parse)
                    .is_some_and(|sc| sc.ip == c.ip && sc.prefix == c.prefix)
            });
        if mirrored_on_slave {
            continue;
        }
        out.push((
            format!("{}:{}", node.name, br.name),
            br.name.clone(),
            "Proxmox Bridge".to_string(),
            raw.to_string(),
            c,
        ));
    }
    for g in &node.proxmox.guests {
        let Some(raw) = g.ip_cidr.as_deref() else {
            continue;
        };
        let Some(c) = Ipv4Cidr::parse(raw) else {
            continue;
        };
        let badge = g.kind.short_badge();
        let iface_lbl = format!("{badge} {} ({})", g.vmid, g.bridge);
        let holder_lbl = format!("{}:{badge} {} ({})", node.name, g.vmid, g.name);
        let status = if g.running {
            "Proxmox Guest".to_string()
        } else {
            "Proxmox Guest (Stopped)".to_string()
        };
        out.push((holder_lbl, iface_lbl, status, raw.to_string(), c));
    }
    out
}

/// Returns `true` when `port_name` on `node` intentionally operates at L2 without a direct IPv4
/// (e.g. switch/hub/internet cloud, 802.1Q VLAN trunk port, or Proxmox physical NIC enslaved to a `vmbr` bridge).
fn is_intentionally_unassigned_l2_port(node: &Node, port_name: &str) -> bool {
    if node.kind.is_l2_transparent() || node.kind == NodeKind::Internet {
        return true;
    }
    if node.interface(port_name).is_some_and(|i| i.vlan_tagged) {
        return true;
    }
    if node.kind == NodeKind::Proxmox {
        let enslaved = node.proxmox.bridges.iter().any(|br| {
            br.bridge_ports
                .split(|ch: char| ch.is_whitespace() || ch == ',')
                .any(|p| p == port_name)
        });
        if enslaved {
            return true;
        }
    }
    false
}

/// Computes an optimal largest-first VLSM plan inside `parent_cidr_str` and cross-checks
/// every allocated subnet against live IPs already configured on `lab`.
pub fn compute_vlsm_plan(
    parent_cidr_str: &str,
    reqs: &[VlsmRequirement],
    allow_rfc3021_p2p: bool,
    lab: &Lab,
) -> Result<VlsmPlanResult, String> {
    let parent_det = inspect_ipv4_cidr(parent_cidr_str)?;
    let parent_start = parent_det.network_u32 as u64;
    let total_addresses = subnet_size(parent_det.cidr.prefix);
    let parent_end = parent_start + total_addresses;

    // Collect existing lab CIDRs for live conflict detection
    let mut lab_cidrs: Vec<(String, Ipv4Cidr)> = Vec::new();
    for n in &lab.nodes {
        for iface in &n.interfaces {
            if let Some(c) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                lab_cidrs.push((format!("{}:{}", n.name, iface.name), c));
            }
        }
        if let Some(c) = n.loopback_ip.as_deref().and_then(Ipv4Cidr::parse) {
            lab_cidrs.push((format!("{}:lo0", n.name), c));
        }
        for (holder_lbl, _, _, _, c) in collect_proxmox_extra_cidrs(n) {
            lab_cidrs.push((holder_lbl, c));
        }
    }

    // Sort requirements descending by hosts_needed (classic largest-first VLSM for minimal fragmentation)
    let mut indexed: Vec<(usize, &VlsmRequirement)> = reqs.iter().enumerate().collect();
    indexed.sort_by(|a, b| {
        b.1.hosts_needed
            .cmp(&a.1.hosts_needed)
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut cursor = parent_start;
    let mut allocations = Vec::with_capacity(indexed.len());
    let mut allocated_addresses: u64 = 0;

    for (_, req) in indexed {
        let prefix = required_prefix_for_hosts(req.hosts_needed, allow_rfc3021_p2p);
        let blk_size = subnet_size(prefix);
        // Align cursor to block boundary
        let rem = cursor % blk_size;
        let aligned = if rem == 0 { cursor } else { cursor + (blk_size - rem) };

        if prefix < parent_det.cidr.prefix || aligned + blk_size > parent_end {
            allocations.push(VlsmAllocation {
                name: req.name.clone(),
                hosts_requested: req.hosts_needed,
                network_ip: "OUT OF SPACE".to_string(),
                mask: "—".to_string(),
                wildcard: "—".to_string(),
                first_usable: "—".to_string(),
                last_usable: "—".to_string(),
                broadcast: "—".to_string(),
                usable_hosts: 0,
                utilization_pct: 0.0,
                overflow: true,
                lab_conflicts: Vec::new(),
            });
            continue;
        }

        let net_u32 = aligned as u32;
        let cidr = Ipv4Cidr { ip: net_u32, prefix };
        let mask_u32 = prefix_to_mask(prefix);
        let wildcard_u32 = !mask_u32;
        let bcast_u32 = net_u32 | wildcard_u32;
        let (first_u, last_u) = match prefix {
            32 => (net_u32, net_u32),
            31 => (net_u32, bcast_u32),
            _ => (net_u32.saturating_add(1), bcast_u32.saturating_sub(1)),
        };
        let usable = usable_hosts_for_prefix(prefix);
        let util = if usable > 0 {
            ((req.hosts_needed as f64 / usable as f64) * 100.0).min(100.0) as f32
        } else {
            0.0
        };

        let conflicts: Vec<String> = lab_cidrs
            .iter()
            .filter(|(_, lc)| cidrs_overlap(cidr, *lc))
            .map(|(lbl, _)| lbl.clone())
            .collect();

        allocations.push(VlsmAllocation {
            name: req.name.clone(),
            hosts_requested: req.hosts_needed,
            network_ip: format!("{}/{}", format_ipv4(net_u32), prefix),
            mask: format_ipv4(mask_u32),
            wildcard: format_ipv4(wildcard_u32),
            first_usable: format_ipv4(first_u),
            last_usable: format_ipv4(last_u),
            broadcast: format_ipv4(bcast_u32),
            usable_hosts: usable,
            utilization_pct: util,
            overflow: false,
            lab_conflicts: conflicts,
        });
        cursor = aligned + blk_size;
        allocated_addresses += blk_size;
    }

    let remaining_addresses = total_addresses.saturating_sub(allocated_addresses);
    let remaining_blocks = if cursor < parent_end {
        range_to_cidrs(cursor, parent_end)
    } else {
        Vec::new()
    };

    Ok(VlsmPlanResult {
        parent: Ipv4Cidr {
            ip: parent_det.network_u32,
            prefix: parent_det.cidr.prefix,
        },
        total_addresses,
        allocated_addresses,
        remaining_addresses,
        allocations,
        remaining_blocks,
    })
}

/// Formats a VLSM plan into a clean Markdown table ready to copy into documentation.
pub fn format_vlsm_markdown(plan: &VlsmPlanResult) -> String {
    let mut md = format!(
        "### VLSM IP Plan — {}/{}\n\n| Segment | Needed | Subnet CIDR | Netmask | Gateway / First | Last Usable | Broadcast | Usable |\n| :--- | ---: | :--- | :--- | :--- | :--- | :--- | ---: |\n",
        format_ipv4(plan.parent.ip),
        plan.parent.prefix
    );
    for a in &plan.allocations {
        md.push_str(&format!(
            "| {} | {} | `{}` | `{}` | `{}` | `{}` | `{}` | {} |\n",
            a.name,
            a.hosts_requested,
            a.network_ip,
            a.mask,
            a.first_usable,
            a.last_usable,
            a.broadcast,
            a.usable_hosts
        ));
    }
    md
}

/// Runs a live IPAM audit across all nodes and links in `lab`.
pub fn audit_lab_ipam(lab: &Lab) -> IpamAuditReport {
    let mut entries = Vec::new();
    let mut by_ip: HashMap<u32, Vec<String>> = HashMap::new();
    let mut unique_subnets: Vec<(String, Ipv4Cidr)> = Vec::new();
    let mut seen_subnet_keys: HashSet<(u32, u8)> = HashSet::new();

    for n in &lab.nodes {
        for iface in &n.interfaces {
            if let Some(raw) = &iface.ip_cidr {
                if let Some(c) = Ipv4Cidr::parse(raw) {
                    let net = c.ip & prefix_to_mask(c.prefix);
                    let label = format!("{}:{}", n.name, iface.name);
                    by_ip.entry(c.ip).or_default().push(label.clone());
                    if seen_subnet_keys.insert((net, c.prefix)) {
                        unique_subnets.push((label, Ipv4Cidr { ip: net, prefix: c.prefix }));
                    }
                    entries.push(IpamEntry {
                        node_name: n.name.clone(),
                        iface_name: iface.name.clone(),
                        ip_cidr: raw.clone(),
                        subnet: format!("{}/{}", format_ipv4(net), c.prefix),
                        status: "OK".to_string(),
                        is_issue: false,
                    });
                }
            }
        }
        if let Some(raw) = &n.loopback_ip {
            if let Some(c) = Ipv4Cidr::parse(raw) {
                let net = c.ip & prefix_to_mask(c.prefix);
                let label = format!("{}:lo0", n.name);
                by_ip.entry(c.ip).or_default().push(label);
                entries.push(IpamEntry {
                    node_name: n.name.clone(),
                    iface_name: "lo0".to_string(),
                    ip_cidr: raw.clone(),
                    subnet: format!("{}/{}", format_ipv4(net), c.prefix),
                    status: "Loopback".to_string(),
                    is_issue: false,
                });
            }
        }
        for (holder_lbl, iface_lbl, status, raw, c) in collect_proxmox_extra_cidrs(n) {
            let net = c.ip & prefix_to_mask(c.prefix);
            by_ip.entry(c.ip).or_default().push(holder_lbl.clone());
            if seen_subnet_keys.insert((net, c.prefix)) {
                unique_subnets.push((holder_lbl, Ipv4Cidr { ip: net, prefix: c.prefix }));
            }
            entries.push(IpamEntry {
                node_name: n.name.clone(),
                iface_name: iface_lbl,
                ip_cidr: raw,
                subnet: format!("{}/{}", format_ipv4(net), c.prefix),
                status,
                is_issue: false,
            });
        }
    }

    let mut duplicates = Vec::new();
    let mut dup_ips = HashSet::new();
    for (ip, holders) in &by_ip {
        if holders.len() > 1 {
            dup_ips.insert(*ip);
            duplicates.push(format!(
                "Duplicate IP {} on {}",
                format_ipv4(*ip),
                holders.join(", ")
            ));
        }
    }

    // Detect overlapping subnets with different prefixes (e.g. /24 overlapping /25)
    let mut overlaps = Vec::new();
    for i in 0..unique_subnets.len() {
        for j in (i + 1)..unique_subnets.len() {
            let (ref la, ca) = unique_subnets[i];
            let (ref lb, cb) = unique_subnets[j];
            if cidrs_overlap(ca, cb) {
                overlaps.push(format!(
                    "Overlap: {}/{} ({la}) <-> {}/{} ({lb})",
                    format_ipv4(ca.ip),
                    ca.prefix,
                    format_ipv4(cb.ip),
                    cb.prefix
                ));
            }
        }
    }

    // Check point-to-point cable subnet mismatches & unassigned connected L3 interfaces
    let mut link_mismatches = Vec::new();
    let mut unassigned_connected = Vec::new();
    for l in &lab.links {
        let (Some(na), Some(nb)) = (lab.node(l.a_node), lab.node(l.b_node)) else {
            continue;
        };
        if na.kind.is_l2_transparent() || nb.kind.is_l2_transparent() || na.kind.is_fiber_device() || nb.kind.is_fiber_device() {
            continue;
        }
        let ca = na.interface(&l.a_port).and_then(|i| i.ip_cidr.as_deref()).and_then(Ipv4Cidr::parse);
        let cb = nb.interface(&l.b_port).and_then(|i| i.ip_cidr.as_deref()).and_then(Ipv4Cidr::parse);
        if let (Some(a), Some(b)) = (ca, cb) {
            let net_a = a.ip & prefix_to_mask(a.prefix);
            let net_b = b.ip & prefix_to_mask(b.prefix);
            if net_a != net_b || a.prefix != b.prefix {
                link_mismatches.push(format!(
                    "Link mismatch: {}:{} ({}/{}) <-> {}:{} ({}/{})",
                    na.name,
                    l.a_port,
                    format_ipv4(a.ip),
                    a.prefix,
                    nb.name,
                    l.b_port,
                    format_ipv4(b.ip),
                    b.prefix
                ));
            }
        } else {
            if ca.is_none() && !is_intentionally_unassigned_l2_port(na, &l.a_port) {
                unassigned_connected.push(format!("{}:{} has no IPv4 (connected to {})", na.name, l.a_port, nb.name));
            }
            if cb.is_none() && !is_intentionally_unassigned_l2_port(nb, &l.b_port) {
                unassigned_connected.push(format!("{}:{} has no IPv4 (connected to {})", nb.name, l.b_port, na.name));
            }
        }
    }

    // Flag entries with duplicate IPs
    for e in &mut entries {
        if let Some(c) = Ipv4Cidr::parse(&e.ip_cidr) {
            if dup_ips.contains(&c.ip) {
                e.status = "DUPLICATE IP".to_string();
                e.is_issue = true;
            }
        }
    }

    IpamAuditReport {
        total_assigned: entries.len(),
        duplicates,
        overlaps,
        link_mismatches,
        unassigned_connected,
        entries,
    }
}

// =============================================================================
// 2. NETWORK CHAOS & FAILOVER TESTER
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChaosFaultKind {
    TimedCut,
    LinkFlap,
    WanBrownout,
}

impl ChaosFaultKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::TimedCut => "Timed Link Cut",
            Self::LinkFlap => "Link Flap Storm",
            Self::WanBrownout => "WAN Brownout",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ActiveChaosFault {
    pub link_id: u32,
    pub link_label: String,
    pub kind: ChaosFaultKind,
    pub started_at: f64,
    pub expires_at: f64,
    pub flap_interval_s: f64,
    pub last_flap_at: f64,
    pub orig_up: bool,
    pub orig_impairment: LinkImpairment,
}

impl ActiveChaosFault {
    pub fn remaining_secs(&self, now: f64) -> f64 {
        (self.expires_at - now).max(0.0)
    }

    pub fn elapsed_fraction(&self, now: f64) -> f32 {
        let total = (self.expires_at - self.started_at).max(0.1);
        ((now - self.started_at) / total).clamp(0.0, 1.0) as f32
    }

    pub fn canvas_badge(&self, now: f64) -> String {
        let rem = self.remaining_secs(now).ceil() as u32;
        match self.kind {
            ChaosFaultKind::TimedCut => format!("CHAOS CUT {rem}s"),
            ChaosFaultKind::LinkFlap => format!("FLAP {rem}s"),
            ChaosFaultKind::WanBrownout => format!("BROWNOUT {rem}s"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeSample {
    pub ok: bool,
    pub rtt_ms: f32,
    pub path_summary: String,
    pub backup_path: bool,
}

pub struct ChaosFailoverState {
    pub open: bool,
    // Chaos fault configuration
    pub target_link_id: Option<u32>,
    pub fault_kind: ChaosFaultKind,
    pub duration_secs: u32,
    pub flap_interval_secs: f32,
    pub brownout_delay_ms: u32,
    pub brownout_jitter_ms: u32,
    pub brownout_loss_pct: f32,
    pub active_faults: Vec<ActiveChaosFault>,
    // Continuous failover probe
    pub probe_running: bool,
    pub probe_src_node_id: Option<u32>,
    pub probe_dst_node_id: Option<u32>,
    pub last_probe_time: f64,
    pub baseline_path: Option<String>,
    pub current_path: String,
    pub in_outage_since: Option<f64>,
    pub last_convergence_secs: Option<f64>,
    pub samples: VecDeque<ProbeSample>,
    pub total_probes: u64,
    pub ok_probes: u64,
    pub events: VecDeque<String>,
}

impl Default for ChaosFailoverState {
    fn default() -> Self {
        Self {
            open: false,
            target_link_id: None,
            fault_kind: ChaosFaultKind::TimedCut,
            duration_secs: 10,
            flap_interval_secs: 2.0,
            brownout_delay_ms: 120,
            brownout_jitter_ms: 25,
            brownout_loss_pct: 10.0,
            active_faults: Vec::new(),
            probe_running: false,
            probe_src_node_id: None,
            probe_dst_node_id: None,
            last_probe_time: 0.0,
            baseline_path: None,
            current_path: String::new(),
            in_outage_since: None,
            last_convergence_secs: None,
            samples: VecDeque::new(),
            total_probes: 0,
            ok_probes: 0,
            events: VecDeque::new(),
        }
    }
}

impl ChaosFailoverState {
    pub fn push_event(&mut self, msg: String) {
        let entry = format!("[{}] {}", wall_clock_hms(), msg);
        self.events.push_back(entry);
        while self.events.len() > 60 {
            self.events.pop_front();
        }
    }

    pub fn active_fault_badges(&self, now: f64) -> HashMap<u32, String> {
        self.active_faults
            .iter()
            .map(|f| (f.link_id, f.canvas_badge(now)))
            .collect()
    }

    pub fn reset_runtime(&mut self) {
        self.active_faults.clear();
        self.probe_running = false;
        self.baseline_path = None;
        self.current_path.clear();
        self.in_outage_since = None;
        self.last_convergence_secs = None;
        self.samples.clear();
        self.total_probes = 0;
        self.ok_probes = 0;
    }

    /// Injects a chaos fault onto `link_id`, preserving its original state for automatic healing.
    pub fn inject_fault(&mut self, lab: &mut Lab, link_id: u32, now: f64) -> Result<String, String> {
        // If a fault already exists on this link, restore its baseline first before re-applying
        self.heal_single(lab, link_id);

        let link_label = lab
            .link(link_id)
            .map(|l| {
                let a = lab.node(l.a_node).map(|n| n.name.as_str()).unwrap_or("?");
                let b = lab.node(l.b_node).map(|n| n.name.as_str()).unwrap_or("?");
                format!("{}:{} <-> {}:{}", a, l.a_port, b, l.b_port)
            })
            .ok_or_else(|| format!("Link #{link_id} not found."))?;

        let Some(link) = lab.link_mut(link_id) else {
            return Err(format!("Link #{link_id} not found."));
        };
        let orig_up = link.up;
        let orig_impairment = link.impairment.clone();
        let dur = self.duration_secs.clamp(3, 180) as f64;

        match self.fault_kind {
            ChaosFaultKind::TimedCut => {
                link.up = false;
            }
            ChaosFaultKind::LinkFlap => {
                link.up = !link.up;
            }
            ChaosFaultKind::WanBrownout => {
                link.up = true;
                link.impairment.delay_ms = self.brownout_delay_ms;
                link.impairment.jitter_ms = self.brownout_jitter_ms;
                link.impairment.loss_pct = self.brownout_loss_pct.clamp(0.0, 100.0);
            }
        }

        self.active_faults.push(ActiveChaosFault {
            link_id,
            link_label: link_label.clone(),
            kind: self.fault_kind,
            started_at: now,
            expires_at: now + dur,
            flap_interval_s: (self.flap_interval_secs as f64).clamp(0.5, 30.0),
            last_flap_at: now,
            orig_up,
            orig_impairment,
        });

        let msg = format!("CHAOS {}: {} ({:.0}s)", self.fault_kind.label(), link_label, dur);
        self.push_event(msg.clone());
        Ok(msg)
    }

    pub fn heal_single(&mut self, lab: &mut Lab, link_id: u32) -> bool {
        if let Some(pos) = self.active_faults.iter().position(|f| f.link_id == link_id) {
            let f = self.active_faults.remove(pos);
            if let Some(link) = lab.link_mut(f.link_id) {
                link.up = f.orig_up;
                link.impairment = f.orig_impairment;
            }
            self.push_event(format!("HEALED: {} restored to baseline", f.link_label));
            return true;
        }
        false
    }

    pub fn heal_all(&mut self, lab: &mut Lab) -> usize {
        let faults: Vec<ActiveChaosFault> = std::mem::take(&mut self.active_faults);
        let count = faults.len();
        for f in faults {
            if let Some(link) = lab.link_mut(f.link_id) {
                link.up = f.orig_up;
                link.impairment = f.orig_impairment;
            }
            self.push_event(format!("HEALED: {} restored to baseline", f.link_label));
        }
        count
    }

    /// Advances active chaos timers (auto-heal & link flaps) and runs the continuous failover probe.
    /// Returns `true` if any link state changed (so callers should sync `VirtualFabric`).
    pub fn tick(&mut self, lab: &mut Lab, now: f64) -> bool {
        let mut topology_changed = false;

        // 1. Advance active chaos faults & auto-heal expired ones
        let mut expired = Vec::new();
        for f in &mut self.active_faults {
            if now >= f.expires_at {
                expired.push(f.link_id);
            } else if f.kind == ChaosFaultKind::LinkFlap && now - f.last_flap_at >= f.flap_interval_s {
                f.last_flap_at = now;
                if let Some(link) = lab.link_mut(f.link_id) {
                    link.up = !link.up;
                    topology_changed = true;
                }
            }
        }
        for lid in expired {
            if self.heal_single(lab, lid) {
                topology_changed = true;
            }
        }

        // 2. Run continuous failover & convergence probe every 0.5s when enabled
        if self.probe_running && now - self.last_probe_time >= 0.5 {
            self.last_probe_time = now;
            if let (Some(src), Some(dst)) = (self.probe_src_node_id, self.probe_dst_node_id) {
                let sample = evaluate_failover_probe(lab, src, dst);
                self.record_probe_sample(sample, now);
            }
        }

        topology_changed
    }

    fn record_probe_sample(&mut self, mut sample: ProbeSample, now: f64) {
        self.total_probes += 1;
        if sample.ok {
            self.ok_probes += 1;
            if self.baseline_path.is_none() && !sample.path_summary.is_empty() {
                self.baseline_path = Some(sample.path_summary.clone());
                self.push_event(format!("BASELINE PATH: {}", sample.path_summary));
            } else if let Some(base) = &self.baseline_path {
                if !sample.path_summary.is_empty() && &sample.path_summary != base {
                    sample.backup_path = true;
                    if self.current_path != sample.path_summary {
                        self.push_event(format!("FAILOVER PATH SHIFT -> {}", sample.path_summary));
                    }
                } else if !self.current_path.is_empty()
                    && self.current_path != sample.path_summary
                    && &sample.path_summary == base
                {
                    self.push_event(format!("REVERTED TO PRIMARY -> {}", sample.path_summary));
                }
            }
            if let Some(out_start) = self.in_outage_since.take() {
                let conv = (now - out_start).max(0.0);
                self.last_convergence_secs = Some(conv);
                self.push_event(format!(
                    "RECOVERED in {:.1}s ({})",
                    conv,
                    if sample.backup_path { "backup path" } else { "primary path" }
                ));
            }
            self.current_path = sample.path_summary.clone();
        } else if self.in_outage_since.is_none() {
            self.in_outage_since = Some(now);
            self.current_path = "UNREACHABLE".to_string();
            self.push_event("OUTAGE DETECTED: target unreachable!".to_string());
        }

        self.samples.push_back(sample);
        while self.samples.len() > 48 {
            self.samples.pop_front();
        }
    }
}

/// Evaluates path reachability, RTT, and active hop sequence between `src_id` and `dst_id`.
/// - In Simulation mode: uses full L3 `simulate_ping` + `simulate_traceroute` (OSPF/static routes + link impairment).
/// - In Real QEMU/Docker mode: computes live operational graph shortest path over UP links & Running nodes,
///   accumulating link latency & packet loss along the active path!
pub fn evaluate_failover_probe(lab: &Lab, src_id: u32, dst_id: u32) -> ProbeSample {
    let (Some(src), Some(dst)) = (lab.node(src_id), lab.node(dst_id)) else {
        return ProbeSample {
            ok: false,
            rtt_ms: 0.0,
            path_summary: "Invalid node".to_string(),
            backup_path: false,
        };
    };

    if lab.mode == LabMode::Simulation {
        let target_ip = dst.first_ip().unwrap_or_default();
        if target_ip.is_empty() {
            return ProbeSample {
                ok: false,
                rtt_ms: 0.0,
                path_summary: "Target has no IP".to_string(),
                backup_path: false,
            };
        }
        let ping = simulate_ping(lab, src_id, &target_ip, 1);
        let trace = simulate_traceroute(lab, src_id, &target_ip);
        let mut hops = vec![src.name.clone()];
        for h in &trace.hops {
            if !h.node_name.is_empty() && hops.last().map(|s| s.as_str()) != Some(h.node_name.as_str()) {
                hops.push(h.node_name.clone());
            }
        }
        return ProbeSample {
            ok: ping.success,
            rtt_ms: ping.avg_rtt_ms,
            path_summary: if ping.success {
                hops.join(" -> ")
            } else {
                "UNREACHABLE".to_string()
            },
            backup_path: false,
        };
    }

    // Real QEMU/Docker topology operational path BFS (shortest hop path across UP links & non-stopped endpoints)
    if src.state != NodeState::Running || dst.state != NodeState::Running {
        return ProbeSample {
            ok: false,
            rtt_ms: 0.0,
            path_summary: "Endpoint powered off".to_string(),
            backup_path: false,
        };
    }

    let mut visited: HashSet<u32> = HashSet::new();
    let mut parent: HashMap<u32, (u32, u32)> = HashMap::new(); // node -> (prev_node, link_id)
    let mut q = VecDeque::new();
    visited.insert(src_id);
    q.push_back(src_id);

    let mut found = false;
    while let Some(cur) = q.pop_front() {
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
                    q.push_back(nxt);
                }
            }
        }
    }

    if !found {
        return ProbeSample {
            ok: false,
            rtt_ms: 0.0,
            path_summary: "UNREACHABLE".to_string(),
            backup_path: false,
        };
    }

    let mut path_nodes = Vec::new();
    let mut rtt_ms = 0.8_f32;
    let mut cur = dst_id;
    while cur != src_id {
        if let Some(n) = lab.node(cur) {
            path_nodes.push(n.name.clone());
        }
        if let Some(&(prev, lid)) = parent.get(&cur) {
            if let Some(link) = lab.link(lid) {
                rtt_ms += 0.6 + (link.impairment.delay_ms as f32 * 2.0);
            }
            cur = prev;
        } else {
            break;
        }
    }
    path_nodes.push(src.name.clone());
    path_nodes.reverse();

    ProbeSample {
        ok: true,
        rtt_ms,
        path_summary: path_nodes.join(" -> "),
        backup_path: false,
    }
}

// =============================================================================
// 3. UI RENDERERS (VLSM Planner + Chaos & Failover Tester)
// =============================================================================

pub fn render_subnet_planner_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &Lab,
    st: &mut SubnetPlannerState,
    toast: &mut Option<String>,
) {
    if !st.open {
        return;
    }

    let mut open = st.open;
    egui::Window::new("VLSM / Subnet Planner & IPAM Auditor")
        .id(egui::Id::new("subnet_planner_win"))
        .open(&mut open)
        .collapsible(false)
        .default_size([840.0, 560.0])
        .min_size([660.0, 440.0])
        .resizable(true)
        .show(ctx, |ui| {
            // Segmented tab bar
            ui.horizontal(|ui| {
                for (tab, label) in [
                    (SubnetToolTab::VlsmPlanner, "VLSM Planner"),
                    (SubnetToolTab::CidrInspector, "CIDR & Binary Inspector"),
                    (SubnetToolTab::LabIpamAudit, "Live Lab IPAM Audit"),
                ] {
                    if subtle_button(ui, p, label, st.tab == tab).clicked() {
                        st.tab = tab;
                    }
                }
            });
            ui.separator();

            egui::ScrollArea::vertical().show(ui, |ui| match st.tab {
                SubnetToolTab::VlsmPlanner => render_vlsm_tab(ui, ctx, p, lab, st, toast),
                SubnetToolTab::CidrInspector => render_cidr_inspector_tab(ui, p, st),
                SubnetToolTab::LabIpamAudit => render_ipam_audit_tab(ui, p, lab),
            });
        });

    st.open = open;
}

fn render_vlsm_tab(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &Lab,
    st: &mut SubnetPlannerState,
    toast: &mut Option<String>,
) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Supernet CIDR:").strong());
        ui.add(
            egui::TextEdit::singleline(&mut st.parent_cidr)
                .hint_text("e.g. 10.10.0.0/16")
                .desired_width(155.0),
        );
        ui.checkbox(&mut st.allow_rfc3021_p2p, "Use /31 for P2P (RFC 3021)");
        ui.separator();
        if subtle_button(ui, p, "Preset: Office", false).clicked() {
            st.parent_cidr = "10.10.0.0/22".to_string();
            st.requirements = vec![
                VlsmRequirement { name: "Staff LAN".into(), hosts_needed: 200 },
                VlsmRequirement { name: "WiFi Guest".into(), hosts_needed: 100 },
                VlsmRequirement { name: "VoIP Phones".into(), hosts_needed: 50 },
                VlsmRequirement { name: "Servers & NAS".into(), hosts_needed: 25 },
                VlsmRequirement { name: "Printers & CCTV".into(), hosts_needed: 14 },
                VlsmRequirement { name: "WAN P2P #1".into(), hosts_needed: 2 },
                VlsmRequirement { name: "WAN P2P #2".into(), hosts_needed: 2 },
            ];
        }
        if subtle_button(ui, p, "Preset: Leaf-Spine", false).clicked() {
            st.parent_cidr = "172.16.0.0/20".to_string();
            st.requirements = vec![
                VlsmRequirement { name: "Leaf-1 Server Rack".into(), hosts_needed: 120 },
                VlsmRequirement { name: "Leaf-2 Server Rack".into(), hosts_needed: 120 },
                VlsmRequirement { name: "Mgmt Out-of-Band".into(), hosts_needed: 60 },
                VlsmRequirement { name: "Spine-Leaf P2P 1".into(), hosts_needed: 2 },
                VlsmRequirement { name: "Spine-Leaf P2P 2".into(), hosts_needed: 2 },
                VlsmRequirement { name: "Spine-Leaf P2P 3".into(), hosts_needed: 2 },
                VlsmRequirement { name: "Spine-Leaf P2P 4".into(), hosts_needed: 2 },
            ];
        }
    });

    ui.add_space(6.0);
    // Add / Edit subnet requirements compactly
    ui.horizontal(|ui| {
        ui.label("Add Segment:");
        ui.add(
            egui::TextEdit::singleline(&mut st.new_req_name)
                .hint_text("Segment name (e.g. Finance VLAN)")
                .desired_width(210.0),
        );
        ui.label("Hosts:");
        ui.add(egui::DragValue::new(&mut st.new_req_hosts).range(1..=65534));
        if primary_button(ui, p, "+ Add").clicked() {
            let name = if st.new_req_name.trim().is_empty() {
                format!("Subnet {}", st.requirements.len() + 1)
            } else {
                st.new_req_name.trim().to_string()
            };
            st.requirements.push(VlsmRequirement {
                name,
                hosts_needed: st.new_req_hosts.max(1),
            });
            st.new_req_name.clear();
        }
    });

    ui.add_space(6.0);
    // Editable requirement chips
    let mut remove_idx: Option<usize> = None;
    ui.horizontal_wrapped(|ui| {
        for (idx, req) in st.requirements.iter_mut().enumerate() {
            egui::Frame::new()
                .fill(p.bg_elev_2)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(7))
                .inner_margin(Margin::symmetric(8, 4))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&req.name).size(11.5).strong());
                        ui.add(egui::DragValue::new(&mut req.hosts_needed).range(1..=65534).suffix(" hosts"));
                        if ui.small_button("x").clicked() {
                            remove_idx = Some(idx);
                        }
                    });
                });
        }
    });
    if let Some(i) = remove_idx {
        st.requirements.remove(i);
    }

    ui.add_space(10.0);
    match compute_vlsm_plan(&st.parent_cidr, &st.requirements, st.allow_rfc3021_p2p, lab) {
        Err(err) => {
            soft_badge(ui, p, &err, p.danger);
        }
        Ok(plan) => {
            ui.horizontal_wrapped(|ui| {
                let pct = if plan.total_addresses > 0 {
                    (plan.allocated_addresses as f64 / plan.total_addresses as f64) * 100.0
                } else {
                    0.0
                };
                soft_badge(
                    ui,
                    p,
                    &format!("Total: {} IPs", plan.total_addresses),
                    p.primary,
                );
                soft_badge(
                    ui,
                    p,
                    &format!("Allocated: {} ({pct:.1}%)", plan.allocated_addresses),
                    p.accent,
                );
                soft_badge(
                    ui,
                    p,
                    &format!("Free: {} IPs", plan.remaining_addresses),
                    p.info,
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if subtle_button(ui, p, "Copy Markdown Plan", false).clicked() {
                        ctx.copy_text(format_vlsm_markdown(&plan));
                        *toast = Some("Copied VLSM IP Plan Markdown table".to_string());
                    }
                });
            });

            ui.add_space(8.0);
            egui::Grid::new("vlsm_result_tbl")
                .striped(true)
                .spacing([12.0, 5.0])
                .show(ui, |ui| {
                    for h in [
                        "Segment",
                        "Req",
                        "Subnet CIDR",
                        "Netmask",
                        "Gateway / First",
                        "Last Usable",
                        "Broadcast",
                        "Usable",
                        "Lab Check",
                    ] {
                        ui.label(RichText::new(h).strong().size(11.5).color(p.fg_dim));
                    }
                    ui.end_row();
                    for a in &plan.allocations {
                        ui.label(RichText::new(&a.name).strong().size(11.5));
                        ui.label(RichText::new(a.hosts_requested.to_string()).monospace().size(11.0));
                        if a.overflow {
                            soft_badge(ui, p, "OUT OF SPACE", p.danger);
                        } else {
                            ui.label(
                                RichText::new(&a.network_ip)
                                    .monospace()
                                    .strong()
                                    .size(11.5)
                                    .color(p.readable_accent(p.primary)),
                            );
                        }
                        ui.label(RichText::new(&a.mask).monospace().size(11.0).color(p.fg_muted))
                            .on_hover_text(format!("OSPF / ACL Wildcard: {}", a.wildcard));
                        ui.label(RichText::new(&a.first_usable).monospace().size(11.0).color(p.readable_accent(p.accent)));
                        ui.label(RichText::new(&a.last_usable).monospace().size(11.0));
                        ui.label(RichText::new(&a.broadcast).monospace().size(11.0).color(p.fg_muted));
                        ui.label(
                            RichText::new(format!("{} ({:.0}%)", a.usable_hosts, a.utilization_pct))
                                .monospace()
                                .size(11.0),
                        );
                        if a.overflow {
                            soft_badge(ui, p, "Overflow", p.danger);
                        } else if a.lab_conflicts.is_empty() {
                            soft_badge(ui, p, "Free", p.accent);
                        } else {
                            soft_badge(
                                ui,
                                p,
                                &format!("In Use ({})", a.lab_conflicts[0]),
                                p.warn,
                            );
                        }
                        ui.end_row();
                    }
                });

            if !plan.remaining_blocks.is_empty() {
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Remaining Free CIDR Blocks:").size(11.5).strong().color(p.fg_dim));
                    for blk in &plan.remaining_blocks {
                        soft_badge(ui, p, blk, p.info);
                    }
                });
            }
        }
    }
}

fn render_cidr_inspector_tab(ui: &mut egui::Ui, p: &ThemePalette, st: &mut SubnetPlannerState) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("IPv4 / CIDR:").strong());
        ui.add(
            egui::TextEdit::singleline(&mut st.inspect_cidr)
                .hint_text("e.g. 192.168.45.137/26")
                .desired_width(210.0),
        );
        ui.label("Equal Split:");
        for n in [2usize, 4, 8, 16] {
            if subtle_button(ui, p, &format!("÷{n}"), st.split_count == n).clicked() {
                st.split_count = n;
            }
        }
    });
    ui.add_space(8.0);

    match inspect_ipv4_cidr(&st.inspect_cidr) {
        Err(err) => soft_badge(ui, p, &err, p.danger),
        Ok(det) => {
            ui.horizontal_wrapped(|ui| {
                soft_badge(ui, p, det.scope_label, p.info);
                soft_badge(ui, p, &format!("Prefix /{}", det.cidr.prefix), p.primary);
                soft_badge(ui, p, &format!("{} usable hosts", det.usable_hosts), p.accent);
            });
            ui.add_space(8.0);

            egui::Grid::new("cidr_inspect_grid").striped(true).spacing([18.0, 6.0]).show(ui, |ui| {
                let rows = [
                    ("Network Address", format!("{}/{}", format_ipv4(det.network_u32), det.cidr.prefix)),
                    ("Subnet Mask", format_ipv4(det.mask_u32)),
                    ("Wildcard Mask (OSPF / ACL)", format_ipv4(det.wildcard_u32)),
                    ("First Usable (Gateway)", format_ipv4(det.first_usable)),
                    ("Last Usable Host", format_ipv4(det.last_usable)),
                    ("Broadcast Address", format_ipv4(det.broadcast_u32)),
                ];
                for (k, v) in rows {
                    ui.label(RichText::new(k).strong().color(p.fg_muted));
                    ui.label(RichText::new(v).monospace().strong().color(p.fg));
                    ui.end_row();
                }
            });

            // 32-bit binary visualization splitting Network bits vs Host bits
            ui.add_space(10.0);
            ui.label(RichText::new("32-BIT BINARY BOUNDARY (NETWORK BITS vs HOST BITS)").size(10.5).strong().color(p.fg_dim));
            ui.add_space(4.0);
            egui::Frame::new()
                .fill(p.term_bg)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(CornerRadius::same(7))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    let bin_ip = format!("{:032b}", det.input_ip);
                    let bin_mask = format!("{:032b}", det.mask_u32);
                    let pfx = det.cidr.prefix as usize;

                    let format_colored_bits = |ui: &mut egui::Ui, label: &str, bits: &str| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            ui.label(RichText::new(format!("{label:<10}")).monospace().size(11.5).color(p.fg_dim));
                            for (idx, ch) in bits.chars().enumerate() {
                                if idx > 0 && idx % 8 == 0 {
                                    ui.label(RichText::new(" . ").monospace().size(11.5).color(p.fg_dim));
                                }
                                let col = if idx < pfx {
                                    Color32::from_rgb(0x60, 0xA5, 0xFA) // Network bits (blue)
                                } else {
                                    Color32::from_rgb(0x34, 0xD3, 0x99) // Host bits (emerald)
                                };
                                ui.label(RichText::new(ch.to_string()).monospace().strong().size(12.0).color(col));
                            }
                        });
                    };
                    format_colored_bits(ui, "IPv4:", &bin_ip);
                    format_colored_bits(ui, "Mask:", &bin_mask);
                });

            // Equal sub-splits table
            ui.add_space(10.0);
            ui.label(
                RichText::new(format!("EQUAL SUBNET SPLIT (÷{})", st.split_count))
                    .size(10.5)
                    .strong()
                    .color(p.fg_dim),
            );
            ui.add_space(4.0);
            match split_cidr_equal(&st.inspect_cidr, st.split_count) {
                Err(e) => soft_badge(ui, p, &e, p.warn),
                Ok(subs) => {
                    egui::Grid::new("cidr_split_tbl").striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
                        for h in ["#", "Subnet CIDR", "First Host", "Last Host", "Broadcast"] {
                            ui.label(RichText::new(h).strong().size(11.5).color(p.fg_dim));
                        }
                        ui.end_row();
                        for (i, s) in subs.iter().enumerate() {
                            let bcast = s.ip | !prefix_to_mask(s.prefix);
                            let (first, last) = match s.prefix {
                                32 => (s.ip, s.ip),
                                31 => (s.ip, bcast),
                                _ => (s.ip + 1, bcast - 1),
                            };
                            ui.label(format!("#{}", i + 1));
                            ui.label(RichText::new(format!("{}/{}", format_ipv4(s.ip), s.prefix)).monospace().strong().color(p.readable_accent(p.primary)));
                            ui.label(RichText::new(format_ipv4(first)).monospace());
                            ui.label(RichText::new(format_ipv4(last)).monospace());
                            ui.label(RichText::new(format_ipv4(bcast)).monospace().color(p.fg_muted));
                            ui.end_row();
                        }
                    });
                }
            }
        }
    }
}

fn render_ipam_audit_tab(ui: &mut egui::Ui, p: &ThemePalette, lab: &Lab) {
    let report = audit_lab_ipam(lab);
    let total_issues = report.duplicates.len() + report.overlaps.len() + report.link_mismatches.len();

    ui.horizontal_wrapped(|ui| {
        soft_badge(ui, p, &format!("{} Assigned Interfaces", report.total_assigned), p.primary);
        if total_issues == 0 {
            soft_badge(ui, p, "0 Conflicts / Overlaps", p.accent);
        } else {
            soft_badge(ui, p, &format!("{total_issues} IP Issue(s) Found"), p.danger);
        }
        if !report.unassigned_connected.is_empty() {
            soft_badge(
                ui,
                p,
                &format!("{} Unassigned Connected Port(s)", report.unassigned_connected.len()),
                p.warn,
            );
        }
    });

    for msg in report
        .duplicates
        .iter()
        .chain(report.overlaps.iter())
        .chain(report.link_mismatches.iter())
    {
        ui.add_space(4.0);
        ui.label(RichText::new(format!("• {msg}")).size(11.5).color(p.readable_accent(p.danger)));
    }
    for msg in report.unassigned_connected.iter().take(6) {
        ui.add_space(3.0);
        ui.label(RichText::new(format!("• {msg}")).size(11.0).color(p.readable_accent(p.warn)));
    }

    ui.add_space(10.0);
    if report.entries.is_empty() {
        ui.label(RichText::new("No IPv4 addresses configured on nodes in this lab yet.").color(p.fg_dim));
    } else {
        egui::Grid::new("ipam_audit_tbl").striped(true).spacing([16.0, 5.0]).show(ui, |ui| {
            for h in ["Device", "Interface", "IPv4 / CIDR", "Subnet", "Audit"] {
                ui.label(RichText::new(h).strong().size(11.5).color(p.fg_dim));
            }
            ui.end_row();
            for e in &report.entries {
                ui.label(RichText::new(&e.node_name).strong());
                ui.label(RichText::new(&e.iface_name).monospace().color(p.fg_muted));
                ui.label(RichText::new(&e.ip_cidr).monospace().color(p.readable_accent(p.primary)));
                ui.label(RichText::new(&e.subnet).monospace().color(p.fg_muted));
                soft_badge(ui, p, &e.status, if e.is_issue { p.danger } else { p.accent });
                ui.end_row();
            }
        });
    }
}

/// Renders the Network Chaos & Failover Tester floating window.
/// Returns `true` if any link was mutated (so caller syncs `VirtualFabric` & marks dirty).
pub fn render_chaos_failover_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    st: &mut ChaosFailoverState,
    now: f64,
    toast: &mut Option<String>,
) -> bool {
    if !st.open {
        return false;
    }
    let mut topology_changed = false;

    // Auto-select default target link & probe endpoints when empty
    if st.target_link_id.map(|id| lab.link(id).is_none()).unwrap_or(true) {
        st.target_link_id = lab.links.first().map(|l| l.id);
    }
    let probe_candidates: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| !n.kind.is_l2_transparent() && !n.kind.is_fiber_device() && n.kind != NodeKind::Internet)
        .map(|n| (n.id, format!("{} ({})", n.name, n.first_ip().unwrap_or_else(|| n.kind.label().to_string()))))
        .collect();
    if st.probe_src_node_id.map(|id| lab.node(id).is_none()).unwrap_or(true) {
        st.probe_src_node_id = probe_candidates.first().map(|(id, _)| *id);
    }
    if st.probe_dst_node_id.map(|id| lab.node(id).is_none()).unwrap_or(true) {
        st.probe_dst_node_id = probe_candidates.last().map(|(id, _)| *id);
    }

    let mut open = st.open;
    egui::Window::new("Network Chaos & Failover Tester")
        .id(egui::Id::new("chaos_failover_win"))
        .open(&mut open)
        .collapsible(false)
        .default_size([780.0, 560.0])
        .min_size([620.0, 440.0])
        .resizable(true)
        .show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                // 1. Chaos Fault Injection Card
                egui::Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(9))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("CHAOS FAULT INJECTION").size(10.5).strong().color(p.fg_dim));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if !st.active_faults.is_empty() && primary_button(ui, p, "Heal All Faults").clicked() {
                                    let healed = st.heal_all(lab);
                                    if healed > 0 {
                                        topology_changed = true;
                                        *toast = Some(format!("Healed {healed} active chaos fault(s)"));
                                    }
                                }
                            });
                        });
                        ui.add_space(6.0);

                        if lab.links.is_empty() {
                            ui.label(RichText::new("Connect at least two devices with a cable to run chaos tests.").color(p.fg_dim));
                        } else {
                            let link_label = |lid: u32| -> String {
                                lab.link(lid)
                                    .map(|l| {
                                        let a = lab.node(l.a_node).map(|n| n.name.as_str()).unwrap_or("?");
                                        let b = lab.node(l.b_node).map(|n| n.name.as_str()).unwrap_or("?");
                                        format!("{}:{} <-> {}:{}", a, l.a_port, b, l.b_port)
                                    })
                                    .unwrap_or_else(|| "Select cable…".to_string())
                            };
                            let cur_link_txt = st.target_link_id.map(link_label).unwrap_or_else(|| "Select cable…".to_string());

                            ui.horizontal_wrapped(|ui| {
                                ui.label("Target Cable:");
                                egui::ComboBox::from_id_salt("chaos_target_link")
                                    .selected_text(cur_link_txt)
                                    .width(240.0)
                                    .show_ui(ui, |ui| {
                                        for l in &lab.links {
                                            ui.selectable_value(&mut st.target_link_id, Some(l.id), link_label(l.id));
                                        }
                                    });
                                ui.label("Duration:");
                                ui.add(egui::DragValue::new(&mut st.duration_secs).range(3..=180).suffix(" s"));
                            });

                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label("Scenario:");
                                for kind in [
                                    ChaosFaultKind::TimedCut,
                                    ChaosFaultKind::LinkFlap,
                                    ChaosFaultKind::WanBrownout,
                                ] {
                                    if subtle_button(ui, p, kind.label(), st.fault_kind == kind).clicked() {
                                        st.fault_kind = kind;
                                    }
                                }
                            });

                            ui.add_space(6.0);
                            match st.fault_kind {
                                ChaosFaultKind::TimedCut => {
                                    ui.label(
                                        RichText::new("Cuts the selected cable immediately and auto-heals when the countdown reaches 0s.")
                                            .size(11.0)
                                            .color(p.fg_muted),
                                    );
                                }
                                ChaosFaultKind::LinkFlap => {
                                    ui.horizontal(|ui| {
                                        ui.label("Flap interval:");
                                        ui.add(egui::DragValue::new(&mut st.flap_interval_secs).range(0.5..=15.0).speed(0.5).suffix(" s"));
                                        ui.label(RichText::new("Oscillates link UP/DOWN to test OSPF/BGP stability.").size(11.0).color(p.fg_muted));
                                    });
                                }
                                ChaosFaultKind::WanBrownout => {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label("Delay:");
                                        ui.add(egui::DragValue::new(&mut st.brownout_delay_ms).range(0..=1500).suffix(" ms"));
                                        ui.label("Jitter:");
                                        ui.add(egui::DragValue::new(&mut st.brownout_jitter_ms).range(0..=400).suffix(" ms"));
                                        ui.label("Loss:");
                                        ui.add(egui::DragValue::new(&mut st.brownout_loss_pct).range(0.0..=100.0).speed(1.0).suffix("%"));
                                    });
                                    ui.add_space(4.0);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(RichText::new("Presets:").size(11.0).color(p.fg_dim));
                                        for (lbl, d, j, l) in [
                                            ("4G LTE", 45, 10, 1.0_f32),
                                            ("Congested WAN", 120, 25, 5.0_f32),
                                            ("Satellite GEO", 550, 40, 2.0_f32),
                                            ("Severe Storm", 200, 60, 25.0_f32),
                                        ] {
                                            if subtle_button(ui, p, lbl, false).clicked() {
                                                st.brownout_delay_ms = d;
                                                st.brownout_jitter_ms = j;
                                                st.brownout_loss_pct = l;
                                            }
                                        }
                                    });
                                }
                            }

                            ui.add_space(8.0);
                            ui.horizontal_wrapped(|ui| {
                                if let Some(lid) = st.target_link_id {
                                    if danger_button(ui, p, "Inject Chaos Fault").clicked() {
                                        match st.inject_fault(lab, lid, now) {
                                            Ok(m) => {
                                                topology_changed = true;
                                                *toast = Some(m);
                                            }
                                            Err(e) => *toast = Some(e),
                                        }
                                    }
                                }
                                if subtle_button(ui, p, "Random Link Cut (10s)", false).clicked() {
                                    let up_links: Vec<u32> = lab.links.iter().filter(|l| l.up).map(|l| l.id).collect();
                                    if let Some(&pick) = up_links.get(((now * 100.0) as usize) % up_links.len().max(1)) {
                                        let prev_kind = st.fault_kind;
                                        let prev_dur = st.duration_secs;
                                        st.fault_kind = ChaosFaultKind::TimedCut;
                                        st.duration_secs = 10;
                                        if let Ok(m) = st.inject_fault(lab, pick, now) {
                                            topology_changed = true;
                                            *toast = Some(m);
                                        }
                                        st.fault_kind = prev_kind;
                                        st.duration_secs = prev_dur;
                                    } else {
                                        *toast = Some("No UP cables available for random cut.".to_string());
                                    }
                                }
                            });
                        }

                        // Active timed faults countdown list
                        if !st.active_faults.is_empty() {
                            ui.add_space(8.0);
                            ui.separator();
                            let mut heal_id: Option<u32> = None;
                            for f in &st.active_faults {
                                let rem = f.remaining_secs(now);
                                let frac = f.elapsed_fraction(now);
                                ui.horizontal(|ui| {
                                    soft_badge(ui, p, &f.canvas_badge(now), p.danger);
                                    ui.label(RichText::new(&f.link_label).monospace().size(11.5));
                                    ui.add(
                                        egui::ProgressBar::new(1.0 - frac)
                                            .desired_width(90.0)
                                            .text(format!("{rem:.0}s")),
                                    );
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui.small_button("Heal Now").clicked() {
                                            heal_id = Some(f.link_id);
                                        }
                                    });
                                });
                            }
                            if let Some(lid) = heal_id {
                                if st.heal_single(lab, lid) {
                                    topology_changed = true;
                                }
                            }
                        }
                    });

                ui.add_space(10.0);

                // 2. Continuous Failover & Convergence Probe Card
                egui::Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(9))
                    .inner_margin(Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("LIVE FAILOVER & CONVERGENCE MONITOR").size(10.5).strong().color(p.fg_dim));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let (st_lbl, st_col) = if !st.probe_running {
                                    ("IDLE", p.fg_dim)
                                } else if st.in_outage_since.is_some() {
                                    ("OUTAGE / CONVERGING", p.danger)
                                } else if st.samples.back().map(|s| s.backup_path).unwrap_or(false) {
                                    ("FAILOVER (BACKUP PATH)", p.warn)
                                } else {
                                    ("HEALTHY (PRIMARY)", p.accent)
                                };
                                soft_badge(ui, p, st_lbl, st_col);
                            });
                        });
                        ui.add_space(6.0);

                        let node_lbl = |opt: Option<u32>| -> String {
                            opt.and_then(|id| probe_candidates.iter().find(|(nid, _)| *nid == id).map(|(_, s)| s.clone()))
                                .unwrap_or_else(|| "Select device…".to_string())
                        };
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Source:");
                            egui::ComboBox::from_id_salt("chaos_probe_src")
                                .selected_text(node_lbl(st.probe_src_node_id))
                                .width(175.0)
                                .show_ui(ui, |ui| {
                                    for (nid, lbl) in &probe_candidates {
                                        ui.selectable_value(&mut st.probe_src_node_id, Some(*nid), lbl);
                                    }
                                });
                            ui.label("Target:");
                            egui::ComboBox::from_id_salt("chaos_probe_dst")
                                .selected_text(node_lbl(st.probe_dst_node_id))
                                .width(175.0)
                                .show_ui(ui, |ui| {
                                    for (nid, lbl) in &probe_candidates {
                                        ui.selectable_value(&mut st.probe_dst_node_id, Some(*nid), lbl);
                                    }
                                });
                            if st.probe_running {
                                if danger_button(ui, p, "Stop Probe").clicked() {
                                    st.probe_running = false;
                                }
                            } else if primary_button(ui, p, "Start Probe").clicked() {
                                st.probe_running = true;
                                st.baseline_path = None;
                                st.in_outage_since = None;
                                st.last_probe_time = 0.0;
                                st.push_event("PROBE STARTED: monitoring reachability & path changes every 0.5s".to_string());
                            }
                            if subtle_button(ui, p, "Reset Stats", false).clicked() {
                                st.samples.clear();
                                st.total_probes = 0;
                                st.ok_probes = 0;
                                st.baseline_path = None;
                                st.last_convergence_secs = None;
                            }
                        });

                        ui.add_space(8.0);
                        // KPI Strip
                        let avail = if st.total_probes > 0 {
                            (st.ok_probes as f64 / st.total_probes as f64) * 100.0
                        } else {
                            100.0
                        };
                        let ok_rtts: Vec<f32> = st.samples.iter().filter(|s| s.ok).map(|s| s.rtt_ms).collect();
                        let avg_rtt = if ok_rtts.is_empty() {
                            0.0
                        } else {
                            ok_rtts.iter().sum::<f32>() / ok_rtts.len() as f32
                        };
                        ui.horizontal_wrapped(|ui| {
                            soft_badge(ui, p, &format!("Availability: {avail:.1}% ({}/{})", st.ok_probes, st.total_probes), if avail >= 95.0 { p.accent } else { p.warn });
                            soft_badge(ui, p, &format!("Avg RTT: {avg_rtt:.1} ms"), p.info);
                            if let Some(conv) = st.last_convergence_secs {
                                soft_badge(ui, p, &format!("Last Recovery: {conv:.1}s"), p.violet);
                            }
                        });
                        if !st.current_path.is_empty() {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!("Active Path: {}", st.current_path))
                                    .monospace()
                                    .size(11.5)
                                    .color(p.fg),
                            );
                        }

                        // Painted Smokeping-style Live Sparkline (last 48 probes)
                        ui.add_space(6.0);
                        let chart_size = Vec2::new(ui.available_width().max(260.0), 68.0);
                        let (rect, _) = ui.allocate_exact_size(chart_size, Sense::hover());
                        let painter = ui.painter_at(rect);
                        painter.rect_filled(rect, CornerRadius::same(6), p.term_bg);
                        painter.rect_stroke(rect, CornerRadius::same(6), Stroke::new(1.0_f32, p.border), egui::StrokeKind::Inside);

                        if st.samples.is_empty() {
                            painter.text(
                                rect.center(),
                                Align2::CENTER_CENTER,
                                "Click 'Start Probe' to monitor live failover & latency timeline",
                                FontId::monospace(11.0),
                                p.fg_dim,
                            );
                        } else {
                            let max_slots = 48usize;
                            let bar_w = (rect.width() - 12.0) / max_slots as f32;
                            let max_rtt = st
                                .samples
                                .iter()
                                .filter(|s| s.ok)
                                .map(|s| s.rtt_ms)
                                .fold(25.0_f32, f32::max);
                            let offset = max_slots.saturating_sub(st.samples.len());
                            for (i, s) in st.samples.iter().enumerate() {
                                let x = rect.min.x + 6.0 + (offset + i) as f32 * bar_w;
                                let (h, col) = if !s.ok {
                                    (rect.height() - 12.0, p.danger)
                                } else {
                                    let frac = (s.rtt_ms / max_rtt).clamp(0.15, 1.0);
                                    let c = if s.backup_path { p.warn } else { p.accent };
                                    ((rect.height() - 14.0) * frac, c)
                                };
                                let br = Rect::from_min_max(
                                    Pos2::new(x + 1.0, rect.max.y - 6.0 - h),
                                    Pos2::new(x + (bar_w - 2.0).max(2.0), rect.max.y - 6.0),
                                );
                                painter.rect_filled(br, CornerRadius::same(2), col);
                            }
                        }

                        // Failover & Chaos Event Log
                        if !st.events.is_empty() {
                            ui.add_space(8.0);
                            ui.label(RichText::new("CHAOS & CONVERGENCE TIMELINE").size(10.0).strong().color(p.fg_dim));
                            ui.add_space(3.0);
                            egui::Frame::new()
                                .fill(p.term_bg)
                                .stroke(Stroke::new(1.0_f32, p.border))
                                .corner_radius(CornerRadius::same(6))
                                .inner_margin(Margin::same(8))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    for ev in st.events.iter().rev().take(8) {
                                        let col = if ev.contains("OUTAGE") || ev.contains("CHAOS") {
                                            p.readable_accent(p.danger)
                                        } else if ev.contains("FAILOVER") {
                                            p.readable_accent(p.warn)
                                        } else if ev.contains("RECOVERED") || ev.contains("HEALED") {
                                            p.readable_accent(p.accent)
                                        } else {
                                            p.term_fg
                                        };
                                        ui.label(RichText::new(ev).monospace().size(10.5).color(col));
                                    }
                                });
                        }
                    });
            });
        });

    st.open = open;
    topology_changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlsm_planner_allocates_largest_first_without_overlap_and_detects_lab_conflicts() {
        let mut lab = Lab::empty("vlsm-test".into(), "VLSM".into(), String::new());
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 2, 256, 1);
        lab.node_mut(r1).unwrap().set_ip("ether1", "10.10.0.1/25");

        let reqs = vec![
            VlsmRequirement { name: "P2P".into(), hosts_needed: 2 },
            VlsmRequirement { name: "Staff".into(), hosts_needed: 100 },
            VlsmRequirement { name: "Servers".into(), hosts_needed: 25 },
        ];
        let plan = compute_vlsm_plan("10.10.0.0/24", &reqs, false, &lab).expect("valid vlsm");
        assert_eq!(plan.total_addresses, 256);
        assert_eq!(plan.allocations.len(), 3);
        // Largest-first: Staff (/25 = 128), Servers (/27 = 32), P2P (/30 = 4)
        assert_eq!(plan.allocations[0].name, "Staff");
        assert_eq!(plan.allocations[0].network_ip, "10.10.0.0/25");
        assert_eq!(plan.allocations[0].lab_conflicts, vec!["R1:ether1".to_string()]);
        assert_eq!(plan.allocations[1].network_ip, "10.10.0.128/27");
        assert_eq!(plan.allocations[2].network_ip, "10.10.0.160/30");
        assert_eq!(plan.allocated_addresses, 128 + 32 + 4);
        assert_eq!(plan.remaining_addresses, 256 - 164);

        // RFC 3021 /31 check
        assert_eq!(required_prefix_for_hosts(2, true), 31);
        assert_eq!(required_prefix_for_hosts(2, false), 30);

        // Overflow detection when supernet is too small
        let tiny = compute_vlsm_plan("10.10.0.0/26", &reqs, false, &lab).expect("overflow handled cleanly");
        assert!(tiny.allocations.iter().any(|a| a.overflow));
    }

    #[test]
    fn cidr_inspector_splits_and_ipam_auditor_catches_duplicates_and_mismatches() {
        let det = inspect_ipv4_cidr("192.168.45.137/26").expect("valid cidr");
        assert_eq!(format_ipv4(det.network_u32), "192.168.45.128");
        assert_eq!(format_ipv4(det.broadcast_u32), "192.168.45.191");
        assert_eq!(det.usable_hosts, 62);
        assert_eq!(det.scope_label, "RFC 1918 Private");

        let splits = split_cidr_equal("192.168.10.0/24", 4).expect("split 4");
        assert_eq!(splits.len(), 4);
        assert_eq!(splits[0].prefix, 26);
        assert_eq!(format_ipv4(splits[3].ip), "192.168.10.192");

        let mut lab = Lab::empty("ipam-test".into(), "IPAM".into(), String::new());
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 2, 256, 1);
        let r2 = lab.add_node("R2".into(), NodeKind::Router, 100.0, 0.0, 2, 256, 1);
        lab.node_mut(r1).unwrap().set_ip("ether1", "10.0.0.1/30");
        lab.node_mut(r2).unwrap().set_ip("ether1", "10.0.0.1/30"); // duplicate IP!
        lab.add_link(r1, "ether1".into(), r2, "ether1".into());
        let audit = audit_lab_ipam(&lab);
        assert_eq!(audit.duplicates.len(), 1);
    }

    #[test]
    fn ipam_auditor_and_vlsm_include_proxmox_guests_and_ignore_bridge_slaves_and_trunks() {
        use crate::domain::model::ProxmoxBridge;
        use crate::domain::sim::sync_proxmox_eno1_from_vmbr0;

        let mut lab = Lab::empty("pve-ipam".into(), "PVE IPAM".into(), String::new());
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 2, 256, 1);
        let pve = lab.add_node("PVE1".into(), NodeKind::Proxmox, 200.0, 0.0, 4, 4096, 4);

        lab.node_mut(r1).unwrap().set_ip("ether1", "10.20.0.1/24");
        // ether2 is an 802.1Q VLAN trunk carrying tagged guest VLANs (intentionally no direct IPv4)
        if let Some(eth2) = lab.node_mut(r1).unwrap().interface_mut("ether2") {
            eth2.vlan_tagged = true;
        }

        if let Some(p) = lab.node_mut(pve) {
            p.proxmox.bridges[0].ip_cidr = Some("10.20.0.10/24".into());
            p.proxmox.bridges[0].gateway = Some("10.20.0.1".into());
            p.proxmox.bridges.push(ProxmoxBridge {
                name: "vmbr1".into(),
                bridge_ports: "eno2".into(),
                vlan_aware: true,
                ip_cidr: Some("10.30.0.10/24".into()),
                gateway: None,
                comment: "VM VLAN bridge".into(),
            });
            // Guest 100 has a unique IP; Guest 101 duplicates R1:ether1 (10.20.0.1)!
            p.proxmox.guests[0].ip_cidr = Some("10.30.0.100/24".into());
            p.proxmox.guests[0].running = true;
            p.proxmox.guests[1].ip_cidr = Some("10.20.0.1/24".into());
            p.proxmox.guests[1].running = true;
            sync_proxmox_eno1_from_vmbr0(p);
        }

        lab.add_link(r1, "ether1".into(), pve, "eno1".into());
        lab.add_link(r1, "ether2".into(), pve, "eno2".into());

        let audit = audit_lab_ipam(&lab);
        // vmbr0 mirrored onto eno1 must NOT create a false self-duplicate,
        // while Guest 101 duplicating R1:ether1 MUST be caught!
        assert_eq!(
            audit.duplicates.len(),
            1,
            "Expected exactly 1 duplicate (R1 vs Guest 101), got {:?}",
            audit.duplicates
        );
        assert!(audit.duplicates[0].contains("10.20.0.1"));
        assert!(audit.duplicates[0].contains("CT 101"));

        // Neither R1:ether2 (VLAN trunk) nor PVE1:eno2 (vmbr1 bridge slave) should trigger false unassigned warning!
        assert!(
            audit.unassigned_connected.is_empty(),
            "Trunk and Proxmox bridge slave must not be flagged: {:?}",
            audit.unassigned_connected
        );

        // VLSM planner must also flag conflict against Proxmox guest subnet 10.30.0.0/24
        let reqs = vec![VlsmRequirement { name: "DMZ".into(), hosts_needed: 50 }];
        let plan = compute_vlsm_plan("10.30.0.0/24", &reqs, false, &lab).expect("valid vlsm");
        assert!(
            plan.allocations[0]
                .lab_conflicts
                .iter()
                .any(|c| c.contains("PVE1:VM 100")),
            "VLSM should detect conflict with Proxmox VM 100, got {:?}",
            plan.allocations[0].lab_conflicts
        );
    }

    #[test]
    fn chaos_timed_cut_auto_heals_and_failover_probe_detects_backup_path() {
        // Build redundant triangle: R1 -- R2 -- R3 and backup R1 -- R4 -- R3
        let mut lab = Lab::empty("chaos-test".into(), "Chaos Triangle".into(), String::new());
        lab.mode = LabMode::RealQemu;
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 4, 256, 1);
        let r2 = lab.add_node("R2".into(), NodeKind::Router, 100.0, 0.0, 4, 256, 1);
        let r3 = lab.add_node("R3".into(), NodeKind::Router, 200.0, 0.0, 4, 256, 1);
        let r4 = lab.add_node("R4".into(), NodeKind::Router, 100.0, 100.0, 4, 256, 1);
        let l12 = lab.add_link(r1, "ether1".into(), r2, "ether1".into()).unwrap();
        let _l23 = lab.add_link(r2, "ether2".into(), r3, "ether1".into()).unwrap();
        let _l14 = lab.add_link(r1, "ether2".into(), r4, "ether1".into()).unwrap();
        let _l43 = lab.add_link(r4, "ether2".into(), r3, "ether2".into()).unwrap();
        lab.start_all();

        let mut chaos = ChaosFailoverState {
            probe_src_node_id: Some(r1),
            probe_dst_node_id: Some(r3),
            probe_running: true,
            ..Default::default()
        };

        // Baseline probe before fault
        chaos.tick(&mut lab, 1.0);
        assert_eq!(chaos.ok_probes, 1);
        let base_path = chaos.baseline_path.clone().expect("baseline path recorded");

        // Cut primary link R1-R2 for 5s -> probe should automatically shift to backup path R1 -> R4 -> R3!
        chaos.fault_kind = ChaosFaultKind::TimedCut;
        chaos.duration_secs = 5;
        chaos.inject_fault(&mut lab, l12, 2.0).expect("inject cut");
        assert!(!lab.link(l12).unwrap().up);

        chaos.tick(&mut lab, 2.6);
        let last = chaos.samples.back().expect("sample recorded");
        assert!(last.ok, "backup path should keep connectivity alive");
        assert_ne!(last.path_summary, base_path);
        assert!(last.backup_path);

        // After duration expires at t=7.1s, link auto-heals back to UP!
        assert!(chaos.tick(&mut lab, 7.1));
        assert!(lab.link(l12).unwrap().up);
        assert!(chaos.active_faults.is_empty());
    }
}
