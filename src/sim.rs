use crate::model::*;
use std::collections::{BTreeMap, BinaryHeap, HashSet, VecDeque};
use std::cmp::Ordering;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    pub ip: u32,
    pub prefix: u8,
}

impl Ipv4Cidr {
    pub fn parse(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        let (ip_str, prefix_str) = match trimmed.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (trimmed, None),
        };
        let ip = parse_ipv4(ip_str)?;
        let prefix = match prefix_str {
            Some(p) => {
                let val: u8 = p.parse().ok()?;
                if val > 32 {
                    return None;
                }
                val
            }
            None => 32,
        };
        Some(Self { ip, prefix })
    }

    pub fn mask(&self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            !0u32 << (32 - self.prefix)
        }
    }

    pub fn network(&self) -> u32 {
        self.ip & self.mask()
    }

    pub fn contains(&self, addr: u32) -> bool {
        (addr & self.mask()) == self.network()
    }

    pub fn same_subnet(&self, other: &Self) -> bool {
        self.prefix == other.prefix && self.network() == other.network()
    }

    pub fn network_string(&self) -> String {
        format!("{}/{}", format_ipv4(self.network()), self.prefix)
    }

    pub fn ip_string(&self) -> String {
        format_ipv4(self.ip)
    }
}

pub fn parse_ipv4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut acc = 0u32;
    for part in parts {
        let octet: u8 = part.parse().ok()?;
        acc = (acc << 8) | (octet as u32);
    }
    Some(acc)
}

pub fn format_ipv4(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xFF,
        (ip >> 16) & 0xFF,
        (ip >> 8) & 0xFF,
        ip & 0xFF
    )
}

/// Returns whether a link is physically & administratively forwarding frames.
pub fn is_link_operational(lab: &Lab, link: &Link) -> bool {
    if !lab.running || !link.up {
        return false;
    }
    let Some(na) = lab.node(link.a_node) else {
        return false;
    };
    let Some(nb) = lab.node(link.b_node) else {
        return false;
    };
    if na.state != NodeState::Running || nb.state != NodeState::Running {
        return false;
    }
    let a_up = na.interface(&link.a_port).map(|i| i.enabled).unwrap_or(true);
    let b_up = nb.interface(&link.b_port).map(|i| i.enabled).unwrap_or(true);
    a_up && b_up
}

/// Checks whether an interface admits an incoming or outgoing frame under 802.1Q rules.
/// - Dumb L2 passthrough (`Hub`, `Splitter`, `Onu`) forwards transparently preserving `traffic_vlan`.
/// - `Switch` ports enforce strict isolation:
///   - `vlan_tagged == true, vlan_id == None`: Trunk carrying all VLANs (preserves tag).
///   - `vlan_tagged == true, vlan_id == Some(vid)`: Tagged-only port allowing solely `Some(vid)`.
///   - `vlan_tagged == false, vlan_id == Some(vid)`: Access port for VLAN `vid` (untagged ingress gets tagged `vid`;
///     mismatched VLANs are dropped; egress to untagged peer strips or preserves segment tag within the same LAN).
///   - `vlan_tagged == false, vlan_id == None`: Default access port (VLAN 1 / untagged); drops non-default VLANs!
/// - L3 endpoints/routers honor `vlan_tagged` when set, otherwise accept untagged/access-stripped frames.
fn vlan_switch_ingress(traffic_vlan: Option<u16>, iface: Option<&InterfaceConfig>) -> (bool, Option<u16>) {
    let Some(if_cfg) = iface else {
        return (traffic_vlan.is_none() || traffic_vlan == Some(1), traffic_vlan);
    };
    if if_cfg.vlan_tagged {
        match (traffic_vlan, if_cfg.vlan_id) {
            (tv, None) => (true, tv),
            (Some(tv), Some(vid)) => (tv == vid, Some(vid)),
            (None, Some(_)) => (false, None),
        }
    } else {
        match (traffic_vlan, if_cfg.vlan_id) {
            (None, None) => (true, None),
            (Some(tv), None) => (tv == 1, Some(1)),
            (None, Some(vid)) => (true, Some(vid)),
            (Some(tv), Some(vid)) => (tv == vid, Some(vid)),
        }
    }
}

fn vlan_switch_egress(seg_vlan: Option<u16>, iface: Option<&InterfaceConfig>) -> (bool, Option<u16>) {
    let Some(if_cfg) = iface else {
        return (seg_vlan.is_none() || seg_vlan == Some(1), seg_vlan);
    };
    if if_cfg.vlan_tagged {
        match (seg_vlan, if_cfg.vlan_id) {
            (sv, None) => (true, sv),
            (Some(sv), Some(vid)) => (sv == vid, Some(vid)),
            (None, Some(_)) => (false, None),
        }
    } else {
        match (seg_vlan, if_cfg.vlan_id) {
            (None, None) => (true, None),
            (Some(sv), None) => (sv == 1, None),
            (None, Some(vid)) => (vid == 1, None),
            (Some(sv), Some(vid)) => (sv == vid, None),
        }
    }
}

fn vlan_endpoint_accepts(traffic_vlan: Option<u16>, iface: Option<&InterfaceConfig>) -> bool {
    let Some(if_cfg) = iface else {
        return true;
    };
    if if_cfg.vlan_tagged {
        match (traffic_vlan, if_cfg.vlan_id) {
            (_, None) => true,
            (Some(tv), Some(vid)) => tv == vid,
            (None, Some(_)) => false,
        }
    } else {
        match (traffic_vlan, if_cfg.vlan_id) {
            (_, None) | (None, Some(_)) => true,
            (Some(tv), Some(vid)) => tv == vid,
        }
    }
}

/// Find all L3 peer endpoints reachable across L2 switches/hubs/splitters from (node_id, port_name),
/// strictly enforcing 802.1Q Access & Trunk VLAN rules.
/// Returns Vec<(peer_node_id, peer_port_name, link_ids_traversed)>.
fn l2_reachable_l3_peers(lab: &Lab, start_node: u32, start_port: &str) -> Vec<(u32, String, Vec<u32>)> {
    let mut results = Vec::new();
    let mut visited_nodes: HashSet<u32> = HashSet::new();
    visited_nodes.insert(start_node);

    let start_vlan = lab
        .node(start_node)
        .and_then(|n| n.interface(start_port))
        .and_then(|i| i.vlan_id);

    // Find the link attached to (start_node, start_port)
    let first_link = lab.links.iter().find(|l| {
        is_link_operational(lab, l)
            && ((l.a_node == start_node && l.a_port == start_port)
                || (l.b_node == start_node && l.b_port == start_port))
    });
    let Some(link) = first_link else {
        return results;
    };
    let (next_id, next_port) = if link.a_node == start_node {
        (link.b_node, link.b_port.clone())
    } else {
        (link.a_node, link.a_port.clone())
    };

    let mut queue: VecDeque<(u32, String, Vec<u32>, Option<u16>)> = VecDeque::new();
    queue.push_back((next_id, next_port, vec![link.id], start_vlan));

    while let Some((curr_id, curr_port, path_links, in_vlan)) = queue.pop_front() {
        let Some(curr_node) = lab.node(curr_id) else {
            continue;
        };
        if curr_node.kind.is_l2_transparent() {
            if curr_node.kind == NodeKind::Onu {
                let paths = crate::pro_tools::compute_pon_paths_for_lab(lab, 1490);
                let has_any = paths.iter().any(|pt| pt.onu_id == curr_id);
                if has_any && !paths.iter().any(|pt| pt.onu_id == curr_id && pt.data_plane_up) {
                    continue;
                }
            }
            let (in_ok, seg_vlan) = if curr_node.kind == NodeKind::Switch {
                vlan_switch_ingress(in_vlan, curr_node.interface(&curr_port))
            } else {
                // Dumb hub / splitter / ONU forwards frames transparently without stripping tags
                (true, in_vlan)
            };
            if !in_ok {
                continue;
            }
            if !visited_nodes.insert(curr_id) {
                continue;
            }
            // Flood out all other operational, VLAN-compatible links on this L2 node
            for l in &lab.links {
                if !is_link_operational(lab, l) {
                    continue;
                }
                let neighbor = if l.a_node == curr_id && l.a_port != curr_port {
                    Some((&l.a_port, l.b_node, l.b_port.clone()))
                } else if l.b_node == curr_id && l.b_port != curr_port {
                    Some((&l.b_port, l.a_node, l.a_port.clone()))
                } else {
                    None
                };
                if let Some((out_port, nid, nport)) = neighbor {
                    let (out_ok, out_vlan) = if curr_node.kind == NodeKind::Switch {
                        vlan_switch_egress(seg_vlan, curr_node.interface(out_port))
                    } else {
                        (true, seg_vlan)
                    };
                    if out_ok && !visited_nodes.contains(&nid) {
                        let mut next_path = path_links.clone();
                        next_path.push(l.id);
                        queue.push_back((nid, nport, next_path, out_vlan));
                    }
                }
            }
        } else {
            if !vlan_endpoint_accepts(in_vlan, curr_node.interface(&curr_port)) {
                continue;
            }
            if !visited_nodes.insert(curr_id) {
                continue;
            }
            results.push((curr_id, curr_port, path_links));
        }
    }
    results
}

fn is_interface_linked_up(lab: &Lab, node_id: u32, port_name: &str) -> bool {
    lab.links.iter().any(|l| {
        is_link_operational(lab, l)
            && ((l.a_node == node_id && l.a_port == port_name)
                || (l.b_node == node_id && l.b_port == port_name))
    })
}

fn is_non_public_ipv4(ip: u32) -> bool {
    let o1 = (ip >> 24) & 0xFF;
    let o2 = (ip >> 16) & 0xFF;
    o1 == 10
        || (o1 == 172 && (16..=31).contains(&o2))
        || (o1 == 192 && o2 == 168)
        || o1 == 127
        || (o1 == 169 && o2 == 254)
        || (o1 == 100 && (64..=127).contains(&o2))
}

#[derive(Clone, Eq, PartialEq)]
struct DijkState {
    cost: u32,
    node_id: u32,
}

impl Ord for DijkState {
    fn cmp(&self, other: &Self) -> Ordering {
        other.cost.cmp(&self.cost).then_with(|| self.node_id.cmp(&other.node_id))
    }
}

impl PartialOrd for DijkState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Computes active routing tables, OSPF neighbor adjacencies, and address-check issues.
pub fn compute_routing_summary(lab: &Lab) -> RoutingSummary {
    let mut routes_by_node: BTreeMap<u32, Vec<ComputedRoute>> = BTreeMap::new();
    let mut ospf_adjacencies: Vec<OspfAdjacency> = Vec::new();
    let mut address_issues: Vec<AddressIssue> = Vec::new();
    let mut seen_adj_keys: HashSet<(u32, u32, u32)> = HashSet::new();
    let mut checked_peer_pairs: HashSet<(u32, String, u32, String)> = HashSet::new();

    // 1. Address checks on direct links & L2 broadcast domains
    for link in &lab.links {
        if !link.up {
            address_issues.push(AddressIssue {
                link_id: link.id,
                severity: IssueSeverity::Warning,
                message: "Link is administratively down (unplugged)".to_string(),
            });
            continue;
        }
        let (Some(na), Some(nb)) = (lab.node(link.a_node), lab.node(link.b_node)) else {
            continue;
        };
        if na.kind.is_l2_transparent() || nb.kind.is_l2_transparent() {
            continue;
        }
        if na.kind == NodeKind::Internet || nb.kind == NodeKind::Internet {
            continue;
        }
        let if_a = na.interface(&link.a_port);
        let if_b = nb.interface(&link.b_port);
        if !if_a.map(|i| i.enabled).unwrap_or(true) || !if_b.map(|i| i.enabled).unwrap_or(true) {
            continue;
        }
        let pair_key = if (na.id, &link.a_port) < (nb.id, &link.b_port) {
            (na.id, link.a_port.clone(), nb.id, link.b_port.clone())
        } else {
            (nb.id, link.b_port.clone(), na.id, link.a_port.clone())
        };
        checked_peer_pairs.insert(pair_key);

        let ip_a = if_a.and_then(|i| i.ip_cidr.as_deref()).and_then(Ipv4Cidr::parse);
        let ip_b = if_b.and_then(|i| i.ip_cidr.as_deref()).and_then(Ipv4Cidr::parse);
        match (ip_a, ip_b) {
            (Some(ca), Some(cb)) => {
                if ca.ip == cb.ip {
                    address_issues.push(AddressIssue {
                        link_id: link.id,
                        severity: IssueSeverity::Error,
                        message: format!("Duplicate IP {} on {} and {}", ca.ip_string(), na.name, nb.name),
                    });
                } else if ca.prefix != cb.prefix {
                    address_issues.push(AddressIssue {
                        link_id: link.id,
                        severity: IssueSeverity::Error,
                        message: format!(
                            "Mask mismatch: {} (/{}) vs {} (/{})",
                            na.name, ca.prefix, nb.name, cb.prefix
                        ),
                    });
                } else if !ca.same_subnet(&cb) {
                    address_issues.push(AddressIssue {
                        link_id: link.id,
                        severity: IssueSeverity::Error,
                        message: format!(
                            "Subnet mismatch: {} ({}) vs {} ({})",
                            na.name,
                            ca.network_string(),
                            nb.name,
                            cb.network_string()
                        ),
                    });
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                address_issues.push(AddressIssue {
                    link_id: link.id,
                    severity: IssueSeverity::Warning,
                    message: format!("Only one end has an IP on {} — {}", na.name, nb.name),
                });
            }
            (None, None) => {}
        }
    }

    // Also validate L3 peers sharing an L2 broadcast domain (behind Switches / Hubs / ONUs)
    for node in &lab.nodes {
        if node.kind.is_l2_transparent() || node.kind == NodeKind::Internet || node.state != NodeState::Running {
            continue;
        }
        for iface in &node.interfaces {
            if !iface.enabled {
                continue;
            }
            let Some(ca) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) else {
                continue;
            };
            for (peer_id, peer_port, path_links) in l2_reachable_l3_peers(lab, node.id, &iface.name) {
                if path_links.len() <= 1 {
                    continue; // Direct links were already checked above
                }
                let Some(peer) = lab.node(peer_id) else {
                    continue;
                };
                if peer.kind == NodeKind::Internet {
                    continue;
                }
                let pair_key = if (node.id, &iface.name) < (peer_id, &peer_port) {
                    (node.id, iface.name.clone(), peer_id, peer_port.clone())
                } else {
                    (peer_id, peer_port.clone(), node.id, iface.name.clone())
                };
                if !checked_peer_pairs.insert(pair_key) {
                    continue;
                }
                let Some(cb) = peer
                    .interface(&peer_port)
                    .filter(|i| i.enabled)
                    .and_then(|i| i.ip_cidr.as_deref())
                    .and_then(Ipv4Cidr::parse)
                else {
                    continue;
                };
                let lid = *path_links.first().unwrap_or(&0);
                if ca.ip == cb.ip {
                    address_issues.push(AddressIssue {
                        link_id: lid,
                        severity: IssueSeverity::Error,
                        message: format!(
                            "Duplicate IP {} on L2 segment ({} and {})",
                            ca.ip_string(),
                            node.name,
                            peer.name
                        ),
                    });
                } else if ca.prefix != cb.prefix {
                    address_issues.push(AddressIssue {
                        link_id: lid,
                        severity: IssueSeverity::Error,
                        message: format!(
                            "Mask mismatch on L2 segment: {} (/{}) vs {} (/{})",
                            node.name, ca.prefix, peer.name, cb.prefix
                        ),
                    });
                } else if !ca.same_subnet(&cb) {
                    address_issues.push(AddressIssue {
                        link_id: lid,
                        severity: IssueSeverity::Error,
                        message: format!(
                            "Subnet mismatch on L2 segment: {} ({}) vs {} ({})",
                            node.name,
                            ca.network_string(),
                            peer.name,
                            cb.network_string()
                        ),
                    });
                }
            }
        }
    }

    // 2. Discover OSPF adjacencies (deterministic BTreeMap graph)
    let mut ospf_graph: BTreeMap<u32, Vec<(u32, u32, String, String)>> = BTreeMap::new(); // u -> (v, cost, local_if, peer_ip)
    for node in &lab.nodes {
        if !node.kind.is_l3_router() || !node.ospf_enabled || node.state != NodeState::Running {
            continue;
        }
        for iface in &node.interfaces {
            if !iface.enabled {
                continue;
            }
            let Some(local_cidr) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) else {
                continue;
            };
            let peers = l2_reachable_l3_peers(lab, node.id, &iface.name);
            for (peer_id, peer_port, path_links) in peers {
                let Some(peer_node) = lab.node(peer_id) else {
                    continue;
                };
                if !peer_node.kind.is_l3_router() || !peer_node.ospf_enabled || peer_node.state != NodeState::Running {
                    continue;
                }
                let Some(peer_cidr) = peer_node
                    .interface(&peer_port)
                    .filter(|i| i.enabled)
                    .and_then(|i| i.ip_cidr.as_deref())
                    .and_then(Ipv4Cidr::parse)
                else {
                    continue;
                };
                if !local_cidr.same_subnet(&peer_cidr) || local_cidr.ip == peer_cidr.ip {
                    continue;
                }
                let primary_link_id = *path_links.first().unwrap_or(&0);
                let adj_key = if node.id < peer_id {
                    (node.id, peer_id, primary_link_id)
                } else {
                    (peer_id, node.id, primary_link_id)
                };
                let area_match = node.ospf_area == peer_node.ospf_area;
                if seen_adj_keys.insert(adj_key) {
                    let area_label = if area_match {
                        node.ospf_area.clone()
                    } else if node.id < peer_id {
                        format!("{} != {}", node.ospf_area, peer_node.ospf_area)
                    } else {
                        format!("{} != {}", peer_node.ospf_area, node.ospf_area)
                    };
                    ospf_adjacencies.push(OspfAdjacency {
                        node_a: adj_key.0,
                        node_b: adj_key.1,
                        link_id: primary_link_id,
                        area: area_label,
                        state: if area_match { "Full" } else { "AreaMismatch" },
                        up: area_match,
                    });
                }
                if area_match {
                    let link_cost: u32 = path_links
                        .iter()
                        .filter_map(|lid| lab.link(*lid))
                        .map(|l| 10 + l.impairment.delay_ms / 5)
                        .sum::<u32>()
                        .max(10);
                    ospf_graph.entry(node.id).or_default().push((
                        peer_id,
                        link_cost,
                        iface.name.clone(),
                        peer_cidr.ip_string(),
                    ));
                }
            }
        }
    }

    // 3. Build connected & static routes per node
    for node in &lab.nodes {
        let mut table = Vec::new();
        if node.state == NodeState::Running {
            if let Some(lo) = &node.loopback_ip {
                if let Some(c) = Ipv4Cidr::parse(lo) {
                    table.push(ComputedRoute {
                        dst_cidr: c.network_string(),
                        gateway: "direct".to_string(),
                        interface: "lo0".to_string(),
                        protocol: "C",
                        distance: 0,
                        active: true,
                        as_path: Vec::new(),
                        local_pref: 100,
                        med: 0,
                    });
                }
            }
            for iface in &node.interfaces {
                if !iface.enabled {
                    continue;
                }
                let linked_up = is_interface_linked_up(lab, node.id, &iface.name);
                if let Some(c) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                    table.push(ComputedRoute {
                        dst_cidr: c.network_string(),
                        gateway: "direct".to_string(),
                        interface: iface.name.clone(),
                        protocol: "C",
                        distance: 0,
                        active: linked_up,
                        as_path: Vec::new(),
                        local_pref: 100,
                        med: 0,
                    });
                }
            }
            // Add connected routes for running Proxmox VE guests bridged to physical NICs
            if node.kind == NodeKind::Proxmox {
                for guest in &node.proxmox.guests {
                    if !guest.running {
                        continue;
                    }
                    let Some(gc) = guest.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) else {
                        continue;
                    };
                    let Some(br) = node.proxmox.bridge(&guest.bridge) else {
                        continue;
                    };
                    if br.bridge_ports.trim().is_empty() {
                        continue;
                    }
                    if guest.vlan_tag.is_some() && !br.vlan_aware {
                        continue;
                    }
                    let uplink = br.bridge_ports.trim();
                    let net = gc.network_string();
                    if !table.iter().any(|r| r.dst_cidr == net && r.interface == uplink) {
                        let linked_up = is_interface_linked_up(lab, node.id, uplink);
                        table.push(ComputedRoute {
                            dst_cidr: net,
                            gateway: "direct".to_string(),
                            interface: uplink.to_string(),
                            protocol: "C",
                            distance: 0,
                            active: linked_up,
                            as_path: Vec::new(),
                            local_pref: 100,
                            med: 0,
                        });
                    }
                }
            }
            if let Some(gw) = &node.default_gateway {
                let (out_if, active) = resolve_gateway_egress(lab, node, gw);
                table.push(ComputedRoute {
                    dst_cidr: "0.0.0.0/0".to_string(),
                    gateway: gw.clone(),
                    interface: out_if,
                    protocol: "S",
                    distance: 1,
                    active,
                    as_path: Vec::new(),
                    local_pref: 100,
                    med: 0,
                });
            }
            for sr in &node.static_routes {
                let (out_if, active) = resolve_gateway_egress(lab, node, &sr.gateway);
                table.push(ComputedRoute {
                    dst_cidr: sr.dst_cidr.clone(),
                    gateway: sr.gateway.clone(),
                    interface: out_if,
                    protocol: "S",
                    distance: sr.distance,
                    active,
                    as_path: Vec::new(),
                    local_pref: 100,
                    med: 0,
                });
            }
        }
        routes_by_node.insert(node.id, table);
    }

    // 4. Populate OSPF learned routes via deterministic Dijkstra
    for src in &lab.nodes {
        if !src.kind.is_l3_router() || !src.ospf_enabled || src.state != NodeState::Running {
            continue;
        }
        let mut dist: BTreeMap<u32, u32> = BTreeMap::new();
        let mut first_hop: BTreeMap<u32, (String, String)> = BTreeMap::new(); // target_node -> (next_hop_ip, out_if)
        let mut heap = BinaryHeap::new();
        dist.insert(src.id, 0);
        heap.push(DijkState { cost: 0, node_id: src.id });

        while let Some(DijkState { cost, node_id: u }) = heap.pop() {
            if cost > *dist.get(&u).unwrap_or(&u32::MAX) {
                continue;
            }
            if let Some(edges) = ospf_graph.get(&u) {
                for (v, w, out_if, peer_ip) in edges {
                    let next_cost = cost.saturating_add(*w);
                    if next_cost < *dist.get(v).unwrap_or(&u32::MAX) {
                        dist.insert(*v, next_cost);
                        let hop = if u == src.id {
                            (peer_ip.clone(), out_if.clone())
                        } else {
                            first_hop.get(&u).cloned().unwrap_or((peer_ip.clone(), out_if.clone()))
                        };
                        first_hop.insert(*v, hop);
                        heap.push(DijkState { cost: next_cost, node_id: *v });
                    }
                }
            }
        }

        let existing_dsts: HashSet<String> = routes_by_node
            .get(&src.id)
            .map(|r| r.iter().filter(|x| x.active).map(|x| x.dst_cidr.clone()).collect())
            .unwrap_or_default();

        // Sort destinations by (SPF cost, node_id) so route selection is strictly deterministic
        let mut ordered_dsts: Vec<(u32, u32)> = first_hop
            .keys()
            .map(|&nid| (*dist.get(&nid).unwrap_or(&u32::MAX), nid))
            .collect();
        ordered_dsts.sort();

        let mut learned = Vec::new();
        let mut learned_set = existing_dsts;
        for (_cost, dst_node_id) in ordered_dsts {
            let Some((gw_ip, out_if)) = first_hop.get(&dst_node_id) else {
                continue;
            };
            let Some(dst_node) = lab.node(dst_node_id) else {
                continue;
            };
            let mut advertised = Vec::new();
            if let Some(lo) = &dst_node.loopback_ip {
                if let Some(c) = Ipv4Cidr::parse(lo) {
                    advertised.push(c.network_string());
                }
            }
            for iface in &dst_node.interfaces {
                if iface.enabled && is_interface_linked_up(lab, dst_node.id, &iface.name) {
                    if let Some(c) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                        advertised.push(c.network_string());
                    }
                }
            }
            let has_active_default = routes_by_node
                .get(&dst_node_id)
                .map(|rs| rs.iter().any(|r| r.active && r.dst_cidr == "0.0.0.0/0"))
                .unwrap_or(false);
            if has_active_default {
                advertised.push("0.0.0.0/0".to_string());
            }
            for net in advertised {
                if learned_set.insert(net.clone()) {
                    learned.push(ComputedRoute {
                        dst_cidr: net,
                        gateway: gw_ip.clone(),
                        interface: out_if.clone(),
                        protocol: "O",
                        distance: 110,
                        active: true,
                        as_path: Vec::new(),
                        local_pref: 100,
                        med: 0,
                    });
                }
            }
        }
        if let Some(entry) = routes_by_node.get_mut(&src.id) {
            entry.extend(learned);
        }
    }

    // 5. Compute BGP Multi-AS sessions, Loc-RIB best-path selection, and install Be/Bi routes
    let (bgp_sessions, bgp_rib) = compute_bgp_routes(lab, &mut routes_by_node);

    RoutingSummary {
        routes_by_node,
        ospf_adjacencies,
        bgp_sessions,
        bgp_rib,
        address_issues,
    }
}

/// Evaluates a packet against `node`'s ordered Firewall ACL rules and default policy.
pub fn evaluate_firewall_acl(
    node: &Node,
    src_ip: u32,
    dst_ip: u32,
    proto: PacketProto,
    dst_port: Option<u16>,
) -> FirewallVerdict {
    for rule in &node.firewall_rules {
        if !rule.enabled {
            continue;
        }
        let proto_ok = match rule.protocol {
            FirewallProto::Any => true,
            FirewallProto::Icmp => proto == PacketProto::Icmp,
            FirewallProto::Tcp => proto == PacketProto::Tcp,
            FirewallProto::Udp => proto == PacketProto::Udp,
        };
        if !proto_ok {
            continue;
        }
        if let Some(src_s) = rule.src_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let Some(src_net) = Ipv4Cidr::parse(src_s) else {
                continue;
            };
            if !src_net.contains(src_ip) {
                continue;
            }
        }
        if let Some(dst_s) = rule.dst_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let Some(dst_net) = Ipv4Cidr::parse(dst_s) else {
                continue;
            };
            if !dst_net.contains(dst_ip) {
                continue;
            }
        }
        if let Some(rport) = rule.dst_port {
            if proto == PacketProto::Icmp || dst_port != Some(rport) {
                continue;
            }
        }
        return match rule.action {
            FirewallAction::Allow => FirewallVerdict::AllowRule {
                rule_id: rule.id,
                comment: rule.comment.clone(),
            },
            FirewallAction::Deny => FirewallVerdict::DenyRule {
                rule_id: rule.id,
                comment: rule.comment.clone(),
            },
        };
    }
    if node.firewall_default_drop {
        FirewallVerdict::DenyDefault
    } else {
        FirewallVerdict::AllowImplicit
    }
}

fn node_bgp_router_id(node: &Node) -> String {
    if let Some(rid) = node.bgp_router_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if parse_ipv4(rid).is_some() {
            return rid.to_string();
        }
    }
    if let Some(lo) = node.loopback_ip.as_deref().and_then(Ipv4Cidr::parse) {
        return lo.ip_string();
    }
    let highest = node
        .interfaces
        .iter()
        .filter(|i| i.enabled)
        .filter_map(|i| i.ip_cidr.as_deref().and_then(Ipv4Cidr::parse))
        .map(|c| c.ip)
        .max();
    if let Some(ip) = highest {
        format_ipv4(ip)
    } else {
        format!("0.0.0.{}", node.id & 0xFF)
    }
}

fn longest_prefix_route(routes: &[ComputedRoute], dst_ip: u32) -> Option<(&ComputedRoute, u8)> {
    let mut best: Option<(&ComputedRoute, u8)> = None;
    for r in routes {
        if !r.active {
            continue;
        }
        let Some(net) = Ipv4Cidr::parse(&r.dst_cidr) else {
            continue;
        };
        if net.contains(dst_ip) {
            let better = match best {
                None => true,
                Some((prev_r, prev_pref)) => {
                    net.prefix > prev_pref || (net.prefix == prev_pref && r.distance < prev_r.distance)
                }
            };
            if better {
                best = Some((r, net.prefix));
            }
        }
    }
    best
}

fn bgp_resolve_igp_hop(
    lab: &Lab,
    igp_routes: &BTreeMap<u32, Vec<ComputedRoute>>,
    src_id: u32,
    dst_ip: u32,
) -> Option<(String, String, u32)> {
    // Returns (next_hop_ip_str, egress_iface, local_src_ip)
    let src_node = lab.node(src_id)?;
    let routes = igp_routes.get(&src_id)?;
    let (route, _) = longest_prefix_route(routes, dst_ip)?;
    let local_ip = src_node
        .interface(&route.interface)
        .and_then(|i| i.ip_cidr.as_deref())
        .and_then(Ipv4Cidr::parse)
        .map(|c| c.ip)
        .or_else(|| src_node.loopback_ip.as_deref().and_then(Ipv4Cidr::parse).map(|c| c.ip))
        .unwrap_or(0);
    let nh = if route.gateway == "direct" {
        format_ipv4(dst_ip)
    } else {
        route.gateway.clone()
    };
    Some((nh, route.interface.clone(), local_ip))
}

fn bgp_igp_can_reach(
    lab: &Lab,
    igp_routes: &BTreeMap<u32, Vec<ComputedRoute>>,
    src_id: u32,
    dst_ip: u32,
) -> bool {
    let mut cur = src_id;
    let mut visited = HashSet::new();
    for _ in 0..16 {
        let Some(node) = lab.node(cur) else {
            return false;
        };
        if node.state != NodeState::Running || !visited.insert(cur) {
            return false;
        }
        if node_owns_ip(node, dst_ip) {
            return true;
        }
        let Some(routes) = igp_routes.get(&cur) else {
            return false;
        };
        let Some((route, _)) = longest_prefix_route(routes, dst_ip) else {
            return false;
        };
        let nh_ip = if route.gateway == "direct" {
            dst_ip
        } else {
            let Some(ip) = parse_ipv4(&route.gateway) else {
                return false;
            };
            ip
        };
        let peers = l2_reachable_l3_peers(lab, cur, &route.interface);
        let Some((next_id, _, _)) = peers
            .into_iter()
            .find(|(pid, _, _)| lab.node(*pid).is_some_and(|p| node_owns_ip(p, nh_ip)))
        else {
            return false;
        };
        cur = next_id;
    }
    false
}

fn bgp_compare_candidates(a: &BgpRibEntry, b: &BgpRibEntry) -> Ordering {
    // Lower Ordering::Less means `a` is BETTER than `b` (RFC 4271 deterministic subset).
    if a.is_local != b.is_local {
        return if a.is_local { Ordering::Less } else { Ordering::Greater };
    }
    if a.local_pref != b.local_pref {
        return b.local_pref.cmp(&a.local_pref); // higher LOCAL_PREF wins
    }
    if a.as_path.len() != b.as_path.len() {
        return a.as_path.len().cmp(&b.as_path.len()); // shorter AS_PATH wins
    }
    if a.as_path.first() == b.as_path.first() && a.med != b.med {
        return a.med.cmp(&b.med); // lower MED wins when comparing same neighbor AS
    }
    if a.is_ebgp != b.is_ebgp {
        return if a.is_ebgp { Ordering::Less } else { Ordering::Greater }; // eBGP beats iBGP
    }
    let rid_a = parse_ipv4(&a.peer_router_id).unwrap_or(u32::MAX);
    let rid_b = parse_ipv4(&b.peer_router_id).unwrap_or(u32::MAX);
    rid_a.cmp(&rid_b).then_with(|| a.next_hop.cmp(&b.next_hop))
}

fn compute_bgp_routes(
    lab: &Lab,
    routes_by_node: &mut BTreeMap<u32, Vec<ComputedRoute>>,
) -> (Vec<BgpSessionStatus>, BTreeMap<u32, Vec<BgpRibEntry>>) {
    let igp_snapshot = routes_by_node.clone();
    let mut sessions: Vec<BgpSessionStatus> = Vec::new();
    let mut rib_by_node: BTreeMap<u32, Vec<BgpRibEntry>> = BTreeMap::new();

    #[derive(Clone)]
    struct EstEdge {
        local_id: u32,
        local_as: u32,
        local_rid: String,
        local_ip: u32,
        peer_id: u32,
        peer_as: u32,
        peer_ip: String,
        peer_local_pref: u32,
        local_med: u32,
        is_ebgp: bool,
        session_idx: usize,
    }

    let mut edges: Vec<EstEdge> = Vec::new();

    // 1. Discover & validate BGP peering sessions (using BTree ordering via node slice sorted by id)
    let mut speaker_ids: Vec<u32> = lab
        .nodes
        .iter()
        .filter(|n| n.kind.is_l3_router() && n.bgp_as.is_some())
        .map(|n| n.id)
        .collect();
    speaker_ids.sort();

    for &uid in &speaker_ids {
        let Some(u) = lab.node(uid) else {
            continue;
        };
        let Some(u_as) = u.bgp_as else {
            continue;
        };
        let u_rid = node_bgp_router_id(u);
        for nbr in &u.bgp_neighbors {
            if !nbr.enabled {
                continue;
            }
            let is_ebgp = nbr.remote_as != u_as;
            let Some(peer_ip_u32) = parse_ipv4(&nbr.peer_ip) else {
                sessions.push(BgpSessionStatus {
                    local_node: uid,
                    local_as: u_as,
                    peer_node: None,
                    peer_ip: nbr.peer_ip.clone(),
                    remote_as: nbr.remote_as,
                    is_ebgp,
                    state: "Idle (Bad IP)".to_string(),
                    established: false,
                    prefixes_received: 0,
                });
                continue;
            };
            if u.state != NodeState::Running {
                sessions.push(BgpSessionStatus {
                    local_node: uid,
                    local_as: u_as,
                    peer_node: None,
                    peer_ip: nbr.peer_ip.clone(),
                    remote_as: nbr.remote_as,
                    is_ebgp,
                    state: "Idle (Down)".to_string(),
                    established: false,
                    prefixes_received: 0,
                });
                continue;
            }
            let peer_opt = lab
                .nodes
                .iter()
                .find(|n| n.kind.is_l3_router() && n.id != uid && node_owns_ip(n, peer_ip_u32));
            let Some(v) = peer_opt else {
                sessions.push(BgpSessionStatus {
                    local_node: uid,
                    local_as: u_as,
                    peer_node: None,
                    peer_ip: nbr.peer_ip.clone(),
                    remote_as: nbr.remote_as,
                    is_ebgp,
                    state: "Idle (Peer Missing)".to_string(),
                    established: false,
                    prefixes_received: 0,
                });
                continue;
            };
            if v.state != NodeState::Running {
                sessions.push(BgpSessionStatus {
                    local_node: uid,
                    local_as: u_as,
                    peer_node: Some(v.id),
                    peer_ip: nbr.peer_ip.clone(),
                    remote_as: nbr.remote_as,
                    is_ebgp,
                    state: "Idle (Peer Down)".to_string(),
                    established: false,
                    prefixes_received: 0,
                });
                continue;
            }
            if v.bgp_as != Some(nbr.remote_as) {
                sessions.push(BgpSessionStatus {
                    local_node: uid,
                    local_as: u_as,
                    peer_node: Some(v.id),
                    peer_ip: nbr.peer_ip.clone(),
                    remote_as: nbr.remote_as,
                    is_ebgp,
                    state: "Idle (AS Mismatch)".to_string(),
                    established: false,
                    prefixes_received: 0,
                });
                continue;
            }
            let reciprocal = v.bgp_neighbors.iter().find(|vn| {
                vn.enabled
                    && vn.remote_as == u_as
                    && parse_ipv4(&vn.peer_ip).is_some_and(|ip| node_owns_ip(u, ip))
            });
            let Some(v_nbr) = reciprocal else {
                sessions.push(BgpSessionStatus {
                    local_node: uid,
                    local_as: u_as,
                    peer_node: Some(v.id),
                    peer_ip: nbr.peer_ip.clone(),
                    remote_as: nbr.remote_as,
                    is_ebgp,
                    state: "Active (No Peer Config)".to_string(),
                    established: false,
                    prefixes_received: 0,
                });
                continue;
            };
            if !bgp_igp_can_reach(lab, &igp_snapshot, uid, peer_ip_u32) {
                sessions.push(BgpSessionStatus {
                    local_node: uid,
                    local_as: u_as,
                    peer_node: Some(v.id),
                    peer_ip: nbr.peer_ip.clone(),
                    remote_as: nbr.remote_as,
                    is_ebgp,
                    state: "Idle (No Route)".to_string(),
                    established: false,
                    prefixes_received: 0,
                });
                continue;
            }
            let local_ip = bgp_resolve_igp_hop(lab, &igp_snapshot, uid, peer_ip_u32)
                .map(|(_, _, lip)| lip)
                .or_else(|| parse_ipv4(&v_nbr.peer_ip))
                .unwrap_or(0);
            let acl_u = evaluate_firewall_acl(u, peer_ip_u32, local_ip, PacketProto::Tcp, Some(179));
            let acl_v = evaluate_firewall_acl(v, local_ip, peer_ip_u32, PacketProto::Tcp, Some(179));
            if !acl_u.is_allowed() || !acl_v.is_allowed() {
                sessions.push(BgpSessionStatus {
                    local_node: uid,
                    local_as: u_as,
                    peer_node: Some(v.id),
                    peer_ip: nbr.peer_ip.clone(),
                    remote_as: nbr.remote_as,
                    is_ebgp,
                    state: "Idle (TCP/179 Blocked)".to_string(),
                    established: false,
                    prefixes_received: 0,
                });
                continue;
            }
            let s_idx = sessions.len();
            sessions.push(BgpSessionStatus {
                local_node: uid,
                local_as: u_as,
                peer_node: Some(v.id),
                peer_ip: nbr.peer_ip.clone(),
                remote_as: nbr.remote_as,
                is_ebgp,
                state: "Established".to_string(),
                established: true,
                prefixes_received: 0,
            });
            edges.push(EstEdge {
                local_id: uid,
                local_as: u_as,
                local_rid: u_rid.clone(),
                local_ip,
                peer_id: v.id,
                peer_as: nbr.remote_as,
                peer_ip: nbr.peer_ip.clone(),
                peer_local_pref: nbr.local_pref,
                local_med: v_nbr.med,
                is_ebgp,
                session_idx: s_idx,
            });
        }
    }

    if speaker_ids.is_empty() {
        return (sessions, rib_by_node);
    }

    // 2. Seed Loc-RIB with local originated prefixes
    let mut locals_by_node: BTreeMap<u32, Vec<BgpRibEntry>> = BTreeMap::new();
    for &nid in &speaker_ids {
        let Some(node) = lab.node(nid) else {
            continue;
        };
        if node.state != NodeState::Running {
            continue;
        }
        let rid = node_bgp_router_id(node);
        let mut prefixes: Vec<String> = Vec::new();
        if !node.bgp_networks.is_empty() {
            for p in &node.bgp_networks {
                if let Some(c) = Ipv4Cidr::parse(p) {
                    prefixes.push(c.network_string());
                }
            }
        } else {
            // Auto-originate active connected & loopback prefixes when no explicit networks are listed
            if let Some(lo) = node.loopback_ip.as_deref().and_then(Ipv4Cidr::parse) {
                prefixes.push(lo.network_string());
            }
            for iface in &node.interfaces {
                if iface.enabled && is_interface_linked_up(lab, nid, &iface.name) {
                    if let Some(c) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                        prefixes.push(c.network_string());
                    }
                }
            }
        }
        prefixes.sort();
        prefixes.dedup();
        let entries: Vec<BgpRibEntry> = prefixes
            .into_iter()
            .map(|prefix| BgpRibEntry {
                prefix,
                next_hop: "0.0.0.0".to_string(),
                interface: "local".to_string(),
                as_path: Vec::new(),
                local_pref: 100,
                med: 0,
                is_ebgp: false,
                is_local: true,
                best: true,
                peer_router_id: rid.clone(),
            })
            .collect();
        locals_by_node.insert(nid, entries);
    }

    // 3. Iterative path-vector propagation (max 16 rounds, strictly deterministic BTreeMap)
    let mut best_by_node: BTreeMap<u32, BTreeMap<String, BgpRibEntry>> = BTreeMap::new();
    for (&nid, entries) in &locals_by_node {
        let map = best_by_node.entry(nid).or_default();
        for e in entries {
            map.insert(e.prefix.clone(), e.clone());
        }
    }

    // Map reverse edge lookup (receiver, sender) -> receiver's configured local_pref / session_idx
    let mut recv_cfg: BTreeMap<(u32, u32), (u32, usize)> = BTreeMap::new();
    for e in &edges {
        recv_cfg.insert((e.local_id, e.peer_id), (e.peer_local_pref, e.session_idx));
    }

    let mut final_all_candidates: BTreeMap<u32, Vec<BgpRibEntry>> = BTreeMap::new();

    for _round in 0..16 {
        let mut candidates_by_node: BTreeMap<u32, Vec<BgpRibEntry>> = locals_by_node.clone();
        let mut rx_counts: BTreeMap<usize, usize> = BTreeMap::new();

        for edge in &edges {
            let Some(u_best) = best_by_node.get(&edge.local_id) else {
                continue;
            };
            let (v_local_pref, v_session_idx) = recv_cfg
                .get(&(edge.peer_id, edge.local_id))
                .copied()
                .unwrap_or((100, edge.session_idx));
            let Some(peer_ip_u32) = parse_ipv4(&edge.peer_ip) else {
                continue;
            };
            // Determine egress interface on receiver `v` toward `edge.local_ip`
            let v_hop = bgp_resolve_igp_hop(lab, &igp_snapshot, edge.peer_id, edge.local_ip);
            let Some((v_gw_to_u, v_out_if, _)) = v_hop else {
                continue;
            };
            let _ = peer_ip_u32;

            for route in u_best.values() {
                // iBGP split-horizon: never re-advertise an iBGP-learned route to another iBGP peer
                if !edge.is_ebgp && !route.is_local && !route.is_ebgp {
                    continue;
                }
                // AS_PATH loop prevention on eBGP (and safety check for own AS)
                if edge.is_ebgp && route.as_path.contains(&edge.peer_as) {
                    continue;
                }
                let mut next_path = route.as_path.clone();
                let (next_nh, next_if, next_lp, next_med) = if edge.is_ebgp {
                    next_path.insert(0, edge.local_as);
                    (
                        format_ipv4(edge.local_ip),
                        v_out_if.clone(),
                        v_local_pref,
                        edge.local_med,
                    )
                } else {
                    // iBGP preserves AS_PATH, LOCAL_PREF, MED, and resolves recursive next-hop via IGP
                    let rec_nh = if route.is_local {
                        format_ipv4(edge.local_ip)
                    } else {
                        route.next_hop.clone()
                    };
                    let rec_ip = parse_ipv4(&rec_nh).unwrap_or(edge.local_ip);
                    let (res_gw, res_if) = bgp_resolve_igp_hop(lab, &igp_snapshot, edge.peer_id, rec_ip)
                        .map(|(g, i, _)| (g, i))
                        .unwrap_or_else(|| (v_gw_to_u.clone(), v_out_if.clone()));
                    (res_gw, res_if, route.local_pref, route.med)
                };

                *rx_counts.entry(v_session_idx).or_insert(0) += 1;
                candidates_by_node
                    .entry(edge.peer_id)
                    .or_default()
                    .push(BgpRibEntry {
                        prefix: route.prefix.clone(),
                        next_hop: next_nh,
                        interface: next_if,
                        as_path: next_path,
                        local_pref: next_lp,
                        med: next_med,
                        is_ebgp: edge.is_ebgp,
                        is_local: false,
                        best: false,
                        peer_router_id: edge.local_rid.clone(),
                    });
            }
        }

        let mut next_best_by_node: BTreeMap<u32, BTreeMap<String, BgpRibEntry>> = BTreeMap::new();
        for (&nid, list) in &mut candidates_by_node {
            let mut winners: BTreeMap<String, usize> = BTreeMap::new();
            for (idx, cand) in list.iter().enumerate() {
                let replace = match winners.get(&cand.prefix) {
                    None => true,
                    Some(&prev_idx) => bgp_compare_candidates(cand, &list[prev_idx]) == Ordering::Less,
                };
                if replace {
                    winners.insert(cand.prefix.clone(), idx);
                }
            }
            for &win_idx in winners.values() {
                list[win_idx].best = true;
                let w = list[win_idx].clone();
                next_best_by_node.entry(nid).or_default().insert(w.prefix.clone(), w);
            }
        }

        for (idx, sess) in sessions.iter_mut().enumerate() {
            sess.prefixes_received = rx_counts.get(&idx).copied().unwrap_or(0);
        }

        let converged = next_best_by_node.len() == best_by_node.len()
            && next_best_by_node.iter().all(|(nid, map)| {
                let Some(prev) = best_by_node.get(nid) else {
                    return false;
                };
                map.len() == prev.len()
                    && map.iter().all(|(p, e)| {
                        prev.get(p).is_some_and(|pe| {
                            pe.next_hop == e.next_hop
                                && pe.as_path == e.as_path
                                && pe.local_pref == e.local_pref
                                && pe.is_ebgp == e.is_ebgp
                        })
                    })
            });
        best_by_node = next_best_by_node;
        final_all_candidates = candidates_by_node;
        if converged {
            break;
        }
    }

    // 4. Sort Loc-RIB entries and install non-local best BGP routes into `routes_by_node`
    for (nid, mut entries) in final_all_candidates {
        entries.sort_by(|a, b| {
            a.prefix
                .cmp(&b.prefix)
                .then_with(|| b.best.cmp(&a.best))
                .then_with(|| bgp_compare_candidates(a, b))
        });
        let target_table = routes_by_node.entry(nid).or_default();
        for e in &entries {
            if !e.best || e.is_local {
                continue;
            }
            target_table.push(ComputedRoute {
                dst_cidr: e.prefix.clone(),
                gateway: e.next_hop.clone(),
                interface: e.interface.clone(),
                protocol: if e.is_ebgp { "Be" } else { "Bi" },
                distance: if e.is_ebgp { 20 } else { 200 },
                active: true,
                as_path: e.as_path.clone(),
                local_pref: e.local_pref,
                med: e.med,
            });
        }
        rib_by_node.insert(nid, entries);
    }

    (sessions, rib_by_node)
}

fn resolve_gateway_egress(lab: &Lab, node: &Node, gw: &str) -> (String, bool) {
    let Some(gw_ip) = parse_ipv4(gw) else {
        return ("unreachable".to_string(), false);
    };
    for iface in &node.interfaces {
        if !iface.enabled {
            continue;
        }
        if let Some(c) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
            if c.contains(gw_ip) {
                let up = is_interface_linked_up(lab, node.id, &iface.name);
                return (iface.name.clone(), up);
            }
        }
    }
    ("unreachable".to_string(), false)
}

/// Resolves `query` against the nearest reachable running internal DNS server (honoring UDP/53 ACLs).
pub fn resolve_dns_for_node(
    lab: &Lab,
    summary: &RoutingSummary,
    from_id: u32,
    query: &str,
) -> DnsResolutionResult {
    let q = query.trim().trim_end_matches('.').to_string();
    if let Some(ip) = parse_ipv4(&q) {
        return DnsResolutionResult {
            query: q,
            resolved_ip: Some(format_ipv4(ip)),
            server_name: None,
            server_ip: None,
            cname_chain: Vec::new(),
            error: None,
        };
    }

    let dns_servers: Vec<&Node> = lab
        .nodes
        .iter()
        .filter(|n| n.dns_enabled && n.state == NodeState::Running)
        .collect();
    if dns_servers.is_empty() {
        return DnsResolutionResult {
            query: q,
            resolved_ip: None,
            server_name: None,
            server_ip: None,
            cname_chain: Vec::new(),
            error: Some("No internal DNS server enabled in this lab.".to_string()),
        };
    }

    // Prefer the DNS server matching any connected DHCP server's `dhcp_dns_server` setting
    let preferred_ip: Option<u32> = lab
        .node(from_id)
        .and_then(|src| src.interfaces.first())
        .and_then(|iface| {
            l2_reachable_l3_peers(lab, from_id, &iface.name)
                .into_iter()
                .find_map(|(pid, _, _)| {
                    lab.node(pid)
                        .filter(|n| n.dhcp_server)
                        .and_then(|n| n.dhcp_dns_server.as_deref())
                        .and_then(parse_ipv4)
                })
        });

    let mut ordered: Vec<&Node> = dns_servers;
    if let Some(pip) = preferred_ip {
        ordered.sort_by_key(|n| if node_owns_ip(n, pip) { 0 } else { 1 });
    }

    let mut last_err = None;
    for srv in ordered {
        let Some(srv_ip_str) = srv.first_ip() else {
            continue;
        };
        let Some(srv_ip) = parse_ipv4(&srv_ip_str) else {
            continue;
        };
        let (_, _, reached, _, _, _) =
            trace_packet_path_detailed(lab, summary, from_id, srv_ip, PacketProto::Udp, Some(53));
        if !reached && srv.id != from_id {
            last_err = Some(format!(
                "DNS query to {} ({}:53/UDP) blocked by ACL or unreachable",
                srv.name, srv_ip_str
            ));
            continue;
        }

        // Follow CNAME chains up to 4 hops inside static records
        let mut cur_name = q.to_ascii_lowercase();
        let mut cname_chain = Vec::new();
        for _ in 0..4 {
            let rec = srv
                .dns_records
                .iter()
                .find(|r| r.hostname.trim().trim_end_matches('.').eq_ignore_ascii_case(&cur_name));
            let Some(rec) = rec else {
                break;
            };
            if rec.record_type.eq_ignore_ascii_case("CNAME") {
                let target_alias = rec.ip.trim().trim_end_matches('.').to_string();
                cname_chain.push(format!("{cur_name} -> {target_alias}"));
                cur_name = target_alias.to_ascii_lowercase();
            } else if let Some(ip) = parse_ipv4(&rec.ip) {
                return DnsResolutionResult {
                    query: q,
                    resolved_ip: Some(format_ipv4(ip)),
                    server_name: Some(srv.name.clone()),
                    server_ip: Some(srv_ip_str),
                    cname_chain,
                    error: None,
                };
            } else {
                break;
            }
        }

        // Auto-answer `<node>.local` / `<node>.lab` / `<node>` if node is running
        let stripped = cur_name
            .strip_suffix(".local")
            .or_else(|| cur_name.strip_suffix(".lab"))
            .unwrap_or(&cur_name);
        if let Some(matched) = lab
            .nodes
            .iter()
            .find(|n| n.name.eq_ignore_ascii_case(stripped) && n.first_ip().is_some())
        {
            if let Some(ip) = matched.first_ip() {
                return DnsResolutionResult {
                    query: q,
                    resolved_ip: Some(ip),
                    server_name: Some(srv.name.clone()),
                    server_ip: Some(srv_ip_str),
                    cname_chain,
                    error: None,
                };
            }
        }

        return DnsResolutionResult {
            query: q,
            resolved_ip: None,
            server_name: Some(srv.name.clone()),
            server_ip: Some(srv_ip_str.clone()),
            cname_chain,
            error: Some(format!("NXDOMAIN from {} ({})", srv.name, srv_ip_str)),
        };
    }

    DnsResolutionResult {
        query: q,
        resolved_ip: None,
        server_name: None,
        server_ip: None,
        cname_chain: Vec::new(),
        error: Some(last_err.unwrap_or_else(|| "No reachable DNS server.".to_string())),
    }
}

/// Resolve a target string (IPv4, DNS hostname, node name, or running Proxmox VM/LXC name) to (target_ip, display_name).
pub fn resolve_target(lab: &Lab, from_id: u32, target: &str) -> Option<(u32, String)> {
    let trimmed = target.trim();
    if let Some(ip) = parse_ipv4(trimmed) {
        let name = lab
            .nodes
            .iter()
            .find_map(|n| {
                if let Some(g) = proxmox_guest_matches_ip(n, None, ip) {
                    Some(format!("{} / {} {} ({})", n.name, g.kind.short_badge(), g.vmid, g.name))
                } else if node_owns_ip(n, ip) {
                    Some(n.name.clone())
                } else {
                    None
                }
            })
            .unwrap_or_else(|| trimmed.to_string());
        return Some((ip, name));
    }
    if lab.nodes.iter().any(|n| n.dns_enabled && n.state == NodeState::Running) {
        let summary = compute_routing_summary(lab);
        let res = resolve_dns_for_node(lab, &summary, from_id, trimmed);
        if let Some(ip_s) = res.resolved_ip {
            if let Some(ip) = parse_ipv4(&ip_s) {
                let disp = lab
                    .nodes
                    .iter()
                    .find(|n| node_owns_ip(n, ip))
                    .map(|n| n.name.clone())
                    .unwrap_or_else(|| trimmed.to_string());
                return Some((ip, disp));
            }
        }
    }
    if let Some(target_node) = lab.node_by_name(trimmed) {
        if target_node.kind == NodeKind::Internet {
            return Some((parse_ipv4("8.8.8.8")?, "Internet (8.8.8.8)".to_string()));
        }
        // Prefer an IP on a shared subnet with from_node, otherwise target's first IP
        if let Some(src_node) = lab.node(from_id) {
            for s_if in &src_node.interfaces {
                if let Some(sc) = s_if.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                    for t_if in &target_node.interfaces {
                        if let Some(tc) = t_if.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                            if sc.same_subnet(&tc) {
                                return Some((tc.ip, target_node.name.clone()));
                            }
                        }
                    }
                }
            }
        }
        let first = target_node.first_ip()?;
        return Some((parse_ipv4(&first)?, target_node.name.clone()));
    }
    // Check running Proxmox VM / LXC guest names (e.g. "ubuntu-web", "vm100", "ct101")
    for n in &lab.nodes {
        if n.kind != NodeKind::Proxmox || n.state != NodeState::Running {
            continue;
        }
        for g in &n.proxmox.guests {
            if !g.running {
                continue;
            }
            let alias = format!("{}{}", g.kind.short_badge().to_ascii_lowercase(), g.vmid);
            if g.name.eq_ignore_ascii_case(trimmed) || alias.eq_ignore_ascii_case(trimmed) {
                if let Some(gc) = g.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                    return Some((
                        gc.ip,
                        format!("{} / {} {} ({})", n.name, g.kind.short_badge(), g.vmid, g.name),
                    ));
                }
            }
        }
    }
    None
}

fn proxmox_guest_matches_ip<'a>(
    node: &'a Node,
    port_filter: Option<&str>,
    ip: u32,
) -> Option<&'a ProxmoxGuest> {
    if node.kind != NodeKind::Proxmox {
        return None;
    }
    for guest in &node.proxmox.guests {
        if !guest.running {
            continue;
        }
        let Some(gc) = guest.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) else {
            continue;
        };
        if gc.ip != ip {
            continue;
        }
        let Some(br) = node.proxmox.bridge(&guest.bridge) else {
            continue;
        };
        if guest.vlan_tag.is_some() && !br.vlan_aware {
            continue;
        }
        let uplink = br.bridge_ports.trim();
        if let Some(port) = port_filter {
            if uplink.is_empty() || uplink != port {
                continue;
            }
            let Some(iface) = node.interface(port) else {
                continue;
            };
            if !iface.enabled {
                continue;
            }
            if let (Some(g_vid), Some(p_vid)) = (guest.vlan_tag, iface.vlan_id) {
                if !iface.vlan_tagged && g_vid != p_vid {
                    continue;
                }
            }
        } else if !uplink.is_empty() && !node.interface(uplink).map(|i| i.enabled).unwrap_or(false) {
            continue;
        }
        return Some(guest);
    }
    None
}

fn node_owns_ip(node: &Node, ip: u32) -> bool {
    if let Some(lo) = node.loopback_ip.as_deref().and_then(Ipv4Cidr::parse) {
        if lo.ip == ip {
            return true;
        }
    }
    for iface in &node.interfaces {
        if iface.enabled {
            if let Some(c) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                if c.ip == ip {
                    return true;
                }
            }
        }
    }
    proxmox_guest_matches_ip(node, None, ip).is_some()
}

fn node_owns_ip_on_port(node: &Node, port: &str, ip: u32) -> bool {
    if let Some(lo) = node.loopback_ip.as_deref().and_then(Ipv4Cidr::parse) {
        if lo.ip == ip {
            return true;
        }
    }
    for iface in &node.interfaces {
        if iface.enabled {
            if let Some(c) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                if c.ip == ip {
                    return true;
                }
            }
        }
    }
    proxmox_guest_matches_ip(node, Some(port), ip).is_some()
}

/// Trace hop-by-hop L3 packet forwarding from `src_node_id` to `dst_ip`.
pub fn trace_packet_path(lab: &Lab, summary: &RoutingSummary, src_node_id: u32, dst_ip: u32) -> (Vec<PingHop>, Vec<u32>, bool, f32) {
    let (hops, path_links, reached, loss_prob, _src_ip, _jitter) =
        trace_packet_path_detailed(lab, summary, src_node_id, dst_ip, PacketProto::Icmp, None);
    (hops, path_links, reached, loss_prob)
}

fn trace_packet_path_detailed(
    lab: &Lab,
    summary: &RoutingSummary,
    src_node_id: u32,
    dst_ip: u32,
    proto: PacketProto,
    dst_port: Option<u16>,
) -> (Vec<PingHop>, Vec<u32>, bool, f32, Option<u32>, f32) {
    let mut hops = Vec::new();
    let mut path_links = Vec::new();
    let mut visited = HashSet::new();
    let mut current_id = src_node_id;
    let mut cumulative_rtt = 0.0f32;
    let mut cumulative_jitter = 0.0f32;
    let mut loss_prob = 0.0f32;
    let mut packet_src_ip: Option<u32> = lab
        .node(src_node_id)
        .and_then(|n| n.first_ip())
        .and_then(|s| parse_ipv4(&s));
    let mut nat_translated = false;

    for _ttl in 0..16 {
        let Some(curr) = lab.node(current_id) else {
            break;
        };
        if curr.state != NodeState::Running {
            break;
        }
        if !visited.insert(current_id) {
            break; // routing loop protection
        }
        if current_id != src_node_id {
            let eff_src = packet_src_ip.unwrap_or(0);
            let verdict = evaluate_firewall_acl(curr, eff_src, dst_ip, proto, dst_port);
            if !verdict.is_allowed() {
                break;
            }
        }
        if node_owns_ip(curr, dst_ip) {
            return (hops, path_links, true, loss_prob, packet_src_ip, cumulative_jitter);
        }

        // Longest-prefix match in computed routing table
        let Some(routes) = summary.routes_by_node.get(&current_id) else {
            break;
        };
        let Some((route, _)) = longest_prefix_route(routes, dst_ip) else {
            break; // No route to host
        };

        // Determine egress source IP on the first hop for accurate multi-homed reverse-path checks
        if current_id == src_node_id {
            packet_src_ip = curr
                .interface(&route.interface)
                .and_then(|i| i.ip_cidr.as_deref())
                .and_then(Ipv4Cidr::parse)
                .map(|c| c.ip)
                .or_else(|| curr.first_ip().and_then(|s| parse_ipv4(&s)));
        }
        if curr.nat_masquerade {
            nat_translated = true;
        }

        let next_hop_ip = if route.gateway == "direct" {
            dst_ip
        } else {
            match parse_ipv4(&route.gateway) {
                Some(ip) => ip,
                None => break,
            }
        };

        // Find peer on `route.interface` owning `next_hop_ip` (or Internet cloud for public IP)
        let peers = l2_reachable_l3_peers(lab, current_id, &route.interface);
        let mut matched_peer: Option<(u32, Vec<u32>, String)> = None;
        for (pid, pport, links) in &peers {
            let Some(pnode) = lab.node(*pid) else {
                continue;
            };
            if node_owns_ip_on_port(pnode, pport, next_hop_ip) {
                matched_peer = Some((*pid, links.clone(), format_ipv4(next_hop_ip)));
                break;
            }
            if pnode.kind == NodeKind::Internet {
                // Internet cloud answers public IPs; private source IPs require NAT masquerade
                let dst_non_public = is_non_public_ipv4(dst_ip);
                let src_is_private = packet_src_ip.map(is_non_public_ipv4).unwrap_or(false);
                if (!dst_non_public || dst_ip == next_hop_ip) && (!src_is_private || nat_translated) {
                    matched_peer = Some((*pid, links.clone(), format_ipv4(dst_ip)));
                    break;
                }
            }
        }

        let Some((next_id, hop_links, hop_ip)) = matched_peer else {
            break; // ARP timeout / unreachable gateway / missing NAT
        };

        let mut hop_delay = 1.2f32;
        for lid in &hop_links {
            if let Some(l) = lab.link(*lid) {
                let bw_penalty = if l.impairment.bandwidth_mbps < 1000 {
                    // Approximate serialization overhead for narrow links (in ms)
                    (10.0 / (l.impairment.bandwidth_mbps.max(1) as f32)).min(25.0)
                } else {
                    0.0
                };
                hop_delay += (l.impairment.delay_ms as f32) * 2.0 + bw_penalty + 0.4;
                cumulative_jitter += l.impairment.jitter_ms as f32;
                loss_prob = 1.0 - (1.0 - loss_prob) * (1.0 - (l.impairment.loss_pct / 100.0).clamp(0.0, 1.0));
            }
            path_links.push(*lid);
        }
        cumulative_rtt += hop_delay;

        let next_name = lab
            .node(next_id)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| "?".to_string());
        let reached_internet = lab
            .node(next_id)
            .map(|n| n.kind == NodeKind::Internet)
            .unwrap_or(false);

        hops.push(PingHop {
            node_id: next_id,
            node_name: next_name,
            ip: hop_ip,
            rtt_ms: cumulative_rtt,
        });

        if reached_internet {
            return (hops, path_links, true, loss_prob, packet_src_ip, cumulative_jitter);
        }
        current_id = next_id;
    }

    (hops, path_links, false, loss_prob, packet_src_ip, cumulative_jitter)
}

/// Generates a rich hop-by-hop diagnostic trace for the Packet Flow Debugger UI.
pub fn trace_packet_flow(
    lab: &Lab,
    src_node_id: u32,
    raw_target: &str,
    proto: PacketProto,
    dst_port: Option<u16>,
) -> PacketFlowReport {
    let summary = compute_routing_summary(lab);
    let src_name = lab
        .node(src_node_id)
        .map(|n| n.name.clone())
        .unwrap_or_else(|| "?".to_string());
    let mut src_ip_u32 = lab
        .node(src_node_id)
        .and_then(|n| n.first_ip())
        .and_then(|s| parse_ipv4(&s))
        .unwrap_or(0);
    let mut steps: Vec<PacketFlowStep> = Vec::new();
    let mut path_links: Vec<u32> = Vec::new();
    let target_trim = raw_target.trim();

    let dst_ip: u32 = if let Some(ip) = parse_ipv4(target_trim) {
        ip
    } else {
        let has_dns = lab
            .nodes
            .iter()
            .any(|n| n.dns_enabled && n.state == NodeState::Running);
        if has_dns {
            let dns_res = resolve_dns_for_node(lab, &summary, src_node_id, target_trim);
            if let Some(ip_s) = dns_res.resolved_ip.as_deref() {
                let cname_note = if dns_res.cname_chain.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", dns_res.cname_chain.join(", "))
                };
                steps.push(PacketFlowStep {
                    hop_index: 0,
                    node_id: src_node_id,
                    node_name: dns_res.server_name.clone().unwrap_or_else(|| "DNS".to_string()),
                    stage: "DNS".to_string(),
                    detail: format!("Resolved '{target_trim}' -> {ip_s}{cname_note}"),
                    route_info: dns_res.server_ip.map(|s| format!("UDP/53 @ {s}")),
                    acl_verdict: Some(FirewallVerdict::AllowImplicit),
                    nat_note: None,
                    rtt_ms: 0.8,
                    is_drop: false,
                });
                parse_ipv4(ip_s).unwrap_or_default()
            } else if let Some((fallback_ip, fallback_name)) = lab
                .node_by_name(target_trim)
                .and_then(|n| {
                    if n.kind == NodeKind::Internet {
                        Some((parse_ipv4("8.8.8.8")?, n.name.clone()))
                    } else {
                        Some((parse_ipv4(&n.first_ip()?)?, n.name.clone()))
                    }
                })
            {
                steps.push(PacketFlowStep {
                    hop_index: 0,
                    node_id: src_node_id,
                    node_name: "DNS".to_string(),
                    stage: "DNS".to_string(),
                    detail: format!(
                        "{} — fell back to canvas node '{fallback_name}' ({})",
                        dns_res.error.unwrap_or_else(|| "Lookup failed".to_string()),
                        format_ipv4(fallback_ip)
                    ),
                    route_info: None,
                    acl_verdict: None,
                    nat_note: None,
                    rtt_ms: 0.0,
                    is_drop: false,
                });
                fallback_ip
            } else {
                let err_msg = dns_res.error.unwrap_or_else(|| "DNS resolution failed".to_string());
                steps.push(PacketFlowStep {
                    hop_index: 0,
                    node_id: src_node_id,
                    node_name: "DNS".to_string(),
                    stage: "Drop".to_string(),
                    detail: err_msg.clone(),
                    route_info: None,
                    acl_verdict: None,
                    nat_note: None,
                    rtt_ms: 0.0,
                    is_drop: true,
                });
                return PacketFlowReport {
                    src_node_id,
                    src_name,
                    src_ip: format_ipv4(src_ip_u32),
                    raw_target: target_trim.to_string(),
                    resolved_ip: None,
                    proto,
                    dst_port,
                    delivered: false,
                    reverse_ok: false,
                    verdict_title: "DROPPED (DNS)".to_string(),
                    verdict_detail: err_msg,
                    total_rtt_ms: 0.0,
                    path_links,
                    steps,
                };
            }
        } else if let Some((ip, _)) = resolve_target(lab, src_node_id, target_trim) {
            ip
        } else {
            return PacketFlowReport {
                src_node_id,
                src_name,
                src_ip: format_ipv4(src_ip_u32),
                raw_target: target_trim.to_string(),
                resolved_ip: None,
                proto,
                dst_port,
                delivered: false,
                reverse_ok: false,
                verdict_title: "UNRESOLVED".to_string(),
                verdict_detail: format!("Cannot resolve target '{target_trim}'"),
                total_rtt_ms: 0.0,
                path_links,
                steps,
            };
        }
    };

    let dst_ip_str = format_ipv4(dst_ip);
    let mut visited = HashSet::new();
    let mut current_id = src_node_id;
    let mut cumulative_rtt = 0.0f32;
    let mut nat_translated = false;
    let mut hop_idx = 1usize;
    let mut delivered = false;
    let mut drop_reason = String::new();
    let mut reached_node_id: Option<u32> = None;

    for _ttl in 0..16 {
        let Some(curr) = lab.node(current_id) else {
            drop_reason = "Node missing from topology".to_string();
            break;
        };
        if curr.state != NodeState::Running {
            steps.push(PacketFlowStep {
                hop_index: hop_idx,
                node_id: curr.id,
                node_name: curr.name.clone(),
                stage: "Drop".to_string(),
                detail: "Device is powered off".to_string(),
                route_info: None,
                acl_verdict: None,
                nat_note: None,
                rtt_ms: cumulative_rtt,
                is_drop: true,
            });
            drop_reason = format!("{} is powered off", curr.name);
            break;
        }
        if !visited.insert(current_id) {
            steps.push(PacketFlowStep {
                hop_index: hop_idx,
                node_id: curr.id,
                node_name: curr.name.clone(),
                stage: "Drop".to_string(),
                detail: "TTL expired — routing loop detected".to_string(),
                route_info: None,
                acl_verdict: None,
                nat_note: None,
                rtt_ms: cumulative_rtt,
                is_drop: true,
            });
            drop_reason = format!("Routing loop at {}", curr.name);
            break;
        }

        // Firewall ACL check on every hop after source
        if current_id != src_node_id {
            let verdict = evaluate_firewall_acl(curr, src_ip_u32, dst_ip, proto, dst_port);
            if !verdict.is_allowed() {
                drop_reason = format!("Blocked at {} by {}", curr.name, verdict.summary());
                steps.push(PacketFlowStep {
                    hop_index: hop_idx,
                    node_id: curr.id,
                    node_name: curr.name.clone(),
                    stage: "Drop".to_string(),
                    detail: format!(
                        "{}{} {} -> {} blocked by Firewall ACL",
                        proto.label(),
                        dst_port.map(|p| format!("/{p}")).unwrap_or_default(),
                        format_ipv4(src_ip_u32),
                        dst_ip_str
                    ),
                    route_info: None,
                    acl_verdict: Some(verdict),
                    nat_note: None,
                    rtt_ms: cumulative_rtt,
                    is_drop: true,
                });
                break;
            }
            if matches!(verdict, FirewallVerdict::AllowRule { .. }) || !curr.firewall_rules.is_empty() {
                steps.push(PacketFlowStep {
                    hop_index: hop_idx,
                    node_id: curr.id,
                    node_name: curr.name.clone(),
                    stage: "Firewall ACL".to_string(),
                    detail: format!(
                        "Permitted {}{} packet",
                        proto.label(),
                        dst_port.map(|p| format!("/{p}")).unwrap_or_default()
                    ),
                    route_info: None,
                    acl_verdict: Some(verdict),
                    nat_note: None,
                    rtt_ms: cumulative_rtt,
                    is_drop: false,
                });
                hop_idx += 1;
            }
        }

        if node_owns_ip(curr, dst_ip) {
            steps.push(PacketFlowStep {
                hop_index: hop_idx,
                node_id: curr.id,
                node_name: curr.name.clone(),
                stage: "Deliver".to_string(),
                detail: format!("Delivered to {} ({dst_ip_str})", curr.name),
                route_info: None,
                acl_verdict: None,
                nat_note: None,
                rtt_ms: cumulative_rtt,
                is_drop: false,
            });
            delivered = true;
            reached_node_id = Some(curr.id);
            break;
        }

        let Some(routes) = summary.routes_by_node.get(&current_id) else {
            drop_reason = format!("No routing table on {}", curr.name);
            break;
        };
        let Some((route, _)) = longest_prefix_route(routes, dst_ip) else {
            drop_reason = format!("No route to {dst_ip_str} on {}", curr.name);
            steps.push(PacketFlowStep {
                hop_index: hop_idx,
                node_id: curr.id,
                node_name: curr.name.clone(),
                stage: "Drop".to_string(),
                detail: format!("No matching route for {dst_ip_str}"),
                route_info: None,
                acl_verdict: None,
                nat_note: None,
                rtt_ms: cumulative_rtt,
                is_drop: true,
            });
            break;
        };

        if current_id == src_node_id {
            if let Some(ip) = curr
                .interface(&route.interface)
                .and_then(|i| i.ip_cidr.as_deref())
                .and_then(Ipv4Cidr::parse)
                .map(|c| c.ip)
            {
                src_ip_u32 = ip;
            }
        }

        let as_note = if route.as_path.is_empty() {
            String::new()
        } else {
            format!(
                " AS[{}]",
                route
                    .as_path
                    .iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        };
        let route_desc = format!(
            "[{}] {} via {} out {}{}",
            route.protocol, route.dst_cidr, route.gateway, route.interface, as_note
        );
        let mut nat_note = None;
        if curr.nat_masquerade {
            nat_translated = true;
            let egress_ip = curr
                .interface(&route.interface)
                .and_then(|i| i.ip_cidr.as_deref())
                .and_then(Ipv4Cidr::parse)
                .map(|c| c.ip_string())
                .unwrap_or_else(|| "egress".to_string());
            nat_note = Some(format!("NAT MASQ {} -> {egress_ip}", format_ipv4(src_ip_u32)));
        }

        steps.push(PacketFlowStep {
            hop_index: hop_idx,
            node_id: curr.id,
            node_name: curr.name.clone(),
            stage: if curr.nat_masquerade { "NAT" } else { "L3 Route" }.to_string(),
            detail: format!("Forwarded out {}", route.interface),
            route_info: Some(route_desc),
            acl_verdict: None,
            nat_note,
            rtt_ms: cumulative_rtt,
            is_drop: false,
        });
        hop_idx += 1;

        let next_hop_ip = if route.gateway == "direct" {
            dst_ip
        } else {
            match parse_ipv4(&route.gateway) {
                Some(ip) => ip,
                None => {
                    drop_reason = format!("Invalid gateway '{}'", route.gateway);
                    break;
                }
            }
        };

        let peers = l2_reachable_l3_peers(lab, current_id, &route.interface);
        let mut matched_peer: Option<(u32, Vec<u32>, bool)> = None;
        for (pid, _pport, links) in &peers {
            let Some(pnode) = lab.node(*pid) else {
                continue;
            };
            if node_owns_ip(pnode, next_hop_ip) {
                matched_peer = Some((*pid, links.clone(), false));
                break;
            }
            if pnode.kind == NodeKind::Internet {
                let dst_non_public = is_non_public_ipv4(dst_ip);
                let src_is_private = is_non_public_ipv4(src_ip_u32);
                if (!dst_non_public || dst_ip == next_hop_ip) && (!src_is_private || nat_translated) {
                    matched_peer = Some((*pid, links.clone(), true));
                    break;
                }
            }
        }
        let Some((next_id, hop_links, reached_inet)) = matched_peer else {
            drop_reason = format!(
                "Next-hop {} unreachable on {} (ARP/VLAN/NAT issue)",
                format_ipv4(next_hop_ip),
                route.interface
            );
            steps.push(PacketFlowStep {
                hop_index: hop_idx,
                node_id: curr.id,
                node_name: curr.name.clone(),
                stage: "Drop".to_string(),
                detail: drop_reason.clone(),
                route_info: None,
                acl_verdict: None,
                nat_note: None,
                rtt_ms: cumulative_rtt,
                is_drop: true,
            });
            break;
        };

        // Record intermediate L2 Switches traversed on this segment
        for lid in &hop_links {
            path_links.push(*lid);
            if let Some(l) = lab.link(*lid) {
                cumulative_rtt += (l.impairment.delay_ms as f32) * 2.0 + 0.4;
                for (sw_id, sw_port) in [(l.a_node, &l.a_port), (l.b_node, &l.b_port)] {
                    if let Some(sw) = lab.node(sw_id) {
                        if sw.kind == NodeKind::Switch {
                            let tag = sw
                                .interface(sw_port)
                                .map(|i| {
                                    if i.vlan_tagged {
                                        match i.vlan_id {
                                            Some(v) => format!("Trunk VLAN {v}"),
                                            None => "Trunk ALL".to_string(),
                                        }
                                    } else {
                                        format!("Access VLAN {}", i.vlan_id.unwrap_or(1))
                                    }
                                })
                                .unwrap_or_default();
                            steps.push(PacketFlowStep {
                                hop_index: hop_idx,
                                node_id: sw.id,
                                node_name: sw.name.clone(),
                                stage: "L2 Switch".to_string(),
                                detail: format!("Switched via {sw_port} ({tag})"),
                                route_info: None,
                                acl_verdict: None,
                                nat_note: None,
                                rtt_ms: cumulative_rtt,
                                is_drop: false,
                            });
                            hop_idx += 1;
                        }
                    }
                }
            }
        }
        cumulative_rtt += 1.2;

        if reached_inet {
            let inet_name = lab.node(next_id).map(|n| n.name.clone()).unwrap_or_else(|| "Internet".into());
            steps.push(PacketFlowStep {
                hop_index: hop_idx,
                node_id: next_id,
                node_name: inet_name,
                stage: "Deliver".to_string(),
                detail: format!("Egress to Internet cloud toward {dst_ip_str}"),
                route_info: None,
                acl_verdict: None,
                nat_note: None,
                rtt_ms: cumulative_rtt,
                is_drop: false,
            });
            delivered = true;
            reached_node_id = Some(next_id);
            break;
        }
        current_id = next_id;
    }

    let reverse_ok = if delivered {
        match reached_node_id.and_then(|rid| lab.node(rid)) {
            Some(rn) if rn.kind == NodeKind::Internet => true,
            Some(rn) => {
                let (_, _, rev, _, _, _) = trace_packet_path_detailed(
                    lab,
                    &summary,
                    rn.id,
                    src_ip_u32,
                    PacketProto::Icmp,
                    None,
                );
                rev
            }
            None => false,
        }
    } else {
        false
    };

    let (verdict_title, verdict_detail) = if delivered && reverse_ok {
        (
            "DELIVERED".to_string(),
            format!(
                "{}{} from {} reached {dst_ip_str} with valid return path ({:.1} ms)",
                proto.label(),
                dst_port.map(|p| format!("/{p}")).unwrap_or_default(),
                src_name,
                cumulative_rtt
            ),
        )
    } else if delivered {
        (
            "ASYMMETRIC RETURN".to_string(),
            format!("Forward path reached {dst_ip_str}, but reverse path back to {} failed!", format_ipv4(src_ip_u32)),
        )
    } else {
        (
            "DROPPED".to_string(),
            if drop_reason.is_empty() {
                "Packet dropped before reaching destination.".to_string()
            } else {
                drop_reason
            },
        )
    };

    PacketFlowReport {
        src_node_id,
        src_name,
        src_ip: format_ipv4(src_ip_u32),
        raw_target: target_trim.to_string(),
        resolved_ip: Some(dst_ip_str),
        proto,
        dst_port,
        delivered,
        reverse_ok,
        verdict_title,
        verdict_detail,
        total_rtt_ms: cumulative_rtt,
        path_links,
        steps,
    }
}

pub fn simulate_ping(lab: &Lab, from_id: u32, target: &str, count: usize) -> PingResult {
    let from_name = lab.node(from_id).map(|n| n.name.clone()).unwrap_or_else(|| "?".to_string());
    let summary = compute_routing_summary(lab);
    let Some((dst_ip, to_name)) = resolve_target(lab, from_id, target) else {
        return PingResult {
            from_node: from_id,
            from_name,
            to_name: target.to_string(),
            target_ip: target.to_string(),
            sent: count,
            received: 0,
            avg_rtt_ms: 0.0,
            lines: vec![format!("Cannot resolve target '{target}' — no IP configured.")],
            path_links: Vec::new(),
            success: false,
        };
    };

    let dst_str = format_ipv4(dst_ip);
    let (hops, path_links, forward_ok, loss_prob, egress_src_ip, jitter_ms) =
        trace_packet_path_detailed(lab, &summary, from_id, dst_ip, PacketProto::Icmp, None);

    // Also verify reverse path if target is an internal lab node (not Internet NAT)
    let mut reached = forward_ok;
    if forward_ok {
        if let Some(last_hop) = hops.last() {
            if let Some(target_node) = lab.node(last_hop.node_id) {
                if target_node.kind != NodeKind::Internet {
                    let src_ip_opt = egress_src_ip
                        .or_else(|| lab.node(from_id).and_then(|n| n.first_ip()).and_then(|s| parse_ipv4(&s)));
                    if let Some(src_ip) = src_ip_opt {
                        let (_, _, rev_ok, _) = trace_packet_path(lab, &summary, target_node.id, src_ip);
                        if !rev_ok {
                            reached = false;
                        }
                    }
                }
            }
        }
    }

    let mut lines = vec![format!("PING {dst_str} ({to_name}) from {from_name}: 56 data bytes")];
    let mut received = 0usize;
    let mut rtt_sum = 0.0f32;
    let base_rtt = hops.last().map(|h| h.rtt_ms).unwrap_or(1.5).max(0.4);
    let ttl = 64u8.saturating_sub(hops.len().saturating_sub(1) as u8);

    if !reached {
        for seq in 0..count.min(4) {
            lines.push(format!("seq={seq} host={dst_str} status=timeout (no route or link down)"));
        }
        lines.push(format!("--- {dst_str} ping statistics ---"));
        lines.push(format!("{count} packets transmitted, 0 received, 100% packet loss"));
        return PingResult {
            from_node: from_id,
            from_name,
            to_name,
            target_ip: dst_str,
            sent: count,
            received: 0,
            avg_rtt_ms: 0.0,
            lines,
            path_links,
            success: false,
        };
    }

    // Evenly distributed deterministic packet loss via error-diffusion accumulator
    let mut loss_accum = 0.0f32;
    let jitter_amp = if jitter_ms > 0.0 { jitter_ms } else { 0.45 };
    for seq in 0..count {
        loss_accum += loss_prob;
        let dropped = if loss_accum >= 1.0 - 1e-4 {
            loss_accum -= 1.0;
            true
        } else {
            false
        };
        if dropped {
            lines.push(format!("seq={seq} host={dst_str} status=request timeout (impaired loss)"));
        } else {
            let jitter = ((seq as f32 * 1.37).sin() * jitter_amp).abs();
            let rtt = (base_rtt + jitter).max(0.1);
            rtt_sum += rtt;
            received += 1;
            lines.push(format!("seq={seq} host={dst_str} size=56 ttl={ttl} time={rtt:.1}ms"));
        }
    }
    let avg = if received > 0 { rtt_sum / received as f32 } else { 0.0 };
    let loss_pct = ((count.saturating_sub(received)) as f32 / count.max(1) as f32) * 100.0;
    lines.push(format!("--- {dst_str} ping statistics ---"));
    lines.push(format!(
        "{count} packets transmitted, {received} received, {loss_pct:.0}% packet loss, avg={avg:.1}ms"
    ));

    PingResult {
        from_node: from_id,
        from_name,
        to_name,
        target_ip: dst_str,
        sent: count,
        received,
        avg_rtt_ms: avg,
        lines,
        path_links,
        success: received > 0,
    }
}

pub fn simulate_traceroute(lab: &Lab, from_id: u32, target: &str) -> TraceResult {
    let from_name = lab.node(from_id).map(|n| n.name.clone()).unwrap_or_else(|| "?".to_string());
    let summary = compute_routing_summary(lab);
    let Some((dst_ip, to_name)) = resolve_target(lab, from_id, target) else {
        return TraceResult {
            from_name,
            to_name: target.to_string(),
            target_ip: target.to_string(),
            hops: Vec::new(),
            path_links: Vec::new(),
            reached: false,
        };
    };
    let (hops, path_links, reached, _) = trace_packet_path(lab, &summary, from_id, dst_ip);
    TraceResult {
        from_name,
        to_name,
        target_ip: format_ipv4(dst_ip),
        hops,
        path_links,
        reached,
    }
}

/// Executes an interactive console command on a node and returns output lines.
pub fn execute_console_command(lab: &mut Lab, node_id: u32, raw_cmd: &str) -> Vec<String> {
    let cmd = raw_cmd.trim();
    if cmd.is_empty() {
        return Vec::new();
    }
    let Some(node_snapshot) = lab.node(node_id).cloned() else {
        return vec!["Error: device no longer exists.".to_string()];
    };
    if node_snapshot.state != NodeState::Running {
        return vec!["Device is powered off. Start the lab or power on this node first.".to_string()];
    }

    let lower = cmd.to_lowercase();
    let tokens: Vec<&str> = cmd.split_whitespace().collect();

    if lower == "help" || lower == "?" {
        if node_snapshot.kind == NodeKind::Proxmox {
            return vec![
                "Available Proxmox VE 8.3 Hypervisor commands:".to_string(),
                "  pveversion                                       Show Proxmox VE & kernel version".to_string(),
                "  qm list                                          List KVM virtual machines".to_string(),
                "  qm start|stop|destroy|config <vmid>              Manage a KVM VM".to_string(),
                "  qm create <vmid> --name <n> [--memory <mb>] [--cores <c>] [--bridge <vmbr>] [--ip <cidr>] [--vlan <id>]".to_string(),
                "  qm set <vmid> --ip <cidr> | --bridge <vmbr> | --vlan <id|none> | --memory <mb> | --cores <c>".to_string(),
                "  qm guest exec <vmid> -- ping <target>            Run ping from inside a running VM".to_string(),
                "  pct list | start|stop|destroy|config|create|set  Manage LXC containers".to_string(),
                "  pct exec <ctid> -- ping <target>                 Run ping from inside a running LXC".to_string(),
                "  brctl show  |  ip link                           Show Linux bridges (vmbr0..), VLAN-aware & tap ports".to_string(),
                "  pvesm status                                     Show storage pool usage (local, local-lvm)".to_string(),
                "  pvesh get /nodes/<name>/status                   Show hypervisor CPU/RAM/guest metrics".to_string(),
                "  show ip | ip <addr>/<mask> [gw] | ip dhcp        Configure management IP (syncs vmbr0 <-> eno1)".to_string(),
                "  ping <ip|node|vm> | trace <target> | nslookup    Network diagnostics".to_string(),
            ];
        }
        if node_snapshot.kind.is_fiber_device() {
            return vec![
                format!(
                    "Available {} GPON commands ({}):",
                    node_snapshot.kind.label(),
                    node_snapshot.pon.vendor_profile.label()
                ),
                "  show onu  |  display ont info                     List ONUs, Auth, VLAN, Rate & Rx power".to_string(),
                "  show autofind  |  display ont autofind all        Discover ONUs on PON tree".to_string(),
                "  show service-port                                 List provisioned ONU VLANs & speed caps".to_string(),
                "  ont add <sn> [vlan <vid>] [rate <mbps>] [tagged]  Authorize ONU + map Service VLAN (PPPoE/L2)".to_string(),
                "  ont set <sn|id> vlan <vid|none> | rate <mbps> | enable | disable | tagged | untagged".to_string(),
                "  ont delete <sn|id>                                De-authorize ONU".to_string(),
                "  service-port vlan <vid> ont <sn|id>               Bind Service VLAN to an ONU".to_string(),
                "  olt auth strict | open                            Require OMCI ONU authorization or auto-pass".to_string(),
                "  olt vendor huawei|zte|vsol|generic                Switch OLT vendor profile".to_string(),
                "  show optical  |  show pon  |  pon tx-power <dBm>  Optical power budget & TX level".to_string(),
                "  ip address print  |  ping <ip|node>               Management IP & reachability".to_string(),
            ];
        }
        return if node_snapshot.kind.is_endpoint() {
            vec![
                format!("Available {} commands:", node_snapshot.kind.label()),
                "  status                     Show hardware & service status".to_string(),
                "  show ip                    Show interface IP & gateway".to_string(),
                "  ip <addr>/<mask> [gw]      Configure static IPv4 & gateway".to_string(),
                "  ip dhcp                    Request IP from connected router DHCP".to_string(),
                "  ping <ip|node>             Send 4 ICMP echo requests".to_string(),
                "  trace <ip|node>            Trace L3 hops to destination".to_string(),
                "  route                      Show routing table".to_string(),
                "  arp                        Show neighbors on local segment".to_string(),
                "  web <host>                 HTTP GET test page".to_string(),
                "  clear                      Clear console".to_string(),
            ]
        } else {
            vec![
                "Available RouterOS-style commands:".to_string(),
                "  interface print                                  List all ports".to_string(),
                "  interface disable <port> / enable <port>         Admin down/up port".to_string(),
                "  ip address print                                 Show IPv4 addresses".to_string(),
                "  ip address add address=<ip/mask> interface=<if>  Assign IP".to_string(),
                "  ip address remove <interface>                    Clear IP".to_string(),
                "  ip route print                                   Show routing table".to_string(),
                "  ip route add dst-address=<net> gateway=<ip>      Add static route".to_string(),
                "  routing ospf enable / disable                    Toggle OSPF".to_string(),
                "  routing ospf set area=<0.0.0.0>                  Set OSPF area".to_string(),
                "  routing ospf neighbor print                      List OSPF neighbors".to_string(),
                "  system identity set name=<name>                  Rename router".to_string(),
                "  system resource print                            CPU / RAM / OS info".to_string(),
                "  ping <ip|node>  |  traceroute <ip|node>          Network tests".to_string(),
                "  export                                           Dump running config".to_string(),
            ]
        };
    }

    // Ping / traceroute / DNS lookup work on all devices
    if tokens
        .first()
        .map(|s| s.eq_ignore_ascii_case("nslookup") || s.eq_ignore_ascii_case("dig"))
        .unwrap_or(false)
    {
        if tokens.len() < 2 {
            return vec!["Usage: nslookup <hostname>".to_string()];
        }
        let summary = compute_routing_summary(lab);
        let res = resolve_dns_for_node(lab, &summary, node_id, tokens[1]);
        let mut out = Vec::new();
        if let (Some(sn), Some(sip)) = (&res.server_name, &res.server_ip) {
            out.push(format!("Server:   {sn} ({sip})"));
        }
        if let Some(err) = res.error {
            out.push(format!("Error:    {err}"));
        } else if let Some(ip) = res.resolved_ip {
            for hop in &res.cname_chain {
                out.push(format!("CNAME:    {hop}"));
            }
            out.push(format!("Name:     {}", res.query));
            out.push(format!("Address:  {ip}"));
        }
        return out;
    }
    if tokens.first().map(|s| s.eq_ignore_ascii_case("ping")).unwrap_or(false) {
        if tokens.len() < 2 {
            return vec!["Usage: ping <ip-or-node-name>".to_string()];
        }
        return simulate_ping(lab, node_id, tokens[1], 4).lines;
    }
    if tokens
        .first()
        .map(|s| s.eq_ignore_ascii_case("trace") || s.eq_ignore_ascii_case("traceroute"))
        .unwrap_or(false)
    {
        if tokens.len() < 2 {
            return vec!["Usage: traceroute <ip-or-node-name>".to_string()];
        }
        let tr = simulate_traceroute(lab, node_id, tokens[1]);
        let mut out = vec![format!("traceroute to {} ({}), 16 hops max", tr.to_name, tr.target_ip)];
        if tr.hops.is_empty() {
            out.push(" 1  * * * (no route to host)".to_string());
        } else {
            for (i, h) in tr.hops.iter().enumerate() {
                out.push(format!(" {:>2}  {:<15} ({})  {:.1} ms", i + 1, h.ip, h.node_name, h.rtt_ms));
            }
            if !tr.reached {
                out.push(format!(" {:>2}  * * * (destination unreachable)", tr.hops.len() + 1));
            }
        }
        return out;
    }

    // GPON / FTTH OLT & ONU CLI commands (works in both Simulation and Real VM canvases!)
    if node_snapshot.kind.is_fiber_device() {
        if let Some(out) = execute_pon_cli(lab, node_id, &node_snapshot, &tokens, &lower) {
            return out;
        }
    }

    // Endpoint-specific commands
    if node_snapshot.kind == NodeKind::Proxmox {
        if let Some(pve_out) = execute_proxmox_cli(lab, node_id, &tokens, &lower) {
            return pve_out;
        }
    }

    if node_snapshot.kind.is_endpoint() {
        if lower == "status" || lower == "info" {
            let ip_str = node_snapshot
                .first_ip()
                .unwrap_or_else(|| "unassigned (run 'ip dhcp' or 'ip <cidr>')".to_string());
            let mut out = vec![
                format!("DEVICE:   {} ({})", node_snapshot.name, node_snapshot.kind.label()),
                format!("FIRMWARE: {}", node_snapshot.os_version),
                format!("LAN IP:   {ip_str}"),
            ];
            match node_snapshot.kind {
                NodeKind::Printer => {
                    out.push("SERVICES: JetDirect RAW (TCP 9100), Web Admin (TCP 80)".to_string());
                    out.push("TIP:      Double-click device to open Printer Control Panel.".to_string());
                }
                NodeKind::Nas => {
                    out.push("SERVICES: HTTP File Server (TCP 80), SMBv3 (TCP 445), RAID-5".to_string());
                    out.push("TIP:      Double-click device to open NAS Storage Manager.".to_string());
                }
                NodeKind::IpCamera => {
                    out.push("SERVICES: RTSP Stream (TCP 554), ONVIF/HTTP (TCP 80)".to_string());
                    out.push("TIP:      Double-click device to open Live CCTV Feed & PTZ.".to_string());
                }
                NodeKind::IpPhone => {
                    out.push("SERVICES: SIP VoIP (UDP 5060), PC Pass-through (eth2)".to_string());
                    out.push("TIP:      Double-click device to open VoIP Desk Phone dialpad.".to_string());
                }
                NodeKind::Fingerprint => {
                    out.push("SERVICES: Biometric Sync (TCP 4370 / HTTP 80), Door Relay".to_string());
                    out.push("TIP:      Double-click device to open Attendance & Access Terminal.".to_string());
                }
                _ => out.push("STATUS:   Online".to_string()),
            }
            return out;
        }
        if lower == "show ip" || lower == "ip" || lower == "ifconfig" {
            let mut out = vec![format!("HOST: {} ({})", node_snapshot.name, node_snapshot.os_version)];
            for iface in &node_snapshot.interfaces {
                let ip = iface.ip_cidr.as_deref().unwrap_or("unassigned");
                out.push(format!("  {:<6} IP: {:<18} MAC: {}  [{}]", iface.name, ip, iface.mac, if iface.enabled { "UP" } else { "DOWN" }));
            }
            out.push(format!(
                "  GATEWAY: {}",
                node_snapshot.default_gateway.as_deref().unwrap_or("none")
            ));
            return out;
        }
        if lower == "ip dhcp" {
            return run_pc_dhcp(lab, node_id);
        }
        if tokens.first().map(|s| s.eq_ignore_ascii_case("ip")).unwrap_or(false)
            && (2..=3).contains(&tokens.len())
            && (tokens[1].contains('.') || tokens[1].contains('/'))
        {
            if Ipv4Cidr::parse(tokens[1]).is_none() {
                return vec![format!("Invalid CIDR address '{}'. Example: ip 192.168.10.10/24 192.168.10.1", tokens[1])];
            }
            let gw = tokens.get(2).copied();
            if let Some(g) = gw {
                if parse_ipv4(g).is_none() {
                    return vec![format!("Invalid gateway IP '{g}'.")];
                }
            }
            if let Some(n) = lab.node_mut(node_id) {
                if let Some(first) = n.interfaces.first_mut() {
                    first.ip_cidr = Some(tokens[1].to_string());
                }
                if let Some(g) = gw {
                    n.default_gateway = Some(g.to_string());
                }
                if n.kind == NodeKind::Proxmox {
                    sync_proxmox_vmbr0_from_eno1(n);
                }
                n.logs.push(format!("ip configured: {}", tokens[1]));
            }
            return vec![format!(
                "Configured {} {}",
                tokens[1],
                gw.map(|g| format!("gw {g}")).unwrap_or_default()
            )];
        }
        if lower == "route" || lower == "ip route" {
            return format_route_table(lab, node_id);
        }
        if lower == "arp" {
            let mut out = vec!["IP ADDRESS       MAC ADDRESS        INTERFACE".to_string()];
            for iface in &node_snapshot.interfaces {
                for (pid, pport, _) in l2_reachable_l3_peers(lab, node_id, &iface.name) {
                    if let Some(pn) = lab.node(pid) {
                        if let Some(pi) = pn.interface(&pport) {
                            let ip = pi
                                .ip_cidr
                                .as_deref()
                                .and_then(|s| s.split('/').next())
                                .unwrap_or("0.0.0.0");
                            out.push(format!("{:<16} {}  {}", ip, pi.mac, iface.name));
                        }
                    }
                }
            }
            if out.len() == 1 {
                out.push("(no ARP entries)".to_string());
            }
            return out;
        }
        if tokens.first().map(|s| s.eq_ignore_ascii_case("web")).unwrap_or(false) {
            let target = tokens.get(1).copied().unwrap_or("8.8.8.8");
            let ping = simulate_ping(lab, node_id, target, 1);
            if ping.success {
                return vec![
                    format!("HTTP/1.1 200 OK — {} ({:.1} ms)", ping.to_name, ping.avg_rtt_ms),
                    format!("<html><title>Lab-ing Web Check</title><body>Reachable from {}!</body></html>", node_snapshot.name),
                ];
            } else {
                return vec![format!("curl: (7) Failed to connect to {target}: Network is unreachable")];
            }
        }
        return vec![format!("Unknown command '{cmd}'. Type 'help' for PC commands.")];
    }

    // RouterOS-style commands
    if lower.starts_with("interface print") || lower == "/interface print" {
        let mut out = vec!["Flags: R - RUNNING, X - DISABLED".to_string(), " #   NAME      MAC-ADDRESS        STATUS".to_string()];
        for (idx, iface) in node_snapshot.interfaces.iter().enumerate() {
            let linked = lab.links.iter().any(|l| {
                is_link_operational(lab, l)
                    && ((l.a_node == node_id && l.a_port == iface.name)
                        || (l.b_node == node_id && l.b_port == iface.name))
            });
            let flag = if !iface.enabled {
                "X"
            } else if linked {
                "R"
            } else {
                " "
            };
            out.push(format!(
                " {:<2} {} {:<9} {}  {}",
                idx,
                flag,
                iface.name,
                iface.mac,
                if !iface.enabled { "disabled" } else if linked { "link-ok" } else { "no-link" }
            ));
        }
        return out;
    }

    if lower.starts_with("interface disable ") || lower.starts_with("interface enable ") {
        let enable = lower.starts_with("interface enable ");
        let target_port = tokens.get(2).copied().unwrap_or("");
        if let Some(n) = lab.node_mut(node_id) {
            if let Some(iface) = n.interface_mut(target_port) {
                iface.enabled = enable;
                return vec![format!(
                    "interface {} {}",
                    target_port,
                    if enable { "enabled" } else { "disabled" }
                )];
            }
        }
        return vec![format!("Interface '{target_port}' not found.")];
    }

    if lower.starts_with("ip address print") || lower.starts_with("/ip address print") {
        let mut out = vec![" #   ADDRESS             NETWORK          INTERFACE".to_string()];
        let mut row = 0;
        if let Some(lo) = &node_snapshot.loopback_ip {
            if let Some(c) = Ipv4Cidr::parse(lo) {
                out.push(format!(" {:<2}  {:<19} {:<16} lo0", row, lo, format_ipv4(c.network())));
                row += 1;
            }
        }
        for iface in &node_snapshot.interfaces {
            if let Some(cidr) = &iface.ip_cidr {
                let net = Ipv4Cidr::parse(cidr)
                    .map(|c| format_ipv4(c.network()))
                    .unwrap_or_else(|| "invalid".to_string());
                out.push(format!(" {:<2}  {:<19} {:<16} {}", row, cidr, net, iface.name));
                row += 1;
            }
        }
        if row == 0 {
            out.push(" (no IP addresses configured)".to_string());
        }
        return out;
    }

    if lower.starts_with("ip address add") || lower.starts_with("/ip address add") {
        let mut addr = None;
        let mut iface_name = None;
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("address=") {
                addr = Some(v);
            } else if let Some(v) = tok.strip_prefix("interface=") {
                iface_name = Some(v);
            }
        }
        let (Some(a), Some(ifn)) = (addr, iface_name) else {
            return vec!["Usage: ip address add address=10.0.1.1/30 interface=ether1".to_string()];
        };
        if Ipv4Cidr::parse(a).is_none() {
            return vec![format!("Invalid CIDR address '{a}'.")];
        }
        if let Some(n) = lab.node_mut(node_id) {
            if ifn == "lo0" || ifn == "loopback" {
                n.loopback_ip = Some(a.to_string());
                return vec![format!("Added {a} to lo0.")];
            }
            if let Some(iface) = n.interface_mut(ifn) {
                iface.ip_cidr = Some(a.to_string());
                n.logs.push(format!("ip address add {a} on {ifn}"));
                return vec![format!("Added {a} on {ifn}.")];
            }
        }
        return vec![format!("Interface '{ifn}' does not exist.")];
    }

    if lower.starts_with("ip address remove") || lower.starts_with("/ip address remove") {
        let raw_target = tokens
            .iter()
            .skip(3)
            .find_map(|t| t.strip_prefix("interface="))
            .or_else(|| tokens.get(3).copied())
            .unwrap_or("");
        if raw_target.is_empty() {
            return vec!["Usage: ip address remove <interface> (or interface=<if>)".to_string()];
        }
        if let Some(n) = lab.node_mut(node_id) {
            if raw_target == "lo0" || raw_target == "loopback" {
                n.loopback_ip = None;
                return vec!["Removed loopback IP.".to_string()];
            }
            if let Some(iface) = n.interface_mut(raw_target) {
                iface.ip_cidr = None;
                return vec![format!("Removed IP address from {raw_target}.")];
            }
        }
        return vec![format!("Interface '{raw_target}' not found.")];
    }

    if lower.starts_with("ip route print") || lower.starts_with("/ip route print") {
        return format_route_table(lab, node_id);
    }

    if lower.starts_with("ip route add") || lower.starts_with("/ip route add") {
        let mut dst = None;
        let mut gw = None;
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("dst-address=") {
                dst = Some(v);
            } else if let Some(v) = tok.strip_prefix("gateway=") {
                gw = Some(v);
            }
        }
        let (Some(d), Some(g)) = (dst, gw) else {
            return vec!["Usage: ip route add dst-address=0.0.0.0/0 gateway=10.0.1.2".to_string()];
        };
        if Ipv4Cidr::parse(d).is_none() || parse_ipv4(g).is_none() {
            return vec!["Invalid dst-address or gateway IP.".to_string()];
        }
        if let Some(n) = lab.node_mut(node_id) {
            if d == "0.0.0.0/0" {
                let prev = n.default_gateway.replace(g.to_string());
                n.logs.push(format!("default route set: 0.0.0.0/0 via {g}"));
                return if let Some(old) = prev {
                    vec![format!("Default route 0.0.0.0/0 updated from {old} to {g}.")]
                } else {
                    vec![format!("Route {d} via {g} added.")]
                };
            } else {
                n.static_routes.push(StaticRoute {
                    dst_cidr: d.to_string(),
                    gateway: g.to_string(),
                    distance: 1,
                    comment: "cli".to_string(),
                });
                n.logs.push(format!("route added: {d} via {g}"));
                return vec![format!("Route {d} via {g} added.")];
            }
        }
    }

    if lower == "ip dhcp-server enable" || lower == "/ip dhcp-server enable" {
        if let Some(n) = lab.node_mut(node_id) {
            n.dhcp_server = true;
            n.logs.push("dhcp-server enabled".to_string());
        }
        return vec!["DHCP server enabled on router LAN interfaces.".to_string()];
    }
    if lower == "ip dhcp-server disable" || lower == "/ip dhcp-server disable" {
        if let Some(n) = lab.node_mut(node_id) {
            n.dhcp_server = false;
            n.logs.push("dhcp-server disabled".to_string());
        }
        return vec!["DHCP server disabled.".to_string()];
    }
    if lower == "ip dhcp-server lease print" || lower == "/ip dhcp-server lease print" {
        let mut out = vec!["IP ADDRESS       MAC ADDRESS        HOSTNAME         TTL(s)".to_string()];
        for l in &node_snapshot.dhcp_leases {
            out.push(format!(
                "{:<16} {:<18} {:<16} {}",
                l.ip, l.mac, l.hostname, l.expires_sec
            ));
        }
        if out.len() == 1 {
            out.push("(no active DHCP leases)".to_string());
        }
        return out;
    }
    if lower.starts_with("ip dhcp-server pool set") || lower.starts_with("/ip dhcp-server pool set") {
        let mut start = None;
        let mut end = None;
        let mut dns = None;
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("start=") {
                start = Some(v);
            } else if let Some(v) = tok.strip_prefix("end=") {
                end = Some(v);
            } else if let Some(v) = tok.strip_prefix("dns=") {
                dns = Some(v);
            }
        }
        if let Some(n) = lab.node_mut(node_id) {
            if let Some(s) = start.filter(|x| parse_ipv4(x).is_some()) {
                n.dhcp_pool_start = Some(s.to_string());
            }
            if let Some(e) = end.filter(|x| parse_ipv4(x).is_some()) {
                n.dhcp_pool_end = Some(e.to_string());
            }
            if let Some(d) = dns.filter(|x| parse_ipv4(x).is_some()) {
                n.dhcp_dns_server = Some(d.to_string());
            }
            n.dhcp_server = true;
            return vec![format!(
                "DHCP pool updated ({} - {}, DNS {}).",
                n.dhcp_pool_start.as_deref().unwrap_or("auto"),
                n.dhcp_pool_end.as_deref().unwrap_or("auto"),
                n.dhcp_dns_server.as_deref().unwrap_or("none")
            )];
        }
    }

    let trimmed_slash = lower.trim_start_matches('/');
    // Internal DNS commands
    if trimmed_slash == "ip dns enable" {
        if let Some(n) = lab.node_mut(node_id) {
            n.dns_enabled = true;
        }
        return vec!["Internal DNS server (UDP/53) enabled.".to_string()];
    }
    if trimmed_slash == "ip dns disable" {
        if let Some(n) = lab.node_mut(node_id) {
            n.dns_enabled = false;
        }
        return vec!["Internal DNS server disabled.".to_string()];
    }
    if trimmed_slash == "ip dns static print" {
        let mut out = vec!["TYPE   HOSTNAME                  VALUE".to_string()];
        for r in &node_snapshot.dns_records {
            out.push(format!("{:<6} {:<25} {}", r.record_type, r.hostname, r.ip));
        }
        if out.len() == 1 {
            out.push("(no static DNS records)".to_string());
        }
        return out;
    }
    if trimmed_slash.starts_with("ip dns static add") {
        let mut name = None;
        let mut addr = None;
        let mut rtype = "A";
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("name=") {
                name = Some(v);
            } else if let Some(v) = tok.strip_prefix("address=") {
                addr = Some(v);
            } else if let Some(v) = tok.strip_prefix("type=") {
                rtype = v;
            }
        }
        let (Some(h), Some(a)) = (name, addr) else {
            return vec!["Usage: ip dns static add name=web.local address=10.10.1.10 [type=A|CNAME]".to_string()];
        };
        if let Some(n) = lab.node_mut(node_id) {
            n.dns_enabled = true;
            n.dns_records.push(DnsRecord {
                hostname: h.to_string(),
                ip: a.to_string(),
                record_type: rtype.to_ascii_uppercase(),
            });
        }
        return vec![format!("Added DNS {} record: {h} -> {a}", rtype.to_ascii_uppercase())];
    }
    if trimmed_slash.starts_with("ip dns static remove ") {
        let target_h = tokens.get(4).or_else(|| tokens.get(3)).copied().unwrap_or("");
        if let Some(n) = lab.node_mut(node_id) {
            let before = n.dns_records.len();
            n.dns_records.retain(|r| !r.hostname.eq_ignore_ascii_case(target_h));
            return vec![if n.dns_records.len() < before {
                format!("Removed DNS record '{target_h}'.")
            } else {
                format!("DNS record '{target_h}' not found.")
            }];
        }
    }

    // Firewall ACL commands
    if trimmed_slash == "ip firewall filter print" || trimmed_slash == "show access-lists" {
        let mut out = vec![format!(
            "Default policy: {}",
            if node_snapshot.firewall_default_drop { "DROP" } else { "ACCEPT" }
        )];
        out.push("#   EN  ACT    PROTO  SRC              DST              PORT   COMMENT".to_string());
        for r in &node_snapshot.firewall_rules {
            out.push(format!(
                "{:<3} {:<3} {:<6} {:<6} {:<16} {:<16} {:<6} {}",
                r.id,
                if r.enabled { "Y" } else { "N" },
                r.action.label(),
                r.protocol.label(),
                r.src_cidr.as_deref().unwrap_or("any"),
                r.dst_cidr.as_deref().unwrap_or("any"),
                r.dst_port.map(|p| p.to_string()).unwrap_or_else(|| "any".into()),
                r.comment
            ));
        }
        if node_snapshot.firewall_rules.is_empty() {
            out.push("(no firewall filter rules)".to_string());
        }
        return out;
    }
    if trimmed_slash.starts_with("ip firewall default-policy ") {
        let pol = tokens.last().copied().unwrap_or("");
        if let Some(n) = lab.node_mut(node_id) {
            n.firewall_default_drop = matches!(pol.to_ascii_lowercase().as_str(), "drop" | "deny");
            return vec![format!(
                "Firewall default policy set to {}.",
                if n.firewall_default_drop { "DROP" } else { "ACCEPT" }
            )];
        }
    }
    if trimmed_slash == "ip firewall filter clear" {
        if let Some(n) = lab.node_mut(node_id) {
            n.firewall_rules.clear();
        }
        return vec!["Cleared all firewall filter rules.".to_string()];
    }
    if trimmed_slash.starts_with("ip firewall filter remove ") {
        if let Some(rid) = tokens.last().and_then(|s| s.parse::<u32>().ok()) {
            if let Some(n) = lab.node_mut(node_id) {
                n.firewall_rules.retain(|r| r.id != rid);
                return vec![format!("Removed firewall rule #{rid}.")];
            }
        }
        return vec!["Usage: ip firewall filter remove <rule-id>".to_string()];
    }
    if trimmed_slash.starts_with("ip firewall filter add") {
        let mut action = FirewallAction::Deny;
        let mut protocol = FirewallProto::Any;
        let mut src_cidr = None;
        let mut dst_cidr = None;
        let mut dst_port = None;
        let mut comment = String::new();
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("action=") {
                action = if matches!(v.to_ascii_lowercase().as_str(), "allow" | "accept" | "permit") {
                    FirewallAction::Allow
                } else {
                    FirewallAction::Deny
                };
            } else if let Some(v) = tok.strip_prefix("proto=") {
                if let Some(p) = FirewallProto::from_str_lossy(v) {
                    protocol = p;
                }
            } else if let Some(v) = tok.strip_prefix("src=") {
                src_cidr = Some(v.to_string());
            } else if let Some(v) = tok.strip_prefix("dst=") {
                dst_cidr = Some(v.to_string());
            } else if let Some(v) = tok.strip_prefix("dst-port=") {
                dst_port = v.parse::<u16>().ok();
            } else if let Some(v) = tok.strip_prefix("comment=") {
                comment = v.to_string();
            }
        }
        if let Some(n) = lab.node_mut(node_id) {
            let next_id = n.firewall_rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
            n.firewall_rules.push(FirewallRule {
                id: next_id,
                enabled: true,
                action,
                protocol,
                src_cidr,
                dst_cidr,
                dst_port,
                comment,
            });
            return vec![format!(
                "Added firewall rule #{next_id} ({} {}).",
                action.label(),
                protocol.label()
            )];
        }
    }

    // BGP Multi-AS commands
    if trimmed_slash.starts_with("routing bgp set ") {
        let mut asn = None;
        let mut rid = None;
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("as=") {
                asn = v.parse::<u32>().ok();
            } else if let Some(v) = tok.strip_prefix("router-id=") {
                rid = Some(v.to_string());
            }
        }
        let Some(a) = asn else {
            return vec!["Usage: routing bgp set as=<asn> [router-id=<ip>]".to_string()];
        };
        if let Some(n) = lab.node_mut(node_id) {
            n.bgp_as = Some(a);
            if rid.is_some() {
                n.bgp_router_id = rid;
            }
        }
        return vec![format!("BGP local AS set to {a}.")];
    }
    if trimmed_slash.starts_with("routing bgp peer add") {
        let mut peer_ip = None;
        let mut remote_as = None;
        let mut local_pref = 100u32;
        let mut med = 0u32;
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("remote-address=") {
                peer_ip = Some(v.to_string());
            } else if let Some(v) = tok.strip_prefix("remote-as=") {
                remote_as = v.parse::<u32>().ok();
            } else if let Some(v) = tok.strip_prefix("local-pref=") {
                if let Ok(lp) = v.parse::<u32>() {
                    local_pref = lp;
                }
            } else if let Some(v) = tok.strip_prefix("med=") {
                if let Ok(m) = v.parse::<u32>() {
                    med = m;
                }
            }
        }
        let (Some(pip), Some(ras)) = (peer_ip, remote_as) else {
            return vec!["Usage: routing bgp peer add remote-address=<ip> remote-as=<asn> [local-pref=100] [med=0]".to_string()];
        };
        if let Some(n) = lab.node_mut(node_id) {
            n.bgp_neighbors.push(BgpNeighbor {
                peer_ip: pip.clone(),
                remote_as: ras,
                local_pref,
                med,
                description: String::new(),
                enabled: true,
            });
        }
        return vec![format!("Added BGP neighbor {pip} (AS {ras}).")];
    }
    if trimmed_slash.starts_with("routing bgp network add") {
        let net = tokens
            .iter()
            .find_map(|t| t.strip_prefix("network="))
            .unwrap_or("");
        if Ipv4Cidr::parse(net).is_none() {
            return vec!["Usage: routing bgp network add network=<cidr>".to_string()];
        }
        if let Some(n) = lab.node_mut(node_id) {
            if !n.bgp_networks.iter().any(|x| x == net) {
                n.bgp_networks.push(net.to_string());
            }
        }
        return vec![format!("Advertising BGP prefix {net}.")];
    }
    if trimmed_slash == "routing bgp peer print" || trimmed_slash == "show ip bgp summary" {
        let summary = compute_routing_summary(lab);
        let mut out = vec!["NEIGHBOR         REMOTE-AS  TYPE   STATE                     PFX".to_string()];
        for s in &summary.bgp_sessions {
            if s.local_node == node_id {
                out.push(format!(
                    "{:<16} {:<10} {:<6} {:<25} {}",
                    s.peer_ip,
                    s.remote_as,
                    if s.is_ebgp { "eBGP" } else { "iBGP" },
                    s.state,
                    s.prefixes_received
                ));
            }
        }
        if out.len() == 1 {
            out.push("(no BGP neighbors configured)".to_string());
        }
        return out;
    }
    if trimmed_slash == "show ip bgp" || trimmed_slash == "routing bgp advertisements print" {
        let summary = compute_routing_summary(lab);
        let mut out = vec!["   NETWORK             NEXT-HOP         LP   MED  PATH".to_string()];
        if let Some(entries) = summary.bgp_rib.get(&node_id) {
            for e in entries {
                let mark = if e.best { "*>" } else { "  " };
                let path = if e.is_local {
                    "i (local)".to_string()
                } else {
                    e.as_path.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ")
                };
                out.push(format!(
                    "{mark} {:<19} {:<16} {:<4} {:<4} {path}",
                    e.prefix, e.next_hop, e.local_pref, e.med
                ));
            }
        }
        if out.len() == 1 {
            out.push("(empty BGP table)".to_string());
        }
        return out;
    }
    if trimmed_slash == "routing ospf enable" || trimmed_slash == "ospf enable" {
        if let Some(n) = lab.node_mut(node_id) {
            n.ospf_enabled = true;
            n.logs.push(format!("ospf enabled (area {})", n.ospf_area));
        }
        return vec!["OSPF routing enabled.".to_string()];
    }
    if trimmed_slash == "routing ospf disable" || trimmed_slash == "ospf disable" {
        if let Some(n) = lab.node_mut(node_id) {
            n.ospf_enabled = false;
            n.logs.push("ospf disabled".to_string());
        }
        return vec!["OSPF routing disabled.".to_string()];
    }
    if trimmed_slash.starts_with("routing ospf set") {
        for tok in &tokens {
            if let Some(area) = tok.strip_prefix("area=") {
                if let Some(n) = lab.node_mut(node_id) {
                    n.ospf_area = area.to_string();
                    n.ospf_enabled = true;
                    return vec![format!("OSPF area set to {area}.")];
                }
            }
        }
        return vec!["Usage: routing ospf set area=0.0.0.0".to_string()];
    }
    if trimmed_slash.starts_with("routing ospf neighbor") || trimmed_slash.starts_with("ospf neighbor") {
        let summary = compute_routing_summary(lab);
        let mut out = vec!["NEIGHBOR          AREA        STATE".to_string()];
        for adj in &summary.ospf_adjacencies {
            if adj.node_a == node_id || adj.node_b == node_id {
                let peer_id = if adj.node_a == node_id { adj.node_b } else { adj.node_a };
                let pname = lab.node(peer_id).map(|n| n.name.clone()).unwrap_or_else(|| "?".to_string());
                out.push(format!("{:<17} {:<11} {}", pname, adj.area, adj.state));
            }
        }
        if out.len() == 1 {
            out.push("(no OSPF neighbors)".to_string());
        }
        return out;
    }

    if trimmed_slash.starts_with("system identity set") {
        for tok in &tokens {
            if let Some(name) = tok.strip_prefix("name=") {
                if !name.is_empty() {
                    let duplicate = lab
                        .nodes
                        .iter()
                        .any(|other| other.id != node_id && other.name.eq_ignore_ascii_case(name));
                    if duplicate {
                        return vec![format!("Error: another device is already named '{name}'.")];
                    }
                    if let Some(n) = lab.node_mut(node_id) {
                        n.name = name.to_string();
                    }
                    return vec![format!("System identity changed to {name}.")];
                }
            }
        }
        return vec!["Usage: system identity set name=R1".to_string()];
    }

    if lower.starts_with("system resource") {
        return vec![
            format!("  identity: {}", node_snapshot.name),
            format!("  version:  {}", node_snapshot.os_version),
            format!("  cpu-load: {:.1}% ({} vCPU)", node_snapshot.cpu_pct, node_snapshot.cpus),
            format!("  memory:   {} MiB / {} MiB", node_snapshot.mem_used_mb, node_snapshot.ram_mb),
            format!("  ospf:     {} (area {})", if node_snapshot.ospf_enabled { "enabled" } else { "disabled" }, node_snapshot.ospf_area),
        ];
    }

    if lower == "export" {
        let mut out = vec![format!("# Lab-ing configuration export — {}", node_snapshot.name)];
        out.push(format!("/system identity set name={}", node_snapshot.name));
        for iface in &node_snapshot.interfaces {
            if let Some(ip) = &iface.ip_cidr {
                out.push(format!("/ip address add address={ip} interface={}", iface.name));
            }
            if !iface.enabled {
                out.push(format!("/interface disable {}", iface.name));
            }
        }
        if let Some(lo) = &node_snapshot.loopback_ip {
            out.push(format!("/ip address add address={lo} interface=lo0"));
        }
        if let Some(gw) = &node_snapshot.default_gateway {
            out.push(format!("/ip route add dst-address=0.0.0.0/0 gateway={gw}"));
        }
        for sr in &node_snapshot.static_routes {
            out.push(format!("/ip route add dst-address={} gateway={}", sr.dst_cidr, sr.gateway));
        }
        if node_snapshot.ospf_enabled {
            out.push(format!("/routing ospf set enabled=yes area={}", node_snapshot.ospf_area));
        }
        return out;
    }

    vec![format!("Syntax error or unknown command: '{cmd}'. Type 'help'.")]
}

fn format_route_table(lab: &Lab, node_id: u32) -> Vec<String> {
    let summary = compute_routing_summary(lab);
    let mut out = vec![
        "Flags: C - connected, S - static, O - OSPF, Be - eBGP, Bi - iBGP, A - active".to_string(),
        "FLG  DST-ADDRESS         GATEWAY          INTERFACE  DIST  AS-PATH".to_string(),
    ];
    if let Some(routes) = summary.routes_by_node.get(&node_id) {
        for r in routes {
            let act = if r.active { "A" } else { " " };
            let asp = if r.as_path.is_empty() {
                String::new()
            } else {
                r.as_path.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ")
            };
            out.push(format!(
                "{}{:<2}  {:<19} {:<16} {:<10} {:<4}  {asp}",
                act, r.protocol, r.dst_cidr, r.gateway, r.interface, r.distance
            ));
        }
    }
    out
}

/// Releases a single DHCP lease on `server_id` matching `mac`.
pub fn release_dhcp_lease(lab: &mut Lab, server_id: u32, mac: &str) {
    if let Some(srv) = lab.node_mut(server_id) {
        srv.dhcp_leases.retain(|l| !l.mac.eq_ignore_ascii_case(mac));
    }
}

/// Attempts DHCP acquisition on every running endpoint that currently lacks an IP address.
pub fn renew_all_dhcp_clients(lab: &mut Lab) -> Vec<String> {
    let client_ids: Vec<u32> = lab
        .nodes
        .iter()
        .filter(|n| n.kind.is_endpoint() && n.state == NodeState::Running && n.first_ip().is_none())
        .map(|n| n.id)
        .collect();
    let mut logs = Vec::new();
    for cid in client_ids {
        let name = lab.node(cid).map(|n| n.name.clone()).unwrap_or_default();
        let res = run_pc_dhcp(lab, cid);
        if let Some(last) = res.last() {
            logs.push(format!("{name}: {last}"));
        }
    }
    if logs.is_empty() {
        logs.push("All running endpoints already have IP addresses.".to_string());
    }
    logs
}

pub fn run_pc_dhcp(lab: &mut Lab, pc_id: u32) -> Vec<String> {
    let Some(pc) = lab.node(pc_id).cloned() else {
        return vec!["PC not found.".to_string()];
    };
    let Some(first_if) = pc.interfaces.first() else {
        return vec!["No network interface on PC.".to_string()];
    };
    let client_mac = first_if.mac.clone();
    let client_if_name = first_if.name.clone();
    let peers = l2_reachable_l3_peers(lab, pc_id, &client_if_name);
    let mut disabled_router: Option<String> = None;

    for (pid, pport, _) in peers {
        let Some(srv) = lab.node(pid).cloned() else {
            continue;
        };
        if !srv.kind.is_l3_router() && srv.kind != NodeKind::Server {
            continue;
        }
        let Some(r_cidr) = srv
            .interface(&pport)
            .filter(|i| i.enabled)
            .and_then(|i| i.ip_cidr.as_deref())
            .and_then(Ipv4Cidr::parse)
        else {
            continue;
        };
        if !srv.dhcp_server {
            disabled_router = Some(srv.name.clone());
            continue;
        }
        let host_space = (1u32 << (32 - r_cidr.prefix.min(30))).saturating_sub(2);
        if host_space < 2 {
            continue;
        }
        let net_u32 = r_cidr.network();
        let bcast_u32 = net_u32 | (!r_cidr.mask());
        let default_start = if host_space > 12 {
            net_u32.saturating_add(10)
        } else {
            net_u32.saturating_add(2)
        };
        let default_end = bcast_u32.saturating_sub(1);
        let pool_start = srv
            .dhcp_pool_start
            .as_deref()
            .and_then(parse_ipv4)
            .filter(|&ip| r_cidr.contains(ip) && ip > net_u32 && ip < bcast_u32)
            .unwrap_or(default_start);
        let pool_end = srv
            .dhcp_pool_end
            .as_deref()
            .and_then(parse_ipv4)
            .filter(|&ip| r_cidr.contains(ip) && ip >= pool_start && ip < bcast_u32)
            .unwrap_or(default_end);

        // Reuse existing lease for this client MAC when valid
        let existing_ip = srv
            .dhcp_leases
            .iter()
            .find(|l| l.mac.eq_ignore_ascii_case(&client_mac))
            .and_then(|l| parse_ipv4(&l.ip))
            .filter(|&ip| ip >= pool_start && ip <= pool_end);

        let mut used_ips: HashSet<u32> = HashSet::new();
        used_ips.insert(r_cidr.ip);
        for node in &lab.nodes {
            if node.id == pc_id {
                continue;
            }
            for iface in &node.interfaces {
                if let Some(c) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                    used_ips.insert(c.ip);
                }
            }
        }
        for lease in &srv.dhcp_leases {
            if !lease.mac.eq_ignore_ascii_case(&client_mac) {
                if let Some(ip) = parse_ipv4(&lease.ip) {
                    used_ips.insert(ip);
                }
            }
        }

        let Some(assigned_ip) = existing_ip.or_else(|| (pool_start..=pool_end).find(|ip| !used_ips.contains(ip))) else {
            return vec![format!(
                "DHCPNAK from {}: address pool {}-{} exhausted!",
                srv.name,
                format_ipv4(pool_start),
                format_ipv4(pool_end)
            )];
        };

        let ip_str = format_ipv4(assigned_ip);
        let cidr_str = format!("{ip_str}/{}", r_cidr.prefix);
        let gw_str = r_cidr.ip_string();
        let dns_note = srv
            .dhcp_dns_server
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|d| format!(" dns {d}"))
            .unwrap_or_default();
        let lease_sec = srv.dhcp_lease_sec.max(60);

        if let Some(pc_mut) = lab.node_mut(pc_id) {
            if let Some(i) = pc_mut.interfaces.first_mut() {
                i.ip_cidr = Some(cidr_str.clone());
            }
            pc_mut.default_gateway = Some(gw_str.clone());
        }
        if let Some(srv_mut) = lab.node_mut(pid) {
            if let Some(existing) = srv_mut
                .dhcp_leases
                .iter_mut()
                .find(|l| l.mac.eq_ignore_ascii_case(&client_mac))
            {
                existing.ip = ip_str.clone();
                existing.hostname = pc.name.clone();
                existing.node_id = pc_id;
                existing.expires_sec = lease_sec;
            } else {
                srv_mut.dhcp_leases.push(DhcpLease {
                    mac: client_mac,
                    ip: ip_str,
                    hostname: pc.name.clone(),
                    node_id: pc_id,
                    expires_sec: lease_sec,
                    static_reservation: false,
                });
            }
        }
        return vec![
            format!("DHCPDISCOVER on {} ...", client_if_name),
            format!("DHCPOFFER from {} ({})", srv.name, gw_str),
            format!("DHCPREQUEST for {cidr_str}"),
            format!("DHCPACK: bound to {cidr_str} gateway {gw_str}{dns_note} (lease {lease_sec}s)"),
        ];
    }
    if let Some(rname) = disabled_router {
        vec![format!(
            "DHCPDISCOVER timed out: router {rname} has DHCP server disabled (run 'ip dhcp-server enable' on {rname})."
        )]
    } else {
        vec!["DHCPDISCOVER timed out: no router with an active DHCP server found on this segment.".to_string()]
    }
}

/// Bulk Action: Auto-address all links and endpoints cleanly from a private range.
pub fn bulk_auto_address(lab: &mut Lab, base_prefix: &str, link_mask: u8, lan_mask: u8, overwrite: bool) -> Vec<String> {
    let base_ip = parse_ipv4(base_prefix.split('/').next().unwrap_or("10.10.0.0")).unwrap_or(0x0A0A0000);
    let mut log = Vec::new();
    let mut link_subnet_idx = 0u32;
    let mut lan_subnet_idx = 1u32;

    let eff_link_mask = link_mask.clamp(24, 30);
    let eff_lan_mask = lan_mask.clamp(16, 28);
    let link_step = 1u32 << (32 - eff_link_mask);
    let lan_step = 1u32 << (32 - eff_lan_mask);
    let link_base = base_ip & (!0u32 << (32 - eff_link_mask));
    // Place LAN subnets in a disjoint /16 block if the mask is small, or aligned to lan_step safely
    let lan_base_origin = if eff_lan_mask >= 24 {
        (base_ip & 0xFFFF_0000).saturating_add(100u32.saturating_mul(lan_step))
    } else {
        (base_ip & (!0u32 << (32 - eff_lan_mask))).saturating_add(lan_step)
    };

    let link_ids: Vec<u32> = lab.links.iter().map(|l| l.id).collect();
    for lid in link_ids {
        let Some(link) = lab.link(lid).cloned() else {
            continue;
        };
        let (Some(na), Some(nb)) = (lab.node(link.a_node).cloned(), lab.node(link.b_node).cloned()) else {
            continue;
        };
        if na.kind.is_l3_router() && nb.kind.is_l3_router() {
            let has_a = na.interface(&link.a_port).and_then(|i| i.ip_cidr.as_ref()).is_some();
            let has_b = nb.interface(&link.b_port).and_then(|i| i.ip_cidr.as_ref()).is_some();
            if !overwrite && has_a && has_b {
                continue;
            }
            let Some(offset) = link_subnet_idx.checked_mul(link_step) else {
                log.push(format!("Skipped link {lid}: address space exhausted."));
                continue;
            };
            let Some(net) = link_base.checked_add(offset) else {
                log.push(format!("Skipped link {lid}: IPv4 range overflow."));
                continue;
            };
            link_subnet_idx += 1;
            let ip_a = format!("{}/{}", format_ipv4(net + 1), eff_link_mask);
            let ip_b = format!("{}/{}", format_ipv4(net + 2), eff_link_mask);
            if let Some(n) = lab.node_mut(link.a_node) {
                n.set_ip(&link.a_port, &ip_a);
            }
            if let Some(n) = lab.node_mut(link.b_node) {
                n.set_ip(&link.b_port, &ip_b);
            }
            log.push(format!(
                "Link {}: {}:{}={} <-> {}:{}={}",
                lid, na.name, link.a_port, ip_a, nb.name, link.b_port, ip_b
            ));
        }
    }

    // Assign LAN subnets to router ports facing endpoints or switches
    let router_ids: Vec<u32> = lab
        .nodes
        .iter()
        .filter(|n| n.kind.is_l3_router())
        .map(|n| n.id)
        .collect();
    let max_lan_hosts = lan_step.saturating_sub(2);
    for rid in router_ids {
        let Some(router) = lab.node(rid).cloned() else {
            continue;
        };
        for iface in &router.interfaces {
            if !overwrite && iface.ip_cidr.is_some() {
                continue;
            }
            let peers = l2_reachable_l3_peers(lab, rid, &iface.name);
            let endpoint_peers: Vec<(u32, String)> = peers
                .iter()
                .filter(|(pid, _, _)| lab.node(*pid).map(|n| n.kind.is_endpoint()).unwrap_or(false))
                .map(|(pid, pport, _)| (*pid, pport.clone()))
                .collect();
            if endpoint_peers.is_empty() {
                continue;
            }
            let Some(lan_offset) = lan_subnet_idx.checked_mul(lan_step) else {
                log.push(format!("Skipped LAN {}:{}: subnet pool exhausted.", router.name, iface.name));
                continue;
            };
            let Some(lan_net) = lan_base_origin.checked_add(lan_offset) else {
                log.push(format!("Skipped LAN {}:{}: IPv4 range overflow.", router.name, iface.name));
                continue;
            };
            // Verify lan_net stays within valid unicast space (< 224.0.0.0)
            if (lan_net >> 24) >= 224 {
                log.push(format!("Skipped LAN {}:{}: exceeded unicast IPv4 range.", router.name, iface.name));
                continue;
            }
            lan_subnet_idx += 1;
            let r_ip = format_ipv4(lan_net + 1);
            let r_cidr = format!("{r_ip}/{eff_lan_mask}");
            if let Some(r_mut) = lab.node_mut(rid) {
                r_mut.set_ip(&iface.name, &r_cidr);
                r_mut.dhcp_server = true;
            }
            log.push(format!("LAN {}:{} = {}", router.name, iface.name, r_cidr));
            let host_start = if max_lan_hosts > 12 { 10u32 } else { 2u32 };
            for (idx, (pid, pport)) in endpoint_peers.into_iter().enumerate() {
                let host_off = host_start.saturating_add(idx as u32);
                if host_off > max_lan_hosts {
                    log.push(format!("  Skipped host #{pid}: LAN /{eff_lan_mask} host capacity full"));
                    continue;
                }
                let pc_cidr = format!("{}/{}", format_ipv4(lan_net + host_off), eff_lan_mask);
                if let Some(pc_mut) = lab.node_mut(pid) {
                    pc_mut.set_ip(&pport, &pc_cidr);
                    pc_mut.default_gateway = Some(r_ip.clone());
                    log.push(format!("  Host {}:{} = {} (gw {})", pc_mut.name, pport, pc_cidr, r_ip));
                }
            }
        }
    }

    if log.is_empty() {
        log.push("All links already have addresses (enable Overwrite to reassign).".to_string());
    }
    log
}

pub fn bulk_deploy_ospf(lab: &mut Lab, area: &str, enable: bool) -> Vec<String> {
    let mut log = Vec::new();
    for n in &mut lab.nodes {
        if n.kind.is_l3_router() {
            n.ospf_enabled = enable;
            if enable {
                n.ospf_area = area.to_string();
                log.push(format!("{}: OSPF enabled (area {area})", n.name));
            } else {
                log.push(format!("{}: OSPF removed", n.name));
            }
        }
    }
    log
}

pub fn bulk_deploy_loopbacks(lab: &mut Lab, pool_prefix: &str, enable: bool) -> Vec<String> {
    let base = parse_ipv4(pool_prefix.split('/').next().unwrap_or("10.255.255.0")).unwrap_or(0x0AFFFF00) & 0xFFFFFF00;
    let mut log = Vec::new();
    let mut idx = 1u32;
    for n in &mut lab.nodes {
        if n.kind.is_l3_router() {
            if enable {
                let lo = format!("{}/32", format_ipv4(base + idx));
                n.loopback_ip = Some(lo.clone());
                log.push(format!("{}: loopback lo0 = {lo}", n.name));
                idx += 1;
            } else {
                n.loopback_ip = None;
                log.push(format!("{}: loopback removed", n.name));
            }
        }
    }
    log
}

pub fn bulk_deploy_default_route(lab: &mut Lab, enable: bool) -> Vec<String> {
    let mut log = Vec::new();
    // Find any router linked to an Internet node
    let mut internet_routers = Vec::new();
    for l in &lab.links {
        let (Some(na), Some(nb)) = (lab.node(l.a_node), lab.node(l.b_node)) else {
            continue;
        };
        if na.kind == NodeKind::Internet && nb.kind.is_l3_router() {
            internet_routers.push((nb.id, l.b_port.clone()));
        } else if nb.kind == NodeKind::Internet && na.kind.is_l3_router() {
            internet_routers.push((na.id, l.a_port.clone()));
        }
    }
    for (rid, rport) in internet_routers {
        if let Some(r) = lab.node_mut(rid) {
            if enable {
                if r.interface(&rport).and_then(|i| i.ip_cidr.as_ref()).is_none() {
                    r.set_ip(&rport, "203.0.113.2/30");
                }
                r.default_gateway = Some("203.0.113.1".to_string());
                r.nat_masquerade = true;
                log.push(format!("{}: default route 0.0.0.0/0 -> 203.0.113.1 + NAT masquerade", r.name));
            } else {
                r.default_gateway = None;
                r.nat_masquerade = false;
                log.push(format!("{}: default route removed", r.name));
            }
        }
    }
    if log.is_empty() {
        log.push("No router is directly connected to an Internet (NAT) cloud.".to_string());
    }
    log
}

/// Evaluates all automated checks for a Catalog / Ticket / Diagnosis lab.
pub fn evaluate_lab_checks(lab: &Lab) -> Vec<CheckResult> {
    let Some(course) = &lab.course else {
        return Vec::new();
    };
    let summary = compute_routing_summary(lab);
    let mut results = Vec::with_capacity(course.checks.len());
    let mut cached_pon: Option<Vec<crate::pro_tools::PonOpticalPath>> = None;

    for check in &course.checks {
        let (passed, detail) = match &check.kind {
            CheckKind::NodeRunning(name) => match lab.node_by_name(name) {
                Some(n) if n.state == NodeState::Running => (true, format!("{name} is running")),
                Some(n) => (false, format!("{name} is {}", n.state.label())),
                None => (false, format!("Node {name} is missing")),
            },
            CheckKind::AllLinksUp => {
                let down: Vec<u32> = lab.links.iter().filter(|l| !l.up).map(|l| l.id).collect();
                if down.is_empty() {
                    (true, "All cables are plugged in and UP".to_string())
                } else {
                    (false, format!("{} cable(s) currently unplugged/down", down.len()))
                }
            }
            CheckKind::LinkUp { a, b } => {
                let found = lab.links.iter().any(|l| {
                    let na = lab.node(l.a_node).map(|n| n.name.as_str()).unwrap_or("");
                    let nb = lab.node(l.b_node).map(|n| n.name.as_str()).unwrap_or("");
                    ((na.eq_ignore_ascii_case(a) && nb.eq_ignore_ascii_case(b))
                        || (na.eq_ignore_ascii_case(b) && nb.eq_ignore_ascii_case(a)))
                        && l.up
                });
                (
                    found,
                    if found {
                        format!("Link {a} - {b} is UP")
                    } else {
                        format!("Link {a} - {b} is missing or down")
                    },
                )
            }
            CheckKind::PingReachable { from, to } => match lab.node_by_name(from) {
                Some(src) => {
                    let res = simulate_ping(lab, src.id, to, 3);
                    (
                        res.success,
                        if res.success {
                            format!("{from} -> {to} OK ({:.1} ms)", res.avg_rtt_ms)
                        } else {
                            format!("{from} cannot reach {to}")
                        },
                    )
                }
                None => (false, format!("Source node {from} not found")),
            },
            CheckKind::PingBlocked { from, to } => match lab.node_by_name(from) {
                Some(src) => {
                    let res = simulate_ping(lab, src.id, to, 2);
                    (
                        !res.success,
                        if !res.success {
                            format!("{from} is properly isolated from {to}")
                        } else {
                            format!("SECURITY LEAK: {from} can still reach {to}!")
                        },
                    )
                }
                None => (false, format!("Source node {from} not found")),
            },
            CheckKind::MinThroughputMbps { from, to, min_mbps } => {
                match (lab.node_by_name(from), lab.node_by_name(to)) {
                    (Some(src), Some(dst)) => {
                        let telem = crate::traffic_gen::analyze_lab_path(lab, src.id, dst.id);
                        let cfg = crate::traffic_gen::TrafficGenState::default();
                        let sample = crate::traffic_gen::compute_interval_metrics(&cfg, &telem, 3, false);
                        if !sample.reachable {
                            let reason = telem
                                .reason
                                .unwrap_or_else(|| "Path unreachable or out of RF range".to_string());
                            (false, format!("{from} -> {to} unreachable ({reason})"))
                        } else {
                            let ok = sample.tx_mbps >= *min_mbps;
                            let mbytes = sample.tx_mbps / 8.0;
                            let target_mbytes = *min_mbps / 8.0;
                            (
                                ok,
                                if ok {
                                    format!(
                                        "{:.1} Mbps ({:.1} MB/s) >= {:.1} Mbps ({:.1} MB/s)",
                                        sample.tx_mbps, mbytes, min_mbps, target_mbytes
                                    )
                                } else {
                                    format!(
                                        "Too slow: {:.1} Mbps ({:.2} MB/s), need >= {:.1} Mbps ({})",
                                        sample.tx_mbps, mbytes, min_mbps, telem.bottleneck_label
                                    )
                                },
                            )
                        }
                    }
                    (None, _) => (false, format!("Source node {from} not found")),
                    (_, None) => (false, format!("Target node {to} not found")),
                }
            }
            CheckKind::PonOnuOnline { onu } => {
                let paths = cached_pon
                    .get_or_insert_with(|| crate::pro_tools::compute_pon_paths_for_lab(lab, 1490));
                match paths.iter().find(|p| p.onu_name.eq_ignore_ascii_case(onu)) {
                    Some(path) => {
                        let ok = path.state_label.starts_with("Online");
                        let rx_txt = path
                            .onu_rx_dbm
                            .map(|v| format!("{v:.1} dBm"))
                            .unwrap_or_else(|| "LOS".to_string());
                        (
                            ok,
                            format!("{onu}: {} (Rx {rx_txt}, loss {:.1} dB)", path.state_label, path.downstream_loss_db),
                        )
                    }
                    None => (false, format!("{onu} has no optical path to any OLT")),
                }
            }
            CheckKind::NatEnabled(node) => match lab.node_by_name(node) {
                Some(n) => (
                    n.nat_masquerade,
                    if n.nat_masquerade {
                        format!("{node} NAT masquerade is enabled")
                    } else {
                        format!("{node} NAT masquerade is disabled")
                    },
                ),
                None => (false, format!("Node {node} not found")),
            },
            CheckKind::OspfNeighbors { node, min_neighbors } => match lab.node_by_name(node) {
                Some(n) => {
                    let count = summary
                        .ospf_adjacencies
                        .iter()
                        .filter(|a| a.up && (a.node_a == n.id || a.node_b == n.id))
                        .count();
                    (
                        count >= *min_neighbors,
                        format!("{node} has {count} Full OSPF neighbor(s) (need {min_neighbors})"),
                    )
                }
                None => (false, format!("Node {node} not found")),
            },
            CheckKind::HasDefaultRoute(node) => match lab.node_by_name(node) {
                Some(n) => {
                    let has = summary
                        .routes_by_node
                        .get(&n.id)
                        .map(|rs| rs.iter().any(|r| r.active && r.dst_cidr == "0.0.0.0/0"))
                        .unwrap_or(false);
                    (
                        has,
                        if has {
                            format!("{node} has an active 0.0.0.0/0 route")
                        } else {
                            format!("{node} has no default route")
                        },
                    )
                }
                None => (false, format!("Node {node} not found")),
            },
            CheckKind::HasIpOnPort { node, port } => match lab.node_by_name(node) {
                Some(n) => {
                    let ip = n.interface(port).and_then(|i| i.ip_cidr.clone());
                    match ip {
                        Some(v) => (true, format!("{node}:{port} has {v}")),
                        None => (false, format!("{node}:{port} has no IP address")),
                    }
                }
                None => (false, format!("Node {node} not found")),
            },
            CheckKind::NoAddressErrors => {
                let errs = summary
                    .address_issues
                    .iter()
                    .filter(|i| i.severity == IssueSeverity::Error)
                    .count();
                (
                    errs == 0,
                    if errs == 0 {
                        "Zero IP/mask/subnet conflicts".to_string()
                    } else {
                        format!("{errs} addressing error(s) detected")
                    },
                )
            }
        };

        results.push(CheckResult {
            id: check.id.clone(),
            title: check.title.clone(),
            passed,
            detail,
        });
    }
    results
}

/// Generates simulated live packet frames for the Packet Capture sniffer on a link.
pub fn generate_capture_frames(lab: &Lab, link_id: u32, tick: u32) -> Vec<PacketFrame> {
    let Some(link) = lab.link(link_id) else {
        return Vec::new();
    };
    if !is_link_operational(lab, link) {
        return Vec::new();
    }
    let (Some(na), Some(nb)) = (lab.node(link.a_node), lab.node(link.b_node)) else {
        return Vec::new();
    };
    let ip_a = na
        .interface(&link.a_port)
        .and_then(|i| i.ip_cidr.as_deref())
        .and_then(|c| c.split('/').next())
        .unwrap_or("0.0.0.0")
        .to_string();
    let ip_b = nb
        .interface(&link.b_port)
        .and_then(|i| i.ip_cidr.as_deref())
        .and_then(|c| c.split('/').next())
        .unwrap_or("0.0.0.0")
        .to_string();

    let mut frames = Vec::new();
    let base_seq = tick.saturating_mul(2);
    if na.ospf_enabled || nb.ospf_enabled {
        let (ospf_src, ospf_area) = if na.ospf_enabled {
            (ip_a.clone(), na.ospf_area.as_str())
        } else {
            (ip_b.clone(), nb.ospf_area.as_str())
        };
        frames.push(PacketFrame {
            seq: base_seq + 1,
            time_s: tick as f32 * 0.5,
            src: ospf_src,
            dst: "224.0.0.5".to_string(),
            proto: "OSPF".to_string(),
            length: 78,
            info: format!("Hello Packet (Area {ospf_area})"),
        });
    }
    frames.push(PacketFrame {
        seq: base_seq + 2,
        time_s: tick as f32 * 0.5 + 0.12,
        src: na.name.clone(),
        dst: "01:80:c2:00:00:0e".to_string(),
        proto: "LLDP".to_string(),
        length: 114,
        info: format!("Chassis={} Port={}", na.name, link.a_port),
    });
    if tick % 2 == 0 {
        frames.push(PacketFrame {
            seq: base_seq + 3,
            time_s: tick as f32 * 0.5 + 0.25,
            src: ip_a.clone(),
            dst: ip_b.clone(),
            proto: "ICMP".to_string(),
            length: 98,
            info: format!("Echo (ping) request  id=0x04a1 seq={}", tick),
        });
        frames.push(PacketFrame {
            seq: base_seq + 4,
            time_s: tick as f32 * 0.5 + 0.27,
            src: ip_b,
            dst: ip_a,
            proto: "ICMP".to_string(),
            length: 98,
            info: format!("Echo (ping) reply    id=0x04a1 seq={}", tick),
        });
    }
    frames
}

/// Keeps `vmbr0` IP/gateway synchronized with physical port `eno1` on a Proxmox VE node.
pub fn sync_proxmox_vmbr0_from_eno1(node: &mut Node) {
    if node.kind != NodeKind::Proxmox {
        return;
    }
    let eno1_ip = node.interface("eno1").and_then(|i| i.ip_cidr.clone());
    let gw = node.default_gateway.clone();
    if let Some(br) = node.proxmox.bridges.iter_mut().find(|b| b.name == "vmbr0") {
        if br.bridge_ports.trim() == "eno1" {
            br.ip_cidr = eno1_ip;
            br.gateway = gw;
        }
    }
}

/// Keeps physical uplink (`eno1`) IP/gateway synchronized when `vmbr0` is edited from the Proxmox Web UI.
pub fn sync_proxmox_eno1_from_vmbr0(node: &mut Node) {
    if node.kind != NodeKind::Proxmox {
        return;
    }
    let br_info = node
        .proxmox
        .bridges
        .iter()
        .find(|b| b.name == "vmbr0")
        .map(|b| (b.bridge_ports.trim().to_string(), b.ip_cidr.clone(), b.gateway.clone()));
    if let Some((uplink, ip_cidr, gw)) = br_info {
        if !uplink.is_empty() {
            if let Some(iface) = node.interface_mut(&uplink) {
                iface.ip_cidr = ip_cidr;
            }
            if gw.is_some() {
                node.default_gateway = gw;
            }
        }
    }
}

/// Simulates a ping originating from inside a running Proxmox VE VM or LXC container out through its bridge.
pub fn simulate_proxmox_guest_ping(
    lab: &Lab,
    node_id: u32,
    vmid: u32,
    target: &str,
) -> Result<PingResult, String> {
    let node = lab
        .node(node_id)
        .ok_or_else(|| "Proxmox node not found.".to_string())?;
    if node.state != NodeState::Running {
        return Err(format!("{} is powered off.", node.name));
    }
    let guest = node
        .proxmox
        .guest(vmid)
        .ok_or_else(|| format!("Guest VMID {vmid} does not exist on {}.", node.name))?;
    if !guest.running {
        return Err(format!(
            "{} {vmid} ({}) is stopped. Start it first.",
            guest.kind.label(),
            guest.name
        ));
    }
    let guest_cidr = guest
        .ip_cidr
        .as_deref()
        .and_then(Ipv4Cidr::parse)
        .ok_or_else(|| {
            format!(
                "{} {vmid} ({}) has no IPv4 address assigned.",
                guest.kind.label(),
                guest.name
            )
        })?;
    let br = node
        .proxmox
        .bridge(&guest.bridge)
        .ok_or_else(|| format!("Bridge '{}' does not exist.", guest.bridge))?;
    if guest.vlan_tag.is_some() && !br.vlan_aware {
        return Err(format!(
            "Bridge '{}' is not VLAN-aware, so VLAN tag {} cannot pass.",
            br.name,
            guest.vlan_tag.unwrap_or(0)
        ));
    }
    let uplink = br.bridge_ports.trim();
    if uplink.is_empty() {
        return Err(format!(
            "Bridge '{}' is internal-only (no physical bridge_ports uplink).",
            br.name
        ));
    }
    // Check if target is another running guest on the same Proxmox bridge & VLAN
    if let Some((dst_ip, dst_name)) = resolve_target(lab, node_id, target) {
        if let Some(peer_g) = proxmox_guest_matches_ip(node, None, dst_ip) {
            if peer_g.bridge.eq_ignore_ascii_case(&guest.bridge)
                && peer_g.vlan_tag == guest.vlan_tag
                && guest_cidr.contains(dst_ip)
            {
                let mut lines = vec![format!(
                    "PING {} ({}) from {} {} ({}) via {}: 56 bytes of data.",
                    dst_name,
                    format_ipv4(dst_ip),
                    guest.kind.short_badge(),
                    guest.vmid,
                    guest_cidr.ip_string(),
                    guest.bridge
                )];
                for seq in 1..=4 {
                    lines.push(format!(
                        "64 bytes from {}: icmp_seq={seq} ttl=64 time=0.4 ms",
                        format_ipv4(dst_ip)
                    ));
                }
                lines.push("--- internal vmbr bridge ping statistics ---".to_string());
                lines.push("4 packets transmitted, 4 received, 0% packet loss".to_string());
                return Ok(PingResult {
                    from_node: node_id,
                    from_name: format!("{} / {} {} ({})", node.name, guest.kind.short_badge(), guest.vmid, guest.name),
                    to_name: dst_name,
                    target_ip: format_ipv4(dst_ip),
                    sent: 4,
                    received: 4,
                    avg_rtt_ms: 0.4,
                    lines,
                    path_links: Vec::new(),
                    success: true,
                });
            }
        }
    }
    // Build a temporary lab snapshot where the host's uplink takes the guest's IP/gw/VLAN so full L3/ACL/NAT/OSPF routing runs authentically
    let mut temp_lab = lab.clone();
    if let Some(n) = temp_lab.node_mut(node_id) {
        if let Some(iface) = n.interface_mut(uplink) {
            iface.ip_cidr = guest.ip_cidr.clone();
            if let Some(vid) = guest.vlan_tag {
                iface.vlan_id = Some(vid);
            }
        }
        if guest.gateway.is_some() {
            n.default_gateway = guest.gateway.clone();
        }
    }
    Ok(simulate_ping(&temp_lab, node_id, target, 4))
}

fn execute_proxmox_cli(
    lab: &mut Lab,
    node_id: u32,
    tokens: &[&str],
    lower: &str,
) -> Option<Vec<String>> {
    let first = tokens.first()?.to_ascii_lowercase();
    match first.as_str() {
        "pveversion" => Some(vec![
            "pve-manager/8.3.2/3e76eec21c4a14a7 (running kernel: 6.8.12-5-pve)".to_string(),
            "qemu-server: 8.3.3 · pve-container: 5.2.3 · proxmox-ve: 8.3.0".to_string(),
        ]),
        "pvesm" => {
            let sub = tokens.get(1).copied().unwrap_or("status").to_ascii_lowercase();
            if sub != "status" {
                return Some(vec!["Usage: pvesm status".to_string()]);
            }
            let node = lab.node(node_id)?;
            let mut out = vec![
                "Name             Type     Status           Total (GB)     Used (GB)    Avail (GB)        %".to_string(),
                "---------------  -------  --------  -----------------  ------------  ------------  -------".to_string(),
            ];
            for st in &node.proxmox.storages {
                let used = node.proxmox.storage_used_gb(&st.name).min(st.total_gb);
                let avail = st.total_gb.saturating_sub(used);
                let pct = if st.total_gb > 0 {
                    (used as f32 / st.total_gb as f32) * 100.0
                } else {
                    0.0
                };
                out.push(format!(
                    "{:<15}  {:<7}  active    {:>17}  {:>12}  {:>12}  {:>6.1}%",
                    st.name, st.kind, st.total_gb, used, avail, pct
                ));
            }
            Some(out)
        }
        "brctl" => {
            let node = lab.node(node_id)?;
            let mut out = vec![
                "bridge name     VLAN-aware  IPv4 / CIDR         interfaces".to_string(),
                "--------------  ----------  ------------------  --------------------------------".to_string(),
            ];
            for br in &node.proxmox.bridges {
                let mut ifaces: Vec<String> = Vec::new();
                if !br.bridge_ports.trim().is_empty() {
                    ifaces.push(br.bridge_ports.trim().to_string());
                }
                for g in &node.proxmox.guests {
                    if g.running && g.bridge.eq_ignore_ascii_case(&br.name) {
                        let vnic = match g.kind {
                            ProxmoxGuestKind::QemuVm => format!("tap{}i0", g.vmid),
                            ProxmoxGuestKind::LxcContainer => format!("veth{}i0", g.vmid),
                        };
                        if let Some(vid) = g.vlan_tag {
                            ifaces.push(format!("{vnic}(vlan{vid})"));
                        } else {
                            ifaces.push(vnic);
                        }
                    }
                }
                let ip = br.ip_cidr.as_deref().unwrap_or("-");
                out.push(format!(
                    "{:<14}  {:<10}  {:<18}  {}",
                    br.name,
                    if br.vlan_aware { "yes" } else { "no" },
                    ip,
                    if ifaces.is_empty() { "(isolated)".to_string() } else { ifaces.join(", ") }
                ));
            }
            Some(out)
        }
        "pvesh" => {
            let node = lab.node(node_id)?;
            let used_ram = node.proxmox.used_ram_mb();
            let used_cpu = node.proxmox.allocated_vcpus();
            let running = node.proxmox.running_guest_count();
            let total = node.proxmox.guests.len();
            Some(vec![
                format!("Proxmox VE API GET /nodes/{}/status:", node.name),
                format!("  pveversion : {}", node.os_version),
                format!("  cluster    : {}", node.proxmox.cluster_name.as_deref().unwrap_or("standalone")),
                format!("  cpu        : {used_cpu} / {} vCPUs allocated", node.cpus),
                format!("  memory     : {used_ram} MB / {} MB", node.ram_mb),
                format!("  guests     : {running} running / {total} total"),
                format!("  web_ui     : https://{}:8006", node.first_ip().as_deref().unwrap_or("unassigned")),
            ])
        }
        "qm" => Some(handle_proxmox_guest_cmd(lab, node_id, ProxmoxGuestKind::QemuVm, &tokens[1..])),
        "pct" => Some(handle_proxmox_guest_cmd(lab, node_id, ProxmoxGuestKind::LxcContainer, &tokens[1..])),
        _ if lower == "ip link" || lower == "ip link show" => {
            let node = lab.node(node_id)?;
            let mut out = vec![format!("Network interfaces on {}:", node.name)];
            for (idx, iface) in node.interfaces.iter().enumerate() {
                let st = if iface.enabled { "UP" } else { "DOWN" };
                let ip = iface.ip_cidr.as_deref().unwrap_or("-");
                out.push(format!("{}: {}: <{st}> mac {} ip {}", idx + 1, iface.name, iface.mac, ip));
            }
            for br in &node.proxmox.bridges {
                out.push(format!(
                    "br: {}: <UP> ports=[{}] vlan-aware={} ip={}",
                    br.name,
                    br.bridge_ports,
                    if br.vlan_aware { "yes" } else { "no" },
                    br.ip_cidr.as_deref().unwrap_or("-")
                ));
            }
            Some(out)
        }
        _ => None,
    }
}

fn handle_proxmox_guest_cmd(
    lab: &mut Lab,
    node_id: u32,
    kind: ProxmoxGuestKind,
    args: &[&str],
) -> Vec<String> {
    let tool = match kind {
        ProxmoxGuestKind::QemuVm => "qm",
        ProxmoxGuestKind::LxcContainer => "pct",
    };
    let Some(sub) = args.first().map(|s| s.to_ascii_lowercase()) else {
        return vec![format!(
            "Usage: {tool} <list|start|stop|destroy|config|create|set|exec> ..."
        )];
    };

    match sub.as_str() {
        "list" => {
            let Some(node) = lab.node(node_id) else {
                return vec!["Error: node not found.".to_string()];
            };
            let mut out = vec![
                "VMID   NAME              STATUS    CPU  MEM(MB)  DISK(GB)  BRIDGE  VLAN  IPv4".to_string(),
                "-----  ----------------  --------  ---  -------  --------  ------  ----  ------------------".to_string(),
            ];
            let mut count = 0usize;
            for g in &node.proxmox.guests {
                if g.kind != kind {
                    continue;
                }
                count += 1;
                let vlan_s = g.vlan_tag.map(|v| v.to_string()).unwrap_or_else(|| "-".to_string());
                let ip_s = g.ip_cidr.as_deref().unwrap_or("-");
                out.push(format!(
                    "{:<5}  {:<16}  {:<8}  {:>3}  {:>7}  {:>8}  {:<6}  {:<4}  {}",
                    g.vmid,
                    g.name,
                    if g.running { "running" } else { "stopped" },
                    g.cpus,
                    g.ram_mb,
                    g.disk_gb,
                    g.bridge,
                    vlan_s,
                    ip_s
                ));
            }
            if count == 0 {
                out.push(format!("(no {} configured — use '{tool} create <vmid> --name <name>')", kind.label()));
            }
            out
        }
        "start" | "stop" | "shutdown" => {
            let Some(vmid) = args.get(1).and_then(|s| s.parse::<u32>().ok()) else {
                return vec![format!("Usage: {tool} {sub} <vmid>")];
            };
            let start = sub == "start";
            let Some(node) = lab.node_mut(node_id) else {
                return vec!["Error: node not found.".to_string()];
            };
            let Some(g) = node.proxmox.guest_mut(vmid) else {
                return vec![format!("Configuration file for VMID {vmid} does not exist.")];
            };
            if g.kind != kind {
                return vec![format!("VMID {vmid} is a {}, use the matching command.", g.kind.label())];
            }
            g.running = start;
            let gname = g.name.clone();
            let used_ram = node.proxmox.used_ram_mb();
            node.mem_used_mb = used_ram.min(node.ram_mb);
            node.logs.push(format!(
                "pve: {} {vmid} ({gname}) {}",
                kind.short_badge(),
                if start { "started" } else { "stopped" }
            ));
            vec![format!(
                "{} {vmid} ({gname}) is now {}.",
                kind.label(),
                if start { "running" } else { "stopped" }
            )]
        }
        "destroy" => {
            let Some(vmid) = args.get(1).and_then(|s| s.parse::<u32>().ok()) else {
                return vec![format!("Usage: {tool} destroy <vmid>")];
            };
            let Some(node) = lab.node_mut(node_id) else {
                return vec!["Error: node not found.".to_string()];
            };
            let Some(pos) = node.proxmox.guests.iter().position(|g| g.vmid == vmid && g.kind == kind) else {
                return vec![format!("{} {vmid} not found.", kind.label())];
            };
            if node.proxmox.guests[pos].running {
                return vec![format!("Cannot destroy running {} {vmid}. Stop it first.", kind.label())];
            }
            let removed = node.proxmox.guests.remove(pos);
            node.logs.push(format!("pve: destroyed {} {vmid} ({})", kind.short_badge(), removed.name));
            vec![format!("Destroyed {} {vmid} ({}).", kind.label(), removed.name)]
        }
        "config" => {
            let Some(vmid) = args.get(1).and_then(|s| s.parse::<u32>().ok()) else {
                return vec![format!("Usage: {tool} config <vmid>")];
            };
            let Some(node) = lab.node(node_id) else {
                return vec!["Error: node not found.".to_string()];
            };
            let Some(g) = node.proxmox.guest(vmid) else {
                return vec![format!("VMID {vmid} does not exist.")];
            };
            let vlan_part = g.vlan_tag.map(|v| format!(",tag={v}")).unwrap_or_default();
            vec![
                format!("# /etc/pve/{}/{vmid}.conf", if g.kind == ProxmoxGuestKind::QemuVm { "qemu-server" } else { "lxc" }),
                format!("name: {}", g.name),
                format!("ostype: {}", g.os_template),
                format!("cores: {}", g.cpus),
                format!("memory: {}", g.ram_mb),
                format!("scsi0: {}:{}-disk-0,size={}G", g.storage, g.vmid, g.disk_gb),
                format!("net0: virtio={},bridge={}{vlan_part}", g.mac, g.bridge),
                format!(
                    "ipconfig0: ip={}{}",
                    g.ip_cidr.as_deref().unwrap_or("dhcp"),
                    g.gateway.as_deref().map(|gw| format!(",gw={gw}")).unwrap_or_default()
                ),
            ]
        }
        "create" => {
            let Some(vmid) = args.get(1).and_then(|s| s.parse::<u32>().ok()) else {
                return vec![format!(
                    "Usage: {tool} create <vmid> --name <name> [--memory <mb>] [--cores <n>] [--disk <gb>] [--bridge <vmbr>] [--ip <cidr>] [--gw <ip>] [--vlan <vid>]"
                )];
            };
            let Some(node) = lab.node_mut(node_id) else {
                return vec!["Error: node not found.".to_string()];
            };
            if node.proxmox.guest(vmid).is_some() {
                return vec![format!("VMID {vmid} already exists on {}.", node.name)];
            }
            let mut name = format!("{}-{vmid}", if kind == ProxmoxGuestKind::QemuVm { "vm" } else { "ct" });
            let mut ram_mb = if kind == ProxmoxGuestKind::QemuVm { 1024 } else { 256 };
            let mut cpus = 1u8;
            let mut disk_gb = if kind == ProxmoxGuestKind::QemuVm { 20 } else { 8 };
            let mut bridge = "vmbr0".to_string();
            let mut vlan_tag: Option<u16> = None;
            let mut ip_cidr: Option<String> = None;
            let mut gateway: Option<String> = node.default_gateway.clone();

            let mut idx = 2usize;
            while idx + 1 < args.len() {
                let flag = args[idx].to_ascii_lowercase();
                let val = args[idx + 1];
                match flag.as_str() {
                    "--name" | "--hostname" => name = val.to_string(),
                    "--memory" => {
                        if let Ok(m) = val.parse::<u32>() {
                            ram_mb = m.clamp(64, 65536);
                        }
                    }
                    "--cores" => {
                        if let Ok(c) = val.parse::<u8>() {
                            cpus = c.clamp(1, 32);
                        }
                    }
                    "--disk" => {
                        if let Ok(d) = val.parse::<u32>() {
                            disk_gb = d.clamp(1, 2048);
                        }
                    }
                    "--bridge" | "--net0" => bridge = val.to_string(),
                    "--vlan" => {
                        if let Ok(v) = val.parse::<u16>() {
                            if (1..=4094).contains(&v) {
                                vlan_tag = Some(v);
                            }
                        }
                    }
                    "--ip" => {
                        if Ipv4Cidr::parse(val).is_none() {
                            return vec![format!("Invalid IPv4/CIDR '{val}'. Example: 192.168.10.100/24")];
                        }
                        ip_cidr = Some(val.to_string());
                    }
                    "--gw" | "--gateway" => {
                        if parse_ipv4(val).is_none() {
                            return vec![format!("Invalid gateway IP '{val}'.")];
                        }
                        gateway = Some(val.to_string());
                    }
                    _ => {}
                }
                idx += 2;
            }
            if node.proxmox.bridge(&bridge).is_none() {
                return vec![format!("Bridge '{bridge}' does not exist. Run 'brctl show' to list bridges.")];
            }
            let mac = ProxmoxNodeConfig::generate_mac(node.id, vmid);
            node.proxmox.guests.push(ProxmoxGuest {
                vmid,
                name: name.clone(),
                kind,
                os_template: if kind == ProxmoxGuestKind::QemuVm {
                    "Ubuntu 24.04".to_string()
                } else {
                    "Alpine 3.20".to_string()
                },
                running: false,
                cpus,
                ram_mb,
                disk_gb,
                bridge: bridge.clone(),
                vlan_tag,
                ip_cidr: ip_cidr.clone(),
                gateway,
                mac,
                storage: "local-lvm".to_string(),
            });
            node.logs.push(format!("pve: created {} {vmid} ({name})", kind.short_badge()));
            vec![format!(
                "Created {} {vmid} ({name}) · {cpus} vCPU · {ram_mb} MB · {disk_gb} GB · {bridge}{}",
                kind.label(),
                ip_cidr.map(|i| format!(" · {i}")).unwrap_or_default()
            )]
        }
        "set" => {
            let Some(vmid) = args.get(1).and_then(|s| s.parse::<u32>().ok()) else {
                return vec![format!(
                    "Usage: {tool} set <vmid> [--ip <cidr>] [--gw <ip>] [--bridge <vmbr>] [--vlan <vid|none>] [--memory <mb>] [--cores <n>]"
                )];
            };
            let Some(node) = lab.node_mut(node_id) else {
                return vec!["Error: node not found.".to_string()];
            };
            let bridges: Vec<String> = node.proxmox.bridges.iter().map(|b| b.name.clone()).collect();
            let Some(g) = node.proxmox.guest_mut(vmid) else {
                return vec![format!("VMID {vmid} does not exist.")];
            };
            let mut idx = 2usize;
            while idx + 1 < args.len() {
                let flag = args[idx].to_ascii_lowercase();
                let val = args[idx + 1];
                match flag.as_str() {
                    "--ip" => {
                        if val.eq_ignore_ascii_case("none") {
                            g.ip_cidr = None;
                        } else if Ipv4Cidr::parse(val).is_some() {
                            g.ip_cidr = Some(val.to_string());
                        } else {
                            return vec![format!("Invalid IPv4/CIDR '{val}'.")];
                        }
                    }
                    "--gw" | "--gateway" => {
                        if val.eq_ignore_ascii_case("none") {
                            g.gateway = None;
                        } else if parse_ipv4(val).is_some() {
                            g.gateway = Some(val.to_string());
                        } else {
                            return vec![format!("Invalid gateway IP '{val}'.")];
                        }
                    }
                    "--bridge" => {
                        if !bridges.iter().any(|b| b.eq_ignore_ascii_case(val)) {
                            return vec![format!("Bridge '{val}' does not exist.")];
                        }
                        g.bridge = val.to_string();
                    }
                    "--vlan" => {
                        if val.eq_ignore_ascii_case("none") || val == "0" {
                            g.vlan_tag = None;
                        } else if let Ok(v) = val.parse::<u16>() {
                            if (1..=4094).contains(&v) {
                                g.vlan_tag = Some(v);
                            } else {
                                return vec!["VLAN tag must be between 1 and 4094.".to_string()];
                            }
                        } else {
                            return vec![format!("Invalid VLAN tag '{val}'.")];
                        }
                    }
                    "--memory" => {
                        if let Ok(m) = val.parse::<u32>() {
                            g.ram_mb = m.clamp(64, 65536);
                        }
                    }
                    "--cores" => {
                        if let Ok(c) = val.parse::<u8>() {
                            g.cpus = c.clamp(1, 32);
                        }
                    }
                    _ => {}
                }
                idx += 2;
            }
            vec![format!("Updated {} {vmid} ({}).", g.kind.label(), g.name)]
        }
        "exec" | "guest" => {
            // Supports `pct exec <ctid> -- ping <target>` and `qm guest exec <vmid> -- ping <target>`
            let offset = if sub == "guest" && args.get(1).is_some_and(|s| s.eq_ignore_ascii_case("exec")) {
                2
            } else {
                1
            };
            let Some(vmid) = args.get(offset).and_then(|s| s.parse::<u32>().ok()) else {
                return vec![format!(
                    "Usage: {} <vmid> -- ping <target>",
                    if kind == ProxmoxGuestKind::QemuVm { "qm guest exec" } else { "pct exec" }
                )];
            };
            let rest: Vec<&str> = args
                .iter()
                .skip(offset + 1)
                .copied()
                .filter(|t| *t != "--")
                .collect();
            if rest.first().is_some_and(|s| s.eq_ignore_ascii_case("ping")) && rest.len() >= 2 {
                match simulate_proxmox_guest_ping(lab, node_id, vmid, rest[1]) {
                    Ok(res) => res.lines,
                    Err(e) => vec![format!("Error: {e}")],
                }
            } else {
                vec!["Supported guest exec command: ping <ip|node|vm>".to_string()]
            }
        }
        _ => vec![format!(
            "Unknown {tool} subcommand '{sub}'. Try: list, start, stop, destroy, config, create, set, exec."
        )],
    }
}

fn execute_pon_cli(
    lab: &mut Lab,
    node_id: u32,
    node_snapshot: &Node,
    tokens: &[&str],
    lower: &str,
) -> Option<Vec<String>> {
    if lower == "show autofind" || lower == "display ont autofind all" || lower == "show gpon onu uncfg" {
        let paths = crate::pro_tools::compute_pon_paths_for_lab(lab, 1490);
        let mut out = vec![format!(
            "Autofind ONUs discovered on {} ({}):",
            node_snapshot.name,
            node_snapshot.pon.vendor_profile.short_label()
        )];
        let mut count = 0usize;
        for pt in &paths {
            if pt.olt_id == node_id {
                if let Some(onu) = lab.node(pt.onu_id) {
                    count += 1;
                    let registered = node_snapshot
                        .pon
                        .find_provision_by_sn(&onu.pon.serial_number)
                        .is_some();
                    let rx = pt.onu_rx_dbm.map(|v| format!("{v:+.1} dBm")).unwrap_or_else(|| "LOS".into());
                    out.push(format!(
                        "  #{count} {}  SN={}  LOID={}  Rx={}  [{}]  ({})",
                        onu.name,
                        onu.pon.serial_number,
                        onu.pon.loid,
                        rx,
                        if registered { "REGISTERED" } else { "UNREGISTERED" },
                        pt.state_label
                    ));
                }
            }
        }
        if count == 0 {
            out.push("  (no ONUs discovered on this OLT)".to_string());
        }
        return Some(out);
    }

    if lower == "show onu"
        || lower == "show onu all"
        || lower.starts_with("display ont info")
        || lower == "show gpon onu state"
    {
        let paths = crate::pro_tools::compute_pon_paths_for_lab(lab, 1490);
        let relevant: Vec<_> = paths
            .iter()
            .filter(|pt| pt.olt_id == node_id || pt.onu_id == node_id)
            .collect();
        if relevant.is_empty() {
            return Some(vec![
                "No ONUs detected on PON ports.".to_string(),
                "Connect OLT -> Splitter -> ONU with cables to bring optical links online.".to_string(),
            ]);
        }
        let mut out = vec![
            "ONT  ONU        SN              AUTH  VLAN  RATE   ONU Rx     STATE".to_string(),
            "---  ---------  --------------  ----  ----  -----  ---------  -----------------------".to_string(),
        ];
        for pt in relevant {
            let ont_s = pt.ont_id.map(|id| id.to_string()).unwrap_or_else(|| "-".into());
            let auth_s = if pt.authorized { "OK" } else { "DENY" };
            let vlan_s = pt.service_vlan.map(|v| v.to_string()).unwrap_or_else(|| "untag".into());
            let orx = pt.onu_rx_dbm.map(|v| format!("{v:+.1} dBm")).unwrap_or_else(|| "LOS".into());
            out.push(format!(
                "{:<3}  {:<9}  {:<14}  {:<4}  {:<4}  {:>4}M  {:<9}  {}",
                ont_s,
                pt.onu_name,
                pt.onu_sn,
                auth_s,
                vlan_s,
                pt.rate_limit_mbps,
                orx,
                pt.state_label
            ));
        }
        return Some(out);
    }

    if lower == "show service-port" || lower == "display service-port all" {
        if node_snapshot.kind != NodeKind::Olt {
            return Some(vec!["Command only applies to an FTTH OLT.".to_string()]);
        }
        let mut out = vec![format!(
            "GPON Service-Ports on {} (Auth Mode: {}, Vendor: {}):",
            node_snapshot.name,
            if node_snapshot.pon.enforce_provisioning { "STRICT OMCI" } else { "OPEN" },
            node_snapshot.pon.vendor_profile.short_label()
        )];
        if node_snapshot.pon.provisioned_onus.is_empty() {
            out.push("  (no provisioned ONUs — use 'ont add <sn> vlan <vid> [rate <mbps>]')".to_string());
            return Some(out);
        }
        out.push("ONT  SERIAL          VLAN   MODE      RATE   STATUS   DESCRIPTION".to_string());
        out.push("---  --------------  -----  --------  -----  -------  ----------------".to_string());
        for pr in &node_snapshot.pon.provisioned_onus {
            let vlan_s = pr.service_vlan.map(|v| v.to_string()).unwrap_or_else(|| "untag".into());
            out.push(format!(
                "{:<3}  {:<14}  {:<5}  {:<8}  {:>4}M  {:<7}  {}",
                pr.ont_id,
                pr.serial_number,
                vlan_s,
                if pr.vlan_tagged_lan { "trunk" } else { "access" },
                pr.rate_limit_mbps,
                if pr.enabled { "active" } else { "suspend" },
                pr.description
            ));
        }
        return Some(out);
    }

    if lower == "show optical" || lower == "show pon power" {
        let paths = crate::pro_tools::compute_pon_paths_for_lab(lab, 1490);
        let relevant: Vec<_> = paths
            .iter()
            .filter(|pt| pt.olt_id == node_id || pt.onu_id == node_id)
            .collect();
        let mut out = vec![format!(
            "{} Optical Transceiver: TX {:+.1} dBm · SN {} · Adapter {}",
            node_snapshot.name,
            node_snapshot.pon.tx_power_dbm,
            node_snapshot.pon.serial_number,
            if node_snapshot.pon.power_adapter_on { "ON" } else { "OFF (Dying Gasp)" }
        )];
        if relevant.is_empty() {
            out.push("No active optical paths. Open FTTH Optical Lab -> OTDR for fiber analysis.".to_string());
        } else {
            for pt in relevant {
                let orx = pt.onu_rx_dbm.map(|v| format!("{v:+.1} dBm")).unwrap_or_else(|| "LOS".into());
                out.push(format!(
                    "  {} -> {}: loss -{:.2} dB @ 1490nm · ONU Rx {} · {:.0} m [{}]",
                    pt.olt_name,
                    pt.onu_name,
                    pt.downstream_loss_db,
                    orx,
                    pt.total_km * 1000.0,
                    pt.state_label
                ));
            }
        }
        return Some(out);
    }

    if lower == "show pon" || lower == "show interface" {
        let mut out = vec![
            format!(
                "PON DEVICE: {} ({}) · SN {}",
                node_snapshot.name,
                node_snapshot.kind.label(),
                node_snapshot.pon.serial_number
            ),
            format!("TX POWER:   {:+.1} dBm", node_snapshot.pon.tx_power_dbm),
            "PORTS:".to_string(),
        ];
        for iface in &node_snapshot.interfaces {
            let linked = lab.links.iter().any(|l| {
                l.up && ((l.a_node == node_id && l.a_port == iface.name)
                    || (l.b_node == node_id && l.b_port == iface.name))
            });
            out.push(format!(
                "  {:<8}  MAC {}  [{}]",
                iface.name,
                iface.mac,
                if linked { "OPTICAL-UP" } else { "NO-SIGNAL" }
            ));
        }
        return Some(out);
    }

    if lower.starts_with("pon tx-power ") {
        if let Some(val) = tokens.get(2).and_then(|s| s.parse::<f32>().ok()) {
            let clamped = val.clamp(-2.0, 9.0);
            if let Some(n) = lab.node_mut(node_id) {
                n.pon.tx_power_dbm = clamped;
            }
            return Some(vec![format!(
                "Set {} optical TX power to {:+.1} dBm.",
                node_snapshot.name, clamped
            )]);
        }
        return Some(vec!["Usage: pon tx-power <dBm> (e.g. pon tx-power 3.5)".to_string()]);
    }

    // OLT Provisioning & Policy Commands
    let first = tokens.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if first == "olt" {
        if node_snapshot.kind != NodeKind::Olt {
            return Some(vec!["Command 'olt' only applies to an FTTH OLT.".to_string()]);
        }
        let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let val = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        if sub == "auth" {
            let strict = match val.as_str() {
                "strict" | "on" | "enable" => true,
                "open" | "off" | "disable" => false,
                _ => return Some(vec!["Usage: olt auth strict | open".to_string()]),
            };
            if let Some(n) = lab.node_mut(node_id) {
                n.pon.enforce_provisioning = strict;
            }
            return Some(vec![format!(
                "{} OMCI ONU authorization set to {}.",
                node_snapshot.name,
                if strict { "STRICT (unregistered ONUs blocked)" } else { "OPEN (auto-pass)" }
            )]);
        }
        if sub == "vendor" {
            let vendor = match val.as_str() {
                "huawei" => PonOltVendor::Huawei,
                "zte" => PonOltVendor::Zte,
                "vsol" => PonOltVendor::Vsol,
                "generic" => PonOltVendor::Generic,
                _ => return Some(vec!["Usage: olt vendor huawei | zte | vsol | generic".to_string()]),
            };
            if let Some(n) = lab.node_mut(node_id) {
                n.pon.vendor_profile = vendor;
            }
            return Some(vec![format!(
                "{} vendor profile switched to {}.",
                node_snapshot.name,
                vendor.label()
            )]);
        }
        return Some(vec!["Usage: olt auth <strict|open>  |  olt vendor <huawei|zte|vsol|generic>".to_string()]);
    }

    if first == "service-port" {
        if node_snapshot.kind != NodeKind::Olt {
            return Some(vec!["Command 'service-port' only applies to an FTTH OLT.".to_string()]);
        }
        // Syntax: service-port vlan <vid|none> ont <sn|id>
        let mut vlan_opt: Option<Option<u16>> = None;
        let mut target_key: Option<String> = None;
        let mut i = 1usize;
        while i + 1 < tokens.len() {
            match tokens[i].to_ascii_lowercase().as_str() {
                "vlan" => {
                    let v = tokens[i + 1];
                    if v.eq_ignore_ascii_case("none") || v == "0" {
                        vlan_opt = Some(None);
                    } else if let Ok(vid) = v.parse::<u16>() {
                        if (1..=4094).contains(&vid) {
                            vlan_opt = Some(Some(vid));
                        } else {
                            return Some(vec!["VLAN ID must be between 1 and 4094.".to_string()]);
                        }
                    } else {
                        return Some(vec![format!("Invalid VLAN ID '{v}'.")]);
                    }
                    i += 2;
                }
                "ont" | "onu" => {
                    target_key = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                _ => i += 1,
            }
        }
        let (Some(vlan_val), Some(key)) = (vlan_opt, target_key) else {
            return Some(vec!["Usage: service-port vlan <1..4094|none> ont <sn|ont_id>".to_string()]);
        };
        if let Some(n) = lab.node_mut(node_id) {
            if let Some(pr) = n.pon.find_provision_mut(&key) {
                pr.service_vlan = vlan_val;
                return Some(vec![format!(
                    "Mapped ONT {} ({}) to {}.",
                    pr.ont_id,
                    pr.serial_number,
                    vlan_val.map(|v| format!("VLAN {v}")).unwrap_or_else(|| "Untagged".into())
                )]);
            }
        }
        return Some(vec![format!("Provisioned ONT '{key}' not found. Run 'ont add {key} vlan ...' first.")]);
    }

    if first == "ont" || first == "onu" {
        if node_snapshot.kind != NodeKind::Olt {
            return Some(vec!["ONT/ONU provisioning commands must be run on an FTTH OLT.".to_string()]);
        }
        let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        match sub.as_str() {
            "add" | "authorize" | "confirm" => {
                let Some(sn) = tokens.get(2).copied() else {
                    return Some(vec![
                        "Usage: ont add <serial_number> [vlan <1..4094>] [rate <mbps>] [tagged|untagged] [desc <text>]".to_string(),
                    ]);
                };
                let mut service_vlan: Option<u16> = None;
                let mut rate_limit_mbps = 1000u32;
                let mut vlan_tagged_lan = false;
                let mut description = String::new();
                let mut i = 3usize;
                while i < tokens.len() {
                    match tokens[i].to_ascii_lowercase().as_str() {
                        "vlan" if i + 1 < tokens.len() => {
                            if let Ok(vid) = tokens[i + 1].parse::<u16>() {
                                if (1..=4094).contains(&vid) {
                                    service_vlan = Some(vid);
                                } else {
                                    return Some(vec!["VLAN ID must be 1..4094.".to_string()]);
                                }
                            } else {
                                return Some(vec![format!("Invalid VLAN '{}'.", tokens[i + 1])]);
                            }
                            i += 2;
                        }
                        "rate" | "speed" if i + 1 < tokens.len() => {
                            if let Ok(r) = tokens[i + 1].parse::<u32>() {
                                rate_limit_mbps = r.clamp(1, 10000);
                            }
                            i += 2;
                        }
                        "desc" | "description" | "name" if i + 1 < tokens.len() => {
                            description = tokens[i + 1].to_string();
                            i += 2;
                        }
                        "tagged" | "trunk" => {
                            vlan_tagged_lan = true;
                            i += 1;
                        }
                        "untagged" | "access" => {
                            vlan_tagged_lan = false;
                            i += 1;
                        }
                        _ => i += 1,
                    }
                }
                if let Some(n) = lab.node_mut(node_id) {
                    if let Some(existing) = n.pon.find_provision_mut(sn) {
                        existing.service_vlan = service_vlan;
                        existing.rate_limit_mbps = rate_limit_mbps;
                        existing.line_profile = format!("{rate_limit_mbps}M-FTTH");
                        existing.vlan_tagged_lan = vlan_tagged_lan;
                        if !description.is_empty() {
                            existing.description = description;
                        }
                        existing.enabled = true;
                        return Some(vec![format!(
                            "Updated ONT {} ({}) · {} · {} Mbps.",
                            existing.ont_id,
                            existing.serial_number,
                            service_vlan.map(|v| format!("VLAN {v}")).unwrap_or_else(|| "Untagged".into()),
                            rate_limit_mbps
                        )]);
                    }
                    let ont_id = n.pon.next_ont_id();
                    n.pon.provisioned_onus.push(PonOnuProvision {
                        ont_id,
                        serial_number: sn.to_string(),
                        description,
                        service_vlan,
                        vlan_tagged_lan,
                        line_profile: format!("{rate_limit_mbps}M-FTTH"),
                        rate_limit_mbps,
                        enabled: true,
                    });
                    return Some(vec![format!(
                        "Authorized ONT {ont_id} ({sn}) · {} · {} Mbps ({}).",
                        service_vlan.map(|v| format!("VLAN {v}")).unwrap_or_else(|| "Untagged".into()),
                        rate_limit_mbps,
                        if vlan_tagged_lan { "trunk" } else { "access-untag" }
                    )]);
                }
                return Some(vec!["Error: OLT not found.".to_string()]);
            }
            "delete" | "remove" | "del" => {
                let Some(key) = tokens.get(2).copied() else {
                    return Some(vec!["Usage: ont delete <sn|ont_id>".to_string()]);
                };
                if let Some(n) = lab.node_mut(node_id) {
                    let before = n.pon.provisioned_onus.len();
                    let id_opt = key.parse::<u16>().ok();
                    n.pon.provisioned_onus.retain(|p| {
                        !(p.serial_number.eq_ignore_ascii_case(key) || id_opt == Some(p.ont_id))
                    });
                    if n.pon.provisioned_onus.len() < before {
                        return Some(vec![format!("De-authorized ONT '{key}'.")]);
                    }
                }
                return Some(vec![format!("ONT '{key}' not found in provisioning table.")]);
            }
            "set" => {
                let Some(key) = tokens.get(2).copied() else {
                    return Some(vec![
                        "Usage: ont set <sn|id> vlan <vid|none> | rate <mbps> | enable | disable | tagged | untagged".to_string(),
                    ]);
                };
                if let Some(n) = lab.node_mut(node_id) {
                    let Some(pr) = n.pon.find_provision_mut(key) else {
                        return Some(vec![format!("ONT '{key}' not found.")]);
                    };
                    let mut i = 3usize;
                    while i < tokens.len() {
                        match tokens[i].to_ascii_lowercase().as_str() {
                            "vlan" if i + 1 < tokens.len() => {
                                let v = tokens[i + 1];
                                if v.eq_ignore_ascii_case("none") || v == "0" {
                                    pr.service_vlan = None;
                                } else if let Ok(vid) = v.parse::<u16>() {
                                    if (1..=4094).contains(&vid) {
                                        pr.service_vlan = Some(vid);
                                    } else {
                                        return Some(vec!["VLAN ID must be 1..4094.".to_string()]);
                                    }
                                }
                                i += 2;
                            }
                            "rate" | "speed" if i + 1 < tokens.len() => {
                                if let Ok(r) = tokens[i + 1].parse::<u32>() {
                                    pr.rate_limit_mbps = r.clamp(1, 10000);
                                    pr.line_profile = format!("{}M-FTTH", pr.rate_limit_mbps);
                                }
                                i += 2;
                            }
                            "enable" | "active" => {
                                pr.enabled = true;
                                i += 1;
                            }
                            "disable" | "suspend" => {
                                pr.enabled = false;
                                i += 1;
                            }
                            "tagged" | "trunk" => {
                                pr.vlan_tagged_lan = true;
                                i += 1;
                            }
                            "untagged" | "access" => {
                                pr.vlan_tagged_lan = false;
                                i += 1;
                            }
                            _ => i += 1,
                        }
                    }
                    return Some(vec![format!("Updated ONT {} ({}).", pr.ont_id, pr.serial_number)]);
                }
                return Some(vec!["Error: OLT not found.".to_string()]);
            }
            _ => {
                return Some(vec![
                    "Usage: ont <add|set|delete> ... (type 'help' for full GPON OLT syntax)".to_string(),
                ]);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog_data::build_catalog_lab;

    #[test]
    fn default_branch_lab_passes_all_checks() {
        let lab = build_catalog_lab("l01-branch-ospf", false);
        let checks = evaluate_lab_checks(&lab);
        assert!(!checks.is_empty());
        for c in &checks {
            assert!(c.passed, "Check '{}' failed: {}", c.title, c.detail);
        }
    }

    #[test]
    fn diagnosis_lab_fails_broken_and_passes_solved() {
        let broken = build_catalog_lab("d01-cut-mask", false);
        let broken_checks = evaluate_lab_checks(&broken);
        assert!(broken_checks.iter().any(|c| !c.passed));

        let solved = build_catalog_lab("d01-cut-mask", true);
        let solved_checks = evaluate_lab_checks(&solved);
        for c in &solved_checks {
            assert!(c.passed, "Solved check '{}' failed: {}", c.title, c.detail);
        }
    }

    #[test]
    fn cli_fixes_diagnosis_ospf_mismatch() {
        let mut lab = build_catalog_lab("d02-ospf-mismatch", false);
        let before = evaluate_lab_checks(&lab);
        assert!(before.iter().any(|c| !c.passed));

        let r1_id = lab.node_by_name("R1").unwrap().id;
        let r2_id = lab.node_by_name("R2").unwrap().id;
        execute_console_command(&mut lab, r2_id, "routing ospf set area=0.0.0.0");
        execute_console_command(&mut lab, r1_id, "ip route add dst-address=0.0.0.0/0 gateway=203.0.113.1");

        let after = evaluate_lab_checks(&lab);
        for c in &after {
            assert!(c.passed, "Post-CLI check '{}' failed: {}", c.title, c.detail);
        }
    }

    #[test]
    fn vlan_isolation_and_l2_duplicate_ip_detection() {
        let mut lab = Lab::empty("vlan-test".into(), "VLAN".into(), "".into());
        let sw = lab.add_node("SW1".into(), NodeKind::Switch, 0.0, 0.0, 4, 0, 1);
        let pc1 = lab.add_node("PC1".into(), NodeKind::Pc, 0.0, 0.0, 1, 64, 1);
        let pc2 = lab.add_node("PC2".into(), NodeKind::Pc, 0.0, 0.0, 1, 64, 1);
        lab.add_link(sw, "ether1".into(), pc1, "eth1".into());
        lab.add_link(sw, "ether2".into(), pc2, "eth1".into());
        lab.node_mut(pc1).unwrap().set_ip("eth1", "192.168.10.10/24");
        lab.node_mut(pc2).unwrap().set_ip("eth1", "192.168.10.10/24");
        lab.start_all();

        // Same VLAN (untagged) -> duplicate IP caught behind switch
        let sum_dup = compute_routing_summary(&lab);
        assert!(
            sum_dup.address_issues.iter().any(|i| i.severity == IssueSeverity::Error && i.message.contains("Duplicate IP")),
            "expected L2 duplicate IP error"
        );

        // Give PC2 distinct IP -> ping succeeds
        lab.node_mut(pc2).unwrap().set_ip("eth1", "192.168.10.20/24");
        assert!(simulate_ping(&lab, pc1, "PC2", 2).success);

        // Separate switch ports into VLAN 10 vs VLAN 20 -> ping blocked
        lab.node_mut(sw).unwrap().interface_mut("ether1").unwrap().vlan_id = Some(10);
        lab.node_mut(sw).unwrap().interface_mut("ether2").unwrap().vlan_id = Some(20);
        assert!(!simulate_ping(&lab, pc1, "PC2", 2).success);

        // Unconfigured default access port (vlan_id=None, vlan_tagged=false) must NOT leak VLAN 10 traffic
        let pc3 = lab.add_node("PC3".into(), NodeKind::Pc, 0.0, 0.0, 1, 64, 1);
        lab.add_link(sw, "ether3".into(), pc3, "eth1".into());
        lab.node_mut(pc3).unwrap().set_ip("eth1", "192.168.10.30/24");
        lab.node_mut(pc3).unwrap().state = NodeState::Running;
        assert!(!simulate_ping(&lab, pc1, "PC3", 2).success);

        // 802.1Q Trunk port carrying all VLANs connects SW1 -> SW2 and preserves VLAN 10 isolation
        let sw2 = lab.add_node("SW2".into(), NodeKind::Switch, 0.0, 0.0, 4, 0, 1);
        let pc4 = lab.add_node("PC4".into(), NodeKind::Pc, 0.0, 0.0, 1, 64, 1);
        let pc5 = lab.add_node("PC5".into(), NodeKind::Pc, 0.0, 0.0, 1, 64, 1);
        lab.add_link(sw, "ether4".into(), sw2, "ether1".into());
        lab.add_link(sw2, "ether2".into(), pc4, "eth1".into());
        lab.add_link(sw2, "ether3".into(), pc5, "eth1".into());
        lab.node_mut(sw).unwrap().interface_mut("ether4").unwrap().vlan_tagged = true;
        lab.node_mut(sw2).unwrap().interface_mut("ether1").unwrap().vlan_tagged = true;
        lab.node_mut(sw2).unwrap().interface_mut("ether2").unwrap().vlan_id = Some(10);
        lab.node_mut(sw2).unwrap().interface_mut("ether3").unwrap().vlan_id = Some(20);
        lab.node_mut(pc4).unwrap().set_ip("eth1", "192.168.10.40/24");
        lab.node_mut(pc5).unwrap().set_ip("eth1", "192.168.10.50/24");
        lab.node_mut(sw2).unwrap().state = NodeState::Running;
        lab.node_mut(pc4).unwrap().state = NodeState::Running;
        lab.node_mut(pc5).unwrap().state = NodeState::Running;

        // VLAN 10 reaches PC4 across trunk, NEVER PC5 (VLAN 20)
        assert!(simulate_ping(&lab, pc1, "PC4", 2).success);
        assert!(!simulate_ping(&lab, pc1, "PC5", 2).success);
        // VLAN 20 reaches PC5 across trunk, NEVER PC4 (VLAN 10)
        assert!(simulate_ping(&lab, pc2, "PC5", 2).success);
        assert!(!simulate_ping(&lab, pc2, "PC4", 2).success);
    }

    #[test]
    fn nat_masquerade_and_cli_validation() {
        let mut lab = build_catalog_lab("l01-branch-ospf", false);
        let pc2_id = lab.node_by_name("PC2").unwrap().id;
        let r1_id = lab.node_by_name("R1-Edge").unwrap().id;
        assert!(simulate_ping(&lab, pc2_id, "Internet", 2).success);

        // Disable NAT masquerade on R1-Edge -> private PC2 cannot reach public Internet
        lab.node_mut(r1_id).unwrap().nat_masquerade = false;
        assert!(!simulate_ping(&lab, pc2_id, "Internet", 2).success);

        // CLI duplicate name rejection & key-value ip address remove
        let dup_out = execute_console_command(&mut lab, r1_id, "system identity set name=R2-Branch");
        assert!(dup_out[0].contains("Error"));
        let rm_out = execute_console_command(&mut lab, r1_id, "ip address remove interface=ether3");
        assert!(rm_out[0].contains("Removed IP address"));
        assert!(lab.node(r1_id).unwrap().interface("ether3").unwrap().ip_cidr.is_none());
    }

    #[test]
    fn firewall_acl_allows_and_blocks_by_port_and_reports_packet_flow() {
        let mut lab = Lab::empty("fw-test".into(), "FW".into(), "".into());
        let pc = lab.add_node("PC1".into(), NodeKind::Pc, 0.0, 0.0, 1, 64, 1);
        let fw = lab.add_node("FW1".into(), NodeKind::Firewall, 100.0, 0.0, 2, 256, 1);
        let srv = lab.add_node("SRV1".into(), NodeKind::Server, 200.0, 0.0, 1, 256, 1);
        lab.add_link(pc, "eth1".into(), fw, "ether1".into());
        lab.add_link(fw, "ether2".into(), srv, "eth1".into());

        lab.node_mut(pc).unwrap().set_ip("eth1", "10.10.1.10/24");
        lab.node_mut(pc).unwrap().default_gateway = Some("10.10.1.1".into());
        lab.node_mut(fw).unwrap().set_ip("ether1", "10.10.1.1/24");
        lab.node_mut(fw).unwrap().set_ip("ether2", "10.10.2.1/24");
        lab.node_mut(srv).unwrap().set_ip("eth1", "10.10.2.10/24");
        lab.node_mut(srv).unwrap().default_gateway = Some("10.10.2.1".into());

        if let Some(f) = lab.node_mut(fw) {
            f.firewall_default_drop = true;
            f.firewall_rules = vec![
                FirewallRule {
                    id: 1,
                    enabled: true,
                    action: FirewallAction::Allow,
                    protocol: FirewallProto::Tcp,
                    src_cidr: None,
                    dst_cidr: None,
                    dst_port: Some(80),
                    comment: "Allow HTTP".into(),
                },
                FirewallRule {
                    id: 2,
                    enabled: true,
                    action: FirewallAction::Deny,
                    protocol: FirewallProto::Tcp,
                    src_cidr: None,
                    dst_cidr: None,
                    dst_port: Some(22),
                    comment: "Block SSH".into(),
                },
                FirewallRule {
                    id: 3,
                    enabled: true,
                    action: FirewallAction::Allow,
                    protocol: FirewallProto::Icmp,
                    src_cidr: None,
                    dst_cidr: None,
                    dst_port: None,
                    comment: "Allow Ping".into(),
                },
            ];
        }
        lab.start_all();

        let http = trace_packet_flow(&lab, pc, "10.10.2.10", PacketProto::Tcp, Some(80));
        assert!(http.delivered && http.reverse_ok, "HTTP/80 should be delivered");
        assert!(http.steps.iter().any(|s| matches!(s.acl_verdict, Some(FirewallVerdict::AllowRule { rule_id: 1, .. }))));

        let ssh = trace_packet_flow(&lab, pc, "10.10.2.10", PacketProto::Tcp, Some(22));
        assert!(!ssh.delivered, "SSH/22 should be blocked");
        assert!(ssh.steps.iter().any(|s| matches!(s.acl_verdict, Some(FirewallVerdict::DenyRule { rule_id: 2, .. }))));

        let https = trace_packet_flow(&lab, pc, "10.10.2.10", PacketProto::Tcp, Some(443));
        assert!(!https.delivered, "HTTPS/443 should hit default drop");
        assert!(https.steps.iter().any(|s| matches!(s.acl_verdict, Some(FirewallVerdict::DenyDefault))));

        assert!(simulate_ping(&lab, pc, "10.10.2.10", 2).success, "ICMP rule allows ping");
        lab.node_mut(fw).unwrap().firewall_rules.retain(|r| r.id != 3);
        assert!(!simulate_ping(&lab, pc, "10.10.2.10", 2).success, "Removing ICMP rule triggers default drop");
    }

    #[test]
    fn dhcp_pool_lease_assignment_and_internal_dns_udp53_enforcement() {
        let mut lab = Lab::empty("dhcp-dns".into(), "DHCP+DNS".into(), "".into());
        let pc = lab.add_node("PC1".into(), NodeKind::Pc, 0.0, 0.0, 1, 64, 1);
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 100.0, 0.0, 2, 256, 1);
        let dns = lab.add_node("DNS1".into(), NodeKind::Server, 200.0, 0.0, 1, 256, 1);
        lab.add_link(pc, "eth1".into(), r1, "ether1".into());
        lab.add_link(r1, "ether2".into(), dns, "eth1".into());

        if let Some(r) = lab.node_mut(r1) {
            r.set_ip("ether1", "10.10.10.1/24");
            r.set_ip("ether2", "10.10.20.1/24");
            r.dhcp_server = true;
            r.dhcp_pool_start = Some("10.10.10.50".into());
            r.dhcp_pool_end = Some("10.10.10.60".into());
            r.dhcp_dns_server = Some("10.10.20.53".into());
        }
        if let Some(d) = lab.node_mut(dns) {
            d.set_ip("eth1", "10.10.20.53/24");
            d.default_gateway = Some("10.10.20.1".into());
            d.dns_enabled = true;
            d.dns_records = vec![
                DnsRecord { hostname: "app.corp.local".into(), ip: "web.corp.local".into(), record_type: "CNAME".into() },
                DnsRecord { hostname: "web.corp.local".into(), ip: "10.10.20.80".into(), record_type: "A".into() },
            ];
        }
        lab.start_all();

        let dhcp_out = execute_console_command(&mut lab, pc, "ip dhcp");
        assert!(dhcp_out.iter().any(|l| l.contains("DHCPACK") && l.contains("10.10.10.50/24")), "got: {dhcp_out:?}");
        assert_eq!(lab.node(pc).unwrap().first_ip().as_deref(), Some("10.10.10.50"));
        assert_eq!(lab.node(r1).unwrap().dhcp_leases.len(), 1);
        assert_eq!(lab.node(r1).unwrap().dhcp_leases[0].ip, "10.10.10.50");

        let sum = compute_routing_summary(&lab);
        let res_ok = resolve_dns_for_node(&lab, &sum, pc, "app.corp.local");
        assert_eq!(res_ok.resolved_ip.as_deref(), Some("10.10.20.80"));
        assert_eq!(res_ok.cname_chain.len(), 1);

        // Block UDP/53 on R1 -> internal DNS resolution fails!
        lab.node_mut(r1).unwrap().firewall_rules.push(FirewallRule {
            id: 1,
            enabled: true,
            action: FirewallAction::Deny,
            protocol: FirewallProto::Udp,
            src_cidr: None,
            dst_cidr: None,
            dst_port: Some(53),
            comment: "Block DNS".into(),
        });
        let sum_blocked = compute_routing_summary(&lab);
        let res_blocked = resolve_dns_for_node(&lab, &sum_blocked, pc, "app.corp.local");
        assert!(res_blocked.resolved_ip.is_none(), "UDP/53 ACL must block DNS query");
        assert!(res_blocked.error.is_some());
    }

    #[test]
    fn bgp_multi_as_ebgp_ibgp_best_path_and_loop_prevention() {
        // AS 65001 (R1) <-> AS 65002 (R2a --iBGP-- R2b) <-> AS 65003 (R3)
        // Plus backup direct link R1 <-> R3 with lower LOCAL_PREF (50) so R1 prefers transit via AS 65002 (LP=200)!
        let mut lab = Lab::empty("bgp-test".into(), "BGP".into(), "".into());
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 3, 256, 1);
        let r2a = lab.add_node("R2a".into(), NodeKind::Router, 100.0, 0.0, 2, 256, 1);
        let r2b = lab.add_node("R2b".into(), NodeKind::Router, 200.0, 0.0, 2, 256, 1);
        let r3 = lab.add_node("R3".into(), NodeKind::Router, 300.0, 0.0, 3, 256, 1);

        lab.add_link(r1, "ether1".into(), r2a, "ether1".into());
        lab.add_link(r2a, "ether2".into(), r2b, "ether1".into());
        lab.add_link(r2b, "ether2".into(), r3, "ether1".into());
        lab.add_link(r1, "ether2".into(), r3, "ether2".into());

        // R1 (AS 65001)
        if let Some(n) = lab.node_mut(r1) {
            n.set_ip("ether1", "10.0.12.1/30");
            n.set_ip("ether2", "10.0.13.1/30");
            n.loopback_ip = Some("172.16.10.1/32".into());
            n.bgp_as = Some(65001);
            n.bgp_networks = vec!["172.16.10.0/24".into()];
            n.bgp_neighbors = vec![
                BgpNeighbor { peer_ip: "10.0.12.2".into(), remote_as: 65002, local_pref: 200, med: 0, description: "Primary".into(), enabled: true },
                BgpNeighbor { peer_ip: "10.0.13.2".into(), remote_as: 65003, local_pref: 50, med: 0, description: "Backup".into(), enabled: true },
            ];
        }
        // R2a (AS 65002)
        if let Some(n) = lab.node_mut(r2a) {
            n.set_ip("ether1", "10.0.12.2/30");
            n.set_ip("ether2", "10.0.22.1/30");
            n.bgp_as = Some(65002);
            n.bgp_neighbors = vec![
                BgpNeighbor { peer_ip: "10.0.12.1".into(), remote_as: 65001, local_pref: 100, med: 0, description: "".into(), enabled: true },
                BgpNeighbor { peer_ip: "10.0.22.2".into(), remote_as: 65002, local_pref: 100, med: 0, description: "iBGP".into(), enabled: true },
            ];
        }
        // R2b (AS 65002)
        if let Some(n) = lab.node_mut(r2b) {
            n.set_ip("ether1", "10.0.22.2/30");
            n.set_ip("ether2", "10.0.23.1/30");
            n.bgp_as = Some(65002);
            n.bgp_neighbors = vec![
                BgpNeighbor { peer_ip: "10.0.22.1".into(), remote_as: 65002, local_pref: 100, med: 0, description: "iBGP".into(), enabled: true },
                BgpNeighbor { peer_ip: "10.0.23.2".into(), remote_as: 65003, local_pref: 100, med: 0, description: "".into(), enabled: true },
            ];
        }
        // R3 (AS 65003)
        if let Some(n) = lab.node_mut(r3) {
            n.set_ip("ether1", "10.0.23.2/30");
            n.set_ip("ether2", "10.0.13.2/30");
            n.loopback_ip = Some("172.16.30.1/32".into());
            n.bgp_as = Some(65003);
            n.bgp_networks = vec!["172.16.30.0/24".into()];
            n.bgp_neighbors = vec![
                BgpNeighbor { peer_ip: "10.0.23.1".into(), remote_as: 65002, local_pref: 100, med: 0, description: "".into(), enabled: true },
                BgpNeighbor { peer_ip: "10.0.13.1".into(), remote_as: 65001, local_pref: 100, med: 0, description: "".into(), enabled: true },
            ];
        }
        lab.start_all();

        let sum = compute_routing_summary(&lab);
        assert!(
            sum.bgp_sessions.iter().all(|s| s.established),
            "All eBGP & iBGP sessions should be Established: {:?}",
            sum.bgp_sessions
        );

        let r1_best = sum
            .routes_by_node
            .get(&r1)
            .unwrap()
            .iter()
            .find(|r| r.dst_cidr == "172.16.30.0/24")
            .expect("R1 must learn 172.16.30.0/24 via BGP");
        assert_eq!(r1_best.protocol, "Be");
        assert_eq!(r1_best.local_pref, 200, "Higher LOCAL_PREF (200) must beat direct shorter AS_PATH (LP=50)");
        assert_eq!(r1_best.as_path, vec![65002, 65003]);
        assert!(!r1_best.as_path.contains(&65001), "Loop prevention must drop own AS");

        // Block TCP/179 on R2a -> R1-R2a eBGP session drops to Idle (TCP/179 Blocked)!
        lab.node_mut(r2a).unwrap().firewall_rules.push(FirewallRule {
            id: 1,
            enabled: true,
            action: FirewallAction::Deny,
            protocol: FirewallProto::Tcp,
            src_cidr: None,
            dst_cidr: None,
            dst_port: Some(179),
            comment: "Block BGP".into(),
        });
        let sum_blocked = compute_routing_summary(&lab);
        let sess_r1_r2a = sum_blocked
            .bgp_sessions
            .iter()
            .find(|s| s.local_node == r1 && s.peer_ip == "10.0.12.2")
            .unwrap();
        assert!(!sess_r1_r2a.established);
        assert!(sess_r1_r2a.state.contains("TCP/179"), "got: {}", sess_r1_r2a.state);
    }

    #[test]
    fn proxmox_sim_cli_guests_bridges_vlan_and_cross_network_ping() {
        let mut lab = Lab::empty("pve-sim-test".into(), "PVE Sim".into(), "test".into());
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 4, 256, 1);
        let pc1 = lab.add_node("PC1".into(), NodeKind::Pc, -100.0, 0.0, 1, 64, 1);
        let pve = lab.add_node("PVE1".into(), NodeKind::Proxmox, 100.0, 0.0, 4, 4096, 4);

        lab.add_link(pc1, "eth1".into(), r1, "ether1".into());
        lab.add_link(r1, "ether2".into(), pve, "eno1".into());

        lab.node_mut(pc1).unwrap().set_ip("eth1", "10.0.1.10/24");
        lab.node_mut(pc1).unwrap().default_gateway = Some("10.0.1.1".into());
        lab.node_mut(r1).unwrap().set_ip("ether1", "10.0.1.1/24");
        lab.node_mut(r1).unwrap().set_ip("ether2", "192.168.10.1/24");
        lab.start_all();

        // Configure PVE host management IP via CLI (must sync vmbr0 <-> eno1)
        let ip_out = execute_console_command(&mut lab, pve, "ip 192.168.10.50/24 192.168.10.1");
        assert!(ip_out.iter().any(|l| l.contains("192.168.10.50/24")));
        assert_eq!(
            lab.node(pve).unwrap().proxmox.bridge("vmbr0").unwrap().ip_cidr.as_deref(),
            Some("192.168.10.50/24")
        );

        // Configure & start KVM VM 100 (ubuntu-web) on vmbr0
        execute_console_command(&mut lab, pve, "qm set 100 --ip 192.168.10.100/24 --gw 192.168.10.1");
        // While stopped, VM 100 must NOT be reachable from PC1
        assert!(!simulate_ping(&lab, pc1, "192.168.10.100", 2).success);

        let start_out = execute_console_command(&mut lab, pve, "qm start 100");
        assert!(start_out.iter().any(|l| l.contains("running")));

        // Once running, PC1 can ping VM 100 both by IP and by guest hostname!
        let ping_ip = simulate_ping(&lab, pc1, "192.168.10.100", 2);
        assert!(ping_ip.success, "PC1 should reach running VM 100: {:?}", ping_ip.lines);
        let ping_name = simulate_ping(&lab, pc1, "ubuntu-web", 2);
        assert!(ping_name.success, "PC1 should resolve & reach 'ubuntu-web': {:?}", ping_name.lines);

        // Create & start LXC 102 and ping PC1 from inside LXC via `pct exec`
        execute_console_command(
            &mut lab,
            pve,
            "pct create 102 --hostname redis-ct --ip 192.168.10.102/24 --gw 192.168.10.1",
        );
        execute_console_command(&mut lab, pve, "pct start 102");
        let ct_ping = execute_console_command(&mut lab, pve, "pct exec 102 -- ping PC1");
        assert!(
            ct_ping.iter().any(|l| l.contains("0% packet loss")),
            "LXC 102 should ping PC1 across router: {ct_ping:?}"
        );

        // If VLAN tag is set on VM 100 while vmbr0 is NOT vlan-aware, VM 100 becomes unreachable
        execute_console_command(&mut lab, pve, "qm set 100 --vlan 20");
        lab.node_mut(pve).unwrap().proxmox.bridges[0].vlan_aware = false;
        assert!(!simulate_ping(&lab, pc1, "192.168.10.100", 2).success);

        // Verify brctl, pvesm, pveversion, and pvesh commands produce expected output
        assert!(execute_console_command(&mut lab, pve, "pveversion")[0].contains("pve-manager"));
        assert!(execute_console_command(&mut lab, pve, "brctl show").iter().any(|l| l.contains("tap100i0")));
        assert!(execute_console_command(&mut lab, pve, "pvesm status").iter().any(|l| l.contains("local-lvm")));
        assert!(execute_console_command(&mut lab, pve, "pvesh get /nodes/PVE1/status").iter().any(|l| l.contains("2 running")));
    }

    #[test]
    fn gpon_olt_cli_provisioning_and_sim_data_plane_gate() {
        let mut lab = Lab::empty("gpon-cli-test".into(), "GPON CLI".into(), String::new());
        let olt = lab.add_node("OLT-1".into(), NodeKind::Olt, 0.0, 0.0, 4, 256, 1);
        let spl = lab.add_node("SPL-1x8".into(), NodeKind::Splitter, 120.0, 0.0, 4, 0, 1);
        let onu = lab.add_node("ONU-1".into(), NodeKind::Onu, 240.0, 0.0, 2, 64, 1);
        let pc = lab.add_node("PC-1".into(), NodeKind::Pc, 360.0, 0.0, 1, 64, 1);

        lab.add_link(olt, "pon1".into(), spl, "opt1".into());
        lab.add_link(spl, "opt2".into(), onu, "lan1".into());
        lab.add_link(onu, "lan2".into(), pc, "eth1".into());
        lab.node_mut(olt).unwrap().set_ip("pon1", "100.64.10.1/24");
        lab.node_mut(pc).unwrap().set_ip("eth1", "100.64.10.10/24");
        lab.node_mut(pc).unwrap().default_gateway = Some("100.64.10.1".into());
        lab.start_all();

        let sn = lab.node(onu).unwrap().pon.serial_number.clone();

        // Enable strict OMCI auth -> unregistered ONU blocks PC-1 -> OLT-1 ping!
        execute_console_command(&mut lab, olt, "olt auth strict");
        assert!(!simulate_ping(&lab, pc, "100.64.10.1", 2).success);

        // Autofind discovers ONU-1 as UNREGISTERED
        let af = execute_console_command(&mut lab, olt, "display ont autofind all");
        assert!(af.iter().any(|l| l.contains(&sn) && l.contains("UNREGISTERED")));

        // Authorize ONU-1 with VLAN 100 and 50 Mbps line profile
        let add_out = execute_console_command(&mut lab, olt, &format!("ont add {sn} vlan 100 rate 50 desc Sub1"));
        assert!(add_out.iter().any(|l| l.contains("Authorized") && l.contains("VLAN 100")));
        assert!(simulate_ping(&lab, pc, "100.64.10.1", 2).success);

        // Update VLAN via Huawei-style `service-port` command & verify `show service-port`
        let sp_out = execute_console_command(&mut lab, olt, &format!("service-port vlan 200 ont {sn}"));
        assert!(sp_out.iter().any(|l| l.contains("VLAN 200")));
        let list_out = execute_console_command(&mut lab, olt, "show service-port");
        assert!(list_out.iter().any(|l| l.contains(&sn) && l.contains("200") && l.contains("50M")));

        // Suspend ONU -> blocks traffic immediately
        execute_console_command(&mut lab, olt, &format!("ont set {sn} disable"));
        assert!(!simulate_ping(&lab, pc, "100.64.10.1", 2).success);
    }
}
