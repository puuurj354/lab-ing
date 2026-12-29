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
                    });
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
                    });
                }
            }
        }
        if let Some(entry) = routes_by_node.get_mut(&src.id) {
            entry.extend(learned);
        }
    }

    RoutingSummary {
        routes_by_node,
        ospf_adjacencies,
        address_issues,
    }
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

/// Resolve a target string (either node name or IPv4 address) to (target_ip, display_name).
pub fn resolve_target(lab: &Lab, from_id: u32, target: &str) -> Option<(u32, String)> {
    let trimmed = target.trim();
    if let Some(ip) = parse_ipv4(trimmed) {
        let name = lab
            .nodes
            .iter()
            .find(|n| node_owns_ip(n, ip))
            .map(|n| n.name.clone())
            .unwrap_or_else(|| trimmed.to_string());
        return Some((ip, name));
    }
    let target_node = lab.node_by_name(trimmed)?;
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
    Some((parse_ipv4(&first)?, target_node.name.clone()))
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
    false
}

/// Trace hop-by-hop L3 packet forwarding from `src_node_id` to `dst_ip`.
pub fn trace_packet_path(lab: &Lab, summary: &RoutingSummary, src_node_id: u32, dst_ip: u32) -> (Vec<PingHop>, Vec<u32>, bool, f32) {
    let (hops, path_links, reached, loss_prob, _src_ip, _jitter) =
        trace_packet_path_detailed(lab, summary, src_node_id, dst_ip);
    (hops, path_links, reached, loss_prob)
}

fn trace_packet_path_detailed(
    lab: &Lab,
    summary: &RoutingSummary,
    src_node_id: u32,
    dst_ip: u32,
) -> (Vec<PingHop>, Vec<u32>, bool, f32, Option<u32>, f32) {
    let mut hops = Vec::new();
    let mut path_links = Vec::new();
    let mut visited = HashSet::new();
    let mut current_id = src_node_id;
    let mut cumulative_rtt = 0.0f32;
    let mut cumulative_jitter = 0.0f32;
    let mut loss_prob = 0.0f32;
    let mut packet_src_ip: Option<u32> = None;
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
        if node_owns_ip(curr, dst_ip) {
            return (hops, path_links, true, loss_prob, packet_src_ip, cumulative_jitter);
        }

        // Longest-prefix match in computed routing table
        let Some(routes) = summary.routes_by_node.get(&current_id) else {
            break;
        };
        let mut best_route: Option<(&ComputedRoute, u8)> = None;
        for r in routes {
            if !r.active {
                continue;
            }
            let Some(net) = Ipv4Cidr::parse(&r.dst_cidr) else {
                continue;
            };
            if net.contains(dst_ip) {
                let better = match best_route {
                    None => true,
                    Some((prev_r, prev_pref)) => {
                        net.prefix > prev_pref || (net.prefix == prev_pref && r.distance < prev_r.distance)
                    }
                };
                if better {
                    best_route = Some((r, net.prefix));
                }
            }
        }

        let Some((route, _)) = best_route else {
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
        for (pid, _pport, links) in &peers {
            let Some(pnode) = lab.node(*pid) else {
                continue;
            };
            if node_owns_ip(pnode, next_hop_ip) {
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
        trace_packet_path_detailed(lab, &summary, from_id, dst_ip);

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
        if node_snapshot.kind.is_fiber_device() {
            return vec![
                format!("Available {} GPON commands:", node_snapshot.kind.label()),
                "  show onu                   List connected ONUs, states & Rx power".to_string(),
                "  show optical               Optical power budget & path loss details".to_string(),
                "  show pon                   Show PON ports, TX power & serial number".to_string(),
                "  show autofind              Discover ONUs connected on PON ports".to_string(),
                "  pon tx-power <dBm>         Set optical TX power (-2.0 to 9.0 dBm)".to_string(),
                "  ip address print           Show management IPv4 address".to_string(),
                "  ping <ip|node>             Test management IP reachability".to_string(),
                "  clear                      Clear console".to_string(),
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

    // Ping / traceroute work on all devices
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
        if lower == "show onu" || lower == "show onu all" || lower.starts_with("display ont") {
            let paths = crate::pro_tools::compute_pon_paths_for_lab(lab, 1490);
            let relevant: Vec<_> = paths
                .iter()
                .filter(|pt| pt.olt_id == node_id || pt.onu_id == node_id)
                .collect();
            if relevant.is_empty() {
                return vec![
                    "No ONUs detected on PON ports.".to_string(),
                    "Connect OLT -> Splitter -> ONU with cables to bring optical links online.".to_string(),
                ];
            }
            let mut out = vec![
                "ONU     SN              STATE                    ONU Rx      OLT Rx      DIST".to_string(),
                "------  --------------  -----------------------  ----------  ----------  -------".to_string(),
            ];
            for pt in relevant {
                let sn = lab
                    .node(pt.onu_id)
                    .map(|n| n.pon.serial_number.as_str())
                    .unwrap_or("-");
                let orx = pt.onu_rx_dbm.map(|v| format!("{v:+.1} dBm")).unwrap_or_else(|| "LOS".into());
                let lrx = pt.olt_rx_dbm.map(|v| format!("{v:+.1} dBm")).unwrap_or_else(|| "LOS".into());
                out.push(format!(
                    "{:<6}  {:<14}  {:<23}  {:<10}  {:<10}  {:.0} m",
                    pt.onu_name,
                    sn,
                    pt.state_label,
                    orx,
                    lrx,
                    pt.total_km * 1000.0
                ));
            }
            return out;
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
                out.push("No active optical paths. Right-click OLT/ONU -> OTDR Optical Trace for fiber analysis.".to_string());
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
            return out;
        }
        if lower == "show pon" || lower == "show interface" {
            let mut out = vec![
                format!("PON DEVICE: {} ({}) · SN {}", node_snapshot.name, node_snapshot.kind.label(), node_snapshot.pon.serial_number),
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
            return out;
        }
        if lower == "show autofind" {
            let paths = crate::pro_tools::compute_pon_paths_for_lab(lab, 1490);
            let mut out = vec!["Autofind ONUs discovered on PON tree:".to_string()];
            let mut count = 0usize;
            for pt in &paths {
                if pt.olt_id == node_id {
                    if let Some(onu) = lab.node(pt.onu_id) {
                        count += 1;
                        out.push(format!(
                            "  #{count} {}  SN={}  LOID={}  Status={}",
                            onu.name, onu.pon.serial_number, onu.pon.loid, pt.state_label
                        ));
                    }
                }
            }
            if count == 0 {
                out.push("  (no ONUs discovered on this OLT)".to_string());
            }
            return out;
        }
        if lower.starts_with("pon tx-power ") {
            if let Some(val) = tokens.get(2).and_then(|s| s.parse::<f32>().ok()) {
                let clamped = val.clamp(-2.0, 9.0);
                if let Some(n) = lab.node_mut(node_id) {
                    n.pon.tx_power_dbm = clamped;
                }
                return vec![format!("Set {} optical TX power to {:+.1} dBm.", node_snapshot.name, clamped)];
            }
            return vec!["Usage: pon tx-power <dBm> (e.g. pon tx-power 3.5)".to_string()];
        }
    }

    // Endpoint-specific commands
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

    let trimmed_slash = lower.trim_start_matches('/');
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
        "Flags: C - connected, S - static, O - OSPF, A - active".to_string(),
        "FLG  DST-ADDRESS         GATEWAY          INTERFACE  DIST".to_string(),
    ];
    if let Some(routes) = summary.routes_by_node.get(&node_id) {
        for r in routes {
            let act = if r.active { "A" } else { " " };
            out.push(format!(
                "{}{}   {:<19} {:<16} {:<10} {}",
                act, r.protocol, r.dst_cidr, r.gateway, r.interface, r.distance
            ));
        }
    }
    out
}

fn run_pc_dhcp(lab: &mut Lab, pc_id: u32) -> Vec<String> {
    let Some(pc) = lab.node(pc_id).cloned() else {
        return vec!["PC not found.".to_string()];
    };
    let Some(first_if) = pc.interfaces.first() else {
        return vec!["No network interface on PC.".to_string()];
    };
    let peers = l2_reachable_l3_peers(lab, pc_id, &first_if.name);
    let mut disabled_router: Option<String> = None;
    for (pid, pport, _) in peers {
        let Some(router) = lab.node(pid) else {
            continue;
        };
        if !router.kind.is_l3_router() {
            continue;
        }
        let Some(r_cidr) = router
            .interface(&pport)
            .filter(|i| i.enabled)
            .and_then(|i| i.ip_cidr.as_deref())
            .and_then(Ipv4Cidr::parse)
        else {
            continue;
        };
        if !router.dhcp_server {
            disabled_router = Some(router.name.clone());
            continue;
        }
        let host_space = (1u32 << (32 - r_cidr.prefix.min(30))).saturating_sub(2);
        if host_space < 2 {
            continue;
        }
        let offset = if host_space > 12 {
            10 + (pc_id % (host_space - 10).clamp(1, 200))
        } else {
            2 + (pc_id % (host_space - 1).max(1))
        };
        let assigned_ip = r_cidr.network().saturating_add(offset);
        let cidr_str = format!("{}/{}", format_ipv4(assigned_ip), r_cidr.prefix);
        let gw_str = r_cidr.ip_string();
        let router_name = router.name.clone();
        if let Some(pc_mut) = lab.node_mut(pc_id) {
            if let Some(i) = pc_mut.interfaces.first_mut() {
                i.ip_cidr = Some(cidr_str.clone());
            }
            pc_mut.default_gateway = Some(gw_str.clone());
        }
        return vec![
            format!("DHCPDISCOVER on {} ...", first_if.name),
            format!("DHCPOFFER from {} ({})", router_name, gw_str),
            format!("DHCPACK: bound to {} gateway {}", cidr_str, gw_str),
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
}
