//! OSPF Dijkstra SPF, BGP Multi-AS Loc-RIB, Firewall ACLs, and Internal DNS resolution.

use crate::domain::model::*;
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use std::cmp::Ordering;
#[allow(unused_imports)]
use std::collections::{BTreeMap, BinaryHeap, HashSet, VecDeque};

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

pub(super) fn longest_prefix_route(routes: &[ComputedRoute], dst_ip: u32) -> Option<(&ComputedRoute, u8)> {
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

pub(super) fn proxmox_guest_matches_ip<'a>(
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

pub(super) fn node_owns_ip(node: &Node, ip: u32) -> bool {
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

pub(super) fn node_owns_ip_on_port(node: &Node, port: &str, ip: u32) -> bool {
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
