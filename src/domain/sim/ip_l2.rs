//! IPv4 CIDR primitives, 802.1Q VLAN ingress/egress rules, and L2 reachability.

use crate::domain::model::*;
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use std::cmp::Ordering;
#[allow(unused_imports)]
use std::collections::{BTreeMap, BinaryHeap, HashSet, VecDeque};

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
pub(super) fn l2_reachable_l3_peers(lab: &Lab, start_node: u32, start_port: &str) -> Vec<(u32, String, Vec<u32>)> {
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
                let paths = crate::domain::physics::compute_pon_paths_for_lab(lab, 1490);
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

pub(super) fn is_interface_linked_up(lab: &Lab, node_id: u32, port_name: &str) -> bool {
    lab.links.iter().any(|l| {
        is_link_operational(lab, l)
            && ((l.a_node == node_id && l.a_port == port_name)
                || (l.b_node == node_id && l.b_port == port_name))
    })
}

pub(super) fn is_non_public_ipv4(ip: u32) -> bool {
    let o1 = (ip >> 24) & 0xFF;
    let o2 = (ip >> 16) & 0xFF;
    o1 == 10
        || (o1 == 172 && (16..=31).contains(&o2))
        || (o1 == 192 && o2 == 168)
        || o1 == 127
        || (o1 == 169 && o2 == 254)
        || (o1 == 100 && (64..=127).contains(&o2))
}
