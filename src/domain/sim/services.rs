//! DHCP lease management, bulk provisioning utilities, ticket checks, and capture frame synthesis.

use crate::domain::model::*;
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use std::cmp::Ordering;
#[allow(unused_imports)]
use std::collections::{BTreeMap, BinaryHeap, HashSet, VecDeque};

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
    let mut cached_pon: Option<Vec<crate::domain::physics::PonOpticalPath>> = None;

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
            CheckKind::ServicePortReachable { from, to, proto, port } => match lab.node_by_name(from) {
                Some(src) => {
                    let target = lab
                        .node_by_name(to)
                        .and_then(|d| {
                            if d.kind == NodeKind::Internet {
                                Some("8.8.8.8".to_string())
                            } else {
                                d.first_ip()
                            }
                        })
                        .unwrap_or_else(|| to.clone());
                    let report = trace_packet_flow(lab, src.id, &target, *proto, Some(*port));
                    let ok = report.delivered && report.reverse_ok;
                    (
                        ok,
                        if ok {
                            format!("{from} -> {to} ({}/{port}) OK ({:.1} ms)", proto.label(), report.total_rtt_ms)
                        } else {
                            format!("{from} -> {to} ({}/{port}) failed: {}", proto.label(), report.verdict_detail)
                        },
                    )
                }
                None => (false, format!("Source node {from} not found")),
            },
            CheckKind::ServicePortBlocked { from, to, proto, port } => match lab.node_by_name(from) {
                Some(src) => {
                    let target = lab
                        .node_by_name(to)
                        .and_then(|d| {
                            if d.kind == NodeKind::Internet {
                                Some("8.8.8.8".to_string())
                            } else {
                                d.first_ip()
                            }
                        })
                        .unwrap_or_else(|| to.clone());
                    let report = trace_packet_flow(lab, src.id, &target, *proto, Some(*port));
                    let blocked = !(report.delivered && report.reverse_ok);
                    (
                        blocked,
                        if blocked {
                            format!("{from} -> {to} ({}/{port}) properly blocked ({})", proto.label(), report.verdict_detail)
                        } else {
                            format!("SECURITY LEAK: {from} can still reach {to} on {}/{port}!", proto.label())
                        },
                    )
                }
                None => (false, format!("Source node {from} not found")),
            },
            CheckKind::MinThroughputMbps { from, to, min_mbps } => {
                match (lab.node_by_name(from), lab.node_by_name(to)) {
                    (Some(src), Some(dst)) => {
                        let telem = crate::domain::physics::analyze_lab_path(lab, src.id, dst.id);
                        let cfg = crate::domain::physics::TrafficSimParams::default();
                        let sample = crate::domain::physics::compute_throughput_sample(&cfg, &telem, 3, false);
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
                    .get_or_insert_with(|| crate::domain::physics::compute_pon_paths_for_lab(lab, 1490));
                match paths.iter().find(|p| p.onu_name.eq_ignore_ascii_case(onu)) {
                    Some(path) => {
                        let ok = path.data_plane_up;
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
            CheckKind::BgpEstablished { node, min_sessions } => match lab.node_by_name(node) {
                Some(n) => {
                    let count = summary
                        .bgp_sessions
                        .iter()
                        .filter(|s| s.local_node == n.id && s.established)
                        .count();
                    (
                        count >= *min_sessions,
                        format!("{node} has {count} Established BGP session(s) (need {min_sessions})"),
                    )
                }
                None => (false, format!("Node {node} not found")),
            },
            CheckKind::DnsResolves { from, query, expected_ip } => match lab.node_by_name(from) {
                Some(src) => {
                    let res = resolve_dns_for_node(lab, &summary, src.id, query);
                    let exp = expected_ip.trim();
                    match res.resolved_ip {
                        Some(ip) if exp.is_empty() || ip == exp => (
                            true,
                            format!(
                                "{from} resolved '{query}' -> {ip} via {}",
                                res.server_name.as_deref().unwrap_or("DNS")
                            ),
                        ),
                        Some(ip) => (
                            false,
                            format!("{from} resolved '{query}' -> {ip}, expected {exp}"),
                        ),
                        None => (
                            false,
                            format!(
                                "{from} failed resolving '{query}': {}",
                                res.error.unwrap_or_else(|| "NXDOMAIN / unreachable".to_string())
                            ),
                        ),
                    }
                }
                None => (false, format!("Source node {from} not found")),
            },
            CheckKind::ProxmoxGuestRunning { node, vmid } => match lab.node_by_name(node) {
                Some(n) if n.kind == NodeKind::Proxmox => {
                    if n.state != NodeState::Running {
                        (false, format!("Proxmox host {node} is powered off"))
                    } else if let Some(g) = n.proxmox.guests.iter().find(|g| g.vmid == *vmid) {
                        (
                            g.running,
                            if g.running {
                                format!("{node} / {} {vmid} ({}) is running", g.kind.short_badge(), g.name)
                            } else {
                                format!("{node} / {} {vmid} ({}) is stopped", g.kind.short_badge(), g.name)
                            },
                        )
                    } else {
                        (false, format!("Guest VMID {vmid} not found on {node}"))
                    }
                }
                Some(_) => (false, format!("{node} is not a Proxmox VE hypervisor")),
                None => (false, format!("Proxmox host {node} not found")),
            },
            CheckKind::ProxmoxGuestPing { node, vmid, to } => match lab.node_by_name(node) {
                Some(n) if n.kind == NodeKind::Proxmox => {
                    match simulate_proxmox_guest_ping(lab, n.id, *vmid, to) {
                        Ok(res) if res.success => (
                            true,
                            format!("{node} VMID {vmid} -> {to} OK ({:.1} ms)", res.avg_rtt_ms),
                        ),
                        Ok(_) => (false, format!("{node} VMID {vmid} cannot reach {to}")),
                        Err(e) => (false, format!("{node} VMID {vmid} ping failed: {e}")),
                    }
                }
                Some(_) => (false, format!("{node} is not a Proxmox VE hypervisor")),
                None => (false, format!("Proxmox host {node} not found")),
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
