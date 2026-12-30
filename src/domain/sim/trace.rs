//! Hop-by-hop L3/L4 packet path tracing, Packet Flow Debugger, Ping, and Traceroute.

use crate::domain::model::*;
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use std::cmp::Ordering;
#[allow(unused_imports)]
use std::collections::{BTreeMap, BinaryHeap, HashSet, VecDeque};

/// Trace hop-by-hop L3 packet forwarding from `src_node_id` to `dst_ip`.
pub fn trace_packet_path(lab: &Lab, summary: &RoutingSummary, src_node_id: u32, dst_ip: u32) -> (Vec<PingHop>, Vec<u32>, bool, f32) {
    let (hops, path_links, reached, loss_prob, _src_ip, _jitter) =
        trace_packet_path_detailed(lab, summary, src_node_id, dst_ip, PacketProto::Icmp, None);
    (hops, path_links, reached, loss_prob)
}

pub(super) fn trace_packet_path_detailed(
    lab: &Lab,
    summary: &RoutingSummary,
    src_node_id: u32,
    dst_ip: u32,
    proto: PacketProto,
    dst_port: Option<u16>,
) -> (Vec<PingHop>, Vec<u32>, bool, f32, Option<u32>, f32) {
    trace_packet_path_inner(lab, summary, src_node_id, dst_ip, proto, dst_port, true)
}

fn trace_packet_path_inner(
    lab: &Lab,
    summary: &RoutingSummary,
    src_node_id: u32,
    dst_ip: u32,
    proto: PacketProto,
    dst_port: Option<u16>,
    check_acl: bool,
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
        if check_acl && current_id != src_node_id {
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
                // Stateful connection tracking: once forward traffic passed firewall ACLs,
                // verify a valid L3/L2/VLAN/GPON return route exists without rejecting
                // established replies when ICMP is blocked by a default-drop firewall.
                let (_, _, rev, _, _, _) = trace_packet_path_inner(
                    lab,
                    &summary,
                    rn.id,
                    src_ip_u32,
                    proto,
                    None,
                    false,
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
