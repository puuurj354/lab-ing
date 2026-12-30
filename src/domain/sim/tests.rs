//! Unit tests for the Network Simulation Engine.

use super::*;
use crate::domain::catalog_data::build_catalog_lab;
use crate::domain::model::*;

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
