//! Unit tests for TCP/UDP throughput physics, live link cuts, synthetic `iperf3` frames,
//! Wi-Fi RF download throttling, Firewall ACL gating, and FTTH GPON rate enforcement.

use super::frames::build_iperf_ethernet_frame;
use super::state::compute_interval_metrics;
use super::*;
use crate::domain::model::{
    FirewallAction, FirewallProto, FirewallRule, Lab, LabMode, NodeKind, PacketProto,
    PonOnuProvision, RfBand, RfWall, RfWallMaterial,
};
use crate::domain::physics::throughput::{
    analyze_lab_path, analyze_lab_path_for_service, DscpClass, TcpCongestion, TrafficProtocol,
};
use crate::infra::office_engine::internet_checksum;
use crate::infra::qemu_engine::FabricShared;
use std::sync::{Arc, Mutex};
use std::time::Instant;

fn build_two_hop_lab() -> (Lab, u32, u32, u32) {
    let mut lab = Lab::empty("tg-test".into(), "Traffic Gen Test".into(), String::new());
    lab.mode = LabMode::Simulation;
    let pc1 = lab.add_node("PC1".into(), NodeKind::Pc, 0.0, 0.0, 1, 128, 1);
    let r1 = lab.add_node("R1".into(), NodeKind::Router, 200.0, 0.0, 2, 256, 1);
    let pc2 = lab.add_node("PC2".into(), NodeKind::Pc, 400.0, 0.0, 1, 128, 1);

    if let Some(n) = lab.node_mut(pc1) {
        n.interfaces[0].ip_cidr = Some("10.1.0.10/24".into());
        n.default_gateway = Some("10.1.0.1".into());
    }
    if let Some(n) = lab.node_mut(r1) {
        n.interfaces[0].ip_cidr = Some("10.1.0.1/24".into());
        n.interfaces[1].ip_cidr = Some("10.2.0.1/24".into());
    }
    if let Some(n) = lab.node_mut(pc2) {
        n.interfaces[0].ip_cidr = Some("10.2.0.10/24".into());
        n.default_gateway = Some("10.2.0.1".into());
    }
    let l1 = lab.add_link(pc1, "eth1".into(), r1, "ether1".into()).unwrap();
    let l2 = lab.add_link(r1, "ether2".into(), pc2, "eth1".into()).unwrap();
    if let Some(link) = lab.link_mut(l1) {
        link.impairment.bandwidth_mbps = 1000;
    }
    if let Some(link) = lab.link_mut(l2) {
        link.impairment.bandwidth_mbps = 100;
        link.impairment.delay_ms = 20;
    }
    lab.start_all();
    (lab, pc1, pc2, l2)
}

#[test]
fn tcp_throughput_respects_bottleneck_window_and_loss_physics() {
    let (mut lab, pc1, pc2, l2) = build_two_hop_lab();
    let telem = analyze_lab_path(&lab, pc1, pc2);
    assert!(telem.reachable);
    assert!((telem.bottleneck_mbps - 100.0).abs() < 0.01);
    assert!(telem.rtt_ms >= 40.0);

    // Auto BDP window saturates near the 100 Mbps bottleneck goodput (~94 Mbps)
    let mut cfg = TrafficGenState {
        protocol: TrafficProtocol::Tcp,
        tcp_window_kb: 0,
        ..Default::default()
    };
    let s_auto = compute_interval_metrics(&cfg, &telem, 3, false);
    assert!(s_auto.tx_mbps > 85.0 && s_auto.tx_mbps <= 96.0);

    // Tight 64 KB window over ~40ms RTT must cap throughput around ~12-13 Mbps!
    cfg.tcp_window_kb = 64;
    let s_win = compute_interval_metrics(&cfg, &telem, 3, false);
    assert!(
        s_win.tx_mbps < 20.0,
        "64KB window over 40ms RTT should bottleneck TCP, got {}",
        s_win.tx_mbps
    );

    // Inject 3% packet loss -> Reno drops sharply while BBR holds higher throughput
    lab.link_mut(l2).unwrap().impairment.loss_pct = 3.0;
    let telem_loss = analyze_lab_path(&lab, pc1, pc2);
    cfg.tcp_window_kb = 0;
    cfg.congestion = TcpCongestion::Reno;
    let s_reno = compute_interval_metrics(&cfg, &telem_loss, 3, false);
    cfg.congestion = TcpCongestion::Bbr;
    let s_bbr = compute_interval_metrics(&cfg, &telem_loss, 3, false);
    assert!(s_reno.retransmits > 0);
    assert!(
        s_bbr.tx_mbps > s_reno.tx_mbps,
        "BBR ({}) should outperform Reno ({}) at 3% loss",
        s_bbr.tx_mbps,
        s_reno.tx_mbps
    );
}

#[test]
fn udp_throughput_computes_queue_overflow_loss_when_exceeding_bottleneck() {
    let (lab, pc1, pc2, _) = build_two_hop_lab();
    let telem = analyze_lab_path(&lab, pc1, pc2);
    let cfg = TrafficGenState {
        protocol: TrafficProtocol::Udp,
        udp_target_mbps: 200.0, // 2x the 100 Mbps bottleneck!
        udp_datagram_bytes: 1472,
        ..Default::default()
    };
    let sample = compute_interval_metrics(&cfg, &telem, 2, false);
    assert!(sample.tx_mbps <= 100.1);
    assert!(sample.loss_pct >= 45.0 && sample.loss_pct <= 55.0);
    assert!(sample.lost_datagrams > 0);
}

#[test]
fn traffic_gen_reacts_to_live_link_cut_and_records_history() {
    let (mut lab, pc1, pc2, l2) = build_two_hop_lab();
    let fabric = Arc::new(Mutex::new(FabricShared::default()));
    let started = Instant::now();

    let mut tg = TrafficGenState {
        src_node_id: Some(pc1),
        dst_node_id: Some(pc2),
        duration_secs: 5,
        ..Default::default()
    };
    tg.start_run(&lab, 10.0).expect("start run");
    tg.tick(&mut lab, 10.0, &fabric, started);
    assert_eq!(tg.samples.len(), 1);
    assert!(tg.samples[0].reachable);
    assert!(lab.link(l2).unwrap().traffic_kbps > 1000.0);

    // Cut link l2 mid-test -> next interval drops cleanly to 0 Mbps
    lab.link_mut(l2).unwrap().up = false;
    tg.tick(&mut lab, 11.1, &fabric, started);
    assert_eq!(tg.samples.len(), 2);
    assert!(!tg.samples[1].reachable);
    assert_eq!(tg.samples[1].tx_mbps, 0.0);

    tg.stop_run(&mut lab);
    assert!(!tg.running);
    assert_eq!(tg.history.len(), 1);
    assert_eq!(lab.link(l2).unwrap().traffic_kbps, 0.0);
}

#[test]
fn iperf_ethernet_frame_has_valid_ipv4_checksum_dscp_and_port_5201() {
    let (lab, pc1, pc2, _) = build_two_hop_lab();
    let src = lab.node(pc1).unwrap();
    let dst = lab.node(pc2).unwrap();
    let frame =
        build_iperf_ethernet_frame(src, dst, TrafficProtocol::Tcp, 5201, DscpClass::Ef, 7, false);
    assert!(frame.len() > 54);
    assert_eq!(&frame[12..14], &[0x08, 0x00]); // IPv4 EtherType
    assert_eq!(frame[15], 46 << 2); // DSCP EF (46)
    assert_eq!(frame[23], 6); // TCP protocol
    assert_eq!(internet_checksum(&frame[14..34]), 0); // Valid IPv4 header checksum
    let dst_port = u16::from_be_bytes([frame[36], frame[37]]);
    assert_eq!(dst_port, 5201);
}

#[test]
fn wifi_distance_and_concrete_wall_throttle_file_download_live() {
    let mut lab = Lab::empty("rf-dl-test".into(), "RF Download Test".into(), String::new());
    lab.mode = LabMode::Simulation;
    lab.rf_cfg.enabled = true;
    lab.rf_cfg.scale_m_per_100px = 5.0; // 100px = 5m

    let srv = lab.add_node("SRV1".into(), NodeKind::Server, 0.0, 0.0, 1, 256, 1);
    let ap = lab.add_node("AP1".into(), NodeKind::WifiAp, 100.0, 0.0, 2, 128, 1);
    let pc = lab.add_node("PC1".into(), NodeKind::Pc, 160.0, 0.0, 1, 128, 1);

    if let Some(n) = lab.node_mut(srv) {
        n.interfaces[0].ip_cidr = Some("10.5.0.10/24".into());
        n.default_gateway = Some("10.5.0.1".into());
    }
    if let Some(n) = lab.node_mut(ap) {
        n.interfaces[0].ip_cidr = Some("10.5.0.1/24".into());
        n.interfaces[1].ip_cidr = Some("10.6.0.1/24".into());
        n.rf.radio_enabled = true;
        n.rf.band = RfBand::Band5;
        n.rf.tx_power_dbm = 20.0;
    }
    if let Some(n) = lab.node_mut(pc) {
        n.interfaces[0].ip_cidr = Some("10.6.0.20/24".into());
        n.default_gateway = Some("10.6.0.1".into());
        n.rf.radio_enabled = true;
        n.rf.band = RfBand::Band5;
    }
    let _l1 = lab.add_link(srv, "eth1".into(), ap, "ether1".into()).unwrap();
    let _l2 = lab.add_link(ap, "ether2".into(), pc, "eth1".into()).unwrap();
    lab.start_all();

    let fabric = Arc::new(Mutex::new(FabricShared::default()));
    let started = Instant::now();
    let mut tg = TrafficGenState {
        src_node_id: Some(pc),
        dst_node_id: Some(srv),
        ..Default::default()
    };
    tg.download.total_size_mb = 500.0;
    tg.start_download(&lab, 1.0).expect("start download");

    // Close range (3m, LOS): fast download speed
    tg.tick_download(&mut lab, 1.25, &fabric, started);
    let fast_mbps = tg.download.current_mbps;
    assert!(
        fast_mbps > 60.0,
        "Close LOS Wi-Fi should be fast, got {fast_mbps} Mbps"
    );

    // Drag PC far away (55m) AND add two Concrete walls -> speed drops drastically!
    if let Some(n) = lab.node_mut(pc) {
        n.x = 1200.0;
    }
    lab.rf_cfg.walls.push(RfWall {
        id: 1,
        x1: 500.0,
        y1: -100.0,
        x2: 500.0,
        y2: 100.0,
        material: RfWallMaterial::Concrete,
        floor: 0,
    });
    lab.rf_cfg.walls.push(RfWall {
        id: 2,
        x1: 700.0,
        y1: -100.0,
        x2: 700.0,
        y2: 100.0,
        material: RfWallMaterial::Concrete,
        floor: 0,
    });
    tg.tick_download(&mut lab, 1.5, &fabric, started);
    let far_mbps = tg.download.current_mbps;
    assert!(
        far_mbps < fast_mbps * 0.25,
        "Far walled Wi-Fi ({far_mbps}) should plunge vs close ({fast_mbps})"
    );
}

#[test]
fn traffic_gen_and_download_respect_firewall_acls_by_protocol_and_port() {
    let (mut lab, pc1, pc2, _) = build_two_hop_lab();
    let r1 = lab.node_by_name("R1").unwrap().id;

    // Default-drop firewall allowing ONLY TCP/80 (HTTP) — ICMP and iperf3 TCP/5201 are blocked!
    if let Some(fw) = lab.node_mut(r1) {
        fw.firewall_default_drop = true;
        fw.firewall_rules = vec![FirewallRule {
            id: 1,
            enabled: true,
            action: FirewallAction::Allow,
            protocol: FirewallProto::Tcp,
            src_cidr: None,
            dst_cidr: None,
            dst_port: Some(80),
            comment: "Allow HTTP only".into(),
        }];
    }

    let iperf_blocked =
        analyze_lab_path_for_service(&lab, pc1, pc2, PacketProto::Tcp, Some(5201));
    assert!(
        !iperf_blocked.reachable,
        "TCP/5201 should be blocked by default-drop firewall"
    );
    assert!(
        iperf_blocked
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("Blocked"),
        "unexpected drop reason: {:?}",
        iperf_blocked.reason
    );

    let http_allowed = analyze_lab_path_for_service(&lab, pc1, pc2, PacketProto::Tcp, Some(80));
    assert!(
        http_allowed.reachable,
        "TCP/80 should pass stateful firewall even when ICMP is blocked: {:?}",
        http_allowed.reason
    );

    // Now explicitly deny TCP/80 and allow UDP/5201
    if let Some(fw) = lab.node_mut(r1) {
        fw.firewall_default_drop = false;
        fw.firewall_rules = vec![FirewallRule {
            id: 1,
            enabled: true,
            action: FirewallAction::Deny,
            protocol: FirewallProto::Tcp,
            src_cidr: None,
            dst_cidr: None,
            dst_port: Some(80),
            comment: "Block HTTP download".into(),
        }];
    }
    let http_blocked = analyze_lab_path_for_service(&lab, pc1, pc2, PacketProto::Tcp, Some(80));
    assert!(
        !http_blocked.reachable,
        "TCP/80 download must be blocked by DENY rule"
    );
    let udp_ok = analyze_lab_path_for_service(&lab, pc1, pc2, PacketProto::Udp, Some(5201));
    assert!(udp_ok.reachable, "UDP/5201 should remain allowed");
}

#[test]
fn traffic_gen_real_qemu_mode_enforces_ftth_gpon_gate_and_rate_limit() {
    let mut lab = Lab::empty("gpon-tg".into(), "GPON Traffic".into(), String::new());
    lab.mode = LabMode::RealQemu;
    let bng = lab.add_node("BNG".into(), NodeKind::Router, 0.0, 0.0, 2, 256, 1);
    let olt = lab.add_node("OLT1".into(), NodeKind::Olt, 120.0, 0.0, 4, 256, 1);
    let spl = lab.add_node("SPL1".into(), NodeKind::Splitter, 240.0, 0.0, 4, 0, 1);
    let onu = lab.add_node("ONU1".into(), NodeKind::Onu, 360.0, 0.0, 2, 64, 1);
    let pc = lab.add_node("PC1".into(), NodeKind::Pc, 480.0, 0.0, 1, 64, 1);

    let onu_sn = lab.node(onu).unwrap().pon.serial_number.clone();
    if let Some(o) = lab.node_mut(olt) {
        o.pon.enforce_provisioning = true;
        o.pon.tx_power_dbm = 3.0;
    }
    lab.add_link(bng, "ether1".into(), olt, "pon1".into());
    lab.add_link(olt, "pon2".into(), spl, "opt1".into());
    lab.add_link(spl, "opt2".into(), onu, "lan1".into());
    lab.add_link(onu, "lan2".into(), pc, "eth1".into());
    lab.start_all();

    // Unauthorized ONU must block traffic even in RealQemu mode
    let unauth = analyze_lab_path(&lab, pc, bng);
    assert!(!unauth.reachable, "Unregistered ONU must block GPON traffic");
    assert!(
        unauth
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("FTTH GPON blocked"),
        "expected GPON block reason, got {:?}",
        unauth.reason
    );

    // Authorize ONU with a 50 Mbps subscriber line profile -> path opens & caps at 50 Mbps
    if let Some(o) = lab.node_mut(olt) {
        o.pon.provisioned_onus.push(PonOnuProvision {
            ont_id: 1,
            serial_number: onu_sn,
            description: "Home-50M".into(),
            service_vlan: Some(100),
            vlan_tagged_lan: false,
            line_profile: "50M-HOME".into(),
            rate_limit_mbps: 50,
            enabled: true,
        });
    }
    let ok = analyze_lab_path(&lab, pc, bng);
    assert!(
        ok.reachable,
        "Authorized ONU should pass traffic: {:?}",
        ok.reason
    );
    assert!((ok.bottleneck_mbps - 50.0).abs() < 0.01);
    assert!(ok.bottleneck_label.contains("50M-HOME"));
}
