//! Unit tests for RF propagation, FTTH/GPON optical budget & OTDR, and ACL-aware Nmap scanner.

use super::*;
use crate::domain::model::{
    FirewallAction, FirewallProto, FirewallRule, Lab, NodeKind, RfBand, RfLabConfig, RfNodeConfig,
    RfWall, RfWallMaterial,
};
use crate::domain::physics::pon::compute_pon_paths_for_lab;
use egui::Pos2;

#[test]
fn rf_wall_attenuates_wifi_signal_realistically() {
    let mut cfg = RfLabConfig {
        enabled: true,
        ..Default::default()
    };
    let tx_rf = RfNodeConfig {
        radio_enabled: true,
        band: RfBand::Band5,
        tx_power_dbm: 20.0,
        ..Default::default()
    };
    let open_sig = compute_rf_signal_between_floors(
        &cfg,
        Pos2::new(0.0, 0.0),
        &tx_rf,
        0,
        Pos2::new(200.0, 0.0),
        None,
        0,
    );

    cfg.walls.push(RfWall {
        id: 1,
        x1: 100.0,
        y1: -50.0,
        x2: 100.0,
        y2: 50.0,
        material: RfWallMaterial::Concrete,
        floor: 0,
    });
    let walled_sig = compute_rf_signal_between_floors(
        &cfg,
        Pos2::new(0.0, 0.0),
        &tx_rf,
        0,
        Pos2::new(200.0, 0.0),
        None,
        0,
    );
    assert_eq!(walled_sig.walls_crossed, 1);
    assert!(walled_sig.dbm < open_sig.dbm - 12.0);
}

#[test]
fn rf_walls_are_isolated_per_floor_and_respect_vertical_slices() {
    let mut cfg = RfLabConfig::default();
    cfg.walls.push(RfWall {
        id: 1,
        x1: 100.0,
        y1: -80.0,
        x2: 100.0,
        y2: 80.0,
        material: RfWallMaterial::Concrete,
        floor: 0,
    });
    let tx_rf = RfNodeConfig::default();
    let a = Pos2::new(0.0, 0.0);
    let b = Pos2::new(200.0, 0.0);

    // Same floor 0 hits the concrete wall on floor 0
    let f0 = compute_rf_signal_between_floors(&cfg, a, &tx_rf, 0, b, None, 0);
    assert_eq!(f0.walls_crossed, 1);

    // Same floor 1 must COMPLETELY ignore the wall sitting on floor 0
    let f1 = compute_rf_signal_between_floors(&cfg, a, &tx_rf, 1, b, None, 1);
    assert_eq!(f1.walls_crossed, 0);
    assert!(f1.wall_loss_db.abs() < 0.01);
    assert!(f1.dbm > f0.dbm + 10.0);

    // Multi-floor ray from floor 1 to floor 2 must ignore floor 0 wall completely
    let f1_to_f2 = compute_rf_signal_between_floors(&cfg, a, &tx_rf, 1, b, None, 2);
    // Only the single floor slab crossing counts (no horizontal wall on floor 0!)
    assert_eq!(f1_to_f2.walls_crossed, 1);

    // A wall near TX on floor 0 (x=40, t=0.2 < 0.5) DOES intersect ray from floor 0 -> floor 1
    cfg.walls[0].x1 = 40.0;
    cfg.walls[0].x2 = 40.0;
    let f0_to_f1_hit = compute_rf_signal_between_floors(&cfg, a, &tx_rf, 0, b, None, 1);
    assert_eq!(f0_to_f1_hit.walls_crossed, 2); // 1 horizontal concrete wall on F0 + 1 floor slab
}

#[test]
fn ftth_pon_budget_and_otdr_detect_fiber_cut() {
    let mut lab = Lab::empty("pon-test".into(), "FTTH Test".into(), String::new());
    let olt = lab.add_node("OLT1".into(), NodeKind::Olt, 0.0, 0.0, 4, 256, 1);
    let spl = lab.add_node("SPL1".into(), NodeKind::Splitter, 200.0, 0.0, 4, 0, 1);
    let onu = lab.add_node("ONU1".into(), NodeKind::Onu, 400.0, 0.0, 2, 64, 1);
    let l1 = lab.add_link(olt, "pon1".into(), spl, "opt1".into()).unwrap();
    let _l2 = lab.add_link(spl, "opt2".into(), onu, "lan1".into()).unwrap();
    lab.start_all();

    let paths = compute_pon_paths_for_lab(&lab, 1490);
    assert_eq!(paths.len(), 1);
    assert!(paths[0].onu_rx_dbm.is_some());
    assert!(paths[0].state_label.starts_with("Online"));

    // Cut fiber link -> OTDR detects break distance & LOS!
    lab.link_mut(l1).unwrap().up = false;
    let broken = compute_pon_paths_for_lab(&lab, 1650);
    assert!(broken[0].cut_at_km.is_some());
    assert!(broken[0].state_label.contains("LOS"));
}

#[test]
fn nmap_discovers_router_and_office_printer_ports() {
    let mut lab = Lab::empty("sec-test".into(), "Pentest".into(), String::new());
    let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 4, 256, 1);
    let prn = lab.add_node("PRN1".into(), NodeKind::Printer, 200.0, 0.0, 1, 64, 1);
    lab.node_mut(r1).unwrap().set_ip("ether1", "192.168.10.1/24");
    lab.node_mut(prn).unwrap().set_ip("eth1", "192.168.10.50/24");
    lab.add_link(r1, "ether1".into(), prn, "eth1".into());
    lab.start_all();

    let (lines, sums) = run_lab_nmap_scan(&lab, Some(r1), "nmap -A 192.168.10.0/24");
    assert_eq!(sums.len(), 2);
    assert!(lines
        .iter()
        .any(|l| l.contains("9100/tcp") && l.contains("jetdirect")));
    assert!(lines
        .iter()
        .any(|l| l.contains("8291/tcp") && l.contains("winbox")));

    // Verify -p filters ports strictly and missing target after -p returns an error
    let (p_lines, _) = run_lab_nmap_scan(&lab, Some(r1), "nmap -p 9100 192.168.10.50");
    assert!(p_lines.iter().any(|l| l.contains("9100/tcp")));
    assert!(!p_lines.iter().any(|l| l.contains("80/tcp")));

    let (err_lines, _) = run_lab_nmap_scan(&lab, Some(r1), "nmap -p 80,443");
    assert!(err_lines.iter().any(|l| l.starts_with("Error:")));

    // Blocking TCP/9100 on PRN1 via Firewall ACL must report 9100/tcp as `filtered` while 80/tcp stays `open`
    lab.node_mut(prn).unwrap().firewall_rules.push(FirewallRule {
        id: 1,
        enabled: true,
        action: FirewallAction::Deny,
        protocol: FirewallProto::Tcp,
        src_cidr: None,
        dst_cidr: None,
        dst_port: Some(9100),
        comment: "Block JetDirect".into(),
    });
    let (acl_lines, _) = run_lab_nmap_scan(&lab, Some(r1), "nmap -p 80,9100 192.168.10.50");
    assert!(acl_lines
        .iter()
        .any(|l| l.contains("9100/tcp") && l.contains("filtered")));
    assert!(acl_lines
        .iter()
        .any(|l| l.contains("80/tcp") && l.contains("open")));
}
