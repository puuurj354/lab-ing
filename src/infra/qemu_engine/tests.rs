//! Unit tests for QEMU hypervisor discovery, argument generation, and L2 Ethernet Fabric.

#[allow(unused_imports)]
use crate::domain::model::{
    HardwareProfile, Lab, LabMode, LabOriginKind, Node, NodeKind, PacketFrame, QemuMgmtNicMode,
};
use super::ops::load_hardware_profiles;
#[allow(unused_imports)]
use crate::infra::pcap_capture::{
    wrap_ethernet_as_wifi_radiotap, CaptureEncapsulation, CaptureTarget, FabricCaptureSink,
    RawCapturedPacket,
};
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use serde::{Deserialize, Serialize};
#[allow(unused_imports)]
use std::cmp::Reverse;
#[allow(unused_imports)]
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
#[allow(unused_imports)]
use std::fs;
#[allow(unused_imports)]
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
#[allow(unused_imports)]
use std::net::{TcpListener, TcpStream, UdpSocket};
#[allow(unused_imports)]
use std::os::unix::net::UnixStream;
#[allow(unused_imports)]
use std::path::{Path, PathBuf};
#[allow(unused_imports)]
use std::process::{Child, Command, Stdio};
#[allow(unused_imports)]
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
#[allow(unused_imports)]
use std::thread::{self, JoinHandle};
#[allow(unused_imports)]
use std::time::{Duration, Instant};

fn build_real_qemu_starter_lab(host: &HostQemuInfo) -> Lab {
    let mut lab = Lab::empty(
        "qemu-real-starter".to_string(),
        "Real QEMU RouterOS Lab".to_string(),
        "Genuine QEMU virtual machines wired through Lab-ing's L2 Ethernet fabric with thin qcow2 overlays".to_string(),
    );
    lab.mode = LabMode::RealQemu;
    lab.origin = LabOriginKind::Custom;

    let chr_img = host.default_image_for(NodeKind::Router).cloned();
    let ap_img = host
        .images
        .iter()
        .find(|i| i.kind == NodeKind::WifiAp)
        .cloned();
    let srv_img = host
        .images
        .iter()
        .find(|i| i.kind == NodeKind::Server)
        .cloned();

    let r1 = lab.add_node("R1-CHR".into(), NodeKind::Router, 190.0, 140.0, 4, 256, 1);
    let r2 = lab.add_node("R2-CHR".into(), NodeKind::Router, 610.0, 140.0, 4, 256, 1);
    let sw = lab.add_node("SW1-Fabric".into(), NodeKind::Switch, 400.0, 320.0, 6, 0, 1);
    let (edge, edge_img) = if let Some(img) = srv_img {
        (
            lab.add_node("Ubuntu-1".into(), NodeKind::Server, 610.0, 445.0, 2, 512, 1),
            Some(img),
        )
    } else {
        (
            lab.add_node("OpenWrt-1".into(), NodeKind::WifiAp, 610.0, 445.0, 2, 128, 1),
            ap_img.clone(),
        )
    };
    let ap = lab.add_node("OpenWrt-AP".into(), NodeKind::WifiAp, 190.0, 445.0, 2, 128, 1);

    if let Some(img) = &chr_img {
        for nid in [r1, r2] {
            if let Some(n) = lab.node_mut(nid) {
                n.vm_image_path = Some(img.path.to_string_lossy().to_string());
                n.vm_image_label = Some(img.label.clone());
                n.os_version = img.version.clone();
            }
        }
    }
    if let Some(img) = &ap_img {
        if let Some(n) = lab.node_mut(ap) {
            n.vm_image_path = Some(img.path.to_string_lossy().to_string());
            n.vm_image_label = Some(img.label.clone());
            n.os_version = img.version.clone();
        }
    }
    if let Some(img) = &edge_img {
        if let Some(n) = lab.node_mut(edge) {
            n.vm_image_path = Some(img.path.to_string_lossy().to_string());
            n.vm_image_label = Some(img.label.clone());
            n.os_version = img.version.clone();
        }
    }

    // Wire real L2 Ethernet links between QEMU NICs and L2 Switch Fabric
    lab.add_link(r1, "ether1".into(), r2, "ether1".into());
    lab.add_link(r1, "ether2".into(), sw, "ether1".into());
    lab.add_link(r2, "ether2".into(), sw, "ether2".into());
    lab.add_link(sw, "ether3".into(), ap, "ether1".into());
    if let Some(en) = lab.node(edge) {
        let p = en
            .interfaces
            .first()
            .map(|i| i.name.clone())
            .unwrap_or_else(|| "eth1".into());
        lab.add_link(sw, "ether4".into(), edge, p);
    }

    // Keep QEMU VMs stopped initially so user chooses when to boot real VMs
    lab.stop_all();
    lab
}

#[test]
fn host_qemu_discovery_and_real_vm_boot() {
    let mut mgr = QemuRuntimeManager::new();
    // Isolate test overlay & VM disk I/O into a unique temp dir so tests never touch user ~/.local/share/lab-ing
    let tmp_data_dir = std::env::temp_dir().join(format!(
        "labing-qemu-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::create_dir_all(tmp_data_dir.join("images"));
    let _ = fs::create_dir_all(tmp_data_dir.join("vms"));
    mgr.host.data_dir = tmp_data_dir.clone();

    // Strict image filtering check: PC should NEVER receive Firewall images
    for img in mgr.host.images_for_kind(NodeKind::Pc) {
        assert_eq!(img.kind, NodeKind::Pc);
    }
    for img in mgr.host.images_for_kind(NodeKind::Firewall) {
        assert_eq!(img.kind, NodeKind::Firewall);
    }

    // Deterministic Desktop PC detection + VNC port formula
    let mut kali_pc = Node::new(9, "PC-Kali".into(), NodeKind::Pc, 0.0, 0.0, 1);
    kali_pc.vm_image_label = Some("Kali Linux Workstation".into());
    assert!(QemuRuntimeManager::is_desktop_node(&kali_pc));
    assert_eq!(vnc_tcp_port(9), 5919);

    // Live QEMU VM boot smoke test runs whenever host has qemu-system-x86_64, qemu-img, and at least one image
    if mgr.host.qemu_bin.is_some()
        && mgr.host.qemu_img_bin.is_some()
        && !mgr.host.images.is_empty()
    {
        let mut lab = build_real_qemu_starter_lab(&mgr.host);
        lab.id = "unit-test-qemu-boot".to_string();
        // Use a dedicated high node ID so unit tests never collide with a user's live Lab-ing VM ports
        let mut node = lab.nodes[0].clone();
        node.id = 99;
        lab.nodes[0].id = 99;

        if node.vm_image_path.is_some() {
            let msg = mgr.start_node(&lab, &node).expect("QEMU VM should start cleanly");
            assert!(msg.contains("Launched"), "unexpected start msg: {msg}");
            assert!(mgr.is_running(node.id));

            let mut connected = false;
            for _ in 0..20 {
                thread::sleep(Duration::from_millis(200));
                if let Some((lines, is_conn)) = mgr.serial_lines(node.id) {
                    connected = is_conn;
                    if connected && lines.len() > 2 {
                        break;
                    }
                }
            }
            assert!(connected, "TCP serial proxy should connect to running QEMU VM");

            // Also verify multi-client serial proxy accepts external terminal connection
            let proxy_p = mgr.vm_info(node.id).unwrap().proxy_port;
            let client = TcpStream::connect(("127.0.0.1", proxy_p));
            assert!(client.is_ok(), "External terminal proxy port should accept connections");

            let _ = mgr.stop_node(node.id, false);
            assert!(!mgr.is_running(node.id));
            let _ = mgr.wipe_node_disk(&lab.id, node.id);
        }
    }

    let _ = fs::remove_dir_all(&tmp_data_dir);
}

#[test]
fn sanitize_path_and_backing_format() {
    assert_eq!(sanitize_path_component("../../etc/passwd"), "etcpasswd");
    assert_eq!(sanitize_path_component("   "), "default");
    assert_eq!(sanitize_path_component("lab-01_test"), "lab-01_test");
    assert_eq!(backing_format_for_image(Path::new("router.qcow2")), "qcow2");
    assert_eq!(backing_format_for_image(Path::new("vm.VMDK")), "vmdk");
    assert_eq!(backing_format_for_image(Path::new("disk.img")), "raw");
}

#[test]
fn ansi_stripper_handles_csi_and_osc_bel_sequences() {
    let mut st = AnsiStripState::Normal;
    let mut out = VecDeque::new();
    let mut part = String::new();
    let input = b"\x1b]0;Window Title\x07\x1b[1;32m[admin@R1]\x1b[0m > \x1b]2;Title2\x1b\\ok\r\n";
    strip_ansi_into_lines(input, &mut st, &mut out, &mut part);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0], "[admin@R1] > ok");
}

#[test]
fn decode_ipv4_respects_variable_ihl() {
    // Ethernet (14) + IPv4 with IHL=6 (24 bytes, 4 bytes options) + TCP header (4 bytes src/dst port)
    let mut pkt = vec![0u8; 14 + 24 + 4];
    pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    pkt[14] = 0x46; // version 4, IHL = 6 (24 bytes)
    pkt[23] = 6; // TCP
    pkt[26..30].copy_from_slice(&[10, 0, 0, 1]);
    pkt[30..34].copy_from_slice(&[10, 0, 0, 2]);
    // TCP src=44321, dst=80 starting at byte 14 + 24 = 38
    pkt[38..40].copy_from_slice(&44321u16.to_be_bytes());
    pkt[40..42].copy_from_slice(&80u16.to_be_bytes());

    let frame = decode_ethernet_frame(1, 0.5, &pkt);
    assert_eq!(frame.proto, "TCP");
    assert_eq!(frame.src, "10.0.0.1");
    assert_eq!(frame.dst, "10.0.0.2");
    assert!(frame.info.contains("44321") && frame.info.contains("80"));
}

#[test]
fn real_vm_office_printer_and_nas_mode_ports_and_provisioning() {
    // Built-in Printer & NAS stay non-VM when vm_image_path is None
    let prt_builtin = Node::new(20, "PRT1".into(), NodeKind::Printer, 0.0, 0.0, 1);
    let nas_builtin = Node::new(21, "NAS1".into(), NodeKind::Nas, 0.0, 0.0, 2);
    let cam_builtin = Node::new(22, "CAM1".into(), NodeKind::IpCamera, 0.0, 0.0, 1);
    assert!(!QemuRuntimeManager::is_vm_node(&prt_builtin));
    assert!(!QemuRuntimeManager::is_vm_node(&nas_builtin));
    assert!(!QemuRuntimeManager::is_vm_node(&cam_builtin));

    // Real-VM Printer forwards :22, :631 (CUPS), :9100 (JetDirect), :80
    let mut prt_vm = prt_builtin.clone();
    prt_vm.vm_image_path = Some("/tmp/ubuntu.qcow2".into());
    assert!(QemuRuntimeManager::is_vm_node(&prt_vm));
    let prt_netdev = build_mgmt_netdev_arg(&prt_vm);
    assert!(prt_netdev.contains("-:22"));
    assert!(prt_netdev.contains("-:631"));
    assert!(prt_netdev.contains("-:9100"));
    assert!(prt_netdev.contains("-:80"));

    // Real-VM NAS forwards :22, :80, :445 (SMB), :2049 (NFS)
    let mut nas_vm = nas_builtin.clone();
    nas_vm.vm_image_path = Some("/tmp/ubuntu.qcow2".into());
    assert!(QemuRuntimeManager::is_vm_node(&nas_vm));
    let nas_netdev = build_mgmt_netdev_arg(&nas_vm);
    assert!(nas_netdev.contains("-:22"));
    assert!(nas_netdev.contains("-:80"));
    assert!(nas_netdev.contains("-:445"));
    assert!(nas_netdev.contains("-:2049"));

    // Provisioning script & cloud-init NoCloud files
    let prt_script = build_office_vm_provision_script(NodeKind::Printer, "Office-Printer 1");
    assert!(prt_script.contains("cups"));
    assert!(prt_script.contains("TCP-LISTEN:9100"));
    let nas_script = build_office_vm_provision_script(NodeKind::Nas, "Core-NAS");
    assert!(nas_script.contains("mdadm"));
    assert!(nas_script.contains("/dev/vdb /dev/vdc /dev/vdd"));
    assert!(nas_script.contains("smb.conf"));
    let (meta, user) = build_office_cloud_init_files(NodeKind::Nas, "Core-NAS", 21);
    assert!(meta.contains("local-hostname: core-nas"));
    assert!(user.starts_with("#cloud-config\n"));
    assert!(user.contains("/usr/local/bin/labing-provision.sh"));

    // Filename inference + images_for_office_vm compatibility ordering
    assert_eq!(infer_kind_from_filename(Path::new("cups-printer.qcow2")), NodeKind::Printer);
    assert_eq!(infer_kind_from_filename(Path::new("truenas-scale.qcow2")), NodeKind::Nas);
    assert_eq!(infer_kind_from_filename(Path::new("cctv-nvr.qcow2")), NodeKind::IpCamera);
    assert_eq!(infer_kind_from_filename(Path::new("asterisk-pbx.qcow2")), NodeKind::IpPhone);
    assert_eq!(infer_kind_from_filename(Path::new("zkteco-attendance.qcow2")), NodeKind::Fingerprint);

    // Real-VM IP Camera, IP Phone (TCP+UDP SIP), and Fingerprint port forwarding + scripts
    let mut cam_vm = cam_builtin.clone();
    cam_vm.vm_image_path = Some("/tmp/ubuntu.qcow2".into());
    assert!(QemuRuntimeManager::is_vm_node(&cam_vm));
    let cam_netdev = build_mgmt_netdev_arg(&cam_vm);
    assert!(cam_netdev.contains("-:554") && cam_netdev.contains("-:8080"));
    assert!(build_office_vm_provision_script(NodeKind::IpCamera, "CAM-Lobby").contains("TCP-LISTEN:554"));

    let mut phone_vm = Node::new(23, "SIP1".into(), NodeKind::IpPhone, 0.0, 0.0, 1);
    phone_vm.vm_image_path = Some("/tmp/ubuntu.qcow2".into());
    assert!(QemuRuntimeManager::is_vm_node(&phone_vm));
    let phone_netdev = build_mgmt_netdev_arg(&phone_vm);
    assert!(phone_netdev.contains("hostfwd=tcp:") && phone_netdev.contains("hostfwd=udp:") && phone_netdev.contains("-:5060"));
    assert!(build_office_vm_provision_script(NodeKind::IpPhone, "PBX1").contains("asterisk"));

    let mut fp_vm = Node::new(24, "FP1".into(), NodeKind::Fingerprint, 0.0, 0.0, 1);
    fp_vm.vm_image_path = Some("/tmp/ubuntu.qcow2".into());
    assert!(QemuRuntimeManager::is_vm_node(&fp_vm));
    let fp_netdev = build_mgmt_netdev_arg(&fp_vm);
    assert!(fp_netdev.contains("-:4370") && fp_netdev.contains("-:8080"));
    assert!(build_office_vm_provision_script(NodeKind::Fingerprint, "Door1").contains("/unlock"));

    let host = HostQemuInfo {
        qemu_bin: None,
        qemu_img_bin: None,
        qemu_version: String::new(),
        kvm_available: false,
        nested_kvm_enabled: false,
        detected_terminal: None,
        detected_vnc_viewer: None,
        detected_shell: "/bin/sh".into(),
        has_socat: false,
        has_file_picker: false,
        data_dir: PathBuf::from("/tmp"),
        images: vec![
            DiscoveredImage {
                id: "srv-1".into(),
                label: "Ubuntu Server".into(),
                kind: NodeKind::Server,
                version: "24.04".into(),
                path: PathBuf::from("/tmp/ubuntu.qcow2"),
                size_mb: 600,
                nic_model: "virtio-net-pci".into(),
                disk_if: "virtio".into(),
                recommended_ram_mb: 512,
                recommended_cpus: 2,
                recommended_ports: 2,
                source_note: "test".into(),
            },
            DiscoveredImage {
                id: "nas-1".into(),
                label: "OpenMediaVault".into(),
                kind: NodeKind::Nas,
                version: "7".into(),
                path: PathBuf::from("/tmp/omv.qcow2"),
                size_mb: 900,
                nic_model: "virtio-net-pci".into(),
                disk_if: "virtio".into(),
                recommended_ram_mb: 512,
                recommended_cpus: 2,
                recommended_ports: 2,
                source_note: "test".into(),
            },
            DiscoveredImage {
                id: "fw-1".into(),
                label: "OPNsense".into(),
                kind: NodeKind::Firewall,
                version: "24".into(),
                path: PathBuf::from("/tmp/opnsense.qcow2"),
                size_mb: 1000,
                nic_model: "e1000".into(),
                disk_if: "virtio".into(),
                recommended_ram_mb: 1024,
                recommended_cpus: 2,
                recommended_ports: 4,
                source_note: "test".into(),
            },
        ],
    };
    let nas_imgs = host.images_for_office_vm(NodeKind::Nas);
    assert_eq!(nas_imgs.len(), 2);
    // Dedicated NAS image must come first, followed by Linux Server base image (Firewall excluded)
    assert_eq!(nas_imgs[0].id, "nas-1");
    assert_eq!(nas_imgs[1].id, "srv-1");
}

#[test]
fn l2_fabric_sync_applies_rf_distance_shaping_to_wireless_links() {
    use crate::domain::model::{RfBand, RfWall, RfWallMaterial};
    let mgr = QemuRuntimeManager::new();
    let mut lab = Lab::empty("rf-fab".into(), "RF Fabric Test".into(), String::new());
    lab.mode = crate::domain::model::LabMode::RealQemu;
    lab.rf_cfg.enabled = true;
    lab.rf_cfg.scale_m_per_100px = 5.0;

    let ap = lab.add_node("AP1".into(), NodeKind::WifiAp, 0.0, 0.0, 2, 128, 1);
    let pc = lab.add_node("PC1".into(), NodeKind::Pc, 80.0, 0.0, 1, 256, 1);
    if let Some(n) = lab.node_mut(ap) {
        n.rf.radio_enabled = true;
        n.rf.band = RfBand::Band5;
        n.rf.tx_power_dbm = 20.0;
    }
    if let Some(n) = lab.node_mut(pc) {
        n.rf.radio_enabled = true;
        n.rf.band = RfBand::Band5;
    }
    let _lid = lab.add_link(ap, "ether1".into(), pc, "eth1".into()).unwrap();

    // Close range: high MCS bandwidth, UP
    mgr.sync_fabric(&lab);
    let close_rule = mgr.fabric.lock().unwrap().links[0].clone();
    assert!(close_rule.up);
    assert!(close_rule.bandwidth_mbps > 60.0);

    // Move PC far out of Wi-Fi range + Concrete walls -> link drops in L2Fabric!
    lab.node_mut(pc).unwrap().x = 3000.0;
    lab.rf_cfg.walls.push(RfWall {
        id: 1,
        x1: 500.0,
        y1: -100.0,
        x2: 500.0,
        y2: 100.0,
        material: RfWallMaterial::Concrete,
        floor: 0,
    });
    mgr.sync_fabric(&lab);
    let far_rule = mgr.fabric.lock().unwrap().links[0].clone();
    assert!(!far_rule.up, "Out-of-range Wi-Fi client should drop in L2Fabric");
    assert_eq!(far_rule.bandwidth_mbps, 0.0);
}

#[test]
fn l2_managed_switch_8021q_tagging_mac_learning_and_loop_guard() {
    fn make_eth_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload_len: usize) -> Vec<u8> {
        let mut f = vec![0u8; 14 + payload_len];
        f[0..6].copy_from_slice(&dst);
        f[6..12].copy_from_slice(&src);
        f[12..14].copy_from_slice(&ethertype.to_be_bytes());
        f
    }

    let mut shared = FabricShared::default();
    // Topology: 3 Managed Switches wired in a triangle (10, 11, 12)
    //   SW1(10): p0=HostA(VLAN 10 access), p1=HostB(VLAN 10 access), p2=HostC(VLAN 20 access), p3=Trunk->SW2, p4=Trunk->SW3
    //   SW2(11): p0=Trunk->SW1, p1=Trunk->SW3, p2=Trunk->Router(20)
    //   SW3(12): p0=Trunk->SW1, p1=Trunk->SW2
    let sw_ports = |extra_access: bool| -> Vec<FabricPortVlan> {
        if extra_access {
            vec![
                FabricPortVlan { name: "swp1".into(), enabled: true, vlan_id: Some(10), tagged: false },
                FabricPortVlan { name: "swp2".into(), enabled: true, vlan_id: Some(10), tagged: false },
                FabricPortVlan { name: "swp3".into(), enabled: true, vlan_id: Some(20), tagged: false },
                FabricPortVlan { name: "swp4".into(), enabled: true, vlan_id: None, tagged: true },
                FabricPortVlan { name: "swp5".into(), enabled: true, vlan_id: None, tagged: true },
            ]
        } else {
            vec![
                FabricPortVlan { name: "swp1".into(), enabled: true, vlan_id: None, tagged: true },
                FabricPortVlan { name: "swp2".into(), enabled: true, vlan_id: None, tagged: true },
                FabricPortVlan { name: "swp3".into(), enabled: true, vlan_id: None, tagged: true },
            ]
        }
    };
    let mut l2_nodes = HashMap::new();
    l2_nodes.insert(10, FabricL2Node { is_managed_switch: true, ports: sw_ports(true), pon_role: None });
    l2_nodes.insert(11, FabricL2Node { is_managed_switch: true, ports: sw_ports(false), pon_role: None });
    l2_nodes.insert(12, FabricL2Node { is_managed_switch: true, ports: sw_ports(false), pon_role: None });
    shared.l2_nodes = Arc::new(l2_nodes);

    shared.links = Arc::new(vec![
        FabricLinkRule { link_id: 1, a_node: 1, a_port_idx: 0, b_node: 10, b_port_idx: 0, up: true, ..Default::default() }, // HostA
        FabricLinkRule { link_id: 2, a_node: 2, a_port_idx: 0, b_node: 10, b_port_idx: 1, up: true, ..Default::default() }, // HostB
        FabricLinkRule { link_id: 3, a_node: 3, a_port_idx: 0, b_node: 10, b_port_idx: 2, up: true, ..Default::default() }, // HostC (VLAN 20)
        FabricLinkRule { link_id: 4, a_node: 10, a_port_idx: 3, b_node: 11, b_port_idx: 0, up: true, ..Default::default() }, // SW1-SW2
        FabricLinkRule { link_id: 5, a_node: 10, a_port_idx: 4, b_node: 12, b_port_idx: 0, up: true, ..Default::default() }, // SW1-SW3
        FabricLinkRule { link_id: 6, a_node: 11, a_port_idx: 1, b_node: 12, b_port_idx: 1, up: true, ..Default::default() }, // SW2-SW3 (loop!)
        FabricLinkRule { link_id: 7, a_node: 11, a_port_idx: 2, b_node: 20, b_port_idx: 0, up: true, ..Default::default() }, // Router
    ]);

    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0A];
    let mac_r = [0x02, 0x00, 0x00, 0x00, 0x00, 0xFE];
    let bcast = [0xFF; 6];

    // 1. Untagged broadcast from HostA (Access VLAN 10)
    let frame_bcast = make_eth_frame(bcast, mac_a, 0x0806, 28);
    let (deliveries, _) = forward_l2_fabric_frame(&mut shared, 1, 0, &frame_bcast, 10.0);

    // Must reach HostB (untagged) and Router (tagged VLAN 10) EXACTLY once (loop guard), and NEVER HostC (VLAN 20)!
    let to_b: Vec<_> = deliveries.iter().filter(|d| d.dst_node == 2).collect();
    let to_c: Vec<_> = deliveries.iter().filter(|d| d.dst_node == 3).collect();
    let to_r: Vec<_> = deliveries.iter().filter(|d| d.dst_node == 20).collect();
    assert_eq!(to_b.len(), 1, "HostB on VLAN 10 must receive broadcast once");
    assert_eq!(parse_frame_vlan(&to_b[0].payload).0, None, "Access port must strip 802.1Q tag");
    assert!(to_c.is_empty(), "HostC on VLAN 20 must NOT receive VLAN 10 broadcast");
    assert_eq!(to_r.len(), 1, "Loop guard must prevent duplicate frames to Router");
    assert_eq!(parse_frame_vlan(&to_r[0].payload).0, Some(10), "Trunk port must emit 0x8100 VLAN 10 tag");

    // 2. MAC learning check: SW1 learned HostA on VLAN 10 port 0
    let learned = shared.switch_mac_tables.get(&10).unwrap().get(&(10, mac_a)).unwrap();
    assert_eq!(learned.port_idx, 0);
    assert_eq!(learned.port_name, "swp1");

    // 3. Tagged unicast reply from Router (VLAN 10) to HostA -> ONLY HostA receives it (untagged), NOT HostB!
    let reply_tagged = set_or_insert_vlan_tag(&make_eth_frame(mac_a, mac_r, 0x0800, 46), 10);
    let (reply_deliv, _) = forward_l2_fabric_frame(&mut shared, 20, 0, &reply_tagged, 11.0);
    assert_eq!(reply_deliv.len(), 1, "Known unicast must NOT flood to HostB");
    assert_eq!(reply_deliv[0].dst_node, 1);
    assert_eq!(parse_frame_vlan(&reply_deliv[0].payload).0, None, "Egress to HostA Access port must be untagged");
}

#[test]
fn l2_fabric_enforces_per_link_mtu() {
    let mut shared = FabricShared {
        links: Arc::new(vec![FabricLinkRule {
            link_id: 1,
            a_node: 1,
            a_port_idx: 0,
            b_node: 2,
            b_port_idx: 0,
            up: true,
            mtu: 1500,
            ..Default::default()
        }]),
        ..Default::default()
    };

    let frame_1500 = vec![0x02u8; 14 + 1500];
    let (d_ok, _) = forward_l2_fabric_frame(&mut shared, 1, 0, &frame_1500, 1.0);
    assert_eq!(d_ok.len(), 1, "1500B L3 frame must pass 1500 MTU");

    let frame_1501 = vec![0x02u8; 14 + 1501];
    let (d_drop, _) = forward_l2_fabric_frame(&mut shared, 1, 0, &frame_1501, 1.0);
    assert!(d_drop.is_empty(), "1501B L3 frame must be dropped at 1500 MTU");

    let tagged_1500 = set_or_insert_vlan_tag(&frame_1500, 100);
    assert_eq!(tagged_1500.len(), 1518);
    let (d_vlan_ok, _) = forward_l2_fabric_frame(&mut shared, 1, 0, &tagged_1500, 1.0);
    assert_eq!(d_vlan_ok.len(), 1, "1518B 802.1Q-tagged frame (1500B L3) must pass 1500 MTU");

    shared.links = Arc::new(vec![FabricLinkRule {
        link_id: 1,
        a_node: 1,
        a_port_idx: 0,
        b_node: 2,
        b_port_idx: 0,
        up: true,
        mtu: 9000,
        ..Default::default()
    }]);
    let jumbo_4000 = vec![0x02u8; 14 + 4000];
    let (d_jumbo, _) = forward_l2_fabric_frame(&mut shared, 1, 0, &jumbo_4000, 1.0);
    assert_eq!(d_jumbo.len(), 1, "4000B Jumbo frame must pass 9000 MTU");
}

#[test]
fn qemu_args_place_canvas_ports_before_mgmt_and_promote_q35() {
    let mut lab = Lab::empty("qemu-args".into(), "QEMU Args Test".into(), String::new());
    let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 4, 256, 1);
    let inet = lab.add_node("Internet".into(), NodeKind::Internet, 200.0, 0.0, 1, 0, 1);
    lab.add_link(r1, "ether1".into(), inet, "eth1".into()).unwrap();

    let node = lab.node(r1).unwrap();
    let (machine, args, relays) = build_qemu_network_and_machine_args(&lab, node, "virtio-net-pci", true);
    assert_eq!(machine, "pc,accel=kvm:tcg");
    assert_eq!(relays, vec![false, true, true, true], "Direct Internet port uses SLIRP, not UDP relay");

    let devices: Vec<&String> = args
        .windows(2)
        .filter_map(|w| if w[0] == "-device" { Some(&w[1]) } else { None })
        .collect();
    assert_eq!(devices.len(), 5, "4 canvas ports + 1 trailing OOB mgmt NIC");
    assert!(devices[0].contains("id=nic_p0"));
    assert!(devices[3].contains("id=nic_p3"));
    assert!(devices[4].contains("id=nic_mgmt"));

    let netdevs: Vec<&String> = args
        .windows(2)
        .filter_map(|w| if w[0] == "-netdev" { Some(&w[1]) } else { None })
        .collect();
    assert!(netdevs[0].starts_with("user,id=p0,net=203.0.113.0/24"));

    // Air-gapped mode (no OOB mgmt NIC) + >6 ports -> q35 auto-promotion!
    let sw = lab.add_node("CoreSW".into(), NodeKind::Switch, 0.0, 150.0, 10, 512, 1);
    lab.node_mut(sw).unwrap().qemu_oob_mgmt = false;
    lab.node_mut(sw).unwrap().qemu_nic_model = Some("e1000".into());
    let sw_node = lab.node(sw).unwrap();
    let (sw_machine, sw_args, sw_relays) =
        build_qemu_network_and_machine_args(&lab, sw_node, "virtio-net-pci", false);
    assert_eq!(sw_machine, "q35,accel=tcg");
    assert_eq!(sw_relays.len(), 10);
    assert!(!sw_args.iter().any(|a| a.contains("nic_mgmt")));
    assert!(sw_args.iter().any(|a| a.starts_with("e1000,id=nic_p0")));
}

#[test]
fn decode_8021q_unwraps_inner_protocol_info() {
    let mut arp = vec![0u8; 42];
    arp[0..6].copy_from_slice(&[0xFF; 6]);
    arp[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    arp[20..22].copy_from_slice(&1u16.to_be_bytes()); // ARP request
    arp[28..32].copy_from_slice(&[10, 20, 0, 10]);
    arp[38..42].copy_from_slice(&[10, 20, 0, 1]);
    let tagged = set_or_insert_vlan_tag(&arp, 20);
    let frame = decode_ethernet_frame(1, 0.5, &tagged);
    assert_eq!(frame.proto, "ARP");
    assert_eq!(frame.length, 46);
    assert!(frame.info.starts_with("[VLAN 20] Who has 10.20.0.1"), "got: {}", frame.info);
}

#[test]
fn infer_kind_recognizes_vyos_frr_veos_and_alpine() {
    assert_eq!(infer_kind_from_filename(Path::new("vyos-1.4-rolling.qcow2")), NodeKind::Router);
    assert_eq!(infer_kind_from_filename(Path::new("frr-router.qcow2")), NodeKind::Router);
    assert_eq!(infer_kind_from_filename(Path::new("vEOS-lab-4.31.qcow2")), NodeKind::Switch);
    assert_eq!(infer_kind_from_filename(Path::new("alpine-3.20.qcow2")), NodeKind::Server);
}

#[test]
fn qemu_mgmt_nic_modes_and_guest_port_mapping() {
    let mut lab = Lab::empty("pmap".into(), "PortMap".into(), String::new());
    let chr = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 4, 256, 1);
    lab.node_mut(chr).unwrap().vm_image_label = Some("RouterOS CHR 7.16".into());
    lab.node_mut(chr).unwrap().qemu_mgmt_mode = Some(QemuMgmtNicMode::Trailing);

    // Trailing: Canvas ether1 -> guest ether1 (PCI 0), OOB Mgmt -> guest ether5 (PCI 4)
    let rows_t = compute_guest_port_mapping(&lab, lab.node(chr).unwrap(), "virtio-net-pci");
    assert_eq!(rows_t.len(), 5);
    assert_eq!(rows_t[0].canvas_port, "ether1");
    assert_eq!(rows_t[0].guest_name, "ether1");
    assert!(rows_t[4].is_mgmt);
    assert_eq!(rows_t[4].guest_name, "ether5");
    assert!(node_has_host_port_forwards(&lab, lab.node(chr).unwrap()));

    // Leading (Arista vEOS style): Management1 at PCI 0, Canvas ether1 -> Ethernet1 at PCI 1
    let veos = lab.add_node("Leaf1".into(), NodeKind::Switch, 100.0, 0.0, 4, 2048, 2);
    lab.node_mut(veos).unwrap().vm_image_label = Some("Arista vEOS Switch".into());
    lab.node_mut(veos).unwrap().qemu_mgmt_mode = Some(QemuMgmtNicMode::Leading);
    let (_, veos_args, _) = build_qemu_network_and_machine_args(&lab, lab.node(veos).unwrap(), "e1000", true);
    let first_dev = veos_args.windows(2).find_map(|w| (w[0] == "-device").then_some(&w[1])).unwrap();
    assert!(first_dev.contains("id=nic_mgmt"), "Leading mode must attach nic_mgmt first");
    let rows_v = compute_guest_port_mapping(&lab, lab.node(veos).unwrap(), "e1000");
    assert_eq!(rows_v[0].guest_name, "Management1");
    assert!(rows_v[0].is_mgmt);
    assert_eq!(rows_v[1].guest_name, "Ethernet1");

    // Disabled (Air-gapped): zero nic_mgmt, host forwards false unless wired to Internet
    lab.node_mut(chr).unwrap().qemu_mgmt_mode = Some(QemuMgmtNicMode::Disabled);
    assert!(!node_has_host_port_forwards(&lab, lab.node(chr).unwrap()));
    let rows_d = compute_guest_port_mapping(&lab, lab.node(chr).unwrap(), "virtio-net-pci");
    assert_eq!(rows_d.len(), 4);

    // Vendor guest names: Cisco IOSv -> Gi0/0, OPNsense e1000 -> em0, OPNsense virtio -> vtnet0
    let ios = lab.add_node("IOS1".into(), NodeKind::Router, 200.0, 0.0, 2, 512, 1);
    lab.node_mut(ios).unwrap().vm_image_label = Some("Cisco IOSv 15.9".into());
    let rows_ios = compute_guest_port_mapping(&lab, lab.node(ios).unwrap(), "e1000");
    assert_eq!(rows_ios[0].guest_name, "Gi0/0");

    let fw = lab.add_node("FW1".into(), NodeKind::Firewall, 300.0, 0.0, 2, 1024, 2);
    lab.node_mut(fw).unwrap().vm_image_label = Some("OPNsense 24.7".into());
    lab.node_mut(fw).unwrap().qemu_nic_model = Some("e1000".into());
    assert_eq!(compute_guest_port_mapping(&lab, lab.node(fw).unwrap(), "e1000")[0].guest_name, "em0");
    lab.node_mut(fw).unwrap().qemu_nic_model = Some("virtio-net-pci".into());
    assert_eq!(compute_guest_port_mapping(&lab, lab.node(fw).unwrap(), "e1000")[0].guest_name, "vtnet0");
}

#[test]
fn qemu_custom_hardware_disk_cpu_display_iso_and_port_resize() {
    let mut lab = Lab::empty("hw".into(), "HW".into(), String::new());
    let fw = lab.add_node("FW1".into(), NodeKind::Firewall, 0.0, 0.0, 4, 1024, 2);
    let sw = lab.add_node("SW1".into(), NodeKind::Switch, 100.0, 0.0, 4, 0, 1);
    lab.add_link(fw, "ether3".into(), sw, "ether1".into()).unwrap();

    {
        let n = lab.node_mut(fw).unwrap();
        n.qemu_disk_if = Some("sata".into());
        n.qemu_cpu_model = Some("Westmere".into());
        n.qemu_display = Some("vnc-std".into());
        n.qemu_iso_path = Some("/tmp/installer.iso".into());
        n.qemu_extra_args = "-rtc base=utc -no-reboot".into();
    }
    let n = lab.node(fw).unwrap();
    assert!(QemuRuntimeManager::is_desktop_node(n), "vnc-std must enable desktop VNC display");

    let args_pc = build_qemu_storage_cpu_display_args(n, Path::new("/tmp/d.qcow2"), "virtio", "pc", true, Some(12));
    assert!(args_pc.iter().any(|a| a == "std"), "vnc-std must pass -vga std");
    assert!(args_pc.iter().any(|a| a.contains("ich9-ahci")), "SATA on pc chipset must add ich9-ahci");
    assert!(args_pc.iter().any(|a| a == "Westmere"));
    assert!(args_pc.iter().any(|a| a.contains("/tmp/installer.iso")));
    assert!(args_pc.iter().any(|a| a == "-no-reboot"));

    let args_q35 = build_qemu_storage_cpu_display_args(n, Path::new("/tmp/d.qcow2"), "virtio", "q35", false, None);
    assert!(args_q35.iter().any(|a| a.contains("bus=ide.0")), "SATA on q35 must bind to ide.0");

    // CPU host falls back safely to qemu64 when KVM is unavailable
    lab.node_mut(fw).unwrap().qemu_cpu_model = Some("host".into());
    let args_tcg = build_qemu_storage_cpu_display_args(lab.node(fw).unwrap(), Path::new("/tmp/d.qcow2"), "virtio", "q35", false, None);
    assert!(args_tcg.iter().any(|a| a == "qemu64"));

    // Port resizing: refuse shrinking below cabled ether3, allow growing to 10 with unique MACs
    let links = lab.links.clone();
    assert!(lab.node_mut(fw).unwrap().resize_ports(2, &links).is_err());
    assert_eq!(lab.node_mut(fw).unwrap().resize_ports(10, &links).unwrap(), 10);
    let macs: HashSet<_> = lab.node(fw).unwrap().interfaces.iter().map(|i| i.mac.clone()).collect();
    assert_eq!(macs.len(), 10, "All resized ports must have unique MAC addresses");
}

#[test]
fn default_hw_for_image_sets_optimal_profiles_for_veos_vyos_frr_alpine() {
    assert_eq!(
        default_hw_for_image(Path::new("vEOS-lab-4.31.vmdk"), NodeKind::Switch),
        ("e1000", "ide", 2048, 2, 8)
    );
    assert_eq!(
        default_hw_for_image(Path::new("vyos-1.4-rolling.qcow2"), NodeKind::Router),
        ("virtio-net-pci", "virtio", 512, 1, 4)
    );
    assert_eq!(
        default_hw_for_image(Path::new("frr-10.qcow2"), NodeKind::Router),
        ("virtio-net-pci", "virtio", 256, 1, 4)
    );
    assert_eq!(
        default_hw_for_image(Path::new("alpine-router.qcow2"), NodeKind::Router),
        ("virtio-net-pci", "virtio", 256, 1, 4)
    );
    assert_eq!(
        default_hw_for_image(Path::new("proxmox-ve-32g.qcow2"), NodeKind::Server),
        ("virtio-net-pci", "virtio", 4096, 2, 4)
    );
}

#[test]
fn proxmox_ve_detection_port8006_and_create_blank_qcow2() {
    let mut pve = Node::new(42, "PVE-Node1".into(), NodeKind::Server, 0.0, 0.0, 4);
    pve.vm_image_path = Some("/tmp/proxmox-ve-32g.qcow2".into());
    pve.vm_image_label = Some("Proxmox VE Hypervisor".into());
    assert!(is_proxmox_node(&pve));
    assert!(QemuRuntimeManager::is_desktop_node(&pve), "Proxmox VE defaults to VNC console");

    let netdev = build_mgmt_netdev_arg(&pve);
    let web_port = pve.management_port() + 2;
    assert!(
        netdev.contains(&format!("127.0.0.1:{web_port}-:8006")),
        "Proxmox VE must forward HTTPS :8006: {netdev}"
    );

    let args = build_qemu_storage_cpu_display_args(&pve, Path::new("/tmp/o.qcow2"), "virtio", "q35", true, Some(15));
    assert!(args.iter().any(|a| a == "std"), "Proxmox VE defaults to -vga std for Debian installer");

    let spec = QemuHardwarePreset::ProxmoxVe.spec();
    assert_eq!(spec.ram_mb, 4096);
    assert_eq!(spec.cpus, 2);
    assert_eq!(spec.machine, Some("q35"));

    // Verify create_blank_qcow2 creates a real thin qcow2 disk when qemu-img is available
    if let Some(qimg) = find_binary("qemu-img", &["/opt/silab/qemu/bin/qemu-img"]) {
        let tmp_dir = std::env::temp_dir().join(format!("labing-blank-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let mut host = HostQemuInfo {
            qemu_bin: None,
            qemu_img_bin: Some(qimg),
            qemu_version: String::new(),
            kvm_available: false,
            nested_kvm_enabled: false,
            detected_terminal: None,
            detected_vnc_viewer: None,
            detected_shell: "/bin/sh".into(),
            has_socat: false,
            has_file_picker: false,
            data_dir: tmp_dir.clone(),
            images: Vec::new(),
        };
        let img = host
            .create_blank_qcow2("proxmox-ve-32g", 32, NodeKind::Server)
            .expect("should create blank 32G qcow2");
        assert!(img.path.is_file());
        assert_eq!(img.recommended_ram_mb, 4096);
        assert_eq!(img.recommended_cpus, 2);
        // Must refuse overwriting an existing disk with the same name
        assert!(host.create_blank_qcow2("proxmox-ve-32g", 32, NodeKind::Server).is_err());
        // Must reject .iso files in add_custom_image so users don't confuse installers with VM disks
        let fake_iso = tmp_dir.join("proxmox-ve_9.3.iso");
        fs::write(&fake_iso, b"iso").expect("write fake iso");
        assert!(host.add_custom_image(&fake_iso.to_string_lossy(), NodeKind::Server).is_err());
        // Removing a managed local disk deletes the file and unregisters it
        let del_msg = host.remove_image(&img.id, true).expect("should delete local disk");
        assert!(del_msg.contains("Deleted"));
        assert!(!img.path.exists());
        assert!(host.images.is_empty());
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}

#[test]
fn l2_fabric_gpon_olt_splitter_onu_pppoe_vlan_and_los_gate() {
    let mut lab = Lab::empty("gpon-l2-test".into(), "GPON L2".into(), String::new());
    lab.mode = crate::domain::model::LabMode::RealQemu;
    let bng = lab.add_node("BNG-CHR".into(), NodeKind::Router, 0.0, 0.0, 4, 256, 1);
    let olt = lab.add_node("OLT-1".into(), NodeKind::Olt, 150.0, 0.0, 4, 256, 1);
    let spl = lab.add_node("SPL-1x8".into(), NodeKind::Splitter, 300.0, 0.0, 4, 0, 1);
    let onu1 = lab.add_node("ONU-1".into(), NodeKind::Onu, 450.0, -80.0, 2, 64, 1);
    let onu2 = lab.add_node("ONU-2".into(), NodeKind::Onu, 450.0, 80.0, 2, 64, 1);
    let cpe1 = lab.add_node("CPE-1".into(), NodeKind::Pc, 600.0, -80.0, 1, 256, 1);
    let cpe2 = lab.add_node("CPE-2".into(), NodeKind::Pc, 600.0, 80.0, 1, 256, 1);

    lab.add_link(bng, "ether1".into(), olt, "pon1".into());
    let l_feeder = lab.add_link(olt, "pon2".into(), spl, "opt1".into()).unwrap();
    let l_drop1 = lab.add_link(spl, "opt2".into(), onu1, "lan1".into()).unwrap();
    lab.add_link(spl, "opt3".into(), onu2, "lan1".into());
    lab.add_link(onu1, "lan2".into(), cpe1, "eth1".into());
    lab.add_link(onu2, "lan2".into(), cpe2, "eth1".into());
    lab.start_all();

    let sn1 = lab.node(onu1).unwrap().pon.serial_number.clone();
    let sn2 = lab.node(onu2).unwrap().pon.serial_number.clone();

    // Build an authentic untagged PPPoE Discovery (PADI, EtherType 0x8863) frame from CPE-1
    let mut padi = vec![0u8; 60];
    padi[0..6].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]); // Broadcast
    padi[6..12].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x01]); // CPE-1 MAC
    padi[12..14].copy_from_slice(&0x8863u16.to_be_bytes()); // PPPoE Discovery

    // Enable strict OLT provisioning without authorizing ONU-1 yet -> MUST DROP!
    lab.node_mut(olt).unwrap().pon.enforce_provisioning = true;
    let mgr = QemuRuntimeManager::new();
    mgr.sync_fabric(&lab);
    {
        let mut sh = mgr.fabric.lock().unwrap();
        let (dests, _) = forward_l2_fabric_frame(&mut sh, cpe1, 0, &padi, 1.0);
        assert!(dests.is_empty(), "Unregistered ONU must drop PPPoE frames when OLT auth is strict");
    }

    // Provision ONU-1 (VLAN 100, 50 Mbps) & ONU-2 (VLAN 200, 100 Mbps) on OLT
    lab.node_mut(olt).unwrap().pon.provisioned_onus.push(crate::domain::model::PonOnuProvision {
        ont_id: 0,
        serial_number: sn1,
        description: "Home-1".into(),
        service_vlan: Some(100),
        vlan_tagged_lan: false,
        line_profile: "50M-FTTH".into(),
        rate_limit_mbps: 50,
        enabled: true,
    });
    lab.node_mut(olt).unwrap().pon.provisioned_onus.push(crate::domain::model::PonOnuProvision {
        ont_id: 1,
        serial_number: sn2,
        description: "Home-2".into(),
        service_vlan: Some(200),
        vlan_tagged_lan: false,
        line_profile: "100M-FTTH".into(),
        rate_limit_mbps: 100,
        enabled: true,
    });
    mgr.sync_fabric(&lab);

    // Upstream: CPE-1 sends untagged PPPoE PADI -> BNG-CHR receives it TAGGED VLAN 100, capped at 50 Mbps, and CPE-2 does NOT receive it!
    {
        let mut sh = mgr.fabric.lock().unwrap();
        let (dests, _) = forward_l2_fabric_frame(&mut sh, cpe1, 0, &padi, 2.0);
        assert_eq!(dests.len(), 1, "Only BNG-CHR should receive upstream PPPoE PADI, never CPE-2: {dests:?}");
        assert_eq!(dests[0].dst_node, bng);
        assert_eq!(parse_frame_vlan(&dests[0].payload), (Some(100), 18));
        assert_eq!(&dests[0].payload[16..18], &0x8863u16.to_be_bytes());
        assert!((dests[0].bandwidth_mbps - 50.0).abs() < 0.1, "Rate profile must cap at 50 Mbps");
    }

    // Downstream: BNG-CHR replies with VLAN 100 tagged PPPoE PADO -> CPE-1 receives it UNTAGGED, CPE-2 (VLAN 200) drops it!
    let mut pado_untagged = vec![0u8; 60];
    pado_untagged[0..6].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x01]);
    pado_untagged[6..12].copy_from_slice(&[0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01]);
    pado_untagged[12..14].copy_from_slice(&0x8863u16.to_be_bytes());
    let pado_v100 = set_or_insert_vlan_tag(&pado_untagged, 100);
    {
        let mut sh = mgr.fabric.lock().unwrap();
        let (dests, _) = forward_l2_fabric_frame(&mut sh, bng, 0, &pado_v100, 3.0);
        assert_eq!(dests.len(), 1, "Only CPE-1 (VLAN 100) should receive PADO: {dests:?}");
        assert_eq!(dests[0].dst_node, cpe1);
        assert_eq!(parse_frame_vlan(&dests[0].payload), (None, 14), "ONU must strip VLAN 100 on Access LAN");
        assert_eq!(&dests[0].payload[12..14], &0x8863u16.to_be_bytes());
    }

    // Fiber Cut (LOS) on drop1 -> CPE-1 immediately loses data-plane forwarding!
    lab.link_mut(l_drop1).unwrap().up = false;
    mgr.sync_fabric(&lab);
    {
        let mut sh = mgr.fabric.lock().unwrap();
        let (dests, _) = forward_l2_fabric_frame(&mut sh, cpe1, 0, &padi, 4.0);
        assert!(dests.is_empty(), "Fiber cut (LOS) must stop PPPoE traffic immediately");
    }
    lab.link_mut(l_drop1).unwrap().up = true;

    // Dying Gasp (ONU-1 power adapter off) -> QMP carrier drops on CPE-1 AND data plane stops!
    lab.node_mut(onu1).unwrap().pon.power_adapter_on = false;
    assert!(!QemuRuntimeManager::desired_port_carrier(&lab, lab.node(cpe1).unwrap(), 0));
    lab.node_mut(onu1).unwrap().pon.power_adapter_on = true;
    assert!(QemuRuntimeManager::desired_port_carrier(&lab, lab.node(cpe1).unwrap(), 0));

    // High optical attenuation (feeder 80 km + dirty connector + tight bends -> Rx < -28 dBm LOS) -> drops traffic!
    lab.link_mut(l_feeder).unwrap().fiber_cfg.length_km = 80.0;
    lab.link_mut(l_feeder).unwrap().fiber_cfg.dirty_connector = true;
    lab.link_mut(l_feeder).unwrap().fiber_cfg.tight_bends = 8;
    mgr.sync_fabric(&lab);
    {
        let mut sh = mgr.fabric.lock().unwrap();
        let (dests, _) = forward_l2_fabric_frame(&mut sh, cpe1, 0, &padi, 5.0);
        assert!(dests.is_empty(), "Weak optical signal (< -28 dBm LOS) must block data plane");
    }
}

#[test]
fn l2_fabric_telemetry_tracks_bytes_pps_and_mtu_drops() {
    let mut lab = Lab::empty("telem-test".into(), "Telemetry Test".into(), String::new());
    lab.mode = LabMode::RealQemu;
    let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 2, 256, 1);
    let r2 = lab.add_node("R2".into(), NodeKind::Router, 200.0, 0.0, 2, 256, 1);
    let l1 = lab.add_link(r1, "ether1".into(), r2, "ether1".into()).unwrap();
    lab.link_mut(l1).unwrap().impairment.mtu = 1400;
    lab.start_all();

    let mut mgr = QemuRuntimeManager::new();
    mgr.sync_fabric(&lab);

    // Baseline sample so `prev_link_counters` starts at 0
    mgr.last_telemetry_sample = Instant::now() - Duration::from_secs(1);
    mgr.sample_fabric_telemetry(&mut lab, &[]);
    assert_eq!(lab.link(l1).unwrap().live_packets_total, 0);

    // Emit 10 normal 1000-byte frames (10,000 bytes total) + 1 oversized frame (1500B L3 > 1400 MTU)
    let ok_frame = vec![0xAAu8; 1000];
    let started = mgr.fabric_started_at();
    for _ in 0..10 {
        emit_synthetic_fabric_frames(&mgr.fabric, started, &[l1], &ok_frame);
    }
    let big_frame = vec![0xBBu8; 1514];
    {
        let mut sh = mgr.fabric.lock().unwrap();
        let (dests, _) = forward_l2_fabric_frame(&mut sh, r1, 0, &big_frame, 1.0);
        assert!(dests.is_empty(), "Oversized frame must be dropped by 1400 MTU");
    }

    mgr.last_telemetry_sample = Instant::now() - Duration::from_secs(1);
    mgr.sample_fabric_telemetry(&mut lab, &[]);

    let link = lab.link(l1).unwrap();
    assert_eq!(link.live_packets_total, 10);
    assert_eq!(link.live_bytes_total, 10_000);
    assert_eq!(link.live_drops_total, 1);
    assert!(link.traffic_kbps > 30.0, "Expected live smoothed kbps > 30, got {}", link.traffic_kbps);
    assert!(link.live_pps > 3.0, "Expected live smoothed pps > 3, got {}", link.live_pps);
    assert!(link.format_rate_label().contains("drop"));
}

#[test]
#[ignore = "requires qemu-system-x86_64 and qemu-img; uses disposable blank disks"]
fn tcg_lifecycle_and_snapshots() {
    let mut q = QemuRuntimeManager::new();
    let tmp = std::env::temp_dir().join(format!("lab-tcg-{}", std::process::id()));
    fs::create_dir(&tmp).unwrap();
    q.host.data_dir = tmp.clone();
    q.host.kvm_available = false;
    let base = tmp.join("base.qcow2");
    assert!(Command::new("qemu-img").args(["create", "-f", "qcow2"]).arg(&base).arg("32M").status().unwrap().success());
    let mut lab = Lab::empty("tcg".into(), "TCG".into(), String::new());
    lab.mode = LabMode::RealQemu;
    for id in [1, 1801] {
        let mut n = Node::new(id, format!("r{id}"), NodeKind::Router, 0., 0., 1);
        n.vm_image_path = Some(base.to_string_lossy().into_owned());
        n.qemu_mgmt_mode = Some(QemuMgmtNicMode::Disabled);
        n.ram_mb = 128;
        lab.nodes.push(n.clone());
        q.start_node(&lab, &n).unwrap();
    }
    assert_ne!(q.vm_info(1).unwrap().console_port, q.vm_info(1801).unwrap().console_port);
    assert_ne!(q.vm_info(1).unwrap().proxy_port, q.vm_info(1801).unwrap().proxy_port);
    for (idx,state) in ["running", "paused", "running"].into_iter().enumerate() {
        for _ in 0..100 {
            thread::sleep(Duration::from_millis(60));
            q.poll_processes(&mut lab);
            if q.vm_info(1).is_some_and(|v|v.state==state) {break;}
        }
        assert_eq!(q.vm_info(1).map(|v|v.state.as_str()), Some(state), "{:?}", q.events);
        assert!(q.is_running(1801));
        if idx<2 { q.pause(1,state=="running").unwrap(); }
    }
    assert!(q.events.iter().any(|s|s.contains("Link(0, false) acknowledged")),"{:?}",q.events);
    q.shutdown_seconds=1;
    q.stop_node(1,true);
    thread::sleep(Duration::from_millis(1200));
    q.poll_processes(&mut lab);
    assert!(q.is_running(1), "Timeout must not kill a VM");
    assert!(q.disk_snapshot(&lab.id,1,"Create","baseline").is_err());
    q.stop_all();
    for op in ["Create","Restore","Delete"] {
        let names=q.disk_snapshot(&lab.id,1,op,"baseline").unwrap();
        assert_eq!(names.is_empty(),op=="Delete");
    }
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn boot_queue_rejects_cycles_and_deduplicates() {
    let mut q = QemuRuntimeManager::new();
    let mut lab = Lab::empty("cycle".into(), "test".into(), String::new());
    for id in [1,2] {
        let mut n = Node::new(id, format!("R{id}"), NodeKind::Router, 0., 0., 1);
        n.boot_after = Some(3-id);
        lab.nodes.push(n);
    }
    for n in &lab.nodes {
        assert!(q.schedule(&lab, n));
        assert!(!q.schedule(&lab, n));
    }
    assert_eq!(q.queued_count(), 2);
    q.poll_processes(&mut lab);
    assert!(!q.has_queue());
    assert_eq!(q.events.len(), 2);
    assert!(q.events.iter().all(|e|e.contains("cyclic")));
}

#[test]
fn boot_queue_counts_only_admitted_nodes_and_clears_on_shutdown() {
    let mut q = QemuRuntimeManager::new();
    let mut lab = Lab::empty("queue".into(), "Queue".into(), String::new());
    let id = lab.add_node("R1".into(), NodeKind::Router, 0., 0., 1, 256, 1);
    let node = lab.node(id).unwrap();
    q.disk_jobs.insert(id);
    assert!(!q.schedule(&lab, node));
    assert_eq!(q.queued_count(), 0);
    q.disk_jobs.remove(&id);
    assert!(q.schedule(&lab, node));
    q.shutdown_all();
    assert!(!q.has_queue());
}

#[test]
fn lab_preflight_reports_all_problems_together() {
    use super::ops::PreflightLevel;
    let dir = temp_dir("preflight");
    let fake_bin = dir.join("fake-qemu");
    fs::write(&fake_bin, b"").unwrap();
    let disk = dir.join("ok.qcow2");
    fs::write(&disk, b"").unwrap();

    let mut lab = Lab::empty("pf".into(), "Preflight".into(), String::new());
    let good = lab.add_node("R1".into(), NodeKind::Router, 0., 0., 2, 64, 1);
    let bad = lab.add_node("R2".into(), NodeKind::Router, 0., 0., 2, 64, 1);
    lab.node_mut(good).unwrap().vm_image_path = Some(disk.display().to_string());
    lab.node_mut(bad).unwrap().vm_image_path = Some(dir.join("missing.qcow2").display().to_string());

    let mut q = QemuRuntimeManager::new();
    q.host.qemu_bin = None;
    let items = q.preflight_lab(&lab);
    assert_eq!(items.len(), 1, "missing host tools are reported once, not per VM");
    assert_eq!(items[0].level, PreflightLevel::Error);
    assert!(items[0].message.contains("qemu-system-x86_64"));

    q.host.qemu_bin = Some(fake_bin.clone());
    q.host.qemu_img_bin = Some(fake_bin);
    q.host.kvm_available = false;
    let items = q.preflight_lab(&lab);
    let errors: Vec<_> = items.iter().filter(|i| i.level == PreflightLevel::Error).collect();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].subject, "R2");
    assert!(items.iter().any(|i| i.subject == "KVM" && i.level == PreflightLevel::Warning));

    lab.delete_node(bad);
    let items = q.preflight_lab(&lab);
    assert!(items.iter().all(|i| i.level != PreflightLevel::Error));
    assert!(items.iter().any(|i| i.subject == "Disk images"));

    // A lab with nothing for QEMU to start has nothing to report.
    lab.delete_node(good);
    assert!(q.preflight_lab(&lab).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("labing-{tag}-{}-{:?}", std::process::id(), thread::current().id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn memory_admission_accounts_for_promised_guest_ram_and_host_reserve() {
    use super::ops::admit_memory;
    assert!(admit_memory(512, 2048, 0, 512).is_ok());
    assert!(admit_memory(1536, 2048, 0, 512).is_ok(), "exactly the usable amount fits");
    assert!(admit_memory(1537, 2048, 0, 512).is_err());
    // A running 2 GiB guest that has touched only 256 MiB still holds 1792 MiB of future demand.
    assert!(admit_memory(1024, 2048, 1792, 512).is_err());
    assert!(admit_memory(1, 100, 0, 512).is_err(), "reserve larger than free memory never underflows");
    let msg = admit_memory(4096, 1024, 0, 512).unwrap_err();
    assert!(msg.contains("4096") && msg.contains("512"), "{msg}");
}

#[test]
fn hardware_profiles_validate_persist_replace_and_reject_corrupt_entries() {
    let dir = temp_dir("profiles");
    let mut q = QemuRuntimeManager::new();
    q.host.data_dir = dir.clone();
    q.profiles.clear();

    let mut node = Node::new(7, "r".into(), NodeKind::Router, 0., 0., 2);
    node.ram_mb = 512;
    node.cpus = 2;
    node.qemu_nic_model = Some("e1000".into());
    node.qemu_mgmt_mode = Some(QemuMgmtNicMode::Leading);
    let profile = HardwareProfile::from_node("  Edge  ", &node);
    assert_eq!(profile.name, "Edge");
    q.save_hardware_profile(profile.clone()).unwrap();

    // Same name in a different case replaces instead of duplicating.
    let mut bigger = profile.clone();
    bigger.name = "EDGE".into();
    bigger.ram_mb = 1024;
    q.save_hardware_profile(bigger).unwrap();
    assert_eq!(q.profiles.len(), 1);

    let loaded = load_hardware_profiles(&dir);
    assert_eq!(loaded, q.profiles);
    assert_eq!(loaded[0].ram_mb, 1024);

    let mut target = Node::new(8, "other".into(), NodeKind::Router, 0., 0., 2);
    loaded[0].apply_to(&mut target);
    assert_eq!((target.ram_mb, target.cpus), (1024, 2));
    assert_eq!(target.qemu_nic_model.as_deref(), Some("e1000"));
    assert_eq!(target.effective_qemu_mgmt_mode(), QemuMgmtNicMode::Leading);
    assert_eq!(target.name, "other", "identity must not be overwritten");

    for bad in [
        HardwareProfile { name: "".into(), ..profile.clone() },
        HardwareProfile { name: "x".repeat(41), ..profile.clone() },
        HardwareProfile { name: "a\nb".into(), ..profile.clone() },
        HardwareProfile { ram_mb: 8, ..profile.clone() },
        HardwareProfile { cpus: 0, ..profile.clone() },
        HardwareProfile { cpus: 65, ..profile.clone() },
    ] {
        assert!(q.save_hardware_profile(bad).is_err());
    }
    assert_eq!(q.profiles.len(), 1, "rejected saves leave the library untouched");

    // Hand-edited file with an invalid entry: the valid one survives, the invalid one is dropped.
    let mut mixed = loaded.clone();
    mixed.push(HardwareProfile { cpus: 0, ..profile });
    fs::write(dir.join("hardware-profiles.yaml"), serde_yaml::to_string(&mixed).unwrap()).unwrap();
    assert_eq!(load_hardware_profiles(&dir).len(), 1);
    fs::write(dir.join("hardware-profiles.yaml"), "not: [valid").unwrap();
    assert!(load_hardware_profiles(&dir).is_empty());

    q.delete_hardware_profile("edge").unwrap();
    assert!(q.delete_hardware_profile("edge").is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hardware_profile_library_is_capped() {
    let dir = temp_dir("profile-cap");
    let mut q = QemuRuntimeManager::new();
    q.host.data_dir = dir.clone();
    q.profiles.clear();
    let node = Node::new(1, "r".into(), NodeKind::Router, 0., 0., 1);
    for i in 0..super::ops::MAX_HARDWARE_PROFILES {
        q.save_hardware_profile(HardwareProfile::from_node(&format!("p{i}"), &node)).unwrap();
    }
    assert!(q.save_hardware_profile(HardwareProfile::from_node("one-too-many", &node)).is_err());
    assert!(q.save_hardware_profile(HardwareProfile::from_node("P0", &node)).is_ok(), "replacing is still allowed");
    fs::remove_dir_all(dir).unwrap();
}

/// Builds a manager backed by a disposable blank disk so lifecycle tests never touch user data.
fn disposable_vm_manager(tag: &str, ids: &[u32]) -> (QemuRuntimeManager, Lab, PathBuf) {
    let tmp = temp_dir(tag);
    let mut q = QemuRuntimeManager::new();
    q.host.data_dir = tmp.clone();
    q.host.kvm_available = false;
    let base = tmp.join("base.qcow2");
    assert!(Command::new("qemu-img").args(["create", "-f", "qcow2"]).arg(&base).arg("32M").status().unwrap().success());
    let mut lab = Lab::empty(tag.into(), tag.into(), String::new());
    lab.mode = LabMode::RealQemu;
    for &id in ids {
        let mut n = Node::new(id, format!("r{id}"), NodeKind::Router, 0., 0., 1);
        n.vm_image_path = Some(base.to_string_lossy().into_owned());
        n.qemu_mgmt_mode = Some(QemuMgmtNicMode::Disabled);
        n.ram_mb = 128;
        lab.nodes.push(n);
    }
    (q, lab, tmp)
}

#[test]
#[ignore = "requires qemu-system-x86_64 and qemu-img; uses disposable blank disks"]
fn graceful_exit_is_bounded_resumes_paused_guests_and_falls_back_to_force() {
    let (mut q, mut lab, tmp) = disposable_vm_manager("graceful-exit", &[1, 2]);
    for n in lab.nodes.clone() {
        q.start_node(&lab, &n).unwrap();
    }
    for _ in 0..100 {
        thread::sleep(Duration::from_millis(60));
        q.poll_processes(&mut lab);
        if q.vm_info(1).is_some_and(|v| v.state == "running") {
            break;
        }
    }
    q.pause(1, true).unwrap();
    thread::sleep(Duration::from_millis(500));
    let started = Instant::now();
    // A guest without an OS cannot honor ACPI powerdown, so this must end at the deadline, not hang.
    q.shutdown_graceful_blocking(Duration::from_secs(2));
    let took = started.elapsed();
    assert!(took >= Duration::from_secs(2) && took < Duration::from_secs(6), "took {took:?}");
    assert_eq!(q.running_count(), 0);
    assert!(q.events.iter().any(|e| e.contains("forced off")), "{:?}", q.events);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
#[ignore = "requires qemu-system-x86_64 and qemu-img; uses disposable blank disks"]
fn background_disk_export_reserves_the_disk_and_never_exposes_partial_images() {
    let (mut q, lab, tmp) = disposable_vm_manager("export", &[1, 2]);
    let (n1, n2) = (lab.nodes[0].clone(), lab.nodes[1].clone());
    let vm_dir = q.vm_lab_dir(&lab.id);
    fs::create_dir_all(&vm_dir).unwrap();
    let base = tmp.join("base.qcow2");
    for id in [1, 2] {
        let overlay = vm_dir.join(format!("node-{id}.qcow2"));
        assert!(Command::new("qemu-img")
            .args(["create", "-f", "qcow2", "-F", "qcow2", "-b"])
            .arg(&base)
            .arg(&overlay)
            .status()
            .unwrap()
            .success());
    }
    assert!(q.prepare_disk_export(&lab.id, &Node::new(9, "none".into(), NodeKind::Router, 0., 0., 1)).is_err());

    let job = q.prepare_disk_export(&lab.id, &n1).unwrap();
    assert!(q.disk_job_active(1));
    assert!(q.prepare_disk_export(&lab.id, &n1).is_err(), "no second export of the same disk");
    assert!(q.start_node(&lab, &n1).unwrap_err().contains("disk operation in progress"));
    assert!(q.wipe_node_disk(&lab.id, 1).is_err());
    assert!(q.disk_snapshot(&lab.id, 1, "List", "").is_err());
    q.schedule(&lab, &n1);
    assert!(!q.queued(1), "a busy disk is never queued");
    let images = tmp.join("images");
    assert!(
        !fs::read_dir(&images).unwrap().flatten().any(|e| e.path().extension().is_some_and(|x| x == "qcow2")),
        "reservation must not look like a finished image"
    );

    // A second export with the same display name gets its own file instead of racing for the same one.
    let mut twin = n2.clone();
    twin.name = n1.name.clone();
    let job2 = q.prepare_disk_export(&lab.id, &twin).unwrap();
    assert_ne!(job.run().unwrap(), job2.run().unwrap());
    let img = q.finish_disk_export(&job, Ok(images.join("r1-installed.qcow2"))).unwrap();
    assert!(img.path.is_file());
    assert!(!q.disk_job_active(1));
    assert!(q.disk_job_active(2));

    // A failed export releases the reservation and leaves no partial file behind.
    let err = q.finish_disk_export(&job2, Err("boom".into())).unwrap_err();
    assert_eq!(err, "boom");
    assert!(!q.disk_job_active(2));
    assert!(!fs::read_dir(&images).unwrap().flatten().any(|e| e.path().extension().is_some_and(|x| x == "part")));
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
#[ignore = "requires qemu-system-x86_64 and qemu-img; uses disposable blank disks"]
fn start_is_refused_when_guest_ram_cannot_fit_on_the_host() {
    let (mut q, mut lab, tmp) = disposable_vm_manager("admission", &[1]);
    lab.nodes[0].ram_mb = u32::MAX;
    let node = lab.nodes[0].clone();
    let err = q.start_node(&lab, &node).unwrap_err();
    assert!(err.contains("Not enough host memory"), "{err}");
    assert!(!q.is_running(1));
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn boot_after_cycle_detection_and_shutdown_state_guards() {
    let mut lab = Lab::empty("cycle-test".into(), "Cycle Test".into(), String::new());
    let a = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 2, 256, 1);
    let b = lab.add_node("R2".into(), NodeKind::Router, 100.0, 0.0, 2, 256, 1);
    let c = lab.add_node("R3".into(), NodeKind::Router, 200.0, 0.0, 2, 256, 1);

    assert!(lab.boot_after_creates_cycle(a, a));
    assert!(!lab.boot_after_creates_cycle(b, a));
    lab.node_mut(b).unwrap().boot_after = Some(a);
    assert!(lab.boot_after_creates_cycle(a, b));
    assert!(!lab.boot_after_creates_cycle(c, b));
    lab.node_mut(c).unwrap().boot_after = Some(b);
    assert!(lab.boot_after_creates_cycle(a, c));

    // Deleting a node clears references to it
    lab.delete_node(b);
    assert_eq!(lab.node(c).unwrap().boot_after, None);

    let q = QemuRuntimeManager::new();
    assert!(!q.is_shutting_down(a));
    assert!(!q.all_vms_shutting_down());
}
