use crate::model::*;
use crate::qemu_engine::HostQemuInfo;

#[allow(dead_code)]
pub fn build_real_qemu_starter_lab(host: &HostQemuInfo) -> Lab {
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
        let p = en.interfaces.first().map(|i| i.name.clone()).unwrap_or_else(|| "eth1".into());
        lab.add_link(sw, "ether4".into(), edge, p);
    }

    // Keep QEMU VMs stopped initially so user chooses when to boot real VMs
    lab.stop_all();
    lab
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct CatalogEntry {
    pub id: String,
    pub code: String,
    pub title: String,
    pub kind: LabOriginKind,
    pub level: &'static str,
    pub topic: &'static str,
    pub minutes: u16,
    pub summary: String,
    pub faults: usize,
    pub installed: bool,
    pub completed: bool,
}

#[allow(dead_code)]
pub fn default_device_images() -> Vec<DeviceImage> {
    vec![
        DeviceImage {
            name: "NetOS CHR Router".to_string(),
            kind: NodeKind::Router,
            version: "7.24.4".to_string(),
            size_mb: 128,
            verified: true,
            installed: true,
            is_default: true,
        },
        DeviceImage {
            name: "NetOS Managed Switch".to_string(),
            kind: NodeKind::Switch,
            version: "7.24.4".to_string(),
            size_mb: 112,
            verified: true,
            installed: true,
            is_default: true,
        },
        DeviceImage {
            name: "Edge Firewall OS".to_string(),
            kind: NodeKind::Firewall,
            version: "24.7.1".to_string(),
            size_mb: 340,
            verified: true,
            installed: true,
            is_default: true,
        },
        DeviceImage {
            name: "Ubuntu Server (VPS)".to_string(),
            kind: NodeKind::Server,
            version: "24.04 LTS".to_string(),
            size_mb: 580,
            verified: true,
            installed: true,
            is_default: true,
        },
        DeviceImage {
            name: "LabPC Workstation".to_string(),
            kind: NodeKind::Pc,
            version: "2.1.0".to_string(),
            size_mb: 38,
            verified: true,
            installed: true,
            is_default: true,
        },
        DeviceImage {
            name: "Wi-Fi 6/7 Radio AP".to_string(),
            kind: NodeKind::WifiAp,
            version: "7.24.4-wifi".to_string(),
            size_mb: 144,
            verified: true,
            installed: true,
            is_default: true,
        },
        DeviceImage {
            name: "FTTH PON Chassis (OLT/ONU)".to_string(),
            kind: NodeKind::Olt,
            version: "4.2.0".to_string(),
            size_mb: 96,
            verified: true,
            installed: true,
            is_default: true,
        },
    ]
}

#[allow(dead_code)]
pub fn built_in_catalog() -> Vec<CatalogEntry> {
    vec![
        CatalogEntry {
            id: "l01-branch-ospf".to_string(),
            code: "L01".to_string(),
            title: "Branch Office OSPF & Internet NAT".to_string(),
            kind: LabOriginKind::Learning,
            level: "Beginner",
            topic: "OSPF",
            minutes: 20,
            summary: "Two core routers running OSPF Area 0, a branch switch with workstations, and an upstream Internet NAT gateway.".to_string(),
            faults: 0,
            installed: true,
            completed: false,
        },
        CatalogEntry {
            id: "l02-ospf-triangle".to_string(),
            code: "L02".to_string(),
            title: "OSPF Redundant Triangle".to_string(),
            kind: LabOriginKind::Learning,
            level: "Beginner",
            topic: "OSPF",
            minutes: 25,
            summary: "Build a three-router resilient ring with loopbacks and watch OSPF reroute instantly when you unplug a link.".to_string(),
            faults: 0,
            installed: true,
            completed: false,
        },
        CatalogEntry {
            id: "l03-campus-core".to_string(),
            code: "L03".to_string(),
            title: "Campus Core, Switches & Server".to_string(),
            kind: LabOriginKind::Learning,
            level: "Intermediate",
            topic: "Switching",
            minutes: 30,
            summary: "Dual-router campus edge connected to access switches, an Ubuntu application server, and client PCs.".to_string(),
            faults: 0,
            installed: false,
            completed: false,
        },
        CatalogEntry {
            id: "l04-firewall-wifi".to_string(),
            code: "L04".to_string(),
            title: "Edge Firewall & Enterprise Wi-Fi".to_string(),
            kind: LabOriginKind::Learning,
            level: "Intermediate",
            topic: "Security",
            minutes: 30,
            summary: "Segment wired and wireless offices behind a perimeter firewall appliance connected to the Internet.".to_string(),
            faults: 0,
            installed: false,
            completed: false,
        },
        CatalogEntry {
            id: "l05-ftth-pon".to_string(),
            code: "L05".to_string(),
            title: "FTTH Access Network (OLT & ONUs)".to_string(),
            kind: LabOriginKind::Learning,
            level: "Intermediate",
            topic: "FTTH",
            minutes: 25,
            summary: "Explore fiber access from an ISP router through an OLT, passive optical splitter, and two subscriber ONUs.".to_string(),
            faults: 0,
            installed: false,
            completed: false,
        },
        CatalogEntry {
            id: "d01-cut-mask".to_string(),
            code: "D01".to_string(),
            title: "Broken Subnet Mask & Unplugged Cable".to_string(),
            kind: LabOriginKind::Diagnosis,
            level: "Beginner",
            topic: "Troubleshooting",
            minutes: 15,
            summary: "PC1 cannot ping PC2 across the backbone. Two faults are hidden in the cabling and IP mask configuration.".to_string(),
            faults: 2,
            installed: true,
            completed: false,
        },
        CatalogEntry {
            id: "d02-ospf-mismatch".to_string(),
            code: "D02".to_string(),
            title: "OSPF Area Mismatch & Missing Default".to_string(),
            kind: LabOriginKind::Diagnosis,
            level: "Intermediate",
            topic: "OSPF",
            minutes: 25,
            summary: "R2 refuses to form an OSPF adjacency with R1 and clients cannot reach the Internet. Diagnose and repair both faults.".to_string(),
            faults: 2,
            installed: true,
            completed: false,
        },
    ]
}

#[allow(dead_code)]
pub fn try_build_catalog_lab(catalog_id: &str, solved: bool) -> Option<Lab> {
    match catalog_id {
        "l01-branch-ospf" => Some(build_l01_branch_ospf()),
        "l02-ospf-triangle" => Some(build_l02_ospf_triangle()),
        "l03-campus-core" => Some(build_l03_campus_core()),
        "l04-firewall-wifi" => Some(build_l04_firewall_wifi()),
        "l05-ftth-pon" => Some(build_l05_ftth_pon()),
        "d01-cut-mask" => Some(build_d01_cut_mask(solved)),
        "d02-ospf-mismatch" => Some(build_d02_ospf_mismatch(solved)),
        _ => None,
    }
}

#[allow(dead_code)]
pub fn build_catalog_lab(catalog_id: &str, solved: bool) -> Lab {
    try_build_catalog_lab(catalog_id, solved).unwrap_or_else(build_l01_branch_ospf)
}

pub fn build_l01_branch_ospf() -> Lab {
    let mut lab = Lab::empty(
        "l01-branch-ospf".to_string(),
        "Branch Office OSPF & NAT".to_string(),
        "Core OSPF Area 0 topology with branch LAN, workstations, and Internet NAT gateway".to_string(),
    );
    lab.origin = LabOriginKind::Learning;

    let inet = lab.add_node("Internet".to_string(), NodeKind::Internet, 460.0, 28.0, 4, 32, 1);
    let r1 = lab.add_node("R1-Edge".to_string(), NodeKind::Router, 195.0, 145.0, 4, 256, 1);
    let r2 = lab.add_node("R2-Branch".to_string(), NodeKind::Router, 640.0, 145.0, 4, 256, 1);
    let sw1 = lab.add_node("SW1-LAN".to_string(), NodeKind::Switch, 640.0, 315.0, 8, 192, 1);
    let pc1 = lab.add_node("PC1".to_string(), NodeKind::Pc, 195.0, 330.0, 1, 64, 1);
    let pc2 = lab.add_node("PC2".to_string(), NodeKind::Pc, 515.0, 465.0, 1, 64, 1);
    let srv1 = lab.add_node("SRV-Web".to_string(), NodeKind::Server, 775.0, 465.0, 2, 512, 2);

    // Links
    lab.add_link(inet, "wan1".into(), r1, "ether1".into());
    if let Some(lid) = lab.add_link(r1, "ether2".into(), r2, "ether1".into()) {
        if let Some(l) = lab.link_mut(lid) {
            l.impairment.delay_ms = 12;
        }
    }
    lab.add_link(r1, "ether3".into(), pc1, "eth1".into());
    lab.add_link(r2, "ether2".into(), sw1, "ether1".into());
    lab.add_link(sw1, "ether2".into(), pc2, "eth1".into());
    lab.add_link(sw1, "ether3".into(), srv1, "eth1".into());

    // Configure R1-Edge
    if let Some(n) = lab.node_mut(r1) {
        n.set_ip("ether1", "203.0.113.2/30");
        n.set_ip("ether2", "10.10.0.1/30");
        n.set_ip("ether3", "192.168.10.1/24");
        n.loopback_ip = Some("10.255.255.1/32".into());
        n.default_gateway = Some("203.0.113.1".into());
        n.ospf_enabled = true;
        n.nat_masquerade = true;
        n.dhcp_server = true;
    }
    // Configure R2-Branch
    if let Some(n) = lab.node_mut(r2) {
        n.set_ip("ether1", "10.10.0.2/30");
        n.set_ip("ether2", "192.168.20.1/24");
        n.loopback_ip = Some("10.255.255.2/32".into());
        n.ospf_enabled = true;
        n.dhcp_server = true;
    }
    // Configure Endpoints
    if let Some(n) = lab.node_mut(pc1) {
        n.set_ip("eth1", "192.168.10.10/24");
        n.default_gateway = Some("192.168.10.1".into());
    }
    if let Some(n) = lab.node_mut(pc2) {
        n.set_ip("eth1", "192.168.20.10/24");
        n.default_gateway = Some("192.168.20.1".into());
    }
    if let Some(n) = lab.node_mut(srv1) {
        n.set_ip("eth1", "192.168.20.50/24");
        n.default_gateway = Some("192.168.20.1".into());
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "l01-branch-ospf".into(),
        code: "L01".into(),
        title: "Branch Office OSPF & Internet NAT".into(),
        level: "Beginner".into(),
        summary: "Verify OSPF Area 0 routing between R1-Edge and R2-Branch, test PC1 -> SRV-Web reachability, and inspect Internet NAT.".into(),
        guide_steps: vec![
            "1. Confirm the lab is running (all status LEDs green) and inspect IP labels on the canvas.".into(),
            "2. Click Ping in the toolbar, then click PC1 followed by SRV-Web to verify cross-subnet OSPF routing.".into(),
            "3. Double-click R2-Branch to open its console and run 'routing ospf neighbor print' and 'ip route print'.".into(),
            "4. Right-click the R1-Edge — R2-Branch link to test Link Impairment or Live Packet Capture.".into(),
        ],
        hints: vec![
            "Use 'Insights -> Protocol neighbors' to visualize the live OSPF Area 0 adjacency arc.".into(),
            "Try clicking Trace from PC2 to Internet to watch every hop highlighted on the diagram.".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "c1".into(),
                title: "All cables are UP".into(),
                kind: CheckKind::AllLinksUp,
            },
            LabCheckSpec {
                id: "c2".into(),
                title: "R1-Edge and R2-Branch form Full OSPF adjacency".into(),
                kind: CheckKind::OspfNeighbors { node: "R1-Edge".into(), min_neighbors: 1 },
            },
            LabCheckSpec {
                id: "c3".into(),
                title: "PC1 can ping SRV-Web across OSPF".into(),
                kind: CheckKind::PingReachable { from: "PC1".into(), to: "SRV-Web".into() },
            },
            LabCheckSpec {
                id: "c4".into(),
                title: "PC2 can reach Internet (8.8.8.8)".into(),
                kind: CheckKind::PingReachable { from: "PC2".into(), to: "Internet".into() },
            },
            LabCheckSpec {
                id: "c5".into(),
                title: "No IP / subnet addressing conflicts".into(),
                kind: CheckKind::NoAddressErrors,
            },
        ],
        faults_count: 0,
    });

    lab.start_all();
    lab
}

fn build_l02_ospf_triangle() -> Lab {
    let mut lab = Lab::empty(
        "l02-ospf-triangle".into(),
        "OSPF Redundant Triangle".into(),
        "Three-router resilient OSPF Area 0 ring with automatic failover".into(),
    );
    lab.origin = LabOriginKind::Learning;

    let r1 = lab.add_node("R1".into(), NodeKind::Router, 420.0, 70.0, 4, 256, 1);
    let r2 = lab.add_node("R2".into(), NodeKind::Router, 170.0, 265.0, 4, 256, 1);
    let r3 = lab.add_node("R3".into(), NodeKind::Router, 670.0, 265.0, 4, 256, 1);
    let pc1 = lab.add_node("PC1".into(), NodeKind::Pc, 170.0, 440.0, 1, 64, 1);
    let pc2 = lab.add_node("PC2".into(), NodeKind::Pc, 670.0, 440.0, 1, 64, 1);

    lab.add_link(r1, "ether1".into(), r2, "ether1".into());
    lab.add_link(r1, "ether2".into(), r3, "ether1".into());
    lab.add_link(r2, "ether2".into(), r3, "ether2".into());
    lab.add_link(r2, "ether3".into(), pc1, "eth1".into());
    lab.add_link(r3, "ether3".into(), pc2, "eth1".into());

    if let Some(n) = lab.node_mut(r1) {
        n.set_ip("ether1", "10.0.12.1/30");
        n.set_ip("ether2", "10.0.13.1/30");
        n.loopback_ip = Some("10.255.255.1/32".into());
        n.ospf_enabled = true;
    }
    if let Some(n) = lab.node_mut(r2) {
        n.set_ip("ether1", "10.0.12.2/30");
        n.set_ip("ether2", "10.0.23.1/30");
        n.set_ip("ether3", "192.168.1.1/24");
        n.loopback_ip = Some("10.255.255.2/32".into());
        n.ospf_enabled = true;
    }
    if let Some(n) = lab.node_mut(r3) {
        n.set_ip("ether1", "10.0.13.2/30");
        n.set_ip("ether2", "10.0.23.2/30");
        n.set_ip("ether3", "192.168.2.1/24");
        n.loopback_ip = Some("10.255.255.3/32".into());
        n.ospf_enabled = true;
    }
    if let Some(n) = lab.node_mut(pc1) {
        n.set_ip("eth1", "192.168.1.10/24");
        n.default_gateway = Some("192.168.1.1".into());
    }
    if let Some(n) = lab.node_mut(pc2) {
        n.set_ip("eth1", "192.168.2.10/24");
        n.default_gateway = Some("192.168.2.1".into());
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "l02-ospf-triangle".into(),
        code: "L02".into(),
        title: "OSPF Redundant Triangle".into(),
        level: "Beginner".into(),
        summary: "Test OSPF failover by unplugging the direct R2 — R3 link and tracing traffic via R1.".into(),
        guide_steps: vec![
            "1. Run Trace from PC1 to PC2 — note the direct path R2 -> R3.".into(),
            "2. Right-click the R2 — R3 cable and choose 'Unplug Cable'.".into(),
            "3. Run Trace from PC1 to PC2 again — OSPF automatically reroutes via R1!".into(),
        ],
        hints: vec!["Turn on 'Insights -> Protocol neighbors' to see all three OSPF arcs.".into()],
        checks: vec![
            LabCheckSpec {
                id: "c1".into(),
                title: "R1 has 2 OSPF neighbors".into(),
                kind: CheckKind::OspfNeighbors { node: "R1".into(), min_neighbors: 2 },
            },
            LabCheckSpec {
                id: "c2".into(),
                title: "PC1 can ping PC2".into(),
                kind: CheckKind::PingReachable { from: "PC1".into(), to: "PC2".into() },
            },
        ],
        faults_count: 0,
    });
    lab.start_all();
    lab
}

fn build_l03_campus_core() -> Lab {
    let mut lab = Lab::empty(
        "l03-campus-core".into(),
        "Campus Core & Server".into(),
        "Dual-router campus network with switches and application server".into(),
    );
    lab.origin = LabOriginKind::Learning;

    let r1 = lab.add_node("Core-1".into(), NodeKind::Router, 260.0, 90.0, 4, 256, 1);
    let r2 = lab.add_node("Core-2".into(), NodeKind::Router, 580.0, 90.0, 4, 256, 1);
    let sw1 = lab.add_node("SW-Access1".into(), NodeKind::Switch, 260.0, 260.0, 8, 192, 1);
    let sw2 = lab.add_node("SW-DC".into(), NodeKind::Switch, 580.0, 260.0, 8, 192, 1);
    let pc1 = lab.add_node("PC-Admin".into(), NodeKind::Pc, 150.0, 430.0, 1, 64, 1);
    let pc2 = lab.add_node("PC-Staff".into(), NodeKind::Pc, 360.0, 430.0, 1, 64, 1);
    let srv = lab.add_node("SRV-App".into(), NodeKind::Server, 580.0, 430.0, 2, 512, 2);

    lab.add_link(r1, "ether1".into(), r2, "ether1".into());
    lab.add_link(r1, "ether2".into(), sw1, "ether1".into());
    lab.add_link(r2, "ether2".into(), sw2, "ether1".into());
    lab.add_link(sw1, "ether2".into(), pc1, "eth1".into());
    lab.add_link(sw1, "ether3".into(), pc2, "eth1".into());
    lab.add_link(sw2, "ether2".into(), srv, "eth1".into());

    if let Some(n) = lab.node_mut(r1) {
        n.set_ip("ether1", "10.20.0.1/30");
        n.set_ip("ether2", "172.16.10.1/24");
        n.ospf_enabled = true;
    }
    if let Some(n) = lab.node_mut(r2) {
        n.set_ip("ether1", "10.20.0.2/30");
        n.set_ip("ether2", "172.16.50.1/24");
        n.ospf_enabled = true;
    }
    if let Some(n) = lab.node_mut(pc1) {
        n.set_ip("eth1", "172.16.10.11/24");
        n.default_gateway = Some("172.16.10.1".into());
    }
    if let Some(n) = lab.node_mut(pc2) {
        n.set_ip("eth1", "172.16.10.12/24");
        n.default_gateway = Some("172.16.10.1".into());
    }
    if let Some(n) = lab.node_mut(srv) {
        n.set_ip("eth1", "172.16.50.100/24");
        n.default_gateway = Some("172.16.50.1".into());
    }
    lab.start_all();
    lab
}

fn build_l04_firewall_wifi() -> Lab {
    let mut lab = Lab::empty(
        "l04-firewall-wifi".into(),
        "Edge Firewall & Wi-Fi".into(),
        "Perimeter firewall protecting wired LAN and wireless office AP".into(),
    );
    lab.origin = LabOriginKind::Learning;

    let inet = lab.add_node("Internet".into(), NodeKind::Internet, 430.0, 25.0, 4, 32, 1);
    let fw = lab.add_node("FW-Edge".into(), NodeKind::Firewall, 430.0, 155.0, 4, 512, 2);
    let sw = lab.add_node("SW-Office".into(), NodeKind::Switch, 240.0, 315.0, 8, 192, 1);
    let ap = lab.add_node("AP-Lobby".into(), NodeKind::WifiAp, 630.0, 315.0, 2, 128, 1);
    let pc1 = lab.add_node("PC-Desk".into(), NodeKind::Pc, 240.0, 465.0, 1, 64, 1);
    let pc2 = lab.add_node("Laptop-WiFi".into(), NodeKind::Pc, 630.0, 465.0, 1, 64, 1);

    lab.add_link(inet, "wan1".into(), fw, "ether1".into());
    lab.add_link(fw, "ether2".into(), sw, "ether1".into());
    lab.add_link(fw, "ether3".into(), ap, "ether1".into());
    lab.add_link(sw, "ether2".into(), pc1, "eth1".into());
    lab.add_link(ap, "ether2".into(), pc2, "eth1".into());

    if let Some(n) = lab.node_mut(fw) {
        n.set_ip("ether1", "203.0.113.2/30");
        n.set_ip("ether2", "192.168.100.1/24");
        n.set_ip("ether3", "10.50.0.1/30");
        n.default_gateway = Some("203.0.113.1".into());
        n.ospf_enabled = true;
        n.nat_masquerade = true;
    }
    if let Some(n) = lab.node_mut(ap) {
        n.set_ip("ether1", "10.50.0.2/30");
        n.set_ip("ether2", "192.168.200.1/24");
        n.ospf_enabled = true;
        n.wifi_ssid = Some("Lab-ing-Office-6G".into());
    }
    if let Some(n) = lab.node_mut(pc1) {
        n.set_ip("eth1", "192.168.100.20/24");
        n.default_gateway = Some("192.168.100.1".into());
    }
    if let Some(n) = lab.node_mut(pc2) {
        n.set_ip("eth1", "192.168.200.25/24");
        n.default_gateway = Some("192.168.200.1".into());
    }
    lab.start_all();
    lab
}

fn build_l05_ftth_pon() -> Lab {
    let mut lab = Lab::empty(
        "l05-ftth-pon".into(),
        "FTTH Access Network".into(),
        "Optical Line Terminal feeding passive optical splitter and subscriber ONUs".into(),
    );
    lab.origin = LabOriginKind::Learning;

    let isp = lab.add_node("ISP-Core".into(), NodeKind::Router, 130.0, 195.0, 4, 256, 1);
    let olt = lab.add_node("OLT-1".into(), NodeKind::Olt, 370.0, 195.0, 4, 256, 1);
    let spl = lab.add_node("SPL-1x8".into(), NodeKind::Splitter, 600.0, 195.0, 4, 0, 1);
    let onu1 = lab.add_node("ONU-Home1".into(), NodeKind::Onu, 830.0, 100.0, 2, 64, 1);
    let onu2 = lab.add_node("ONU-Home2".into(), NodeKind::Onu, 830.0, 300.0, 2, 64, 1);
    let pc1 = lab.add_node("PC-Sub1".into(), NodeKind::Pc, 830.0, 200.0, 1, 64, 1);
    let pc2 = lab.add_node("PC-Sub2".into(), NodeKind::Pc, 830.0, 415.0, 1, 64, 1);

    lab.add_link(isp, "ether1".into(), olt, "pon1".into());
    lab.add_link(olt, "pon2".into(), spl, "opt1".into());
    lab.add_link(spl, "opt2".into(), onu1, "lan1".into());
    lab.add_link(spl, "opt3".into(), onu2, "lan1".into());
    lab.add_link(onu1, "lan2".into(), pc1, "eth1".into());
    lab.add_link(onu2, "lan2".into(), pc2, "eth1".into());

    if let Some(n) = lab.node_mut(isp) {
        n.set_ip("ether1", "10.99.0.1/30");
        n.ospf_enabled = true;
    }
    if let Some(n) = lab.node_mut(olt) {
        n.set_ip("pon1", "10.99.0.2/30");
        n.set_ip("pon2", "100.64.10.1/24");
        n.ospf_enabled = true;
    }
    if let Some(n) = lab.node_mut(pc1) {
        n.set_ip("eth1", "100.64.10.11/24");
        n.default_gateway = Some("100.64.10.1".into());
    }
    if let Some(n) = lab.node_mut(pc2) {
        n.set_ip("eth1", "100.64.10.12/24");
        n.default_gateway = Some("100.64.10.1".into());
    }
    lab.start_all();
    lab
}

fn build_d01_cut_mask(solved: bool) -> Lab {
    let mut lab = Lab::empty(
        "d01-cut-mask".into(),
        "D01 · Broken Mask & Cut Cable".into(),
        "Diagnosis lab: find and fix 2 faults blocking PC1 -> PC2 traffic".into(),
    );
    lab.origin = LabOriginKind::Diagnosis;

    let r1 = lab.add_node("R1".into(), NodeKind::Router, 240.0, 140.0, 4, 256, 1);
    let r2 = lab.add_node("R2".into(), NodeKind::Router, 620.0, 140.0, 4, 256, 1);
    let pc1 = lab.add_node("PC1".into(), NodeKind::Pc, 240.0, 340.0, 1, 64, 1);
    let pc2 = lab.add_node("PC2".into(), NodeKind::Pc, 620.0, 340.0, 1, 64, 1);

    let backbone = lab.add_link(r1, "ether1".into(), r2, "ether1".into());
    lab.add_link(r1, "ether2".into(), pc1, "eth1".into());
    lab.add_link(r2, "ether2".into(), pc2, "eth1".into());

    if !solved {
        if let Some(lid) = backbone {
            if let Some(l) = lab.link_mut(lid) {
                l.up = false; // Fault 1: cut cable
            }
        }
    }

    if let Some(n) = lab.node_mut(r1) {
        n.set_ip("ether1", "10.0.1.1/30");
        n.set_ip("ether2", "192.168.1.1/24");
        n.ospf_enabled = true;
    }
    if let Some(n) = lab.node_mut(r2) {
        // Fault 2: wrong subnet mask /24 instead of /30
        n.set_ip("ether1", if solved { "10.0.1.2/30" } else { "10.0.1.2/24" });
        n.set_ip("ether2", "192.168.2.1/24");
        n.ospf_enabled = true;
    }
    if let Some(n) = lab.node_mut(pc1) {
        n.set_ip("eth1", "192.168.1.10/24");
        n.default_gateway = Some("192.168.1.1".into());
    }
    if let Some(n) = lab.node_mut(pc2) {
        n.set_ip("eth1", "192.168.2.10/24");
        n.default_gateway = Some("192.168.2.1".into());
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "d01-cut-mask".into(),
        code: "D01".into(),
        title: "Broken Subnet Mask & Cut Cable".into(),
        level: "Beginner".into(),
        summary: "PC1 cannot ping PC2. Inspect the topology cables and router IP masks to restore full connectivity.".into(),
        guide_steps: vec![
            "1. Try Ping from PC1 to PC2 — it fails.".into(),
            "2. Enable 'Insights -> Address check' or inspect the cables on the canvas.".into(),
            "3. Fix both faults (right-click cut cable -> Plug In, and fix R2's ether1 IP in Console).".into(),
            "4. Press 'Check my work' below to confirm 100% pass!".into(),
        ],
        hints: vec![
            "Hint 1: The red dashed cable between R1 and R2 is unplugged! Right-click it to plug it back in.".into(),
            "Hint 2: R2 ether1 has 10.0.1.2/24 while R1 ether1 has 10.0.1.1/30. Open R2 console and run: ip address add address=10.0.1.2/30 interface=ether1".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "d1-c1".into(),
                title: "Backbone cable R1 — R2 is plugged in".into(),
                kind: CheckKind::AllLinksUp,
            },
            LabCheckSpec {
                id: "d1-c2".into(),
                title: "No subnet mask mismatches".into(),
                kind: CheckKind::NoAddressErrors,
            },
            LabCheckSpec {
                id: "d1-c3".into(),
                title: "PC1 successfully pings PC2".into(),
                kind: CheckKind::PingReachable { from: "PC1".into(), to: "PC2".into() },
            },
        ],
        faults_count: 2,
    });
    lab.start_all();
    lab
}

fn build_d02_ospf_mismatch(solved: bool) -> Lab {
    let mut lab = Lab::empty(
        "d02-ospf-mismatch".into(),
        "D02 · OSPF Area Mismatch".into(),
        "Diagnosis lab: OSPF adjacency stuck & missing Internet default route".into(),
    );
    lab.origin = LabOriginKind::Diagnosis;

    let inet = lab.add_node("Internet".into(), NodeKind::Internet, 230.0, 25.0, 4, 32, 1);
    let r1 = lab.add_node("R1".into(), NodeKind::Router, 230.0, 165.0, 4, 256, 1);
    let r2 = lab.add_node("R2".into(), NodeKind::Router, 610.0, 165.0, 4, 256, 1);
    let pc2 = lab.add_node("PC2".into(), NodeKind::Pc, 610.0, 355.0, 1, 64, 1);

    lab.add_link(inet, "wan1".into(), r1, "ether1".into());
    lab.add_link(r1, "ether2".into(), r2, "ether1".into());
    lab.add_link(r2, "ether2".into(), pc2, "eth1".into());

    if let Some(n) = lab.node_mut(r1) {
        n.set_ip("ether1", "203.0.113.2/30");
        n.set_ip("ether2", "10.30.0.1/30");
        n.ospf_enabled = true;
        n.ospf_area = "0.0.0.0".into();
        n.nat_masquerade = true;
        if solved {
            n.default_gateway = Some("203.0.113.1".into());
        }
    }
    if let Some(n) = lab.node_mut(r2) {
        n.set_ip("ether1", "10.30.0.2/30");
        n.set_ip("ether2", "192.168.30.1/24");
        n.ospf_enabled = true;
        n.ospf_area = if solved { "0.0.0.0".into() } else { "0.0.0.10".into() };
    }
    if let Some(n) = lab.node_mut(pc2) {
        n.set_ip("eth1", "192.168.30.10/24");
        n.default_gateway = Some("192.168.30.1".into());
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "d02-ospf-mismatch".into(),
        code: "D02".into(),
        title: "OSPF Area Mismatch & Missing Default".into(),
        level: "Intermediate".into(),
        summary: "PC2 needs Internet access through R2 and R1. Fix the OSPF adjacency and R1's missing default gateway.".into(),
        guide_steps: vec![
            "1. Open R1 and R2 consoles and run 'routing ospf neighbor print'.".into(),
            "2. Fix the OSPF area mismatch so both routers use Area 0.0.0.0.".into(),
            "3. Add R1's default route toward Internet (gateway 203.0.113.1).".into(),
            "4. Verify PC2 can ping Internet (8.8.8.8) and click 'Check my work'.".into(),
        ],
        hints: vec![
            "Hint 1: On R2 console run: routing ospf set area=0.0.0.0".into(),
            "Hint 2: On R1 console run: ip route add dst-address=0.0.0.0/0 gateway=203.0.113.1".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "d2-c1".into(),
                title: "R1 and R2 form Full OSPF adjacency".into(),
                kind: CheckKind::OspfNeighbors { node: "R1".into(), min_neighbors: 1 },
            },
            LabCheckSpec {
                id: "d2-c2".into(),
                title: "R1 has a default route to Internet".into(),
                kind: CheckKind::HasDefaultRoute("R1".into()),
            },
            LabCheckSpec {
                id: "d2-c3".into(),
                title: "PC2 can ping Internet (8.8.8.8)".into(),
                kind: CheckKind::PingReachable { from: "PC2".into(), to: "Internet".into() },
            },
        ],
        faults_count: 2,
    });
    lab.start_all();
    lab
}
