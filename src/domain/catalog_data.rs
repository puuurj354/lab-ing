use crate::domain::model::*;
#[cfg(test)]
use crate::infra::qemu_engine::HostQemuInfo;
use serde::{Deserialize, Serialize};

#[cfg(test)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CatalogKind {
    Blueprint,
    Ticket,
}

impl CatalogKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Blueprint => "Blueprint Template",
            Self::Ticket => "Incident Ticket",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DifficultyLevel {
    Easy,
    Medium,
    Hard,
}

impl DifficultyLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Easy => "Easy (L1)",
            Self::Medium => "Medium (L2)",
            Self::Hard => "Hard (L3)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProblemDomain {
    OfficeAndPrinter,
    SubnettingIpam,
    WifiRfThroughput,
    VlanSecurity,
    RoutingFailover,
    FtthOptical,
    VirtualizationProxmox,
}

impl ProblemDomain {
    pub fn all() -> &'static [Self] {
        &[
            Self::OfficeAndPrinter,
            Self::SubnettingIpam,
            Self::WifiRfThroughput,
            Self::VlanSecurity,
            Self::RoutingFailover,
            Self::FtthOptical,
            Self::VirtualizationProxmox,
        ]
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::OfficeAndPrinter => "Office & Printer",
            Self::SubnettingIpam => "Subnetting & IPAM",
            Self::WifiRfThroughput => "Wi-Fi RF & Download",
            Self::VlanSecurity => "VLAN & Security",
            Self::RoutingFailover => "Routing & Failover",
            Self::FtthOptical => "FTTH Optical",
            Self::VirtualizationProxmox => "Proxmox & Virtualization",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TopologyScale {
    SingleRoom,
    MultiFloor3D,
    WanBranch,
    FtthFiber,
}

impl TopologyScale {
    pub fn all() -> &'static [Self] {
        &[
            Self::SingleRoom,
            Self::MultiFloor3D,
            Self::WanBranch,
            Self::FtthFiber,
        ]
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::SingleRoom => "Single Room",
            Self::MultiFloor3D => "Multi-Floor 2D/3D",
            Self::WanBranch => "WAN / Branch",
            Self::FtthFiber => "FTTH Fiber",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CatalogItem {
    pub id: &'static str,
    pub code: &'static str,
    pub title: &'static str,
    pub kind: CatalogKind,
    pub difficulty: DifficultyLevel,
    pub priority: Option<TicketPriority>,
    pub domain: ProblemDomain,
    pub department: &'static str,
    pub requester: &'static str,
    pub symptom: &'static str,
    pub scale: TopologyScale,
    pub devices: Vec<NodeKind>,
    pub recommended_tools: Vec<&'static str>,
    pub sla_minutes: u16,
    pub summary: &'static str,
    pub complaint_preview: Option<&'static str>,
    pub prefers_3d: bool,
}

/// Complete catalog of real-world IT/NOC Incident Tickets and clean Blueprint Templates.
pub fn catalog_items() -> Vec<CatalogItem> {
    vec![
        // =====================================================================
        // Incident Tickets (Helpdesk / NOC Real-World Problem Scenarios)
        // =====================================================================
        CatalogItem {
            id: "inc-101-finance-printer",
            code: "INC-101",
            title: "Printer Lantai 2 Tidak Bisa Mencetak",
            kind: CatalogKind::Ticket,
            difficulty: DifficultyLevel::Easy,
            priority: Some(TicketPriority::P2High),
            domain: ProblemDomain::OfficeAndPrinter,
            department: "Finance (Lantai 2)",
            requester: "Sari — Accounting Staff",
            symptom: "Cannot Print / Unreachable",
            scale: TopologyScale::SingleRoom,
            devices: vec![NodeKind::Router, NodeKind::Switch, NodeKind::Pc, NodeKind::Printer],
            recommended_tools: vec!["Ping", "Quick Config", "Address Check"],
            sla_minutes: 15,
            summary: "Staf Finance tidak bisa mencetak laporan pajak ke printer jaringan di segmen yang sama.",
            complaint_preview: Some("Halo IT, dari pagi saya mau cetak laporan pajak ke PRN-Finance tapi gagal terus (unreachable). Deadline jam 11!"),
            prefers_3d: false,
        },
        CatalogItem {
            id: "inc-102-hrd-ip-conflict",
            code: "INC-102",
            title: "Mesin Absen Fingerprint Offline Pagi Ini",
            kind: CatalogKind::Ticket,
            difficulty: DifficultyLevel::Easy,
            priority: Some(TicketPriority::P2High),
            domain: ProblemDomain::SubnettingIpam,
            department: "HRD & Lobby",
            requester: "Budi — HR Operations",
            symptom: "IP Conflict / Sync Failed",
            scale: TopologyScale::SingleRoom,
            devices: vec![NodeKind::Router, NodeKind::Switch, NodeKind::Fingerprint, NodeKind::Pc, NodeKind::Server],
            recommended_tools: vec!["VLSM / IPAM", "Address Check", "Quick Config"],
            sla_minutes: 20,
            summary: "Mesin absensi Lobby gagal sinkron ke server HRD di segmen server dan muncul peringatan IP.",
            complaint_preview: Some("Mesin absen fingerprint di Lobby merah terus dan data tidak masuk ke SRV-HRD. Kabel terlihat normal semua."),
            prefers_3d: false,
        },
        CatalogItem {
            id: "inc-201-creative-slow-download",
            code: "INC-201",
            title: "Download Video dari NAS Sangat Lambat (< 1 MB/s)",
            kind: CatalogKind::Ticket,
            difficulty: DifficultyLevel::Medium,
            priority: Some(TicketPriority::P1Critical),
            domain: ProblemDomain::WifiRfThroughput,
            department: "Divisi Kreatif (Multi-Floor)",
            requester: "Raka — Video Editor",
            symptom: "Slow Download / Weak Wi-Fi",
            scale: TopologyScale::MultiFloor3D,
            devices: vec![NodeKind::Nas, NodeKind::Router, NodeKind::WifiAp, NodeKind::Pc],
            recommended_tools: vec!["3D Building View", "RF Heatmap", "File Download Lab", "Link Impairment"],
            sla_minutes: 25,
            summary: "Workstation editor di Lantai 2 hanya mendapat throughput sangat lambat dari NAS Lantai 1.",
            complaint_preview: Some("Download file footage dari NAS-Media di studio Lantai 2 lemot banget (< 1 MB/s), padahal baru pindah ruang!"),
            prefers_3d: true,
        },
        CatalogItem {
            id: "inc-202-guest-vlan-leak",
            code: "INC-202",
            title: "Wi-Fi Tamu Bisa Akses NAS Internal & Staff Tanpa Internet",
            kind: CatalogKind::Ticket,
            difficulty: DifficultyLevel::Medium,
            priority: Some(TicketPriority::P1Critical),
            domain: ProblemDomain::VlanSecurity,
            department: "Office & IT Security",
            requester: "Dina — Security Compliance",
            symptom: "VLAN Leak / No Internet",
            scale: TopologyScale::SingleRoom,
            devices: vec![NodeKind::Internet, NodeKind::Firewall, NodeKind::Switch, NodeKind::Nas, NodeKind::Pc, NodeKind::WifiAp],
            recommended_tools: vec!["Quick Config (VLAN)", "VLAN Tags Overlay", "Ping"],
            sla_minutes: 25,
            summary: "Temuan audit keamanan: tamu di jaringan Guest bisa menjangkau NAS Internal, sementara PC Staff gagal akses Internet.",
            complaint_preview: Some("Urgent audit finding! Laptop tamu (PC-Guest) ternyata bisa ping NAS-Internal! Dan PC-Staff tidak bisa browsing Internet."),
            prefers_3d: false,
        },
        CatalogItem {
            id: "inc-301-branch-failover",
            code: "INC-301",
            title: "Jaringan Cabang Putus Total Saat Link Utama Gangguan",
            kind: CatalogKind::Ticket,
            difficulty: DifficultyLevel::Hard,
            priority: Some(TicketPriority::P1Critical),
            domain: ProblemDomain::RoutingFailover,
            department: "Branch Office / NOC",
            requester: "Hendra — NOC Shift Lead",
            symptom: "Failover Broken / High Loss",
            scale: TopologyScale::WanBranch,
            devices: vec![NodeKind::Router, NodeKind::Server, NodeKind::Pc],
            recommended_tools: vec!["Console CLI", "Traffic (iperf3)", "Chaos & Failover", "Link Impairment"],
            sla_minutes: 30,
            summary: "Link ISP utama HQ-Cabang putus, namun jalur backup via R4-Backup gagal mengambil alih trafik OSPF.",
            complaint_preview: Some("Fiber link utama R1-R2 lagi cut dari ISP! Harusnya failover otomatis lewat R4-Backup, tapi cabang mati total!"),
            prefers_3d: false,
        },
        CatalogItem {
            id: "inc-302-ftth-los",
            code: "INC-302",
            title: "Pelanggan FTTH Lampu Merah LOS & Redaman Tinggi",
            kind: CatalogKind::Ticket,
            difficulty: DifficultyLevel::Hard,
            priority: Some(TicketPriority::P1Critical),
            domain: ProblemDomain::FtthOptical,
            department: "ISP Field / NOC FTTH",
            requester: "Agus — Field Technician",
            symptom: "Optical LOS / High Loss",
            scale: TopologyScale::FtthFiber,
            devices: vec![NodeKind::Router, NodeKind::Olt, NodeKind::Splitter, NodeKind::Onu, NodeKind::Pc],
            recommended_tools: vec!["PON OTDR Trace", "Fiber Properties", "PON Optical Power"],
            sla_minutes: 30,
            summary: "Modem ONU-Home2 menampilkan lampu merah LOS dan sinyal optik ONU-Home1 melemah mendekati batas drop.",
            complaint_preview: Some("Blok B lapor modem ONU-Home2 lampu LOS merah, sementara ONU-Home1 lemot & redaman tinggi. Tolong trace OTDR!"),
            prefers_3d: false,
        },
        // =====================================================================
        // Blueprint Templates (Clean Reference Architectures)
        // =====================================================================
        CatalogItem {
            id: "tpl-3floor-office",
            code: "TPL-3F",
            title: "3-Floor Office Building Network (2D/3D Ready)",
            kind: CatalogKind::Blueprint,
            difficulty: DifficultyLevel::Easy,
            priority: None,
            domain: ProblemDomain::OfficeAndPrinter,
            department: "Architecture Blueprint",
            requester: "Reference Design",
            symptom: "Clean Multi-Floor Starter",
            scale: TopologyScale::MultiFloor3D,
            devices: vec![NodeKind::Internet, NodeKind::Router, NodeKind::Switch, NodeKind::WifiAp, NodeKind::Server, NodeKind::Nas, NodeKind::Printer, NodeKind::Fingerprint, NodeKind::Pc],
            recommended_tools: vec!["3D Building View", "Floor Selector", "RF Heatmap"],
            sla_minutes: 15,
            summary: "Gedung kantor 3 lantai lengkap: Lantai 1 Lobby & Absen, Lantai 2 Finance & Wi-Fi, Lantai 3 Server Room & NAS dengan kabel riser vertikal.",
            complaint_preview: None,
            prefers_3d: true,
        },
        CatalogItem {
            id: "l01-branch-ospf",
            code: "TPL-01",
            title: "Branch Office OSPF & Internet NAT",
            kind: CatalogKind::Blueprint,
            difficulty: DifficultyLevel::Easy,
            priority: None,
            domain: ProblemDomain::RoutingFailover,
            department: "Architecture Blueprint",
            requester: "Reference Design",
            symptom: "Clean OSPF + NAT Starter",
            scale: TopologyScale::WanBranch,
            devices: vec![NodeKind::Internet, NodeKind::Router, NodeKind::Switch, NodeKind::Pc, NodeKind::Server],
            recommended_tools: vec!["Ping", "Traceroute", "Console CLI", "Wireshark"],
            sla_minutes: 15,
            summary: "Topologi kantor cabang klasik dengan 2 router OSPF Area 0, NAT Masquerade ke Internet, dan LAN switch.",
            complaint_preview: None,
            prefers_3d: false,
        },
        CatalogItem {
            id: "l02-ospf-triangle",
            code: "TPL-02",
            title: "OSPF Redundant Core Triangle",
            kind: CatalogKind::Blueprint,
            difficulty: DifficultyLevel::Medium,
            priority: None,
            domain: ProblemDomain::RoutingFailover,
            department: "Architecture Blueprint",
            requester: "Reference Design",
            symptom: "Clean Failover Ring",
            scale: TopologyScale::WanBranch,
            devices: vec![NodeKind::Router, NodeKind::Pc],
            recommended_tools: vec!["Chaos & Failover", "Traffic (iperf3)", "Traceroute"],
            sla_minutes: 20,
            summary: "Tiga router inti OSPF dalam topologi segitiga redundan — cocok untuk eksperimen chaos fiber cut dan benchmark failover.",
            complaint_preview: None,
            prefers_3d: false,
        },
        CatalogItem {
            id: "l05-ftth-pon",
            code: "TPL-03",
            title: "FTTH GPON Access Network",
            kind: CatalogKind::Blueprint,
            difficulty: DifficultyLevel::Medium,
            priority: None,
            domain: ProblemDomain::FtthOptical,
            department: "Architecture Blueprint",
            requester: "Reference Design",
            symptom: "Clean GPON Optical Lab",
            scale: TopologyScale::FtthFiber,
            devices: vec![NodeKind::Router, NodeKind::Olt, NodeKind::Splitter, NodeKind::Onu, NodeKind::Pc],
            recommended_tools: vec!["PON OTDR Trace", "Fiber Properties", "PON Optical Power"],
            sla_minutes: 20,
            summary: "Jaringan akses fiber ISP lengkap dari Core Router, OLT GPON, Passive Splitter 1:8, hingga dua pelanggan ONU.",
            complaint_preview: None,
            prefers_3d: false,
        },
        CatalogItem {
            id: "l03-campus-core",
            code: "TPL-04",
            title: "Campus Core & Server Network",
            kind: CatalogKind::Blueprint,
            difficulty: DifficultyLevel::Easy,
            priority: None,
            domain: ProblemDomain::RoutingFailover,
            department: "Architecture Blueprint",
            requester: "Reference Design",
            symptom: "Clean Dual-Router Campus",
            scale: TopologyScale::WanBranch,
            devices: vec![NodeKind::Router, NodeKind::Switch, NodeKind::Pc, NodeKind::Server],
            recommended_tools: vec!["Ping", "Traceroute", "Console CLI", "VLSM / IPAM"],
            sla_minutes: 15,
            summary: "Topologi kampus dua router inti OSPF dengan akses switch terpisah untuk staf dan server aplikasi.",
            complaint_preview: None,
            prefers_3d: false,
        },
        CatalogItem {
            id: "l04-firewall-wifi",
            code: "TPL-05",
            title: "Edge Firewall & Wi-Fi Office",
            kind: CatalogKind::Blueprint,
            difficulty: DifficultyLevel::Medium,
            priority: None,
            domain: ProblemDomain::VlanSecurity,
            department: "Architecture Blueprint",
            requester: "Reference Design",
            symptom: "Clean Perimeter & AP Lab",
            scale: TopologyScale::SingleRoom,
            devices: vec![NodeKind::Internet, NodeKind::Firewall, NodeKind::Switch, NodeKind::WifiAp, NodeKind::Pc],
            recommended_tools: vec!["Wireshark", "RF Heatmap", "Nmap", "Ping"],
            sla_minutes: 20,
            summary: "Firewall perimeter yang menghubungkan LAN kabel kantor dan Access Point Wi-Fi 6 GHz dengan NAT ke Internet.",
            complaint_preview: None,
            prefers_3d: false,
        },
        CatalogItem {
            id: "d01-cut-mask",
            code: "INC-103",
            title: "Broken Subnet Mask & Cut Backbone Cable",
            kind: CatalogKind::Ticket,
            difficulty: DifficultyLevel::Easy,
            priority: Some(TicketPriority::P2High),
            domain: ProblemDomain::SubnettingIpam,
            department: "Network Ops (Backbone)",
            requester: "Rina — Junior NetOps",
            symptom: "Subnet Mismatch / Link Down",
            scale: TopologyScale::WanBranch,
            devices: vec![NodeKind::Router, NodeKind::Pc],
            recommended_tools: vec!["Address Check", "Ping", "Console CLI", "Quick Config"],
            sla_minutes: 15,
            summary: "PC1 tidak dapat menghubungi PC2 melewati backbone karena kabel terputus dan subnet mask salah di R2.",
            complaint_preview: Some("PC1 dan PC2 mendadak tidak bisa saling ping setelah maintenance backbone tadi malam. Bisa cek kabel & mask-nya?"),
            prefers_3d: false,
        },
        CatalogItem {
            id: "d02-ospf-mismatch",
            code: "INC-203",
            title: "OSPF Area Mismatch & Missing Default Route",
            kind: CatalogKind::Ticket,
            difficulty: DifficultyLevel::Medium,
            priority: Some(TicketPriority::P2High),
            domain: ProblemDomain::RoutingFailover,
            department: "Branch Office (WAN)",
            requester: "Dimas — Branch Support",
            symptom: "No Internet / OSPF Stuck",
            scale: TopologyScale::WanBranch,
            devices: vec![NodeKind::Internet, NodeKind::Router, NodeKind::Pc],
            recommended_tools: vec!["Console CLI", "Protocol Neighbors", "Ping", "Traceroute"],
            sla_minutes: 25,
            summary: "R2 gagal membentuk adjacency OSPF dengan R1 dan default route ke Internet hilang pada R1.",
            complaint_preview: Some("Klien PC2 di cabang tidak bisa akses Internet (8.8.8.8), dan neighbor OSPF antara R1 & R2 tidak muncul!"),
            prefers_3d: false,
        },
        CatalogItem {
            id: "inc-303-dmz-acl-dns",
            code: "INC-303",
            title: "Portal Web DMZ & DNS Internal Diblokir Firewall",
            kind: CatalogKind::Ticket,
            difficulty: DifficultyLevel::Medium,
            priority: Some(TicketPriority::P1Critical),
            domain: ProblemDomain::VlanSecurity,
            department: "SecOps & Web Apps (DMZ)",
            requester: "Nadia — App Operations",
            symptom: "HTTP 80 Blocked / DNS Fail",
            scale: TopologyScale::SingleRoom,
            devices: vec![NodeKind::Firewall, NodeKind::Server, NodeKind::Pc],
            recommended_tools: vec!["Packet Flow", "Firewall ACL", "Net Services (DNS)", "Nmap"],
            sla_minutes: 25,
            summary: "Staf kantor tidak dapat membuka portal.corp.local (TCP/80) karena aturan Firewall DMZ default-drop memblokir HTTP/DNS dan record A DNS keliru.",
            complaint_preview: Some("Portal HR (portal.corp.local) tidak bisa dibuka dari kantor setelah hardening firewall semalam! Pastikan port SSH 22 tetap diblokir ya."),
            prefers_3d: false,
        },
        CatalogItem {
            id: "inc-304-bgp-multi-as",
            code: "INC-304",
            title: "Peering eBGP Multi-AS Kantor Cabang Putus ke HQ",
            kind: CatalogKind::Ticket,
            difficulty: DifficultyLevel::Hard,
            priority: Some(TicketPriority::P1Critical),
            domain: ProblemDomain::RoutingFailover,
            department: "WAN & Carrier Routing",
            requester: "Bagas — Core NetEng",
            symptom: "BGP Idle / Prefix Missing",
            scale: TopologyScale::WanBranch,
            devices: vec![NodeKind::Router, NodeKind::Pc, NodeKind::Server],
            recommended_tools: vec!["Net Services (BGP)", "Console CLI", "Packet Flow", "Ping"],
            sla_minutes: 30,
            summary: "Sesi eBGP antara R-Branch (AS 65002) dan R-ISP (AS 65100) gagal Established karena salah remote-AS serta prefix LAN cabang belum diiklankan.",
            complaint_preview: Some("Kantor cabang tidak bisa akses server HQ lewat transit ISP! Cek sesi BGP dan tabel prefix di R-Branch."),
            prefers_3d: false,
        },
        CatalogItem {
            id: "inc-305-proxmox-vlan-vm",
            code: "INC-305",
            title: "VM Produksi Proxmox VE Tidak Dapat Diakses Kantor",
            kind: CatalogKind::Ticket,
            difficulty: DifficultyLevel::Medium,
            priority: Some(TicketPriority::P2High),
            domain: ProblemDomain::VirtualizationProxmox,
            department: "Data Center & Virtualization",
            requester: "Taufik — SysAdmin",
            symptom: "VM Stopped / Gateway Wrong",
            scale: TopologyScale::SingleRoom,
            devices: vec![NodeKind::Proxmox, NodeKind::Router, NodeKind::Switch, NodeKind::Pc],
            recommended_tools: vec!["Proxmox Web UI", "Console CLI (qm/pct)", "Ping", "VLSM / IPAM"],
            sla_minutes: 20,
            summary: "VM produksi ERP (VMID 100) di node Proxmox VE berhenti dan gateway-nya keliru setelah migrasi bridge vmbr0.",
            complaint_preview: Some("Aplikasi ERP di VM 100 (PVE-Node1) tidak bisa diakses dari PC-Admin sejak migrasi storage tadi pagi!"),
            prefers_3d: false,
        },
        CatalogItem {
            id: "inc-306-gpon-onu-auth",
            code: "INC-306",
            title: "ONU Pelanggan FTTH Baru Gagal Online (Strict OMCI)",
            kind: CatalogKind::Ticket,
            difficulty: DifficultyLevel::Medium,
            priority: Some(TicketPriority::P2High),
            domain: ProblemDomain::FtthOptical,
            department: "ISP Access (FTTH GPON)",
            requester: "Hendra — Field Technician",
            symptom: "ONU Unregistered / No Data",
            scale: TopologyScale::FtthFiber,
            devices: vec![NodeKind::Router, NodeKind::Olt, NodeKind::Splitter, NodeKind::Onu, NodeKind::Pc],
            recommended_tools: vec!["FTTH Optical Lab", "Console CLI (OLT)", "Traffic Gen (iperf3)", "Ping"],
            sla_minutes: 20,
            summary: "Sinyal optik ONU pelanggan normal (-16 dBm), namun OLT-POP1 aktif mode Strict OMCI sehingga ONU belum terotorisasi dan trafik diblokir.",
            complaint_preview: Some("Modem ONU-Sub1 sudah dipasang di rumah pelanggan, lampu PON nyala tapi tidak dapat akses ke BNG-Core (paket 100 Mbps)."),
            prefers_3d: false,
        },
        CatalogItem {
            id: "l06-bgp-dmz-dns",
            code: "L06",
            title: "Enterprise Multi-AS BGP + DMZ Firewall & DNS Lab",
            kind: CatalogKind::Blueprint,
            difficulty: DifficultyLevel::Hard,
            priority: None,
            domain: ProblemDomain::RoutingFailover,
            department: "Architecture Blueprint",
            requester: "Reference Design",
            symptom: "Clean BGP + ACL + DNS Lab",
            scale: TopologyScale::WanBranch,
            devices: vec![NodeKind::Router, NodeKind::Firewall, NodeKind::Server, NodeKind::Pc],
            recommended_tools: vec!["Net Services (BGP/DNS)", "Packet Flow", "Firewall ACL", "Nmap"],
            sla_minutes: 25,
            summary: "Blueprint siap pakai menggabungkan transit eBGP 3-AS (AS 65001 ↔ 65100 ↔ 65002), Firewall DMZ stateful, dan Internal DNS.",
            complaint_preview: None,
            prefers_3d: false,
        },
        CatalogItem {
            id: "l07-proxmox-cluster",
            code: "L07",
            title: "Proxmox VE Hypervisor + VLAN Bridges & VM/LXC Lab",
            kind: CatalogKind::Blueprint,
            difficulty: DifficultyLevel::Medium,
            priority: None,
            domain: ProblemDomain::VirtualizationProxmox,
            department: "Architecture Blueprint",
            requester: "Reference Design",
            symptom: "Clean Proxmox VE 8.3 Lab",
            scale: TopologyScale::SingleRoom,
            devices: vec![NodeKind::Proxmox, NodeKind::Router, NodeKind::Switch, NodeKind::Pc],
            recommended_tools: vec!["Proxmox Web UI", "Console CLI (qm/pct)", "VLSM / IPAM", "Ping"],
            sla_minutes: 20,
            summary: "Blueprint laboratorium Proxmox VE dengan bridge vmbr0/vmbr1, KVM VM web & LXC app aktif, serta routing antar segmen admin.",
            complaint_preview: None,
            prefers_3d: false,
        },
    ]
}

pub fn try_build_catalog_lab(catalog_id: &str, solved: bool) -> Option<Lab> {
    match catalog_id {
        "inc-101-finance-printer" => Some(build_inc_101_finance_printer(solved)),
        "inc-102-hrd-ip-conflict" => Some(build_inc_102_hrd_ip_conflict(solved)),
        "inc-201-creative-slow-download" => Some(build_inc_201_creative_slow_download(solved)),
        "inc-202-guest-vlan-leak" => Some(build_inc_202_guest_vlan_leak(solved)),
        "inc-301-branch-failover" => Some(build_inc_301_branch_failover(solved)),
        "inc-302-ftth-los" => Some(build_inc_302_ftth_los(solved)),
        "inc-303-dmz-acl-dns" => Some(build_inc_303_dmz_acl_dns(solved)),
        "inc-304-bgp-multi-as" => Some(build_inc_304_bgp_multi_as(solved)),
        "inc-305-proxmox-vlan-vm" => Some(build_inc_305_proxmox_vlan_vm(solved)),
        "inc-306-gpon-onu-auth" => Some(build_inc_306_gpon_onu_auth(solved)),
        "d01-cut-mask" => Some(build_d01_cut_mask(solved)),
        "d02-ospf-mismatch" => Some(build_d02_ospf_mismatch(solved)),
        "tpl-3floor-office" => Some(build_tpl_3floor_office()),
        "l01-branch-ospf" => Some(build_l01_branch_ospf()),
        "l02-ospf-triangle" => Some(build_l02_ospf_triangle()),
        "l03-campus-core" => Some(build_l03_campus_core()),
        "l04-firewall-wifi" => Some(build_l04_firewall_wifi()),
        "l05-ftth-pon" => Some(build_l05_ftth_pon()),
        "l06-bgp-dmz-dns" => Some(build_l06_bgp_dmz_dns()),
        "l07-proxmox-cluster" => Some(build_l07_proxmox_cluster()),
        _ => None,
    }
}

#[cfg(test)]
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
    lab.ticket = Some(TicketMetadata {
        ticket_id: "INC-103".into(),
        catalog_id: "d01-cut-mask".into(),
        priority: TicketPriority::P2High,
        department: "Network Ops (Backbone)".into(),
        requester_name: "Rina".into(),
        requester_role: "Junior NetOps".into(),
        symptom_tag: "Subnet Mismatch / Link Down".into(),
        user_complaint: "PC1 dan PC2 mendadak tidak bisa saling ping setelah maintenance backbone tadi malam. Bisa cek kabel dan subnet mask antara R1 & R2?".into(),
        constraints: vec![
            "Jangan ubah IP PC1 (192.168.1.10/24) maupun PC2 (192.168.2.10/24).".into(),
            "Gunakan subnet /30 untuk link point-to-point R1 — R2.".into(),
        ],
        sla_minutes: 15,
        recommended_tools: vec!["Address Check".into(), "Ping".into(), "Console CLI".into(), "Quick Config".into()],
        root_cause_options: vec![
            "Kabel backbone R1 — R2 tercabut dan subnet mask R2:ether1 salah (/24 vs /30)".into(),
            "OSPF Area R2 tidak cocok dengan R1".into(),
            "NAT Masquerade di R1 nonaktif".into(),
        ],
        correct_root_cause_idx: 0,
        resolved: false,
        selected_root_cause_idx: None,
        revealed_hints: 0,
        elapsed_secs: 0.0,
        verify_attempts: 0,
        wrong_root_causes: 0,
        final_score: None,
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
    lab.ticket = Some(TicketMetadata {
        ticket_id: "INC-203".into(),
        catalog_id: "d02-ospf-mismatch".into(),
        priority: TicketPriority::P2High,
        department: "Branch Office (WAN)".into(),
        requester_name: "Dimas".into(),
        requester_role: "Branch Support".into(),
        symptom_tag: "No Internet / OSPF Stuck".into(),
        user_complaint: "Klien PC2 di cabang tidak bisa akses Internet (8.8.8.8), dan neighbor OSPF antara R1 & R2 tidak muncul setelah perubahan konfigurasi.".into(),
        constraints: vec![
            "Pertahankan backbone OSPF di Area 0.0.0.0.".into(),
            "Jangan matikan NAT Masquerade pada R1.".into(),
        ],
        sla_minutes: 25,
        recommended_tools: vec!["Console CLI".into(), "Protocol Neighbors".into(), "Ping".into(), "Traceroute".into()],
        root_cause_options: vec![
            "OSPF Area mismatch di R2 (0.0.0.10 vs 0.0.0.0) dan R1 kehilangan default route (0.0.0.0/0)".into(),
            "Subnet mask PC2 salah sehingga tidak satu jaringan dengan R2".into(),
            "Kabel WAN antara R1 dan Internet terputus secara fisik".into(),
        ],
        correct_root_cause_idx: 0,
        resolved: false,
        selected_root_cause_idx: None,
        revealed_hints: 0,
        elapsed_secs: 0.0,
        verify_attempts: 0,
        wrong_root_causes: 0,
        final_score: None,
    });
    lab.start_all();
    lab
}


// =============================================================================
// Incident Tickets (6 Real-World Department Troubleshooting Scenarios)
// =============================================================================

fn build_inc_101_finance_printer(solved: bool) -> Lab {
    let mut lab = Lab::empty(
        "inc-101-finance-printer".into(),
        "INC-101 · Printer Finance Tidak Bisa Mencetak".into(),
        "Incident Ticket (Finance Lantai 2): PC-Finance gagal menghubungi PRN-Finance.".into(),
    );
    lab.origin = LabOriginKind::Diagnosis;

    let r1 = lab.add_node("R1-Office".into(), NodeKind::Router, 170.0, 120.0, 4, 256, 1);
    let sw = lab.add_node("SW-Finance".into(), NodeKind::Switch, 420.0, 120.0, 6, 128, 1);
    let pc = lab.add_node("PC-Finance".into(), NodeKind::Pc, 690.0, 60.0, 1, 64, 1);
    let prn = lab.add_node("PRN-Finance".into(), NodeKind::Printer, 690.0, 220.0, 1, 64, 1);

    lab.add_zone_on_floor("Finance Room (Floor 2)".into(), 370.0, 20.0, 560.0, 290.0, 1, 0);

    lab.add_link(r1, "ether1".into(), sw, "ether1".into());
    lab.add_link(sw, "ether2".into(), pc, "eth1".into());
    if let Some(prn_link) = lab.add_link(sw, "ether3".into(), prn, "eth1".into()) {
        if let Some(l) = lab.link_mut(prn_link) {
            l.up = solved;
        }
    }

    if let Some(n) = lab.node_mut(r1) {
        n.set_ip("ether1", "10.20.1.1/24");
        n.dhcp_server = true;
    }
    if let Some(n) = lab.node_mut(pc) {
        n.set_ip("eth1", "10.20.1.10/24");
        n.default_gateway = Some("10.20.1.1".into());
    }
    if let Some(n) = lab.node_mut(prn) {
        if solved {
            n.set_ip("eth1", "10.20.1.50/24");
            n.default_gateway = Some("10.20.1.1".into());
        } else {
            n.set_ip("eth1", "10.20.2.50/24");
            n.default_gateway = Some("10.20.2.1".into());
        }
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "inc-101-finance-printer".into(),
        code: "INC-101".into(),
        title: "Printer Lantai 2 Tidak Bisa Mencetak".into(),
        level: "Easy (L1)".into(),
        summary: "Pulihkan konektivitas dari PC-Finance ke PRN-Finance agar staf Finance bisa mencetak laporan pajak.".into(),
        guide_steps: vec![
            "1. Periksa kondisi kabel antara SW-Finance dan PRN-Finance.".into(),
            "2. Bandingkan konfigurasi IP/subnet PC-Finance dengan PRN-Finance.".into(),
            "3. Perbaiki kabel dan IP PRN-Finance agar satu subnet dengan LAN Finance (10.20.1.0/24).".into(),
            "4. Uji ping dari PC-Finance ke PRN-Finance lalu klik Verify Fix.".into(),
        ],
        hints: vec![
            "Level 1: Mulai dari Layer 1 — lihat apakah ada kabel berwarna merah / terputus ke arah printer.".into(),
            "Level 2: PC-Finance berada di 10.20.1.10/24 (gateway 10.20.1.1), sedangkan PRN-Finance memakai IP 10.20.2.50/24 (subnet berbeda di switch yang sama!).".into(),
            "Level 3: Klik kanan kabel SW-Finance - PRN-Finance -> Plug In Cable, lalu Quick Config PRN-Finance -> eth1 = 10.20.1.50/24, gateway = 10.20.1.1.".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "inc101-c1".into(),
                title: "PRN-Finance menyala (Running)".into(),
                kind: CheckKind::NodeRunning("PRN-Finance".into()),
            },
            LabCheckSpec {
                id: "inc101-c2".into(),
                title: "Semua kabel LAN Finance terpasang (UP)".into(),
                kind: CheckKind::AllLinksUp,
            },
            LabCheckSpec {
                id: "inc101-c3".into(),
                title: "Tidak ada konflik/kesalahan subnet IP".into(),
                kind: CheckKind::NoAddressErrors,
            },
            LabCheckSpec {
                id: "inc101-c4".into(),
                title: "PC-Finance dapat ping PRN-Finance".into(),
                kind: CheckKind::PingReachable {
                    from: "PC-Finance".into(),
                    to: "PRN-Finance".into(),
                },
            },
        ],
        faults_count: 2,
    });

    lab.ticket = Some(TicketMetadata {
        ticket_id: "INC-101".into(),
        catalog_id: "inc-101-finance-printer".into(),
        priority: TicketPriority::P2High,
        department: "Finance (Lantai 2)".into(),
        requester_name: "Sari".into(),
        requester_role: "Accounting Staff".into(),
        symptom_tag: "Cannot Print / Unreachable".into(),
        user_complaint: "Halo IT, dari pagi saya mau cetak laporan pajak ke PRN-Finance tapi selalu gagal (Destination Unreachable). Tolong segera dibantu, deadline jam 11!".into(),
        constraints: vec![
            "Jangan ubah IP PC-Finance (10.20.1.10/24) maupun gateway R1-Office (10.20.1.1/24).".into(),
            "Pastikan PRN-Finance tetap terhubung ke SW-Finance.".into(),
        ],
        sla_minutes: 15,
        recommended_tools: vec!["Ping".into(), "Quick Config".into(), "Address Check".into()],
        root_cause_options: vec![
            "Kabel printer tercabut & IP PRN-Finance berada di subnet yang salah (10.20.2.x vs 10.20.1.x)".into(),
            "Router R1-Office belum mengaktifkan NAT Masquerade ke Internet".into(),
            "SW-Finance mengalami loop STP sehingga memblokir seluruh port".into(),
        ],
        correct_root_cause_idx: 0,
        resolved: false,
        selected_root_cause_idx: None,
        revealed_hints: 0,
        elapsed_secs: 0.0,
        verify_attempts: 0,
        wrong_root_causes: 0,
        final_score: None,
    });

    lab.start_all();
    lab
}

fn build_inc_102_hrd_ip_conflict(solved: bool) -> Lab {
    let mut lab = Lab::empty(
        "inc-102-hrd-ip-conflict".into(),
        "INC-102 · Mesin Absen Fingerprint Offline".into(),
        "Incident Ticket (HRD & Lobby): BIO-Lobby mengalami konflik IP & gagal sinkron ke SRV-HRD.".into(),
    );
    lab.origin = LabOriginKind::Diagnosis;

    let r1 = lab.add_node("R1-HQ".into(), NodeKind::Router, 420.0, 120.0, 4, 256, 1);
    let sw = lab.add_node("SW-Lobby".into(), NodeKind::Switch, 420.0, 280.0, 6, 128, 1);
    let srv = lab.add_node("SRV-HRD".into(), NodeKind::Server, 740.0, 120.0, 2, 512, 1);
    let pc = lab.add_node("PC-HRD".into(), NodeKind::Pc, 230.0, 430.0, 1, 64, 1);
    let bio = lab.add_node("BIO-Lobby".into(), NodeKind::Fingerprint, 610.0, 430.0, 1, 64, 1);

    lab.add_zone_on_floor("Server Room".into(), 695.0, 70.0, 280.0, 145.0, 0, 0);
    lab.add_zone_on_floor("Lobby & HRD Area".into(), 180.0, 235.0, 665.0, 290.0, 2, 0);

    lab.add_link(r1, "ether1".into(), sw, "ether1".into());
    lab.add_link(r1, "ether2".into(), srv, "eth1".into());
    lab.add_link(sw, "ether2".into(), pc, "eth1".into());
    lab.add_link(sw, "ether3".into(), bio, "eth1".into());

    if let Some(n) = lab.node_mut(r1) {
        n.set_ip("ether1", "192.168.50.1/24");
        n.set_ip("ether2", "10.50.1.1/24");
    }
    if let Some(n) = lab.node_mut(srv) {
        n.set_ip("eth1", "10.50.1.10/24");
        n.default_gateway = Some("10.50.1.1".into());
    }
    if let Some(n) = lab.node_mut(pc) {
        n.set_ip("eth1", "192.168.50.25/24");
        n.default_gateway = Some("192.168.50.1".into());
    }
    if let Some(n) = lab.node_mut(bio) {
        if solved {
            n.set_ip("eth1", "192.168.50.30/24");
            n.default_gateway = Some("192.168.50.1".into());
        } else {
            // Duplicate IP with PC-HRD + missing default gateway!
            n.set_ip("eth1", "192.168.50.25/24");
            n.default_gateway = None;
        }
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "inc-102-hrd-ip-conflict".into(),
        code: "INC-102".into(),
        title: "Mesin Absen Fingerprint Offline Pagi Ini".into(),
        level: "Easy (L1)".into(),
        summary: "Hilangkan konflik IP pada segmen Lobby dan pulihkan sinkronisasi BIO-Lobby ke SRV-HRD (10.50.1.10).".into(),
        guide_steps: vec![
            "1. Aktifkan Insights -> Address Check atau buka VLSM / IPAM Auditor untuk melihat konflik IP.".into(),
            "2. Cek konfigurasi IP & Default Gateway pada BIO-Lobby vs PC-HRD.".into(),
            "3. Berikan IP unik pada segmen 192.168.50.0/24 dan gateway 192.168.50.1 pada BIO-Lobby.".into(),
            "4. Uji ping dari BIO-Lobby ke SRV-HRD lalu klik Verify Fix.".into(),
        ],
        hints: vec![
            "Level 1: Buka menu Tools -> VLSM / IPAM -> Tab Live Lab Audit untuk melihat anomali pengalamatan secara instan.".into(),
            "Level 2: BIO-Lobby memakai IP 192.168.50.25/24 yang bentrok dengan PC-HRD, dan belum punya Default Gateway untuk menyeberang ke subnet SRV-HRD (10.50.1.0/24).".into(),
            "Level 3: Quick Config BIO-Lobby -> ubah eth1 menjadi 192.168.50.30/24 dan isi Default Gateway = 192.168.50.1.".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "inc102-c1".into(),
                title: "Zero IP conflict / addressing errors".into(),
                kind: CheckKind::NoAddressErrors,
            },
            LabCheckSpec {
                id: "inc102-c2".into(),
                title: "BIO-Lobby dapat menjangkau SRV-HRD (10.50.1.10)".into(),
                kind: CheckKind::PingReachable {
                    from: "BIO-Lobby".into(),
                    to: "SRV-HRD".into(),
                },
            },
            LabCheckSpec {
                id: "inc102-c3".into(),
                title: "PC-HRD tetap dapat menjangkau SRV-HRD".into(),
                kind: CheckKind::PingReachable {
                    from: "PC-HRD".into(),
                    to: "SRV-HRD".into(),
                },
            },
        ],
        faults_count: 2,
    });

    lab.ticket = Some(TicketMetadata {
        ticket_id: "INC-102".into(),
        catalog_id: "inc-102-hrd-ip-conflict".into(),
        priority: TicketPriority::P2High,
        department: "HRD & Lobby".into(),
        requester_name: "Budi".into(),
        requester_role: "HR Operations".into(),
        symptom_tag: "IP Conflict / Sync Failed".into(),
        user_complaint: "Pagi IT, mesin absensi fingerprint BIO-Lobby merah terus dan data karyawan tidak masuk ke SRV-HRD. Padahal semua kabel sudah tercolok normal.".into(),
        constraints: vec![
            "Jangan ubah IP SRV-HRD (10.50.1.10/24) maupun PC-HRD (192.168.50.25/24).".into(),
            "Ubah konfigurasi hanya pada perangkat BIO-Lobby.".into(),
        ],
        sla_minutes: 20,
        recommended_tools: vec!["VLSM / IPAM".into(), "Address Check".into(), "Quick Config".into()],
        root_cause_options: vec![
            "BIO-Lobby memiliki IP duplikat dengan PC-HRD (192.168.50.25) dan belum terkonfigurasi Default Gateway".into(),
            "Switch SW-Lobby memblokir protokol ICMP menuju Server Room".into(),
            "Kabel antara R1-HQ dan SRV-HRD mengalami packet loss 100%".into(),
        ],
        correct_root_cause_idx: 0,
        resolved: false,
        selected_root_cause_idx: None,
        revealed_hints: 0,
        elapsed_secs: 0.0,
        verify_attempts: 0,
        wrong_root_causes: 0,
        final_score: None,
    });

    lab.start_all();
    lab
}

fn build_inc_201_creative_slow_download(solved: bool) -> Lab {
    let mut lab = Lab::empty(
        "inc-201-creative-slow-download".into(),
        "INC-201 · Download NAS Divisi Kreatif Lambat".into(),
        "Incident Ticket (Multi-Floor 2D/3D): Download footage dari NAS-Media ke PC-Kreatif < 1 MB/s.".into(),
    );
    lab.origin = LabOriginKind::Diagnosis;
    lab.floors = vec![
        FloorLevel {
            index: 0,
            name: "Lantai 1 · Server & AP".into(),
            height_m: 3.5,
        },
        FloorLevel {
            index: 1,
            name: "Lantai 2 · Studio Kreatif".into(),
            height_m: 3.5,
        },
    ];

    let nas = lab.add_node("NAS-Media".into(), NodeKind::Nas, 110.0, 210.0, 1, 256, 1);
    let r1 = lab.add_node("R1-Core".into(), NodeKind::Router, 340.0, 210.0, 4, 256, 1);
    let ap = lab.add_node("AP-Lantai1".into(), NodeKind::WifiAp, 570.0, 210.0, 4, 128, 1);
    let (pc_x, pc_y, pc_floor) = if solved {
        (680.0, 210.0, 0u8)
    } else {
        (960.0, 420.0, 1u8)
    };
    let pc = lab.add_node("PC-Kreatif".into(), NodeKind::Pc, pc_x, pc_y, 1, 64, 1);
    if let Some(n) = lab.node_mut(pc) {
        n.floor = pc_floor;
    }

    lab.add_zone_on_floor("Server & Core (Lantai 1)".into(), 70.0, 150.0, 500.0, 180.0, 0, 0);
    lab.add_zone_on_floor("Studio Edit (Lantai 2)".into(), 820.0, 340.0, 370.0, 180.0, 3, 1);

    // Concrete RF obstacle wall right in front of the AP when broken
    lab.rf_cfg.enabled = true;
    lab.rf_cfg.scale_m_per_100px = 6.0;
    if !solved {
        lab.rf_cfg.walls.push(RfWall {
            id: 1,
            x1: 790.0,
            y1: 120.0,
            x2: 790.0,
            y2: 520.0,
            material: RfWallMaterial::Concrete,
            floor: 0,
        });
        lab.rf_cfg.next_wall_id = 2;
    }

    lab.add_link(nas, "eth1".into(), r1, "ether1".into());
    if let Some(uplink) = lab.add_link(r1, "ether2".into(), ap, "ether1".into()) {
        if let Some(l) = lab.link_mut(uplink) {
            l.impairment.bandwidth_mbps = if solved { 1000 } else { 5 };
        }
    }
    lab.add_link(ap, "ether2".into(), pc, "eth1".into());

    if let Some(n) = lab.node_mut(nas) {
        n.set_ip("eth1", "10.30.1.50/24");
        n.default_gateway = Some("10.30.1.1".into());
    }
    if let Some(n) = lab.node_mut(r1) {
        n.set_ip("ether1", "10.30.1.1/24");
        n.set_ip("ether2", "10.30.2.1/24");
        n.ospf_enabled = true;
    }
    if let Some(n) = lab.node_mut(ap) {
        n.set_ip("ether1", "10.30.2.2/24");
        n.set_ip("ether2", "10.30.3.1/24");
        n.ospf_enabled = true;
        n.rf.radio_enabled = true;
        n.rf.band = RfBand::Band5;
        n.rf.tx_power_dbm = 20.0;
    }
    if let Some(n) = lab.node_mut(pc) {
        n.set_ip("eth1", "10.30.3.10/24");
        n.default_gateway = Some("10.30.3.1".into());
        n.rf.radio_enabled = true;
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "inc-201-creative-slow-download".into(),
        code: "INC-201".into(),
        title: "Download Video dari NAS Sangat Lambat (< 1 MB/s)".into(),
        level: "Medium (L2)".into(),
        summary: "Tingkatkan kecepatan unduh NAS-Media -> PC-Kreatif hingga minimal 40 Mbps (5 MB/s) dengan memperbaiki RF multi-lantai dan bottleneck uplink.".into(),
        guide_steps: vec![
            "1. Buka File Download Lab (Tools -> File Download) dari NAS-Media ke PC-Kreatif untuk mereproduksi keluhan user.".into(),
            "2. Buka 3D View dan RF Heatmap untuk melihat jarak, lantai berbeda (5GHz menembus dak beton), serta dinding Concrete.".into(),
            "3. Periksa juga Link Impairment pada kabel uplink R1-Core <-> AP-Lantai1 (ada limit bandwidth lama!).".into(),
            "4. Dekatkan AP/client ke lantai yang sama atau hapus dinding penghalang, naikkan uplink bandwidth, lalu klik Verify Fix.".into(),
        ],
        hints: vec![
            "Level 1: Ada DUA penyebab lambat — satu di wireless RF (sinyal 5 GHz terhalang lantai + dinding beton) dan satu lagi di kabel uplink R1-Core -> AP-Lantai1.".into(),
            "Level 2: Klik kanan kabel R1-Core <-> AP-Lantai1 -> Link Impairment: bandwidth dibatasi 5 Mbps! Naikkan ke 1000 Mbps.".into(),
            "Level 3: Pindahkan AP-Lantai1 ke Lantai 2 (Floor 2) lewat Inspector atau geser PC-Kreatif lebih dekat ke AP di lantai yang sama (dan hapus dinding beton di RF World jika menghalangi) hingga throughput >= 40 Mbps.".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "inc201-c1".into(),
                title: "PC-Kreatif dapat menghubungi NAS-Media".into(),
                kind: CheckKind::PingReachable {
                    from: "PC-Kreatif".into(),
                    to: "NAS-Media".into(),
                },
            },
            LabCheckSpec {
                id: "inc201-c2".into(),
                title: "Throughput download NAS-Media -> PC-Kreatif >= 40 Mbps (5 MB/s)".into(),
                kind: CheckKind::MinThroughputMbps {
                    from: "NAS-Media".into(),
                    to: "PC-Kreatif".into(),
                    min_mbps: 40.0,
                },
            },
        ],
        faults_count: 2,
    });

    lab.ticket = Some(TicketMetadata {
        ticket_id: "INC-201".into(),
        catalog_id: "inc-201-creative-slow-download".into(),
        priority: TicketPriority::P1Critical,
        department: "Divisi Kreatif (Multi-Floor)".into(),
        requester_name: "Raka".into(),
        requester_role: "Senior Video Editor".into(),
        symptom_tag: "Slow Download / Weak Wi-Fi".into(),
        user_complaint: "Download footage 4K dari NAS-Media di studio Lantai 2 lemot parah (< 1 MB/s) dan sering putus-putus! Sejak pindah ke Lantai 2 pekerjaan edit tertunda semua.".into(),
        constraints: vec![
            "Biarkan NAS-Media tetap berada di Server Room Lantai 1.".into(),
            "Target SLA: kecepatan download minimal 40 Mbps (5.0 MB/s).".into(),
        ],
        sla_minutes: 25,
        recommended_tools: vec![
            "3D Building View".into(),
            "RF Heatmap".into(),
            "File Download Lab".into(),
            "Link Impairment".into(),
        ],
        root_cause_options: vec![
            "Redaman RF 5 GHz menembus dak lantai & dinding beton + limit bandwidth 5 Mbps pada uplink AP".into(),
            "NAS-Media tidak memiliki Default Gateway ke R1-Core".into(),
            "Konflik OSPF Area antara R1-Core dan AP-Lantai1".into(),
        ],
        correct_root_cause_idx: 0,
        resolved: false,
        selected_root_cause_idx: None,
        revealed_hints: 0,
        elapsed_secs: 0.0,
        verify_attempts: 0,
        wrong_root_causes: 0,
        final_score: None,
    });

    lab.start_all();
    lab
}

fn build_inc_202_guest_vlan_leak(solved: bool) -> Lab {
    let mut lab = Lab::empty(
        "inc-202-guest-vlan-leak".into(),
        "INC-202 · Kebocoran VLAN Guest & Staff Tanpa Internet".into(),
        "Incident Ticket (Security Audit): PC-Guest dapat menjangkau NAS-Internal & PC-Staff gagal ke Internet.".into(),
    );
    lab.origin = LabOriginKind::Diagnosis;

    let inet = lab.add_node("Internet".into(), NodeKind::Internet, 430.0, 25.0, 4, 32, 1);
    let fw = lab.add_node("FW-Edge".into(), NodeKind::Firewall, 430.0, 145.0, 4, 256, 1);
    let sw = lab.add_node("SW-Office".into(), NodeKind::Switch, 430.0, 290.0, 6, 128, 1);
    let staff = lab.add_node("PC-Staff".into(), NodeKind::Pc, 140.0, 455.0, 1, 64, 1);
    let nas = lab.add_node("NAS-Internal".into(), NodeKind::Nas, 430.0, 455.0, 1, 256, 1);
    let hub_g = lab.add_node("HUB-GuestWiFi".into(), NodeKind::Hub, 730.0, 290.0, 4, 0, 1);
    let guest = lab.add_node("PC-Guest".into(), NodeKind::Pc, 730.0, 455.0, 1, 64, 1);

    lab.add_zone_on_floor("Internal Corporate (VLAN 10)".into(), 95.0, 410.0, 560.0, 130.0, 0, 0);
    lab.add_zone_on_floor("Guest Wi-Fi Zone (Should be VLAN 20)".into(), 685.0, 245.0, 290.0, 295.0, 4, 0);

    lab.add_link(inet, "wan1".into(), fw, "ether1".into());
    lab.add_link(fw, "ether2".into(), sw, "ether1".into());
    lab.add_link(sw, "ether2".into(), staff, "eth1".into());
    lab.add_link(sw, "ether3".into(), nas, "eth1".into());
    lab.add_link(sw, "ether4".into(), hub_g, "port1".into());
    lab.add_link(hub_g, "port2".into(), guest, "eth1".into());

    if let Some(n) = lab.node_mut(fw) {
        n.set_ip("ether1", "203.0.113.2/30");
        n.set_ip("ether2", "10.10.10.1/24");
        n.default_gateway = Some("203.0.113.1".into());
        n.nat_masquerade = solved;
    }
    if let Some(n) = lab.node_mut(sw) {
        if let Some(i) = n.interface_mut("ether1") {
            i.vlan_id = Some(10);
        }
        if let Some(i) = n.interface_mut("ether2") {
            i.vlan_id = Some(10);
        }
        if let Some(i) = n.interface_mut("ether3") {
            i.vlan_id = Some(10);
        }
        if let Some(i) = n.interface_mut("ether4") {
            // Broken: accidentally assigned VLAN 10 (Corporate) instead of VLAN 20 (Guest)!
            i.vlan_id = Some(if solved { 20 } else { 10 });
        }
    }
    if let Some(n) = lab.node_mut(staff) {
        n.set_ip("eth1", "10.10.10.10/24");
        n.default_gateway = Some("10.10.10.1".into());
    }
    if let Some(n) = lab.node_mut(nas) {
        n.set_ip("eth1", "10.10.10.50/24");
        n.default_gateway = Some("10.10.10.1".into());
    }
    if let Some(n) = lab.node_mut(guest) {
        n.set_ip("eth1", "10.10.10.99/24");
        n.default_gateway = Some("10.10.10.1".into());
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "inc-202-guest-vlan-leak".into(),
        code: "INC-202".into(),
        title: "Wi-Fi Tamu Bisa Akses NAS Internal & Staff Tanpa Internet".into(),
        level: "Medium (L2)".into(),
        summary: "Isolasi port tamu di SW-Office ke VLAN 20 agar PC-Guest tidak bisa ping NAS-Internal, dan aktifkan NAT di FW-Edge untuk PC-Staff.".into(),
        guide_steps: vec![
            "1. Aktifkan Insights -> VLAN Tags untuk melihat pembagian VLAN pada port SW-Office.".into(),
            "2. Buka Quick Config pada SW-Office dan periksa VLAN ID port ether4 (yang terhubung ke HUB-GuestWiFi).".into(),
            "3. Pindahkan SW-Office:ether4 ke VLAN 20 agar segmen Guest terisolasi dari VLAN 10 (Corporate).".into(),
            "4. Buka Quick Config FW-Edge dan aktifkan NAT Masquerade agar PC-Staff dapat mengakses Internet.".into(),
        ],
        hints: vec![
            "Level 1: Cek VLAN di SW-Office (Quick Config -> kolom VLAN) dan cek status NAT Masquerade di FW-Edge.".into(),
            "Level 2: Port SW-Office:ether4 menuju jaringan Guest ternyata masih berada di VLAN 10 (sama dengan NAS-Internal!). Selain itu NAT Masquerade di FW-Edge mati.".into(),
            "Level 3: Quick Config SW-Office -> ubah VLAN ether4 menjadi 20. Lalu Quick Config FW-Edge -> centang NAT Masquerade.".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "inc202-c1".into(),
                title: "PC-Guest TERISOLASI (tidak bisa ping NAS-Internal)".into(),
                kind: CheckKind::PingBlocked {
                    from: "PC-Guest".into(),
                    to: "NAS-Internal".into(),
                },
            },
            LabCheckSpec {
                id: "inc202-c2".into(),
                title: "PC-Staff tetap dapat menjangkau NAS-Internal".into(),
                kind: CheckKind::PingReachable {
                    from: "PC-Staff".into(),
                    to: "NAS-Internal".into(),
                },
            },
            LabCheckSpec {
                id: "inc202-c3".into(),
                title: "NAT Masquerade aktif di FW-Edge".into(),
                kind: CheckKind::NatEnabled("FW-Edge".into()),
            },
            LabCheckSpec {
                id: "inc202-c4".into(),
                title: "PC-Staff dapat mengakses Internet (8.8.8.8)".into(),
                kind: CheckKind::PingReachable {
                    from: "PC-Staff".into(),
                    to: "Internet".into(),
                },
            },
        ],
        faults_count: 2,
    });

    lab.ticket = Some(TicketMetadata {
        ticket_id: "INC-202".into(),
        catalog_id: "inc-202-guest-vlan-leak".into(),
        priority: TicketPriority::P1Critical,
        department: "Office & IT Security".into(),
        requester_name: "Dina".into(),
        requester_role: "Security Compliance Auditor".into(),
        symptom_tag: "VLAN Leak / No Internet".into(),
        user_complaint: "Temuan audit kritikal! Laptop tamu (PC-Guest) bisa ping langsung ke NAS-Internal keuangan! Di saat yang sama, PC-Staff tidak bisa browsing Internet sama sekali.".into(),
        constraints: vec![
            "Jangan cabut kabel Guest Wi-Fi — perbaiki dengan isolasi VLAN pada SW-Office.".into(),
            "Akses PC-Staff ke NAS-Internal tidak boleh ikut terputus.".into(),
        ],
        sla_minutes: 25,
        recommended_tools: vec!["Quick Config (VLAN)".into(), "VLAN Tags Overlay".into(), "Ping".into()],
        root_cause_options: vec![
            "Port Guest di SW-Office salah VLAN (VLAN 10 bukan VLAN 20) & NAT Masquerade di FW-Edge nonaktif".into(),
            "FW-Edge kekurangan rute OSPF menuju Internet".into(),
            "NAS-Internal menggunakan subnet mask /30 sehingga bocor ke Guest".into(),
        ],
        correct_root_cause_idx: 0,
        resolved: false,
        selected_root_cause_idx: None,
        revealed_hints: 0,
        elapsed_secs: 0.0,
        verify_attempts: 0,
        wrong_root_causes: 0,
        final_score: None,
    });

    lab.start_all();
    lab
}

fn build_inc_301_branch_failover(solved: bool) -> Lab {
    let mut lab = Lab::empty(
        "inc-301-branch-failover".into(),
        "INC-301 · Failover OSPF Cabang Gagal Saat Fiber Cut".into(),
        "Incident Ticket (NOC): Link utama R1-HQ <-> R2-Primary putus, jalur R4-Backup gagal mengambil alih.".into(),
    );
    lab.origin = LabOriginKind::Diagnosis;

    let srv = lab.add_node("SRV-HQ".into(), NodeKind::Server, 60.0, 230.0, 2, 512, 1);
    let r1 = lab.add_node("R1-HQ".into(), NodeKind::Router, 290.0, 230.0, 4, 256, 1);
    let r2 = lab.add_node("R2-Primary".into(), NodeKind::Router, 560.0, 90.0, 4, 256, 1);
    let r4 = lab.add_node("R4-Backup".into(), NodeKind::Router, 560.0, 370.0, 4, 256, 1);
    let r3 = lab.add_node("R3-Branch".into(), NodeKind::Router, 830.0, 230.0, 4, 256, 1);
    let pc = lab.add_node("PC-Branch".into(), NodeKind::Pc, 1060.0, 230.0, 1, 64, 1);

    lab.add_zone_on_floor("HQ Data Center".into(), 25.0, 175.0, 485.0, 165.0, 0, 0);
    lab.add_zone_on_floor("Branch Office".into(), 795.0, 175.0, 485.0, 165.0, 3, 0);

    lab.add_link(srv, "eth1".into(), r1, "ether1".into());
    // Primary ISP link is physically CUT (down in both broken & solved states!)
    if let Some(prim) = lab.add_link(r1, "ether2".into(), r2, "ether1".into()) {
        if let Some(l) = lab.link_mut(prim) {
            l.up = false;
        }
    }
    lab.add_link(r2, "ether2".into(), r3, "ether1".into());
    lab.add_link(r1, "ether3".into(), r4, "ether1".into());
    if let Some(bak) = lab.add_link(r4, "ether2".into(), r3, "ether2".into()) {
        if let Some(l) = lab.link_mut(bak) {
            if solved {
                l.impairment.bandwidth_mbps = 100;
                l.impairment.loss_pct = 0.0;
                l.impairment.delay_ms = 8;
            } else {
                l.impairment.bandwidth_mbps = 5;
                l.impairment.loss_pct = 45.0;
                l.impairment.delay_ms = 120;
            }
        }
    }
    lab.add_link(r3, "ether3".into(), pc, "eth1".into());

    if let Some(n) = lab.node_mut(srv) {
        n.set_ip("eth1", "10.100.1.10/24");
        n.default_gateway = Some("10.100.1.1".into());
    }
    if let Some(n) = lab.node_mut(r1) {
        n.set_ip("ether1", "10.100.1.1/24");
        n.set_ip("ether2", "10.0.12.1/30");
        n.set_ip("ether3", "10.0.14.1/30");
        n.loopback_ip = Some("10.255.0.1/32".into());
        n.ospf_enabled = true;
        n.ospf_area = "0.0.0.0".into();
    }
    if let Some(n) = lab.node_mut(r2) {
        n.set_ip("ether1", "10.0.12.2/30");
        n.set_ip("ether2", "10.0.23.1/30");
        n.loopback_ip = Some("10.255.0.2/32".into());
        n.ospf_enabled = true;
        n.ospf_area = "0.0.0.0".into();
    }
    if let Some(n) = lab.node_mut(r4) {
        n.set_ip("ether1", "10.0.14.2/30");
        n.set_ip("ether2", "10.0.43.1/30");
        n.loopback_ip = Some("10.255.0.4/32".into());
        n.ospf_enabled = true;
        n.ospf_area = if solved { "0.0.0.0".into() } else { "0.0.0.99".into() };
    }
    if let Some(n) = lab.node_mut(r3) {
        n.set_ip("ether1", "10.0.23.2/30");
        n.set_ip("ether2", "10.0.43.2/30");
        n.set_ip("ether3", "10.200.1.1/24");
        n.loopback_ip = Some("10.255.0.3/32".into());
        n.ospf_enabled = true;
        n.ospf_area = "0.0.0.0".into();
    }
    if let Some(n) = lab.node_mut(pc) {
        n.set_ip("eth1", "10.200.1.10/24");
        n.default_gateway = Some("10.200.1.1".into());
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "inc-301-branch-failover".into(),
        code: "INC-301".into(),
        title: "Jaringan Cabang Putus Total Saat Link Utama Gangguan".into(),
        level: "Hard (L3)".into(),
        summary: "Pulihkan failover melalui R4-Backup saat link utama R1-R2 terputus, dan bersihkan impairment pada link backup hingga throughput >= 40 Mbps.".into(),
        guide_steps: vec![
            "1. Buka console R4-Backup atau Quick Config dan periksa OSPF Area-nya (bandingkan dengan R1-HQ dan R3-Branch).".into(),
            "2. Ubah OSPF Area R4-Backup ke 0.0.0.0 agar membentuk 2 Full OSPF neighbor (dengan R1-HQ dan R3-Branch).".into(),
            "3. Jalankan Traffic Benchmark (iperf3) dari PC-Branch ke SRV-HQ — perhatikan packet loss & bandwidth limit pada link R4-Backup <-> R3-Branch!".into(),
            "4. Bersihkan Link Impairment pada kabel R4-Backup <-> R3-Branch (loss 0%, bandwidth >= 100 Mbps) lalu klik Verify Fix.".into(),
        ],
        hints: vec![
            "Level 1: Aktifkan Insights -> Protocol Neighbors: terlihat R4-Backup tidak memiliki adjacency OSPF sama sekali!".into(),
            "Level 2: OSPF Area pada R4-Backup terpasang 0.0.0.99 (mismatch dengan backbone 0.0.0.0), dan kabel R4-Backup <-> R3-Branch terkena packet loss 45% + limit 5 Mbps.".into(),
            "Level 3: Set R4-Backup OSPF Area = 0.0.0.0 (Quick Config atau CLI 'routing ospf set area=0.0.0.0'), lalu klik kanan kabel R4-Backup <-> R3-Branch -> Link Impairment -> reset Loss 0%, Delay <= 20ms, Bandwidth 100 Mbps.".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "inc301-c1".into(),
                title: "R4-Backup membentuk >= 2 Full OSPF neighbor (R1-HQ & R3-Branch)".into(),
                kind: CheckKind::OspfNeighbors {
                    node: "R4-Backup".into(),
                    min_neighbors: 2,
                },
            },
            LabCheckSpec {
                id: "inc301-c2".into(),
                title: "PC-Branch dapat ping SRV-HQ melewati jalur failover".into(),
                kind: CheckKind::PingReachable {
                    from: "PC-Branch".into(),
                    to: "SRV-HQ".into(),
                },
            },
            LabCheckSpec {
                id: "inc301-c3".into(),
                title: "Throughput failover PC-Branch -> SRV-HQ >= 40 Mbps".into(),
                kind: CheckKind::MinThroughputMbps {
                    from: "PC-Branch".into(),
                    to: "SRV-HQ".into(),
                    min_mbps: 40.0,
                },
            },
        ],
        faults_count: 2,
    });

    lab.ticket = Some(TicketMetadata {
        ticket_id: "INC-301".into(),
        catalog_id: "inc-301-branch-failover".into(),
        priority: TicketPriority::P1Critical,
        department: "Branch Office / NOC".into(),
        requester_name: "Hendra".into(),
        requester_role: "NOC Shift Lead".into(),
        symptom_tag: "Failover Broken / High Loss".into(),
        user_complaint: "Link fiber utama ISP (R1-HQ <-> R2-Primary) sedang putus karena galian jalan! Harusnya trafik otomatis failover lewat R4-Backup, tapi cabang mati total. Tolong hidupkan jalur backup sekarang!".into(),
        constraints: vec![
            "Link R1-HQ <-> R2-Primary sedang dalam perbaikan vendor ISP — JANGAN bergantung pada link utama.".into(),
            "Jalur R4-Backup harus mencapai minimal 40 Mbps tanpa packet loss tinggi.".into(),
        ],
        sla_minutes: 30,
        recommended_tools: vec![
            "Console CLI".into(),
            "Traffic (iperf3)".into(),
            "Chaos & Failover".into(),
            "Link Impairment".into(),
        ],
        root_cause_options: vec![
            "OSPF Area mismatch di R4-Backup (0.0.0.99 vs 0.0.0.0) & link backup terkena loss 45% + cap 5 Mbps".into(),
            "SRV-HQ tidak memiliki default gateway ke R1-HQ".into(),
            "Loopback IP pada R3-Branch bentrok dengan R1-HQ".into(),
        ],
        correct_root_cause_idx: 0,
        resolved: false,
        selected_root_cause_idx: None,
        revealed_hints: 0,
        elapsed_secs: 0.0,
        verify_attempts: 0,
        wrong_root_causes: 0,
        final_score: None,
    });

    lab.start_all();
    lab
}

fn build_inc_302_ftth_los(solved: bool) -> Lab {
    let mut lab = Lab::empty(
        "inc-302-ftth-los".into(),
        "INC-302 · Pelanggan FTTH Lampu Merah LOS".into(),
        "Incident Ticket (NOC FTTH): ONU-Home2 mengalami Fiber Cut (LOS) & ONU-Home1 redaman optik terlalu tinggi.".into(),
    );
    lab.origin = LabOriginKind::Diagnosis;

    let core = lab.add_node("ISP-Core".into(), NodeKind::Router, 70.0, 210.0, 4, 256, 1);
    let olt = lab.add_node("OLT-1".into(), NodeKind::Olt, 310.0, 210.0, 4, 256, 1);
    let spl = lab.add_node("SPL-1x16".into(), NodeKind::Splitter, 560.0, 210.0, 9, 0, 1);
    let onu1 = lab.add_node("ONU-Home1".into(), NodeKind::Onu, 810.0, 100.0, 2, 64, 1);
    let onu2 = lab.add_node("ONU-Home2".into(), NodeKind::Onu, 810.0, 320.0, 2, 64, 1);
    let pc1 = lab.add_node("PC-Sub1".into(), NodeKind::Pc, 1055.0, 100.0, 1, 64, 1);
    let pc2 = lab.add_node("PC-Sub2".into(), NodeKind::Pc, 1055.0, 320.0, 1, 64, 1);

    if let Some(n) = lab.node_mut(olt) {
        n.pon.tx_power_dbm = 2.0;
    }
    if let Some(n) = lab.node_mut(spl) {
        n.pon.splitter_ratio = "1:16".into();
    }

    lab.add_link(core, "ether1".into(), olt, "pon1".into());
    if let Some(feeder) = lab.add_link(olt, "pon2".into(), spl, "opt1".into()) {
        if let Some(l) = lab.link_mut(feeder) {
            l.fiber = true;
            l.fiber_cfg.length_km = 10.0;
            l.fiber_cfg.connectors = 4;
            l.fiber_cfg.dirty_connector = !solved;
            l.fiber_cfg.tight_bends = if solved { 0 } else { 8 };
        }
    }
    if let Some(drop1) = lab.add_link(spl, "opt2".into(), onu1, "lan1".into()) {
        if let Some(l) = lab.link_mut(drop1) {
            l.fiber = true;
            l.fiber_cfg.length_km = 6.0;
            l.fiber_cfg.connectors = 2;
            l.fiber_cfg.dirty_connector = !solved;
            l.fiber_cfg.tight_bends = if solved { 0 } else { 6 };
        }
    }
    if let Some(drop2) = lab.add_link(spl, "opt3".into(), onu2, "lan1".into()) {
        if let Some(l) = lab.link_mut(drop2) {
            l.fiber = true;
            l.fiber_cfg.length_km = 2.5;
            l.fiber_cfg.connectors = 2;
            l.up = solved;
        }
    }
    lab.add_link(onu1, "lan2".into(), pc1, "eth1".into());
    lab.add_link(onu2, "lan2".into(), pc2, "eth1".into());

    if let Some(n) = lab.node_mut(core) {
        n.set_ip("ether1", "10.90.0.1/30");
        n.ospf_enabled = true;
    }
    if let Some(n) = lab.node_mut(olt) {
        n.set_ip("pon1", "10.90.0.2/30");
        n.set_ip("pon2", "100.64.20.1/24");
        n.ospf_enabled = true;
    }
    if let Some(n) = lab.node_mut(pc1) {
        n.set_ip("eth1", "100.64.20.11/24");
        n.default_gateway = Some("100.64.20.1".into());
    }
    if let Some(n) = lab.node_mut(pc2) {
        n.set_ip("eth1", "100.64.20.12/24");
        n.default_gateway = Some("100.64.20.1".into());
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "inc-302-ftth-los".into(),
        code: "INC-302".into(),
        title: "Pelanggan FTTH Lampu Merah LOS & Redaman Tinggi".into(),
        level: "Hard (L3)".into(),
        summary: "Gunakan OTDR untuk melacak fiber cut pada ONU-Home2 serta bersihkan dirty connector & macro-bend pada feeder/drop ONU-Home1.".into(),
        guide_steps: vec![
            "1. Buka PON OTDR Trace (klik kanan OLT-1 -> OTDR Trace) untuk melihat grafik redaman dan lokasi putus fiber.".into(),
            "2. Sambung ulang kabel fiber drop SPL-1x16 <-> ONU-Home2 yang terputus (LOS).".into(),
            "3. Buka Fiber Properties pada kabel OLT-1 <-> SPL-1x16 dan SPL-1x16 <-> ONU-Home1: bersihkan Dirty Connector & kurangi Tight Bends ke 0.".into(),
            "4. Pastikan kedua ONU berstatus Online (Rx > -25 dBm) dan PC-Sub1/PC-Sub2 bisa ping ISP-Core.".into(),
        ],
        hints: vec![
            "Level 1: Jalankan OTDR Trace dari OLT-1: ONU-Home2 putus total (Fiber Cut), sementara ONU-Home1 mengalami redaman > 28 dB (Marginal / LOS).".into(),
            "Level 2: Klik kanan kabel drop SPL-1x16 <-> ONU-Home2 lalu pilih Plug In Cable untuk menyambung fiber yang putus.".into(),
            "Level 3: Klik kanan kabel OLT-1 <-> SPL-1x16 dan SPL-1x16 <-> ONU-Home1 -> Fiber Properties -> matikan Dirty Connector dan set Tight Bends = 0.".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "inc302-c1".into(),
                title: "ONU-Home1 berstatus Online (Rx normal > -25 dBm)".into(),
                kind: CheckKind::PonOnuOnline {
                    onu: "ONU-Home1".into(),
                },
            },
            LabCheckSpec {
                id: "inc302-c2".into(),
                title: "ONU-Home2 berstatus Online (tidak lagi LOS)".into(),
                kind: CheckKind::PonOnuOnline {
                    onu: "ONU-Home2".into(),
                },
            },
            LabCheckSpec {
                id: "inc302-c3".into(),
                title: "PC-Sub1 dapat ping ISP-Core".into(),
                kind: CheckKind::PingReachable {
                    from: "PC-Sub1".into(),
                    to: "ISP-Core".into(),
                },
            },
            LabCheckSpec {
                id: "inc302-c4".into(),
                title: "PC-Sub2 dapat ping ISP-Core".into(),
                kind: CheckKind::PingReachable {
                    from: "PC-Sub2".into(),
                    to: "ISP-Core".into(),
                },
            },
        ],
        faults_count: 3,
    });

    lab.ticket = Some(TicketMetadata {
        ticket_id: "INC-302".into(),
        catalog_id: "inc-302-ftth-los".into(),
        priority: TicketPriority::P1Critical,
        department: "ISP Field / NOC FTTH".into(),
        requester_name: "Agus".into(),
        requester_role: "FTTH Field Technician".into(),
        symptom_tag: "Optical LOS / High Loss".into(),
        user_complaint: "Laporan pelanggan Blok B: modem ONU-Home2 lampu LOS merah berkedip setelah hujan angin, dan ONU-Home1 sinyalnya lemah sekali. Tolong trace OTDR dan pulihkan jalur optiknya!".into(),
        constraints: vec![
            "Jangan ubah rasio splitter SPL-1x16 (1:16) maupun daya Tx OLT-1.".into(),
            "Kedua ONU harus kembali ke status Online (Rx lebih baik dari -25 dBm).".into(),
        ],
        sla_minutes: 30,
        recommended_tools: vec![
            "PON OTDR Trace".into(),
            "Fiber Properties".into(),
            "PON Optical Power".into(),
        ],
        root_cause_options: vec![
            "Fiber drop ONU-Home2 putus (LOS) + dirty connector & macro-bend berlebih pada jalur feeder/ONU-Home1".into(),
            "OLT-1 belum mengaktifkan NAT Masquerade ke ISP-Core".into(),
            "Konflik IP antara PC-Sub1 dan PC-Sub2".into(),
        ],
        correct_root_cause_idx: 0,
        resolved: false,
        selected_root_cause_idx: None,
        revealed_hints: 0,
        elapsed_secs: 0.0,
        verify_attempts: 0,
        wrong_root_causes: 0,
        final_score: None,
    });

    lab.start_all();
    lab
}

// =============================================================================
// Multi-Floor 3-Story Office Building Blueprint (2D/3D Showcase)
// =============================================================================

fn build_tpl_3floor_office() -> Lab {
    let mut lab = Lab::empty(
        "tpl-3floor-office".into(),
        "3-Floor Office Building Blueprint".into(),
        "Gedung kantor 3 lantai dengan kabel riser vertikal antar-lantai — siap dijelajahi di 3D Building View.".into(),
    );
    lab.origin = LabOriginKind::Learning;
    lab.floors = vec![
        FloorLevel {
            index: 0,
            name: "Lantai 1 · Lobby & Reception".into(),
            height_m: 3.5,
        },
        FloorLevel {
            index: 1,
            name: "Lantai 2 · Finance & Wi-Fi".into(),
            height_m: 3.5,
        },
        FloorLevel {
            index: 2,
            name: "Lantai 3 · Server Room & Core".into(),
            height_m: 3.5,
        },
    ];

    // Floor 3 (index 2): Server Room & Core
    let inet = lab.add_node("Internet".into(), NodeKind::Internet, 120.0, 140.0, 4, 32, 1);
    let r_core = lab.add_node("R-Core-F3".into(), NodeKind::Router, 340.0, 140.0, 6, 256, 1);
    let sw_core = lab.add_node("SW-Core-F3".into(), NodeKind::Switch, 590.0, 140.0, 8, 128, 1);
    let srv_app = lab.add_node("SRV-ERP".into(), NodeKind::Server, 850.0, 75.0, 2, 512, 1);
    let nas_hq = lab.add_node("NAS-HQ".into(), NodeKind::Nas, 850.0, 215.0, 1, 256, 1);
    for nid in [inet, r_core, sw_core, srv_app, nas_hq] {
        if let Some(n) = lab.node_mut(nid) {
            n.floor = 2;
        }
    }

    // Floor 2 (index 1): Finance & Wi-Fi Office
    let sw_f2 = lab.add_node("SW-Office-F2".into(), NodeKind::Switch, 420.0, 175.0, 6, 128, 1);
    let ap_f2 = lab.add_node("AP-Office-F2".into(), NodeKind::WifiAp, 680.0, 95.0, 4, 128, 1);
    let pc_fin = lab.add_node("PC-Finance".into(), NodeKind::Pc, 160.0, 175.0, 1, 64, 1);
    let prn_f2 = lab.add_node("PRN-Finance".into(), NodeKind::Printer, 680.0, 255.0, 1, 64, 1);
    for nid in [sw_f2, ap_f2, pc_fin, prn_f2] {
        if let Some(n) = lab.node_mut(nid) {
            n.floor = 1;
        }
    }

    // Floor 1 (index 0): Lobby & Attendance
    let sw_f1 = lab.add_node("SW-Lobby-F1".into(), NodeKind::Switch, 420.0, 175.0, 6, 128, 1);
    let bio_f1 = lab.add_node("BIO-Lobby".into(), NodeKind::Fingerprint, 160.0, 175.0, 1, 64, 1);
    let pc_rec = lab.add_node("PC-Reception".into(), NodeKind::Pc, 680.0, 175.0, 1, 64, 1);
    for nid in [sw_f1, bio_f1, pc_rec] {
        if let Some(n) = lab.node_mut(nid) {
            n.floor = 0;
        }
    }

    // Zones per floor
    lab.add_zone_on_floor("Data Center (Floor 3)".into(), 300.0, 35.0, 770.0, 265.0, 0, 2);
    lab.add_zone_on_floor("Finance & Office (Floor 2)".into(), 120.0, 55.0, 790.0, 285.0, 1, 1);
    lab.add_zone_on_floor("Main Lobby (Floor 1)".into(), 120.0, 125.0, 790.0, 160.0, 2, 0);

    // Floor 3 cabling
    lab.add_link(inet, "wan1".into(), r_core, "ether1".into());
    lab.add_link(r_core, "ether2".into(), sw_core, "ether1".into());
    lab.add_link(sw_core, "ether2".into(), srv_app, "eth1".into());
    lab.add_link(sw_core, "ether3".into(), nas_hq, "eth1".into());

    // Vertical inter-floor fiber risers (Floor 3 -> Floor 2, Floor 3 -> Floor 1)
    if let Some(r2) = lab.add_link(r_core, "ether3".into(), sw_f2, "ether1".into()) {
        if let Some(l) = lab.link_mut(r2) {
            l.fiber = true;
        }
    }
    if let Some(r1) = lab.add_link(r_core, "ether4".into(), sw_f1, "ether1".into()) {
        if let Some(l) = lab.link_mut(r1) {
            l.fiber = true;
        }
    }

    // Floor 2 cabling
    lab.add_link(sw_f2, "ether2".into(), pc_fin, "eth1".into());
    lab.add_link(sw_f2, "ether3".into(), ap_f2, "ether1".into());
    lab.add_link(sw_f2, "ether4".into(), prn_f2, "eth1".into());

    // Floor 1 cabling
    lab.add_link(sw_f1, "ether2".into(), bio_f1, "eth1".into());
    lab.add_link(sw_f1, "ether3".into(), pc_rec, "eth1".into());

    // IP Addressing
    if let Some(n) = lab.node_mut(r_core) {
        n.set_ip("ether1", "203.0.113.2/30");
        n.set_ip("ether2", "10.10.30.1/24"); // Floor 3 Server
        n.set_ip("ether3", "10.10.20.1/24"); // Floor 2 Office
        n.set_ip("ether4", "10.10.10.1/24"); // Floor 1 Lobby
        n.default_gateway = Some("203.0.113.1".into());
        n.nat_masquerade = true;
    }
    if let Some(n) = lab.node_mut(srv_app) {
        n.set_ip("eth1", "10.10.30.10/24");
        n.default_gateway = Some("10.10.30.1".into());
    }
    if let Some(n) = lab.node_mut(nas_hq) {
        n.set_ip("eth1", "10.10.30.20/24");
        n.default_gateway = Some("10.10.30.1".into());
    }
    if let Some(n) = lab.node_mut(pc_fin) {
        n.set_ip("eth1", "10.10.20.10/24");
        n.default_gateway = Some("10.10.20.1".into());
    }
    if let Some(n) = lab.node_mut(prn_f2) {
        n.set_ip("eth1", "10.10.20.50/24");
        n.default_gateway = Some("10.10.20.1".into());
    }
    if let Some(n) = lab.node_mut(ap_f2) {
        n.set_ip("ether1", "10.10.20.2/24");
        n.default_gateway = Some("10.10.20.1".into());
        n.rf.radio_enabled = true;
    }
    if let Some(n) = lab.node_mut(bio_f1) {
        n.set_ip("eth1", "10.10.10.20/24");
        n.default_gateway = Some("10.10.10.1".into());
    }
    if let Some(n) = lab.node_mut(pc_rec) {
        n.set_ip("eth1", "10.10.10.10/24");
        n.default_gateway = Some("10.10.10.1".into());
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "tpl-3floor-office".into(),
        code: "TPL-3F".into(),
        title: "3-Floor Office Building Blueprint".into(),
        level: "Easy (L1)".into(),
        summary: "Eksplorasi topologi gedung 3 lantai dalam mode 3D Building View: Lantai 1 Lobby, Lantai 2 Finance, dan Lantai 3 Server Room.".into(),
        guide_steps: vec![
            "1. Klik tombol 3D di toolbar untuk melihat tumpukan 3 lantai beserta kabel riser fiber vertikalnya.".into(),
            "2. Drag mouse untuk memutar sudut kamera (orbit) dan scroll untuk zoom in/out.".into(),
            "3. Uji ping lintas lantai dari PC-Reception (F1) ke SRV-ERP (F3) atau PC-Finance (F2) ke Internet.".into(),
            "4. Coba jalankan File Download Simulator dari NAS-HQ (F3) ke PC-Finance (F2)!".into(),
        ],
        hints: vec![
            "Gunakan filter Floor (All / F1 / F2 / F3) di toolbar untuk fokus pada satu lantai saja.".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "tpl3f-c1".into(),
                title: "PC-Reception (F1) dapat ping SRV-ERP (F3)".into(),
                kind: CheckKind::PingReachable {
                    from: "PC-Reception".into(),
                    to: "SRV-ERP".into(),
                },
            },
            LabCheckSpec {
                id: "tpl3f-c2".into(),
                title: "PC-Finance (F2) dapat mengakses Internet".into(),
                kind: CheckKind::PingReachable {
                    from: "PC-Finance".into(),
                    to: "Internet".into(),
                },
            },
        ],
        faults_count: 0,
    });
    lab.start_all();
    lab
}

/// INC-303: DMZ Firewall ACL blocks HTTP/80 & DNS/53 + stale DNS A-record for portal.corp.local.
fn build_inc_303_dmz_acl_dns(solved: bool) -> Lab {
    let mut lab = Lab::empty(
        "inc-303-dmz-acl-dns".into(),
        "INC-303 · DMZ Web Portal & DNS Blocked".into(),
        "Firewall DMZ default-drop memblokir HTTP/80 & UDP/53 serta record DNS portal.corp.local salah IP".into(),
    );
    lab.origin = LabOriginKind::Diagnosis;

    let pc = lab.add_node("PC-Staff".into(), NodeKind::Pc, 120.0, 220.0, 1, 64, 1);
    let fw = lab.add_node("FW-DMZ".into(), NodeKind::Firewall, 390.0, 220.0, 4, 512, 1);
    let srv = lab.add_node("SRV-Portal".into(), NodeKind::Server, 670.0, 140.0, 2, 512, 2);
    let dns = lab.add_node("DNS-Core".into(), NodeKind::Server, 670.0, 310.0, 2, 256, 1);

    lab.add_link(pc, "eth1".into(), fw, "ether1".into());
    lab.add_link(fw, "ether2".into(), srv, "eth1".into());
    lab.add_link(fw, "ether3".into(), dns, "eth1".into());

    if let Some(n) = lab.node_mut(pc) {
        n.set_ip("eth1", "10.50.1.10/24");
        n.default_gateway = Some("10.50.1.1".into());
    }
    if let Some(n) = lab.node_mut(fw) {
        n.set_ip("ether1", "10.50.1.1/24");
        n.set_ip("ether2", "10.50.2.1/24");
        n.set_ip("ether3", "10.50.3.1/24");
        n.firewall_default_drop = true;
        n.firewall_rules = if solved {
            vec![
                FirewallRule {
                    id: 1,
                    enabled: true,
                    action: FirewallAction::Allow,
                    protocol: FirewallProto::Tcp,
                    src_cidr: Some("10.50.1.0/24".into()),
                    dst_cidr: Some("10.50.2.10/32".into()),
                    dst_port: Some(80),
                    comment: "Allow Staff -> Portal HTTP".into(),
                },
                FirewallRule {
                    id: 2,
                    enabled: true,
                    action: FirewallAction::Allow,
                    protocol: FirewallProto::Udp,
                    src_cidr: Some("10.50.1.0/24".into()),
                    dst_cidr: Some("10.50.3.53/32".into()),
                    dst_port: Some(53),
                    comment: "Allow Internal DNS UDP/53".into(),
                },
                FirewallRule {
                    id: 3,
                    enabled: true,
                    action: FirewallAction::Deny,
                    protocol: FirewallProto::Tcp,
                    src_cidr: None,
                    dst_cidr: Some("10.50.2.10/32".into()),
                    dst_port: Some(22),
                    comment: "Block Staff SSH to DMZ".into(),
                },
            ]
        } else {
            // Broken hardening: SSH accidentally denied OK, but HTTP/80 & DNS/53 missing under default_drop!
            vec![FirewallRule {
                id: 1,
                enabled: true,
                action: FirewallAction::Allow,
                protocol: FirewallProto::Icmp,
                src_cidr: None,
                dst_cidr: None,
                dst_port: None,
                comment: "Allow ICMP monitoring".into(),
            }]
        };
    }
    if let Some(n) = lab.node_mut(srv) {
        n.set_ip("eth1", "10.50.2.10/24");
        n.default_gateway = Some("10.50.2.1".into());
    }
    if let Some(n) = lab.node_mut(dns) {
        n.set_ip("eth1", "10.50.3.53/24");
        n.default_gateway = Some("10.50.3.1".into());
        n.dns_enabled = true;
        n.dns_records = vec![DnsRecord {
            hostname: "portal.corp.local".into(),
            ip: if solved { "10.50.2.10".into() } else { "10.50.2.99".into() },
            record_type: "A".into(),
        }];
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "inc-303-dmz-acl-dns".into(),
        code: "INC-303".into(),
        title: "Portal Web DMZ & DNS Internal Diblokir Firewall".into(),
        level: "Medium (L2)".into(),
        summary: "Pulihkan akses DNS UDP/53 dan Web HTTP TCP/80 ke SRV-Portal melalui FW-DMZ sambil memastikan SSH TCP/22 tetap diblokir.".into(),
        guide_steps: vec![
            "1. Gunakan Packet Flow Debugger dari PC-Staff ke SRV-Portal (TCP/80) dan DNS-Core (UDP/53).".into(),
            "2. Buka Firewall ACL Editor pada FW-DMZ: tambahkan rule ALLOW TCP/80 ke 10.50.2.10 dan ALLOW UDP/53 ke 10.50.3.53 (jangan nonaktifkan default-drop atau membuka TCP/22!).".into(),
            "3. Buka Net Services -> DNS pada DNS-Core dan perbaiki A-record portal.corp.local ke 10.50.2.10.".into(),
        ],
        hints: vec![
            "Cek Packet Flow Debugger untuk PC-Staff -> SRV-Portal port 80; FW-DMZ sedang berada di mode Default Drop.".into(),
            "DNS query UDP/53 ke DNS-Core (10.50.3.53) juga terblokir ACL, dan IP A-record portal.corp.local masih 10.50.2.99.".into(),
            "Tambahkan ALLOW TCP/80 (10.50.2.10) + ALLOW UDP/53 (10.50.3.53) di FW-DMZ dan ubah A-record portal.corp.local -> 10.50.2.10.".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "inc303-c1".into(),
                title: "PC-Staff dapat me-resolve portal.corp.local -> 10.50.2.10".into(),
                kind: CheckKind::DnsResolves {
                    from: "PC-Staff".into(),
                    query: "portal.corp.local".into(),
                    expected_ip: "10.50.2.10".into(),
                },
            },
            LabCheckSpec {
                id: "inc303-c2".into(),
                title: "PC-Staff dapat mengakses SRV-Portal pada TCP/80 (HTTP)".into(),
                kind: CheckKind::ServicePortReachable {
                    from: "PC-Staff".into(),
                    to: "SRV-Portal".into(),
                    proto: PacketProto::Tcp,
                    port: 80,
                },
            },
            LabCheckSpec {
                id: "inc303-c3".into(),
                title: "Akses SSH (TCP/22) dari PC-Staff ke SRV-Portal tetap diblokir".into(),
                kind: CheckKind::ServicePortBlocked {
                    from: "PC-Staff".into(),
                    to: "SRV-Portal".into(),
                    proto: PacketProto::Tcp,
                    port: 22,
                },
            },
        ],
        faults_count: 2,
    });
    lab.ticket = Some(TicketMetadata {
        ticket_id: "INC-303".into(),
        catalog_id: "inc-303-dmz-acl-dns".into(),
        priority: TicketPriority::P1Critical,
        department: "SecOps & Web Apps (DMZ)".into(),
        requester_name: "Nadia".into(),
        requester_role: "App Operations".into(),
        symptom_tag: "HTTP 80 Blocked / DNS Fail".into(),
        user_complaint: "Portal HR (portal.corp.local) tidak bisa dibuka dari kantor setelah hardening firewall semalam! Pastikan port SSH 22 tetap diblokir ya.".into(),
        constraints: vec![
            "Tetap pertahankan kebijakan Default Drop pada FW-DMZ (jangan buka semua port).".into(),
            "Port SSH (TCP/22) dari PC-Staff ke SRV-Portal wajib tetap diblokir.".into(),
        ],
        sla_minutes: 25,
        recommended_tools: vec!["Packet Flow".into(), "Firewall ACL".into(), "Net Services (DNS)".into(), "Nmap".into()],
        root_cause_options: vec![
            "FW-DMZ Default-Drop memblokir TCP/80 & UDP/53 dan A-record DNS portal.corp.local menunjuk ke IP salah (10.50.2.99)".into(),
            "Kabel antara FW-DMZ dan SRV-Portal terputus secara fisik".into(),
            "Subnet mask pada PC-Staff salah sehingga tidak bisa mencapai gateway 10.50.1.1".into(),
        ],
        correct_root_cause_idx: 0,
        resolved: false,
        selected_root_cause_idx: None,
        revealed_hints: 0,
        elapsed_secs: 0.0,
        verify_attempts: 0,
        wrong_root_causes: 0,
        final_score: None,
    });

    lab.start_all();
    lab
}

/// INC-304: Multi-AS eBGP peering fault (wrong remote-AS + missing network advertisement on R-Branch).
fn build_inc_304_bgp_multi_as(solved: bool) -> Lab {
    let mut lab = Lab::empty(
        "inc-304-bgp-multi-as".into(),
        "INC-304 · Multi-AS BGP Peering Outage".into(),
        "Kegagalan peering eBGP antara R-Branch (AS 65002) dan R-ISP (AS 65100) akibat salah remote-AS dan missing prefix".into(),
    );
    lab.origin = LabOriginKind::Diagnosis;

    let pc_hq = lab.add_node("PC-HQ".into(), NodeKind::Pc, 90.0, 220.0, 1, 64, 1);
    let r_hq = lab.add_node("R-HQ".into(), NodeKind::Router, 280.0, 220.0, 4, 256, 1);
    let r_isp = lab.add_node("R-ISP".into(), NodeKind::Router, 520.0, 130.0, 4, 256, 1);
    let r_br = lab.add_node("R-Branch".into(), NodeKind::Router, 760.0, 220.0, 4, 256, 1);
    let srv_br = lab.add_node("SRV-Branch".into(), NodeKind::Server, 960.0, 220.0, 2, 512, 1);

    lab.add_link(pc_hq, "eth1".into(), r_hq, "ether1".into());
    lab.add_link(r_hq, "ether2".into(), r_isp, "ether1".into());
    lab.add_link(r_isp, "ether2".into(), r_br, "ether1".into());
    lab.add_link(r_br, "ether2".into(), srv_br, "eth1".into());

    if let Some(n) = lab.node_mut(pc_hq) {
        n.set_ip("eth1", "10.10.0.10/24");
        n.default_gateway = Some("10.10.0.1".into());
    }
    if let Some(n) = lab.node_mut(r_hq) {
        n.set_ip("ether1", "10.10.0.1/24");
        n.set_ip("ether2", "172.16.1.1/30");
        n.bgp_as = Some(65001);
        n.bgp_router_id = Some("1.1.1.1".into());
        n.bgp_networks = vec!["10.10.0.0/24".into()];
        n.bgp_neighbors = vec![BgpNeighbor {
            peer_ip: "172.16.1.2".into(),
            remote_as: 65100,
            local_pref: 100,
            med: 0,
            description: "To ISP Transit".into(),
            enabled: true,
        }];
    }
    if let Some(n) = lab.node_mut(r_isp) {
        n.set_ip("ether1", "172.16.1.2/30");
        n.set_ip("ether2", "172.16.2.1/30");
        n.bgp_as = Some(65100);
        n.bgp_router_id = Some("2.2.2.2".into());
        n.bgp_neighbors = vec![
            BgpNeighbor {
                peer_ip: "172.16.1.1".into(),
                remote_as: 65001,
                local_pref: 100,
                med: 0,
                description: "Customer HQ".into(),
                enabled: true,
            },
            BgpNeighbor {
                peer_ip: "172.16.2.2".into(),
                remote_as: 65002,
                local_pref: 100,
                med: 0,
                description: "Customer Branch".into(),
                enabled: true,
            },
        ];
    }
    if let Some(n) = lab.node_mut(r_br) {
        n.set_ip("ether1", "172.16.2.2/30");
        n.set_ip("ether2", "10.20.0.1/24");
        n.bgp_as = Some(65002);
        n.bgp_router_id = Some("3.3.3.3".into());
        n.bgp_networks = if solved { vec!["10.20.0.0/24".into()] } else { Vec::new() };
        n.bgp_neighbors = vec![BgpNeighbor {
            peer_ip: "172.16.2.1".into(),
            remote_as: if solved { 65100 } else { 65199 },
            local_pref: 100,
            med: 0,
            description: "To ISP Transit".into(),
            enabled: true,
        }];
    }
    if let Some(n) = lab.node_mut(srv_br) {
        n.set_ip("eth1", "10.20.0.50/24");
        n.default_gateway = Some("10.20.0.1".into());
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "inc-304-bgp-multi-as".into(),
        code: "INC-304".into(),
        title: "Peering eBGP Multi-AS Kantor Cabang Putus ke HQ".into(),
        level: "Hard (L3)".into(),
        summary: "Perbaiki konfigurasi neighbor eBGP dan network advertisement pada R-Branch agar rute 10.10.0.0/24 <-> 10.20.0.0/24 bertukar lewat AS 65100.".into(),
        guide_steps: vec![
            "1. Buka Net Services -> BGP untuk memeriksa status sesi peering pada R-HQ, R-ISP, dan R-Branch.".into(),
            "2. Temukan ketidakcocokan remote-AS pada neighbor R-Branch (172.16.2.1 seharusnya AS 65100).".into(),
            "3. Iklankan prefix LAN cabang 10.20.0.0/24 pada BGP R-Branch lalu uji ping PC-HQ -> SRV-Branch.".into(),
        ],
        hints: vec![
            "Periksa kolom status sesi BGP di Net Services -> BGP pada R-Branch dan R-ISP.".into(),
            "R-Branch mengonfigurasi remote-AS 65199 padahal R-ISP menggunakan AS 65100.".into(),
            "Setelah sesi BGP Established, tambahkan network 10.20.0.0/24 di R-Branch agar HQ belajar rute ke SRV-Branch.".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "inc304-c1".into(),
                title: "R-Branch memiliki minimal 1 sesi BGP Established".into(),
                kind: CheckKind::BgpEstablished { node: "R-Branch".into(), min_sessions: 1 },
            },
            LabCheckSpec {
                id: "inc304-c2".into(),
                title: "R-ISP memiliki 2 sesi BGP Established (HQ & Branch)".into(),
                kind: CheckKind::BgpEstablished { node: "R-ISP".into(), min_sessions: 2 },
            },
            LabCheckSpec {
                id: "inc304-c3".into(),
                title: "PC-HQ dapat ping SRV-Branch melewati transit eBGP".into(),
                kind: CheckKind::PingReachable { from: "PC-HQ".into(), to: "SRV-Branch".into() },
            },
        ],
        faults_count: 2,
    });
    lab.ticket = Some(TicketMetadata {
        ticket_id: "INC-304".into(),
        catalog_id: "inc-304-bgp-multi-as".into(),
        priority: TicketPriority::P1Critical,
        department: "WAN & Carrier Routing".into(),
        requester_name: "Bagas".into(),
        requester_role: "Core NetEng".into(),
        symptom_tag: "BGP Idle / Prefix Missing".into(),
        user_complaint: "Kantor cabang tidak bisa akses server HQ lewat transit ISP! Cek sesi BGP dan tabel prefix di R-Branch.".into(),
        constraints: vec![
            "Gunakan eBGP antar AS (jangan menambal dengan static route manual di R-ISP).".into(),
        ],
        sla_minutes: 30,
        recommended_tools: vec!["Net Services (BGP)".into(), "Console CLI".into(), "Packet Flow".into(), "Ping".into()],
        root_cause_options: vec![
            "Salah konfigurasi remote-AS (65199 vs 65100) dan prefix 10.20.0.0/24 belum diiklankan di R-Branch".into(),
            "OSPF Area mismatch antara R-HQ dan R-ISP".into(),
            "Firewall ACL pada R-ISP memblokir port TCP/179".into(),
        ],
        correct_root_cause_idx: 0,
        resolved: false,
        selected_root_cause_idx: None,
        revealed_hints: 0,
        elapsed_secs: 0.0,
        verify_attempts: 0,
        wrong_root_causes: 0,
        final_score: None,
    });

    lab.start_all();
    lab
}

/// INC-305: Proxmox VE VM 100 stopped + wrong gateway on vmbr0 bridge.
fn build_inc_305_proxmox_vlan_vm(solved: bool) -> Lab {
    let mut lab = Lab::empty(
        "inc-305-proxmox-vlan-vm".into(),
        "INC-305 · Proxmox VE VM Unreachable".into(),
        "KVM VM 100 (erp-web) pada PVE-Node1 berhenti dan salah gateway setelah migrasi bridge".into(),
    );
    lab.origin = LabOriginKind::Diagnosis;

    let pc = lab.add_node("PC-Admin".into(), NodeKind::Pc, 120.0, 220.0, 1, 64, 1);
    let r_core = lab.add_node("R-Core".into(), NodeKind::Router, 360.0, 220.0, 4, 256, 1);
    let sw = lab.add_node("SW-DC".into(), NodeKind::Switch, 590.0, 220.0, 8, 192, 1);
    let pve = lab.add_node("PVE-Node1".into(), NodeKind::Proxmox, 830.0, 220.0, 4, 4096, 4);

    lab.add_link(pc, "eth1".into(), r_core, "ether1".into());
    lab.add_link(r_core, "ether2".into(), sw, "ether1".into());
    lab.add_link(sw, "ether2".into(), pve, "eno1".into());

    if let Some(n) = lab.node_mut(pc) {
        n.set_ip("eth1", "10.10.1.10/24");
        n.default_gateway = Some("10.10.1.1".into());
    }
    if let Some(n) = lab.node_mut(r_core) {
        n.set_ip("ether1", "10.10.1.1/24");
        n.set_ip("ether2", "10.20.10.1/24");
    }
    if let Some(n) = lab.node_mut(pve) {
        n.set_ip("eno1", "10.20.10.10/24");
        n.default_gateway = Some("10.20.10.1".into());
        if let Some(br0) = n.proxmox.bridges.first_mut() {
            br0.ip_cidr = Some("10.20.10.10/24".into());
            br0.gateway = Some("10.20.10.1".into());
            br0.vlan_aware = true;
        }
        if let Some(vm100) = n.proxmox.guests.iter_mut().find(|g| g.vmid == 100) {
            vm100.name = "erp-web".into();
            vm100.ip_cidr = Some("10.20.10.100/24".into());
            vm100.gateway = Some(if solved { "10.20.10.1".into() } else { "10.20.10.254".into() });
            vm100.running = solved;
        }
        if let Some(ct101) = n.proxmox.guests.iter_mut().find(|g| g.vmid == 101) {
            ct101.name = "redis-cache".into();
            ct101.ip_cidr = Some("10.20.10.101/24".into());
            ct101.gateway = Some("10.20.10.1".into());
            ct101.running = true;
        }
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "inc-305-proxmox-vlan-vm".into(),
        code: "INC-305".into(),
        title: "VM Produksi Proxmox VE Tidak Dapat Diakses Kantor".into(),
        level: "Medium (L2)".into(),
        summary: "Nyalakan KVM VM 100 (erp-web) di PVE-Node1 dan perbaiki default gateway-nya ke 10.20.10.1 agar dapat berkomunikasi dengan PC-Admin.".into(),
        guide_steps: vec![
            "1. Double-click PVE-Node1 untuk membuka Proxmox VE Web UI (:8006) atau CLI (qm/pct).".into(),
            "2. Periksa status dan konfigurasi network KVM VM 100 (erp-web) — perbaiki gateway ke 10.20.10.1.".into(),
            "3. Jalankan VM 100 (`qm start 100` atau tombol Start) lalu uji ping dari guest ke PC-Admin.".into(),
        ],
        hints: vec![
            "Buka tab Guests di Proxmox Web UI pada PVE-Node1 — lihat status VM 100 (erp-web).".into(),
            "Selain dalam keadaan Stopped, default gateway VM 100 masih menunjuk ke 10.20.10.254 padahal R-Core adalah 10.20.10.1.".into(),
            "Jalankan 'qm set 100 --gw 10.20.10.1' dan 'qm start 100' pada Shell PVE-Node1 (atau lewat tombol Edit & Start di Web UI).".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "inc305-c1".into(),
                title: "KVM VM 100 (erp-web) di PVE-Node1 dalam status Running".into(),
                kind: CheckKind::ProxmoxGuestRunning { node: "PVE-Node1".into(), vmid: 100 },
            },
            LabCheckSpec {
                id: "inc305-c2".into(),
                title: "VM 100 (erp-web) dapat ping PC-Admin (10.10.1.10)".into(),
                kind: CheckKind::ProxmoxGuestPing {
                    node: "PVE-Node1".into(),
                    vmid: 100,
                    to: "PC-Admin".into(),
                },
            },
            LabCheckSpec {
                id: "inc305-c3".into(),
                title: "Zero IP/subnet addressing conflicts".into(),
                kind: CheckKind::NoAddressErrors,
            },
        ],
        faults_count: 2,
    });
    lab.ticket = Some(TicketMetadata {
        ticket_id: "INC-305".into(),
        catalog_id: "inc-305-proxmox-vlan-vm".into(),
        priority: TicketPriority::P2High,
        department: "Data Center & Virtualization".into(),
        requester_name: "Taufik".into(),
        requester_role: "SysAdmin".into(),
        symptom_tag: "VM Stopped / Gateway Wrong".into(),
        user_complaint: "Aplikasi ERP di VM 100 (PVE-Node1) tidak bisa diakses dari PC-Admin sejak migrasi storage tadi pagi!".into(),
        constraints: vec![
            "Pertahankan IP VM 100 pada 10.20.10.100/24 dan jangan matikan LXC 101 (redis-cache).".into(),
        ],
        sla_minutes: 20,
        recommended_tools: vec!["Proxmox Web UI".into(), "Console CLI (qm/pct)".into(), "Ping".into(), "VLSM / IPAM".into()],
        root_cause_options: vec![
            "KVM VM 100 berhenti (Stopped) dan gateway-nya salah arah ke 10.20.10.254 alih-alih 10.20.10.1".into(),
            "Host PVE-Node1 kehilangan IP manajemen pada vmbr0".into(),
            "Kabel antara R-Core dan SW-DC terputus".into(),
        ],
        correct_root_cause_idx: 0,
        resolved: false,
        selected_root_cause_idx: None,
        revealed_hints: 0,
        elapsed_secs: 0.0,
        verify_attempts: 0,
        wrong_root_causes: 0,
        final_score: None,
    });

    lab.start_all();
    lab
}

/// INC-306: FTTH GPON OLT Strict OMCI blocking unregistered ONU-Sub1.
fn build_inc_306_gpon_onu_auth(solved: bool) -> Lab {
    let mut lab = Lab::empty(
        "inc-306-gpon-onu-auth".into(),
        "INC-306 · FTTH ONU Unregistered (Strict OMCI)".into(),
        "Sinyal optik ONU-Sub1 sehat, namun OLT-POP1 dalam mode Strict OMCI sehingga ONU belum terotorisasi".into(),
    );
    lab.origin = LabOriginKind::Diagnosis;

    let bng = lab.add_node("BNG-Core".into(), NodeKind::Router, 110.0, 220.0, 4, 256, 1);
    let olt = lab.add_node("OLT-POP1".into(), NodeKind::Olt, 340.0, 220.0, 4, 256, 1);
    let spl = lab.add_node("SPL-ODP1".into(), NodeKind::Splitter, 570.0, 220.0, 4, 0, 1);
    let onu = lab.add_node("ONU-Sub1".into(), NodeKind::Onu, 780.0, 220.0, 2, 64, 1);
    let pc = lab.add_node("PC-Home".into(), NodeKind::Pc, 990.0, 220.0, 1, 64, 1);

    lab.add_link(bng, "ether1".into(), olt, "pon1".into());
    if let Some(l1) = lab.add_link(olt, "pon2".into(), spl, "opt1".into()) {
        if let Some(l) = lab.link_mut(l1) {
            l.fiber = true;
            l.fiber_cfg.length_km = 2.0;
        }
    }
    if let Some(l2) = lab.add_link(spl, "opt2".into(), onu, "lan1".into()) {
        if let Some(l) = lab.link_mut(l2) {
            l.fiber = true;
            l.fiber_cfg.length_km = 0.6;
        }
    }
    lab.add_link(onu, "lan2".into(), pc, "eth1".into());

    let onu_sn = lab.node(onu).map(|n| n.pon.serial_number.clone()).unwrap_or_default();
    if let Some(n) = lab.node_mut(bng) {
        n.set_ip("ether1", "172.30.0.1/30");
        n.static_routes.push(StaticRoute {
            dst_cidr: "100.64.10.0/24".into(),
            gateway: "172.30.0.2".into(),
            distance: 1,
            comment: "FTTH Subscriber Pool via OLT-POP1".into(),
        });
    }
    if let Some(n) = lab.node_mut(olt) {
        n.set_ip("pon1", "172.30.0.2/30");
        n.set_ip("pon2", "100.64.10.1/24");
        n.default_gateway = Some("172.30.0.1".into());
        n.pon.tx_power_dbm = 3.5;
        n.pon.enforce_provisioning = true;
        n.pon.vendor_profile = PonOltVendor::Huawei;
        if solved {
            n.pon.provisioned_onus.push(PonOnuProvision {
                ont_id: 1,
                serial_number: onu_sn,
                description: "Sub1-100M".into(),
                service_vlan: None,
                vlan_tagged_lan: false,
                line_profile: "100M-FTTH".into(),
                rate_limit_mbps: 100,
                enabled: true,
            });
        }
    }
    if let Some(n) = lab.node_mut(spl) {
        n.pon.splitter_ratio = "1:8".into();
    }
    if let Some(n) = lab.node_mut(pc) {
        n.set_ip("eth1", "100.64.10.25/24");
        n.default_gateway = Some("100.64.10.1".into());
    }

    lab.course = Some(CourseMetadata {
        catalog_id: "inc-306-gpon-onu-auth".into(),
        code: "INC-306".into(),
        title: "ONU Pelanggan FTTH Baru Gagal Online (Strict OMCI)".into(),
        level: "Medium (L2)".into(),
        summary: "Otorisasi ONU-Sub1 di OLT-POP1 menggunakan FTTH Optical Lab atau OLT CLI (ont add) dengan profil kecepatan >= 100 Mbps.".into(),
        guide_steps: vec![
            "1. Buka FTTH Optical Lab atau Console OLT-POP1 dan jalankan 'display ont autofind all' untuk melihat Serial Number ONU-Sub1.".into(),
            "2. Otorisasi ONU-Sub1 lewat tombol Authorize di FTTH Optical Lab atau CLI 'ont add <SN> rate 100'.".into(),
            "3. Uji ping & kecepatan dari PC-Home ke BNG-Core (100.64.10.1).".into(),
        ],
        hints: vec![
            "Sinyal optik Rx ONU-Sub1 sehat (-9 s/d -15 dBm), bukan fiber cut! Cek status AUTH di FTTH Optical Lab atau 'show onu'.".into(),
            "OLT-POP1 menggunakan mode Strict OMCI sehingga ONU-Sub1 masih berstatus Unregistered.".into(),
            "Klik Authorize ONU pada FTTH Optical Lab (atau jalankan 'ont add <SN> rate 100' di CLI OLT-POP1) dengan rate >= 50 Mbps.".into(),
        ],
        checks: vec![
            LabCheckSpec {
                id: "inc306-c1".into(),
                title: "ONU-Sub1 Online & terotorisasi di OLT-POP1".into(),
                kind: CheckKind::PonOnuOnline { onu: "ONU-Sub1".into() },
            },
            LabCheckSpec {
                id: "inc306-c2".into(),
                title: "PC-Home dapat ping BNG-Core (100.64.10.1)".into(),
                kind: CheckKind::PingReachable { from: "PC-Home".into(), to: "BNG-Core".into() },
            },
            LabCheckSpec {
                id: "inc306-c3".into(),
                title: "Throughput PC-Home -> BNG-Core minimal 50 Mbps".into(),
                kind: CheckKind::MinThroughputMbps {
                    from: "PC-Home".into(),
                    to: "BNG-Core".into(),
                    min_mbps: 50.0,
                },
            },
        ],
        faults_count: 1,
    });
    lab.ticket = Some(TicketMetadata {
        ticket_id: "INC-306".into(),
        catalog_id: "inc-306-gpon-onu-auth".into(),
        priority: TicketPriority::P2High,
        department: "ISP Access (FTTH GPON)".into(),
        requester_name: "Hendra".into(),
        requester_role: "Field Technician".into(),
        symptom_tag: "ONU Unregistered / No Data".into(),
        user_complaint: "Modem ONU-Sub1 sudah dipasang di rumah pelanggan, lampu PON nyala tapi tidak dapat akses ke BNG-Core (paket 100 Mbps).".into(),
        constraints: vec![
            "Tetap pertahankan mode Strict OMCI pada OLT-POP1 — otorisasi ONU melalui provisioning table.".into(),
        ],
        sla_minutes: 20,
        recommended_tools: vec!["FTTH Optical Lab".into(), "Console CLI (OLT)".into(), "Traffic Gen (iperf3)".into(), "Ping".into()],
        root_cause_options: vec![
            "ONU-Sub1 belum terdaftar/terotorisasi pada OLT-POP1 yang menjalankan kebijakan Strict OMCI".into(),
            "Kabel feeder fiber optik antara OLT-POP1 dan SPL-ODP1 putus (LOS)".into(),
            "Adaptor listrik ONU-Sub1 dalam keadaan mati (Dying Gasp)".into(),
        ],
        correct_root_cause_idx: 0,
        resolved: false,
        selected_root_cause_idx: None,
        revealed_hints: 0,
        elapsed_secs: 0.0,
        verify_attempts: 0,
        wrong_root_causes: 0,
        final_score: None,
    });

    lab.start_all();
    lab
}

/// L06: Healthy Enterprise Multi-AS BGP + DMZ Firewall & Internal DNS Blueprint.
fn build_l06_bgp_dmz_dns() -> Lab {
    let mut lab = build_inc_304_bgp_multi_as(true);
    lab.id = "l06-bgp-dmz-dns".into();
    lab.name = "L06 · Enterprise BGP + DMZ Firewall & DNS".into();
    lab.description = "Blueprint bersih eBGP 3-AS (65001 <-> 65100 <-> 65002) dilengkapi Firewall DMZ & Internal DNS".into();
    lab.origin = LabOriginKind::Learning;
    lab.ticket = None;
    if let Some(srv) = lab.node_by_name("SRV-Branch").map(|n| n.id) {
        if let Some(n) = lab.node_mut(srv) {
            n.dns_enabled = true;
            n.dns_records = vec![DnsRecord {
                hostname: "app.branch.local".into(),
                ip: "10.20.0.50".into(),
                record_type: "A".into(),
            }];
        }
    }
    if let Some(c) = &mut lab.course {
        c.catalog_id = "l06-bgp-dmz-dns".into();
        c.code = "L06".into();
        c.title = "Enterprise Multi-AS BGP + DMZ Firewall & DNS Lab".into();
        c.faults_count = 0;
        c.checks.push(LabCheckSpec {
            id: "l06-dns".into(),
            title: "PC-HQ dapat me-resolve app.branch.local -> 10.20.0.50".into(),
            kind: CheckKind::DnsResolves {
                from: "PC-HQ".into(),
                query: "app.branch.local".into(),
                expected_ip: "10.20.0.50".into(),
            },
        });
    }
    lab
}

/// L07: Healthy Proxmox VE Hypervisor + VLAN Bridges & VM/LXC Blueprint.
fn build_l07_proxmox_cluster() -> Lab {
    let mut lab = build_inc_305_proxmox_vlan_vm(true);
    lab.id = "l07-proxmox-cluster".into();
    lab.name = "L07 · Proxmox VE Hypervisor & VM/LXC Lab".into();
    lab.description = "Blueprint bersih Proxmox VE 8.3 dengan vmbr0/vmbr1, KVM VM 100 & LXC 101 aktif".into();
    lab.origin = LabOriginKind::Learning;
    lab.ticket = None;
    if let Some(pve_id) = lab.node_by_name("PVE-Node1").map(|n| n.id) {
        if let Some(p) = lab.node_mut(pve_id) {
            p.proxmox.bridges.push(ProxmoxBridge {
                name: "vmbr1".into(),
                bridge_ports: "eno2".into(),
                vlan_aware: true,
                ip_cidr: Some("10.20.20.10/24".into()),
                gateway: None,
                comment: "DMZ / Tenant VLAN Bridge".into(),
            });
        }
    }
    if let Some(c) = &mut lab.course {
        c.catalog_id = "l07-proxmox-cluster".into();
        c.code = "L07".into();
        c.title = "Proxmox VE Hypervisor + VLAN Bridges & VM/LXC Lab".into();
        c.faults_count = 0;
    }
    lab
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::sim::evaluate_lab_checks;

    #[test]
    fn all_incident_tickets_fail_when_broken_and_pass_when_solved() {
        let ticket_ids = [
            "inc-101-finance-printer",
            "inc-102-hrd-ip-conflict",
            "d01-cut-mask",
            "inc-201-creative-slow-download",
            "inc-202-guest-vlan-leak",
            "d02-ospf-mismatch",
            "inc-301-branch-failover",
            "inc-302-ftth-los",
            "inc-303-dmz-acl-dns",
            "inc-304-bgp-multi-as",
            "inc-305-proxmox-vlan-vm",
            "inc-306-gpon-onu-auth",
        ];

        for id in ticket_ids {
            let broken = try_build_catalog_lab(id, false)
                .unwrap_or_else(|| panic!("missing broken builder for {id}"));
            assert!(
                broken.ticket.is_some(),
                "ticket metadata missing for {id}"
            );
            let broken_res = evaluate_lab_checks(&broken);
            assert!(
                !broken_res.is_empty(),
                "expected automated checks for {id}"
            );
            assert!(
                broken_res.iter().any(|r| !r.passed),
                "broken ticket {id} unexpectedly passed all checks: {broken_res:?}"
            );

            let solved = try_build_catalog_lab(id, true)
                .unwrap_or_else(|| panic!("missing solved builder for {id}"));
            let solved_res = evaluate_lab_checks(&solved);
            for r in &solved_res {
                assert!(
                    r.passed,
                    "solved ticket {id} failed check '{}' ({}): {}",
                    r.title, r.id, r.detail
                );
            }
        }
    }

    #[test]
    fn multi_floor_blueprint_is_healthy_out_of_the_box() {
        for bp_id in ["tpl-3floor-office", "l06-bgp-dmz-dns", "l07-proxmox-cluster"] {
            let lab = try_build_catalog_lab(bp_id, false)
                .unwrap_or_else(|| panic!("missing blueprint {bp_id}"));
            if bp_id == "tpl-3floor-office" {
                assert_eq!(lab.floor_count(), 3);
            }
            let res = evaluate_lab_checks(&lab);
            assert!(!res.is_empty(), "blueprint {bp_id} should have checks");
            assert!(
                res.iter().all(|r| r.passed),
                "blueprint {bp_id} checks failed: {res:?}"
            );
        }
    }

    #[test]
    fn catalog_items_all_resolve_to_valid_builders() {
        let items = catalog_items();
        assert!(items.len() >= 10);
        for item in &items {
            assert!(
                try_build_catalog_lab(item.id, false).is_some(),
                "catalog item '{}' has no builder",
                item.id
            );
        }
    }
}
