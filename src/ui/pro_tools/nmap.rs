//! Pentest & Nmap Security Scanner engine and floating UI window.

use crate::domain::model::{Lab, LabMode, Node, NodeKind, NodeState, PacketProto};
use crate::domain::sim::{
    evaluate_firewall_acl, format_ipv4, parse_ipv4, simulate_ping, simulate_traceroute,
    trace_packet_flow, Ipv4Cidr,
};
use crate::ui::theme::{primary_button, soft_badge, subtle_button, ThemePalette};
use egui::{Color32, CornerRadius, Margin, RichText, Sense, Stroke};
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct NmapPreset {
    pub group: &'static str,
    pub label: &'static str,
    pub explain: &'static str,
    pub options: &'static str,
}

pub const NMAP_PRESETS: &[NmapPreset] = &[
    // Find hosts
    NmapPreset {
        group: "Find hosts",
        label: "Ping sweep",
        explain: "Discover alive hosts on a subnet without scanning ports.",
        options: "-sn",
    },
    NmapPreset {
        group: "Find hosts",
        label: "Traceroute",
        explain: "Find hosts and map L3 router hops along the path.",
        options: "-sn --traceroute",
    },
    NmapPreset {
        group: "Find hosts",
        label: "No-ping scan",
        explain: "Skip host discovery and scan ports even if ICMP is blocked.",
        options: "-Pn",
    },
    // Ports
    NmapPreset {
        group: "Ports",
        label: "Quick scan",
        explain: "Fast scan of the most common enterprise & office service ports.",
        options: "-F",
    },
    NmapPreset {
        group: "Ports",
        label: "Top 100 ports",
        explain: "Scan the top 100 TCP ports across target devices.",
        options: "--top-ports 100",
    },
    NmapPreset {
        group: "Ports",
        label: "UDP services",
        explain: "Probe common UDP services (DNS 53, DHCP 67, SNMP 161, SIP 5060).",
        options: "-sU",
    },
    // Services and systems
    NmapPreset {
        group: "Services & systems",
        label: "Service versions",
        explain: "Probe open ports to identify software banners and versions.",
        options: "-sV",
    },
    NmapPreset {
        group: "Services & systems",
        label: "MikroTik & Office audit",
        explain: "Check WinBox, SSH, Web, Printer 9100, SMB 445, RTSP 554, SIP 5060.",
        options: "-p 21,22,23,80,443,445,554,5060,4370,8291,9100 -sV",
    },
    NmapPreset {
        group: "Services & systems",
        label: "OS detection",
        explain: "Fingerprint operating systems and firmware families.",
        options: "-O -sV",
    },
    NmapPreset {
        group: "Services & systems",
        label: "Aggressive audit",
        explain: "Full OS detection, version banners, and security risk hints.",
        options: "-A",
    },
    // Firewalls
    NmapPreset {
        group: "Firewalls",
        label: "ACK firewall probe",
        explain: "Map stateful firewall filtering rules on routers/firewalls.",
        options: "-sA",
    },
];

#[derive(Debug, Clone)]
pub struct NmapHostSummary {
    pub label: String,
    pub open_ports: Vec<String>,
}

pub struct NmapProState {
    pub open: bool,
    pub source_node_id: Option<u32>,
    pub selected_options: String,
    pub target_input: String,
    pub command_line: String,
    pub explain_text: String,
    pub output_lines: Vec<String>,
    pub host_summaries: Vec<NmapHostSummary>,
}

impl Default for NmapProState {
    fn default() -> Self {
        Self {
            open: false,
            source_node_id: None,
            selected_options: "-p 21,22,23,80,443,445,554,5060,4370,8291,9100 -sV".to_string(),
            target_input: String::new(),
            command_line: "nmap -F ".to_string(),
            explain_text:
                "Pick a Ready Scan preset on the left and a Target chip above, then click Run."
                    .to_string(),
            output_lines: Vec::new(),
            host_summaries: Vec::new(),
        }
    }
}

/// Returns realistic open ports & banners for any device in the lab!
fn device_exposed_services(node: &Node) -> Vec<(u16, &'static str, &'static str, &'static str)> {
    match node.kind {
        NodeKind::Router => vec![
            (22, "tcp", "ssh", "MikroTik RouterOS SSH 7.x"),
            (80, "tcp", "http", "MikroTik WebFig httpd"),
            (8291, "tcp", "winbox", "MikroTik WinBox management"),
            (8728, "tcp", "api", "RouterOS API"),
        ],
        NodeKind::Firewall => vec![
            (22, "tcp", "ssh", "OpenSSH 9.6 (Firewall Admin)"),
            (443, "tcp", "https", "OPNsense / pfSense WebGUI"),
        ],
        NodeKind::WifiAp => vec![
            (22, "tcp", "ssh", "Dropbear SSH (OpenWrt)"),
            (80, "tcp", "http", "LuCI Wireless Web Admin"),
        ],
        NodeKind::Server => vec![
            (22, "tcp", "ssh", "OpenSSH 9.6p1 Ubuntu 24.04"),
            (80, "tcp", "http", "nginx 1.24.0"),
            (443, "tcp", "https", "nginx TLS 1.3"),
        ],
        NodeKind::Proxmox => vec![
            (22, "tcp", "ssh", "OpenSSH 9.6p1 Debian (PVE)"),
            (111, "tcp", "rpcbind", "RPC Portmapper (NFS/Cluster)"),
            (3128, "tcp", "spiceproxy", "Proxmox SPICE Console Proxy"),
            (8006, "tcp", "proxmox-ve", "Proxmox VE 8.3 HTTPS Web UI"),
        ],
        NodeKind::Pc => vec![(22, "tcp", "ssh", "OpenSSH Workstation")],
        NodeKind::Printer => vec![
            (80, "tcp", "http", "JetDirect Printer Web Admin"),
            (631, "tcp", "ipp", "CUPS / IPP Print Service"),
            (9100, "tcp", "jetdirect", "HP JetDirect RAW Print Socket"),
        ],
        NodeKind::Nas => vec![
            (80, "tcp", "http", "LabNAS Web & Upload API"),
            (445, "tcp", "microsoft-ds", "Samba 4.19 SMBv3 Shares"),
            (2049, "tcp", "nfs", "NFSv4 Office File Share"),
        ],
        NodeKind::IpCamera => vec![
            (80, "tcp", "http", "ONVIF IP Camera Web UI"),
            (554, "tcp", "rtsp", "H.265 Live Video Stream (rtsp)"),
            (8000, "tcp", "onvif", "Camera Control & Motion API"),
        ],
        NodeKind::IpPhone => vec![
            (80, "tcp", "http", "VoIP Desk Phone Web Config"),
            (5060, "udp", "sip", "SIP VoIP Signaling"),
        ],
        NodeKind::Fingerprint => vec![
            (80, "tcp", "http", "Biometric Attendance Web Portal"),
            (4370, "tcp", "adms", "ZKTeco / BioTime Push Sync"),
        ],
        NodeKind::Olt => vec![
            (22, "tcp", "ssh", "GPON OLT CLI"),
            (23, "tcp", "telnet", "GPON OLT Telnet (Warning: plaintext)"),
            (80, "tcp", "http", "OLT Web NMS"),
        ],
        NodeKind::Onu => vec![(80, "tcp", "http", "ONU Subscriber Web UI")],
        _ => Vec::new(),
    }
}

fn parse_nmap_port_spec(spec: &str) -> HashSet<u16> {
    let mut ports = HashSet::new();
    for item in spec.split(',') {
        let part = item
            .trim()
            .trim_start_matches("T:")
            .trim_start_matches("U:");
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                let lo = start.min(end);
                let hi = start.max(end).min(lo.saturating_add(4096));
                for p in lo..=hi {
                    ports.insert(p);
                }
            }
        } else if let Ok(p) = part.parse::<u16>() {
            ports.insert(p);
        }
    }
    ports
}

pub fn run_lab_nmap_scan(
    lab: &Lab,
    source_node_id: Option<u32>,
    command: &str,
) -> (Vec<String>, Vec<NmapHostSummary>) {
    let mut out = vec![
        format!("$ {command}"),
        "Starting Lab-ing Nmap 7.95 Security Audit".to_string(),
    ];
    let mut summaries = Vec::new();

    let tokens: Vec<&str> = command.split_whitespace().collect();
    let mut is_ping_only = false;
    let mut is_ack = false;
    let mut show_versions = false;
    let mut show_os = false;
    let mut udp_only = false;
    let mut no_ping = false;
    let mut fast_mode = false;
    let mut do_traceroute = false;
    let mut aggressive = false;
    let mut explicit_ports: Option<HashSet<u16>> = None;
    let mut top_ports: Option<usize> = None;
    let mut positional: Vec<&str> = Vec::new();

    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if i == 0 && tok.eq_ignore_ascii_case("nmap") {
            i += 1;
            continue;
        }
        match tok {
            "-sn" => is_ping_only = true,
            "-sA" => is_ack = true,
            "-sV" => show_versions = true,
            "-O" => {
                show_os = true;
                show_versions = true;
            }
            "-A" => {
                aggressive = true;
                show_os = true;
                show_versions = true;
            }
            "-sU" => udp_only = true,
            "-Pn" => no_ping = true,
            "-F" => fast_mode = true,
            "--traceroute" => do_traceroute = true,
            "-p" => {
                if let Some(&spec) = tokens.get(i + 1) {
                    explicit_ports = Some(parse_nmap_port_spec(spec));
                    i += 2;
                    continue;
                }
            }
            "--top-ports" => {
                if let Some(&n_str) = tokens.get(i + 1) {
                    top_ports = n_str.parse::<usize>().ok();
                    i += 2;
                    continue;
                }
            }
            other if other.starts_with("-p") && other.len() > 2 => {
                explicit_ports = Some(parse_nmap_port_spec(&other[2..]));
            }
            other if other.starts_with('-') => {}
            target => positional.push(target),
        }
        i += 1;
    }

    let target_tok = positional.last().copied().unwrap_or("");
    if target_tok.is_empty() {
        out.push(
            "Error: Specify a target IP, device name, or subnet (e.g. 192.168.10.0/24)."
                .to_string(),
        );
        return (out, summaries);
    }

    // Collect matching target nodes (either by CIDR subnet, exact IP, or node name)
    let cidr_filter = Ipv4Cidr::parse(target_tok);
    let ip_filter = parse_ipv4(target_tok);
    let mut targets: Vec<(&Node, String)> = Vec::new();

    for n in &lab.nodes {
        if let Some(ip_str) = n.first_ip() {
            let matched = if let Some(c) = cidr_filter {
                parse_ipv4(&ip_str).map(|ip| c.contains(ip)).unwrap_or(false)
            } else if let Some(exact) = ip_filter {
                parse_ipv4(&ip_str) == Some(exact)
            } else {
                n.name.eq_ignore_ascii_case(target_tok)
            };
            if matched {
                targets.push((n, ip_str));
            }
        } else if n.name.eq_ignore_ascii_case(target_tok) {
            targets.push((n, "unassigned".to_string()));
        }
    }

    if targets.is_empty() {
        out.push(format!(
            "Note: No lab device matched '{target_tok}'. Assign IPv4 addresses or click a Target chip above."
        ));
        return (out, summaries);
    }

    const FAST_COMMON_PORTS: &[u16] = &[
        21, 22, 23, 53, 80, 443, 445, 554, 631, 4370, 5060, 8006, 8291, 9100,
    ];

    let mut hosts_up = 0usize;
    for (node, ip_str) in targets {
        if node.state != NodeState::Running {
            out.push(format!(
                "Nmap scan report for {} ({ip_str}) [host down — powered off]",
                node.name
            ));
            continue;
        }
        // Check L3 reachability if in Simulation mode and a source scanner node was picked (unless -Pn)
        if !no_ping && lab.mode == LabMode::Simulation {
            if let Some(src_id) = source_node_id {
                if src_id != node.id && ip_str != "unassigned" {
                    let ping = simulate_ping(lab, src_id, &ip_str, 1);
                    if !ping.success {
                        out.push(format!(
                            "Nmap scan report for {} ({ip_str}) [unreachable from scanner]",
                            node.name
                        ));
                        continue;
                    }
                }
            }
        }

        hosts_up += 1;
        out.push(String::new());
        out.push(format!("Nmap scan report for {} ({ip_str})", node.name));
        out.push(if no_ping {
            "Host is assumed up (-Pn).".to_string()
        } else {
            "Host is up (0.0018s latency).".to_string()
        });

        let mut host_ports = Vec::new();
        if !is_ping_only {
            let mut services = device_exposed_services(node);
            if let Some(limit) = top_ports {
                services.truncate(limit);
            }
            out.push("PORT      STATE     SERVICE       VERSION".to_string());
            let mut any_port = false;
            let dst_ip_u32 = parse_ipv4(&ip_str).unwrap_or(0);
            for (port, proto, svc, banner) in services {
                if let Some(ref wanted) = explicit_ports {
                    if !wanted.contains(&port) {
                        continue;
                    }
                } else if fast_mode && !FAST_COMMON_PORTS.contains(&port) {
                    continue;
                }
                if udp_only && proto != "udp" {
                    continue;
                }
                if !udp_only && proto == "udp" {
                    let explicitly_asked = explicit_ports
                        .as_ref()
                        .map(|s| s.contains(&port))
                        .unwrap_or(false);
                    if !explicitly_asked {
                        continue;
                    }
                }
                let pproto = if proto == "udp" {
                    PacketProto::Udp
                } else {
                    PacketProto::Tcp
                };
                let acl_blocked = if lab.mode == LabMode::Simulation && ip_str != "unassigned" {
                    if let Some(src_id) = source_node_id {
                        if src_id != node.id {
                            !trace_packet_flow(lab, src_id, &ip_str, pproto, Some(port)).delivered
                        } else {
                            !evaluate_firewall_acl(node, dst_ip_u32, dst_ip_u32, pproto, Some(port))
                                .is_allowed()
                        }
                    } else {
                        !evaluate_firewall_acl(node, 0, dst_ip_u32, pproto, Some(port)).is_allowed()
                    }
                } else {
                    false
                };

                let state = if acl_blocked {
                    "filtered"
                } else if is_ack {
                    if node.kind == NodeKind::Firewall {
                        "filtered"
                    } else {
                        "unfiltered"
                    }
                } else {
                    "open"
                };
                any_port = true;
                let ver_col = if show_versions { banner } else { "" };
                out.push(format!(
                    "{:<9} {:<9} {:<13} {}",
                    format!("{port}/{proto}"),
                    state,
                    svc,
                    ver_col
                ));
                if state == "open" {
                    host_ports.push(format!("{port}/{proto} {svc}"));
                }
            }
            if !any_port {
                out.push("All scanned ports on this host are closed or filtered.".to_string());
            }
            if show_os {
                out.push(format!(
                    "OS details: {} ({})",
                    node.kind.label(),
                    if node.os_version.is_empty() {
                        "Embedded"
                    } else {
                        &node.os_version
                    }
                ));
            }
            if aggressive {
                if node.kind == NodeKind::Olt {
                    out.push(
                        "|_security-hint: Telnet (23/tcp) is exposed in plaintext — disable telnet & use SSH!"
                            .to_string(),
                    );
                } else if node.kind == NodeKind::Printer {
                    out.push(
                        "|_security-hint: JetDirect 9100/tcp open without auth — isolate printer in dedicated VLAN."
                            .to_string(),
                    );
                } else if node.kind == NodeKind::IpCamera {
                    out.push(
                        "|_security-hint: RTSP 554/tcp open — restrict CCTV VLAN access to NVR/NAS only."
                            .to_string(),
                    );
                }
            }
        }

        if do_traceroute && lab.mode == LabMode::Simulation {
            if let Some(src_id) = source_node_id {
                if src_id != node.id && ip_str != "unassigned" {
                    let tr = simulate_traceroute(lab, src_id, &ip_str);
                    out.push("TRACEROUTE:".to_string());
                    for (idx, h) in tr.hops.iter().enumerate() {
                        out.push(format!(
                            "  {}  {:.1} ms  {} ({})",
                            idx + 1,
                            h.rtt_ms,
                            h.node_name,
                            h.ip
                        ));
                    }
                }
            }
        }

        summaries.push(NmapHostSummary {
            label: format!("{} ({ip_str})", node.name),
            open_ports: host_ports,
        });
    }

    out.push(String::new());
    out.push(format!("Nmap done: {hosts_up} host(s) up."));
    (out, summaries)
}

pub(super) fn render_nmap_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &Lab,
    nmap: &mut NmapProState,
) {
    if !nmap.open {
        return;
    }
    let mut open = nmap.open;
    let src_name = nmap
        .source_node_id
        .and_then(|id| lab.node(id).map(|n| n.name.clone()))
        .unwrap_or_else(|| "Lab Scanner".to_string());

    // Collect lab subnets & device target chips
    let mut subnets: Vec<String> = Vec::new();
    let mut seen_nets: HashSet<String> = HashSet::new();
    let mut devices: Vec<(String, String)> = Vec::new();
    for n in &lab.nodes {
        if let Some(cidr_str) = n.interfaces.first().and_then(|i| i.ip_cidr.as_deref()) {
            if let Some(c) = Ipv4Cidr::parse(cidr_str) {
                let net = format!("{}/{}", format_ipv4(c.network()), c.prefix);
                if seen_nets.insert(net.clone()) {
                    subnets.push(net);
                }
            }
        }
        if let Some(ip) = n.first_ip() {
            devices.push((n.name.clone(), ip));
        }
    }

    egui::Window::new(format!("Nmap Security Scanner — {src_name}"))
        .id(egui::Id::new("pro_nmap_win"))
        .open(&mut open)
        .collapsible(false)
        .default_size([780.0, 500.0])
        .min_width(620.0)
        .resizable(true)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                soft_badge(ui, p, "NMAP SCANNER", p.primary);
                ui.label(
                    RichText::new(if lab.mode == LabMode::Simulation {
                        "ACL-aware lab topology port audit (honors Firewall rules)."
                    } else {
                        "Real VM / Docker topology audit — run real 'nmap' in a Kali/Ubuntu terminal for live packet scans."
                    })
                    .size(11.5)
                    .color(p.fg_muted),
                );
            });
            ui.separator();

            ui.columns(2, |cols| {
                // Left column: Categorized Ready Scans
                cols[0].label(RichText::new("READY SCANS").size(10.5).strong().color(p.fg_dim));
                egui::ScrollArea::vertical()
                    .id_salt("nmap_presets_scroll")
                    .max_height(410.0)
                    .show(&mut cols[0], |ui| {
                        let mut last_group = "";
                        for pr in NMAP_PRESETS {
                            if pr.group != last_group {
                                last_group = pr.group;
                                let gcol = match pr.group {
                                    "Find hosts" => p.primary,
                                    "Ports" => p.accent,
                                    "Services & systems" => p.violet,
                                    _ => p.warn,
                                };
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(pr.group.to_uppercase())
                                        .size(10.0)
                                        .strong()
                                        .color(gcol),
                                );
                            }
                            let selected = nmap.selected_options == pr.options;
                            let resp = egui::Frame::new()
                                .fill(if selected {
                                    p.tint(p.primary, 26)
                                } else {
                                    p.bg_elev_2
                                })
                                .stroke(Stroke::new(
                                    1.0_f32,
                                    if selected { p.primary } else { p.border },
                                ))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::symmetric(8, 5))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.label(RichText::new(pr.label).strong().size(12.0));
                                    ui.label(RichText::new(pr.explain).size(10.5).color(p.fg_dim));
                                    ui.label(
                                        RichText::new(format!("nmap {}", pr.options))
                                            .monospace()
                                            .size(10.5)
                                            .color(p.readable_accent(p.info)),
                                    );
                                })
                                .response
                                .interact(Sense::click());
                            if resp.clicked() {
                                nmap.selected_options = pr.options.to_string();
                                nmap.explain_text = pr.explain.to_string();
                                nmap.command_line =
                                    format!("nmap {} {}", nmap.selected_options, nmap.target_input)
                                        .trim()
                                        .to_string();
                            }
                        }
                    });

                // Right column: Target chips + Command + Coloured Nmap Output
                cols[1].label(
                    RichText::new("TARGETS (CLICK TO SELECT)")
                        .size(10.5)
                        .strong()
                        .color(p.fg_dim),
                );
                cols[1].horizontal_wrapped(|ui| {
                    for net in &subnets {
                        if subtle_button(ui, p, net, nmap.target_input == *net).clicked() {
                            nmap.target_input = net.clone();
                            nmap.command_line =
                                format!("nmap {} {}", nmap.selected_options, nmap.target_input)
                                    .trim()
                                    .to_string();
                        }
                    }
                    for (nm, ip) in &devices {
                        let lbl = format!("{nm} ({ip})");
                        if subtle_button(ui, p, &lbl, nmap.target_input == *ip).clicked() {
                            nmap.target_input = ip.clone();
                            nmap.command_line =
                                format!("nmap {} {}", nmap.selected_options, nmap.target_input)
                                    .trim()
                                    .to_string();
                        }
                    }
                    if subnets.is_empty() && devices.is_empty() {
                        ui.label(
                            RichText::new(
                                "Assign IPv4 addresses to devices (or type a device name) to scan.",
                            )
                            .size(11.0)
                            .color(p.fg_dim),
                        );
                    }
                });

                cols[1].add_space(6.0);
                let mut trigger_run = false;
                cols[1].horizontal(|ui| {
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut nmap.command_line)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(ui.available_width() - 68.0),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        trigger_run = true;
                    }
                    if primary_button(ui, p, "Run").clicked() {
                        trigger_run = true;
                    }
                });
                if trigger_run {
                    let (lines, sums) =
                        run_lab_nmap_scan(lab, nmap.source_node_id, &nmap.command_line);
                    nmap.output_lines = lines;
                    nmap.host_summaries = sums;
                }

                cols[1].label(RichText::new(&nmap.explain_text).size(11.0).color(p.fg_dim));

                // Parsed Host Summary Badges
                if !nmap.host_summaries.is_empty() {
                    cols[1].add_space(4.0);
                    cols[1].horizontal_wrapped(|ui| {
                        for h in &nmap.host_summaries {
                            egui::Frame::new()
                                .fill(p.bg_elev_2)
                                .stroke(Stroke::new(1.0_f32, p.border))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::symmetric(8, 5))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(&h.label)
                                            .monospace()
                                            .strong()
                                            .size(11.0)
                                            .color(p.readable_accent(p.primary)),
                                    );
                                    if h.open_ports.is_empty() {
                                        ui.label(
                                            RichText::new("Host Up")
                                                .size(10.0)
                                                .color(p.readable_accent(p.accent)),
                                        );
                                    } else {
                                        ui.label(
                                            RichText::new(h.open_ports.join(" · "))
                                                .monospace()
                                                .size(10.0)
                                                .color(p.readable_accent(p.accent)),
                                        );
                                    }
                                });
                        }
                    });
                }

                cols[1].add_space(6.0);
                egui::Frame::new()
                    .fill(Color32::from_rgb(0x0B, 0x0F, 0x17))
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(10))
                    .show(&mut cols[1], |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("nmap_out_scroll")
                            .max_height(250.0)
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                if nmap.output_lines.is_empty() {
                                    ui.label(
                                        RichText::new(
                                            "Ready — select a scan preset and target, then press Run.",
                                        )
                                        .monospace()
                                        .size(11.5)
                                        .color(p.fg_dim),
                                    );
                                } else {
                                    for line in &nmap.output_lines {
                                        let col = if line.starts_with("Nmap scan report") {
                                            Color32::from_rgb(0x60, 0xA5, 0xFA)
                                        } else if line.contains(" open ") {
                                            Color32::from_rgb(0x4A, 0xDE, 0x80)
                                        } else if line.contains(" filtered ")
                                            || line.contains("security-hint")
                                        {
                                            Color32::from_rgb(0xFB, 0xBF, 0x24)
                                        } else {
                                            Color32::from_rgb(0xD7, 0xDD, 0xE8)
                                        };
                                        ui.label(
                                            RichText::new(line)
                                                .monospace()
                                                .size(11.5)
                                                .color(col),
                                        );
                                    }
                                }
                            });
                    });
            });
        });
    nmap.open = open;
}
