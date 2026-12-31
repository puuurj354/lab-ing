//! Interactive RouterOS, Linux, and FTTH GPON OLT CLI command interpreter.

use crate::domain::model::*;
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use std::cmp::Ordering;
#[allow(unused_imports)]
use std::collections::{BTreeMap, BinaryHeap, HashSet, VecDeque};

/// Executes an interactive console command on a node and returns output lines.
pub fn execute_console_command(lab: &mut Lab, node_id: u32, raw_cmd: &str) -> Vec<String> {
    let cmd = raw_cmd.trim();
    if cmd.is_empty() {
        return Vec::new();
    }
    let Some(node_snapshot) = lab.node(node_id).cloned() else {
        return vec!["Error: device no longer exists.".to_string()];
    };
    if node_snapshot.state != NodeState::Running {
        return vec!["Device is powered off. Start the lab or power on this node first.".to_string()];
    }

    let lower = cmd.to_lowercase();
    let tokens: Vec<&str> = cmd.split_whitespace().collect();

    if lower == "help" || lower == "?" {
        if node_snapshot.kind == NodeKind::Proxmox {
            return vec![
                "Available Proxmox VE 8.3 Hypervisor commands:".to_string(),
                "  pveversion                                       Show Proxmox VE & kernel version".to_string(),
                "  qm list                                          List KVM virtual machines".to_string(),
                "  qm start|stop|destroy|config <vmid>              Manage a KVM VM".to_string(),
                "  qm create <vmid> --name <n> [--memory <mb>] [--cores <c>] [--bridge <vmbr>] [--ip <cidr>] [--vlan <id>]".to_string(),
                "  qm set <vmid> --ip <cidr> | --bridge <vmbr> | --vlan <id|none> | --memory <mb> | --cores <c>".to_string(),
                "  qm guest exec <vmid> -- ping <target>            Run ping from inside a running VM".to_string(),
                "  pct list | start|stop|destroy|config|create|set  Manage LXC containers".to_string(),
                "  pct exec <ctid> -- ping <target>                 Run ping from inside a running LXC".to_string(),
                "  brctl show  |  ip link                           Show Linux bridges (vmbr0..), VLAN-aware & tap ports".to_string(),
                "  pvesm status                                     Show storage pool usage (local, local-lvm)".to_string(),
                "  pvesh get /nodes/<name>/status                   Show hypervisor CPU/RAM/guest metrics".to_string(),
                "  show ip | ip <addr>/<mask> [gw] | ip dhcp        Configure management IP (syncs vmbr0 <-> eno1)".to_string(),
                "  ping <ip|node|vm> | trace <target> | nslookup    Network diagnostics".to_string(),
            ];
        }
        if node_snapshot.kind.is_fiber_device() {
            return vec![
                format!(
                    "Available {} GPON commands ({}):",
                    node_snapshot.kind.label(),
                    node_snapshot.pon.vendor_profile.label()
                ),
                "  show onu  |  display ont info                     List ONUs, Auth, VLAN, Rate & Rx power".to_string(),
                "  show autofind  |  display ont autofind all        Discover ONUs on PON tree".to_string(),
                "  show service-port                                 List provisioned ONU VLANs & speed caps".to_string(),
                "  ont add <sn> [vlan <vid>] [rate <mbps>] [tagged]  Authorize ONU + map Service VLAN (PPPoE/L2)".to_string(),
                "  ont set <sn|id> vlan <vid|none> | rate <mbps> | enable | disable | tagged | untagged".to_string(),
                "  ont delete <sn|id>                                De-authorize ONU".to_string(),
                "  service-port vlan <vid> ont <sn|id>               Bind Service VLAN to an ONU".to_string(),
                "  olt auth strict | open                            Require OMCI ONU authorization or auto-pass".to_string(),
                "  olt vendor huawei|zte|vsol|generic                Switch OLT vendor profile".to_string(),
                "  show optical  |  show pon  |  pon tx-power <dBm>  Optical power budget & TX level".to_string(),
                "  ip address print  |  ping <ip|node>               Management IP & reachability".to_string(),
            ];
        }
        return if node_snapshot.kind.is_endpoint() {
            vec![
                format!("Available {} commands:", node_snapshot.kind.label()),
                "  status                     Show hardware & service status".to_string(),
                "  show ip                    Show interface IP & gateway".to_string(),
                "  ip <addr>/<mask> [gw]      Configure static IPv4 & gateway".to_string(),
                "  ip dhcp                    Request IP from connected router DHCP".to_string(),
                "  ping <ip|node>             Send 4 ICMP echo requests".to_string(),
                "  trace <ip|node>            Trace L3 hops to destination".to_string(),
                "  route                      Show routing table".to_string(),
                "  arp                        Show neighbors on local segment".to_string(),
                "  web <host>                 HTTP GET test page".to_string(),
                "  clear                      Clear console".to_string(),
            ]
        } else {
            vec![
                "Available RouterOS-style commands:".to_string(),
                "  interface print                                  List all ports".to_string(),
                "  interface disable <port> / enable <port>         Admin down/up port".to_string(),
                "  ip address print                                 Show IPv4 addresses".to_string(),
                "  ip address add address=<ip/mask> interface=<if>  Assign IP".to_string(),
                "  ip address remove <interface>                    Clear IP".to_string(),
                "  ip route print                                   Show routing table".to_string(),
                "  ip route add dst-address=<net> gateway=<ip>      Add static route".to_string(),
                "  routing ospf enable / disable                    Toggle OSPF".to_string(),
                "  routing ospf set area=<0.0.0.0>                  Set OSPF area".to_string(),
                "  routing ospf neighbor print                      List OSPF neighbors".to_string(),
                "  system identity set name=<name>                  Rename router".to_string(),
                "  system resource print                            CPU / RAM / OS info".to_string(),
                "  ping <ip|node>  |  traceroute <ip|node>          Network tests".to_string(),
                "  export                                           Dump running config".to_string(),
            ]
        };
    }

    // Ping / traceroute / DNS lookup work on all devices
    if tokens
        .first()
        .map(|s| s.eq_ignore_ascii_case("nslookup") || s.eq_ignore_ascii_case("dig"))
        .unwrap_or(false)
    {
        if tokens.len() < 2 {
            return vec!["Usage: nslookup <hostname>".to_string()];
        }
        let summary = compute_routing_summary(lab);
        let res = resolve_dns_for_node(lab, &summary, node_id, tokens[1]);
        let mut out = Vec::new();
        if let (Some(sn), Some(sip)) = (&res.server_name, &res.server_ip) {
            out.push(format!("Server:   {sn} ({sip})"));
        }
        if let Some(err) = res.error {
            out.push(format!("Error:    {err}"));
        } else if let Some(ip) = res.resolved_ip {
            for hop in &res.cname_chain {
                out.push(format!("CNAME:    {hop}"));
            }
            out.push(format!("Name:     {}", res.query));
            out.push(format!("Address:  {ip}"));
        }
        return out;
    }
    if tokens.first().map(|s| s.eq_ignore_ascii_case("ping")).unwrap_or(false) {
        if tokens.len() < 2 {
            return vec!["Usage: ping <ip-or-node-name>".to_string()];
        }
        return simulate_ping(lab, node_id, tokens[1], 4).lines;
    }
    if tokens
        .first()
        .map(|s| s.eq_ignore_ascii_case("trace") || s.eq_ignore_ascii_case("traceroute"))
        .unwrap_or(false)
    {
        if tokens.len() < 2 {
            return vec!["Usage: traceroute <ip-or-node-name>".to_string()];
        }
        let tr = simulate_traceroute(lab, node_id, tokens[1]);
        let mut out = vec![format!("traceroute to {} ({}), 16 hops max", tr.to_name, tr.target_ip)];
        if tr.hops.is_empty() {
            out.push(" 1  * * * (no route to host)".to_string());
        } else {
            for (i, h) in tr.hops.iter().enumerate() {
                out.push(format!(" {:>2}  {:<15} ({})  {:.1} ms", i + 1, h.ip, h.node_name, h.rtt_ms));
            }
            if !tr.reached {
                out.push(format!(" {:>2}  * * * (destination unreachable)", tr.hops.len() + 1));
            }
        }
        return out;
    }

    // GPON / FTTH OLT & ONU CLI commands (works in both Simulation and Real VM canvases!)
    if node_snapshot.kind.is_fiber_device() {
        if let Some(out) = execute_pon_cli(lab, node_id, &node_snapshot, &tokens, &lower) {
            return out;
        }
    }

    // Endpoint-specific commands
    if node_snapshot.kind == NodeKind::Proxmox {
        if let Some(pve_out) = execute_proxmox_cli(lab, node_id, &tokens, &lower) {
            return pve_out;
        }
    }

    if node_snapshot.kind.is_endpoint() {
        if lower == "status" || lower == "info" {
            let ip_str = node_snapshot
                .first_ip()
                .unwrap_or_else(|| "unassigned (run 'ip dhcp' or 'ip <cidr>')".to_string());
            let mut out = vec![
                format!("DEVICE:   {} ({})", node_snapshot.name, node_snapshot.kind.label()),
                format!("FIRMWARE: {}", node_snapshot.os_version),
                format!("LAN IP:   {ip_str}"),
            ];
            match node_snapshot.kind {
                NodeKind::Printer => {
                    out.push("SERVICES: JetDirect RAW (TCP 9100), Web Admin (TCP 80)".to_string());
                    out.push("TIP:      Double-click device to open Printer Control Panel.".to_string());
                }
                NodeKind::Nas => {
                    out.push("SERVICES: HTTP File Server (TCP 80), SMBv3 (TCP 445), RAID-5".to_string());
                    out.push("TIP:      Double-click device to open NAS Storage Manager.".to_string());
                }
                NodeKind::IpCamera => {
                    out.push("SERVICES: RTSP Stream (TCP 554), ONVIF/HTTP (TCP 80)".to_string());
                    out.push("TIP:      Double-click device to open Live CCTV Feed & PTZ.".to_string());
                }
                NodeKind::IpPhone => {
                    out.push("SERVICES: SIP VoIP (UDP 5060), PC Pass-through (eth2)".to_string());
                    out.push("TIP:      Double-click device to open VoIP Desk Phone dialpad.".to_string());
                }
                NodeKind::Fingerprint => {
                    out.push("SERVICES: Biometric Sync (TCP 4370 / HTTP 80), Door Relay".to_string());
                    out.push("TIP:      Double-click device to open Attendance & Access Terminal.".to_string());
                }
                _ => out.push("STATUS:   Online".to_string()),
            }
            return out;
        }
        if lower == "show ip" || lower == "ip" || lower == "ifconfig" {
            let mut out = vec![format!("HOST: {} ({})", node_snapshot.name, node_snapshot.os_version)];
            for iface in &node_snapshot.interfaces {
                let ip = iface.ip_cidr.as_deref().unwrap_or("unassigned");
                out.push(format!("  {:<6} IP: {:<18} MAC: {}  [{}]", iface.name, ip, iface.mac, if iface.enabled { "UP" } else { "DOWN" }));
            }
            out.push(format!(
                "  GATEWAY: {}",
                node_snapshot.default_gateway.as_deref().unwrap_or("none")
            ));
            return out;
        }
        if lower == "ip dhcp" {
            return run_pc_dhcp(lab, node_id);
        }
        if tokens.first().map(|s| s.eq_ignore_ascii_case("ip")).unwrap_or(false)
            && (2..=3).contains(&tokens.len())
            && (tokens[1].contains('.') || tokens[1].contains('/'))
        {
            if Ipv4Cidr::parse(tokens[1]).is_none() {
                return vec![format!("Invalid CIDR address '{}'. Example: ip 192.168.10.10/24 192.168.10.1", tokens[1])];
            }
            let gw = tokens.get(2).copied();
            if let Some(g) = gw {
                if parse_ipv4(g).is_none() {
                    return vec![format!("Invalid gateway IP '{g}'.")];
                }
            }
            if let Some(n) = lab.node_mut(node_id) {
                if let Some(first) = n.interfaces.first_mut() {
                    first.ip_cidr = Some(tokens[1].to_string());
                }
                if let Some(g) = gw {
                    n.default_gateway = Some(g.to_string());
                }
                if n.kind == NodeKind::Proxmox {
                    sync_proxmox_vmbr0_from_eno1(n);
                }
                n.logs.push(format!("ip configured: {}", tokens[1]));
            }
            return vec![format!(
                "Configured {} {}",
                tokens[1],
                gw.map(|g| format!("gw {g}")).unwrap_or_default()
            )];
        }
        if lower == "route" || lower == "ip route" {
            return format_route_table(lab, node_id);
        }
        if lower == "arp" {
            let mut out = vec!["IP ADDRESS       MAC ADDRESS        INTERFACE".to_string()];
            for iface in &node_snapshot.interfaces {
                for (pid, pport, _) in l2_reachable_l3_peers(lab, node_id, &iface.name) {
                    if let Some(pn) = lab.node(pid) {
                        if let Some(pi) = pn.interface(&pport) {
                            let ip = pi
                                .ip_cidr
                                .as_deref()
                                .and_then(|s| s.split('/').next())
                                .unwrap_or("0.0.0.0");
                            out.push(format!("{:<16} {}  {}", ip, pi.mac, iface.name));
                        }
                    }
                }
            }
            if out.len() == 1 {
                out.push("(no ARP entries)".to_string());
            }
            return out;
        }
        if tokens.first().map(|s| s.eq_ignore_ascii_case("web")).unwrap_or(false) {
            let target = tokens.get(1).copied().unwrap_or("8.8.8.8");
            let ping = simulate_ping(lab, node_id, target, 1);
            if ping.success {
                return vec![
                    format!("HTTP/1.1 200 OK — {} ({:.1} ms)", ping.to_name, ping.avg_rtt_ms),
                    format!("<html><title>Lab-ing Web Check</title><body>Reachable from {}!</body></html>", node_snapshot.name),
                ];
            } else {
                return vec![format!("curl: (7) Failed to connect to {target}: Network is unreachable")];
            }
        }
        return vec![format!("Unknown command '{cmd}'. Type 'help' for PC commands.")];
    }

    // RouterOS-style commands
    if lower.starts_with("interface print") || lower == "/interface print" {
        let mut out = vec!["Flags: R - RUNNING, X - DISABLED".to_string(), " #   NAME      MAC-ADDRESS        STATUS".to_string()];
        for (idx, iface) in node_snapshot.interfaces.iter().enumerate() {
            let linked = lab.links.iter().any(|l| {
                is_link_operational(lab, l)
                    && ((l.a_node == node_id && l.a_port == iface.name)
                        || (l.b_node == node_id && l.b_port == iface.name))
            });
            let flag = if !iface.enabled {
                "X"
            } else if linked {
                "R"
            } else {
                " "
            };
            out.push(format!(
                " {:<2} {} {:<9} {}  {}",
                idx,
                flag,
                iface.name,
                iface.mac,
                if !iface.enabled { "disabled" } else if linked { "link-ok" } else { "no-link" }
            ));
        }
        return out;
    }

    if lower.starts_with("interface disable ") || lower.starts_with("interface enable ") {
        let enable = lower.starts_with("interface enable ");
        let target_port = tokens.get(2).copied().unwrap_or("");
        if let Some(n) = lab.node_mut(node_id) {
            if let Some(iface) = n.interface_mut(target_port) {
                iface.enabled = enable;
                return vec![format!(
                    "interface {} {}",
                    target_port,
                    if enable { "enabled" } else { "disabled" }
                )];
            }
        }
        return vec![format!("Interface '{target_port}' not found.")];
    }

    if lower.starts_with("ip address print") || lower.starts_with("/ip address print") {
        let mut out = vec![" #   ADDRESS             NETWORK          INTERFACE".to_string()];
        let mut row = 0;
        if let Some(lo) = &node_snapshot.loopback_ip {
            if let Some(c) = Ipv4Cidr::parse(lo) {
                out.push(format!(" {:<2}  {:<19} {:<16} lo0", row, lo, format_ipv4(c.network())));
                row += 1;
            }
        }
        for iface in &node_snapshot.interfaces {
            if let Some(cidr) = &iface.ip_cidr {
                let net = Ipv4Cidr::parse(cidr)
                    .map(|c| format_ipv4(c.network()))
                    .unwrap_or_else(|| "invalid".to_string());
                out.push(format!(" {:<2}  {:<19} {:<16} {}", row, cidr, net, iface.name));
                row += 1;
            }
        }
        if row == 0 {
            out.push(" (no IP addresses configured)".to_string());
        }
        return out;
    }

    if lower.starts_with("ip address add") || lower.starts_with("/ip address add") {
        let mut addr = None;
        let mut iface_name = None;
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("address=") {
                addr = Some(v);
            } else if let Some(v) = tok.strip_prefix("interface=") {
                iface_name = Some(v);
            }
        }
        let (Some(a), Some(ifn)) = (addr, iface_name) else {
            return vec!["Usage: ip address add address=10.0.1.1/30 interface=ether1".to_string()];
        };
        if Ipv4Cidr::parse(a).is_none() {
            return vec![format!("Invalid CIDR address '{a}'.")];
        }
        if let Some(n) = lab.node_mut(node_id) {
            if ifn == "lo0" || ifn == "loopback" {
                n.loopback_ip = Some(a.to_string());
                return vec![format!("Added {a} to lo0.")];
            }
            if let Some(iface) = n.interface_mut(ifn) {
                iface.ip_cidr = Some(a.to_string());
                n.logs.push(format!("ip address add {a} on {ifn}"));
                return vec![format!("Added {a} on {ifn}.")];
            }
        }
        return vec![format!("Interface '{ifn}' does not exist.")];
    }

    if lower.starts_with("ip address remove") || lower.starts_with("/ip address remove") {
        let raw_target = tokens
            .iter()
            .skip(3)
            .find_map(|t| t.strip_prefix("interface="))
            .or_else(|| tokens.get(3).copied())
            .unwrap_or("");
        if raw_target.is_empty() {
            return vec!["Usage: ip address remove <interface> (or interface=<if>)".to_string()];
        }
        if let Some(n) = lab.node_mut(node_id) {
            if raw_target == "lo0" || raw_target == "loopback" {
                n.loopback_ip = None;
                return vec!["Removed loopback IP.".to_string()];
            }
            if let Some(iface) = n.interface_mut(raw_target) {
                iface.ip_cidr = None;
                return vec![format!("Removed IP address from {raw_target}.")];
            }
        }
        return vec![format!("Interface '{raw_target}' not found.")];
    }

    if lower.starts_with("ip route print") || lower.starts_with("/ip route print") {
        return format_route_table(lab, node_id);
    }

    if lower.starts_with("ip route add") || lower.starts_with("/ip route add") {
        let mut dst = None;
        let mut gw = None;
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("dst-address=") {
                dst = Some(v);
            } else if let Some(v) = tok.strip_prefix("gateway=") {
                gw = Some(v);
            }
        }
        let (Some(d), Some(g)) = (dst, gw) else {
            return vec!["Usage: ip route add dst-address=0.0.0.0/0 gateway=10.0.1.2".to_string()];
        };
        if Ipv4Cidr::parse(d).is_none() || parse_ipv4(g).is_none() {
            return vec!["Invalid dst-address or gateway IP.".to_string()];
        }
        if let Some(n) = lab.node_mut(node_id) {
            if d == "0.0.0.0/0" {
                let prev = n.default_gateway.replace(g.to_string());
                n.logs.push(format!("default route set: 0.0.0.0/0 via {g}"));
                return if let Some(old) = prev {
                    vec![format!("Default route 0.0.0.0/0 updated from {old} to {g}.")]
                } else {
                    vec![format!("Route {d} via {g} added.")]
                };
            } else {
                n.static_routes.push(StaticRoute {
                    dst_cidr: d.to_string(),
                    gateway: g.to_string(),
                    distance: 1,
                    comment: "cli".to_string(),
                });
                n.logs.push(format!("route added: {d} via {g}"));
                return vec![format!("Route {d} via {g} added.")];
            }
        }
    }

    if lower == "ip dhcp-server enable" || lower == "/ip dhcp-server enable" {
        if let Some(n) = lab.node_mut(node_id) {
            n.dhcp_server = true;
            n.logs.push("dhcp-server enabled".to_string());
        }
        return vec!["DHCP server enabled on router LAN interfaces.".to_string()];
    }
    if lower == "ip dhcp-server disable" || lower == "/ip dhcp-server disable" {
        if let Some(n) = lab.node_mut(node_id) {
            n.dhcp_server = false;
            n.logs.push("dhcp-server disabled".to_string());
        }
        return vec!["DHCP server disabled.".to_string()];
    }
    if lower == "ip dhcp-server lease print" || lower == "/ip dhcp-server lease print" {
        let mut out = vec!["IP ADDRESS       MAC ADDRESS        HOSTNAME         TTL(s)".to_string()];
        for l in &node_snapshot.dhcp_leases {
            out.push(format!(
                "{:<16} {:<18} {:<16} {}",
                l.ip, l.mac, l.hostname, l.expires_sec
            ));
        }
        if out.len() == 1 {
            out.push("(no active DHCP leases)".to_string());
        }
        return out;
    }
    if lower.starts_with("ip dhcp-server pool set") || lower.starts_with("/ip dhcp-server pool set") {
        let mut start = None;
        let mut end = None;
        let mut dns = None;
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("start=") {
                start = Some(v);
            } else if let Some(v) = tok.strip_prefix("end=") {
                end = Some(v);
            } else if let Some(v) = tok.strip_prefix("dns=") {
                dns = Some(v);
            }
        }
        if let Some(n) = lab.node_mut(node_id) {
            if let Some(s) = start.filter(|x| parse_ipv4(x).is_some()) {
                n.dhcp_pool_start = Some(s.to_string());
            }
            if let Some(e) = end.filter(|x| parse_ipv4(x).is_some()) {
                n.dhcp_pool_end = Some(e.to_string());
            }
            if let Some(d) = dns.filter(|x| parse_ipv4(x).is_some()) {
                n.dhcp_dns_server = Some(d.to_string());
            }
            n.dhcp_server = true;
            return vec![format!(
                "DHCP pool updated ({} - {}, DNS {}).",
                n.dhcp_pool_start.as_deref().unwrap_or("auto"),
                n.dhcp_pool_end.as_deref().unwrap_or("auto"),
                n.dhcp_dns_server.as_deref().unwrap_or("none")
            )];
        }
    }

    let trimmed_slash = lower.trim_start_matches('/');
    // Internal DNS commands
    if trimmed_slash == "ip dns enable" {
        if let Some(n) = lab.node_mut(node_id) {
            n.dns_enabled = true;
        }
        return vec!["Internal DNS server (UDP/53) enabled.".to_string()];
    }
    if trimmed_slash == "ip dns disable" {
        if let Some(n) = lab.node_mut(node_id) {
            n.dns_enabled = false;
        }
        return vec!["Internal DNS server disabled.".to_string()];
    }
    if trimmed_slash == "ip dns static print" {
        let mut out = vec!["TYPE   HOSTNAME                  VALUE".to_string()];
        for r in &node_snapshot.dns_records {
            out.push(format!("{:<6} {:<25} {}", r.record_type, r.hostname, r.ip));
        }
        if out.len() == 1 {
            out.push("(no static DNS records)".to_string());
        }
        return out;
    }
    if trimmed_slash.starts_with("ip dns static add") {
        let mut name = None;
        let mut addr = None;
        let mut rtype = "A";
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("name=") {
                name = Some(v);
            } else if let Some(v) = tok.strip_prefix("address=") {
                addr = Some(v);
            } else if let Some(v) = tok.strip_prefix("type=") {
                rtype = v;
            }
        }
        let (Some(h), Some(a)) = (name, addr) else {
            return vec!["Usage: ip dns static add name=web.local address=10.10.1.10 [type=A|CNAME]".to_string()];
        };
        if let Some(n) = lab.node_mut(node_id) {
            n.dns_enabled = true;
            n.dns_records.push(DnsRecord {
                hostname: h.to_string(),
                ip: a.to_string(),
                record_type: rtype.to_ascii_uppercase(),
            });
        }
        return vec![format!("Added DNS {} record: {h} -> {a}", rtype.to_ascii_uppercase())];
    }
    if trimmed_slash.starts_with("ip dns static remove ") {
        let target_h = tokens.get(4).or_else(|| tokens.get(3)).copied().unwrap_or("");
        if let Some(n) = lab.node_mut(node_id) {
            let before = n.dns_records.len();
            n.dns_records.retain(|r| !r.hostname.eq_ignore_ascii_case(target_h));
            return vec![if n.dns_records.len() < before {
                format!("Removed DNS record '{target_h}'.")
            } else {
                format!("DNS record '{target_h}' not found.")
            }];
        }
    }

    // Firewall ACL commands
    if trimmed_slash == "ip firewall filter print" || trimmed_slash == "show access-lists" {
        let mut out = vec![format!(
            "Default policy: {}",
            if node_snapshot.firewall_default_drop { "DROP" } else { "ACCEPT" }
        )];
        out.push("#   EN  ACT    PROTO  SRC              DST              PORT   COMMENT".to_string());
        for r in &node_snapshot.firewall_rules {
            out.push(format!(
                "{:<3} {:<3} {:<6} {:<6} {:<16} {:<16} {:<6} {}",
                r.id,
                if r.enabled { "Y" } else { "N" },
                r.action.label(),
                r.protocol.label(),
                r.src_cidr.as_deref().unwrap_or("any"),
                r.dst_cidr.as_deref().unwrap_or("any"),
                r.dst_port.map(|p| p.to_string()).unwrap_or_else(|| "any".into()),
                r.comment
            ));
        }
        if node_snapshot.firewall_rules.is_empty() {
            out.push("(no firewall filter rules)".to_string());
        }
        return out;
    }
    if trimmed_slash.starts_with("ip firewall default-policy ") {
        let pol = tokens.last().copied().unwrap_or("");
        if let Some(n) = lab.node_mut(node_id) {
            n.firewall_default_drop = matches!(pol.to_ascii_lowercase().as_str(), "drop" | "deny");
            return vec![format!(
                "Firewall default policy set to {}.",
                if n.firewall_default_drop { "DROP" } else { "ACCEPT" }
            )];
        }
    }
    if trimmed_slash == "ip firewall filter clear" {
        if let Some(n) = lab.node_mut(node_id) {
            n.firewall_rules.clear();
        }
        return vec!["Cleared all firewall filter rules.".to_string()];
    }
    if trimmed_slash.starts_with("ip firewall filter remove ") {
        if let Some(rid) = tokens.last().and_then(|s| s.parse::<u32>().ok()) {
            if let Some(n) = lab.node_mut(node_id) {
                n.firewall_rules.retain(|r| r.id != rid);
                return vec![format!("Removed firewall rule #{rid}.")];
            }
        }
        return vec!["Usage: ip firewall filter remove <rule-id>".to_string()];
    }
    if trimmed_slash.starts_with("ip firewall filter add") {
        let mut action = FirewallAction::Deny;
        let mut protocol = FirewallProto::Any;
        let mut src_cidr = None;
        let mut dst_cidr = None;
        let mut dst_port = None;
        let mut comment = String::new();
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("action=") {
                action = if matches!(v.to_ascii_lowercase().as_str(), "allow" | "accept" | "permit") {
                    FirewallAction::Allow
                } else {
                    FirewallAction::Deny
                };
            } else if let Some(v) = tok.strip_prefix("proto=") {
                if let Some(p) = FirewallProto::from_str_lossy(v) {
                    protocol = p;
                }
            } else if let Some(v) = tok.strip_prefix("src=") {
                src_cidr = Some(v.to_string());
            } else if let Some(v) = tok.strip_prefix("dst=") {
                dst_cidr = Some(v.to_string());
            } else if let Some(v) = tok.strip_prefix("dst-port=") {
                dst_port = v.parse::<u16>().ok();
            } else if let Some(v) = tok.strip_prefix("comment=") {
                comment = v.to_string();
            }
        }
        if let Some(n) = lab.node_mut(node_id) {
            let next_id = n.firewall_rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
            n.firewall_rules.push(FirewallRule {
                id: next_id,
                enabled: true,
                action,
                protocol,
                src_cidr,
                dst_cidr,
                dst_port,
                comment,
            });
            return vec![format!(
                "Added firewall rule #{next_id} ({} {}).",
                action.label(),
                protocol.label()
            )];
        }
    }

    // BGP Multi-AS commands
    if trimmed_slash.starts_with("routing bgp set ") {
        let mut asn = None;
        let mut rid = None;
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("as=") {
                asn = v.parse::<u32>().ok();
            } else if let Some(v) = tok.strip_prefix("router-id=") {
                rid = Some(v.to_string());
            }
        }
        let Some(a) = asn else {
            return vec!["Usage: routing bgp set as=<asn> [router-id=<ip>]".to_string()];
        };
        if let Some(n) = lab.node_mut(node_id) {
            n.bgp_as = Some(a);
            if rid.is_some() {
                n.bgp_router_id = rid;
            }
        }
        return vec![format!("BGP local AS set to {a}.")];
    }
    if trimmed_slash.starts_with("routing bgp peer add") {
        let mut peer_ip = None;
        let mut remote_as = None;
        let mut local_pref = 100u32;
        let mut med = 0u32;
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("remote-address=") {
                peer_ip = Some(v.to_string());
            } else if let Some(v) = tok.strip_prefix("remote-as=") {
                remote_as = v.parse::<u32>().ok();
            } else if let Some(v) = tok.strip_prefix("local-pref=") {
                if let Ok(lp) = v.parse::<u32>() {
                    local_pref = lp;
                }
            } else if let Some(v) = tok.strip_prefix("med=") {
                if let Ok(m) = v.parse::<u32>() {
                    med = m;
                }
            }
        }
        let (Some(pip), Some(ras)) = (peer_ip, remote_as) else {
            return vec!["Usage: routing bgp peer add remote-address=<ip> remote-as=<asn> [local-pref=100] [med=0]".to_string()];
        };
        if let Some(n) = lab.node_mut(node_id) {
            n.bgp_neighbors.push(BgpNeighbor {
                peer_ip: pip.clone(),
                remote_as: ras,
                local_pref,
                med,
                description: String::new(),
                enabled: true,
            });
        }
        return vec![format!("Added BGP neighbor {pip} (AS {ras}).")];
    }
    if trimmed_slash.starts_with("routing bgp network add") {
        let net = tokens
            .iter()
            .find_map(|t| t.strip_prefix("network="))
            .unwrap_or("");
        if Ipv4Cidr::parse(net).is_none() {
            return vec!["Usage: routing bgp network add network=<cidr>".to_string()];
        }
        if let Some(n) = lab.node_mut(node_id) {
            if !n.bgp_networks.iter().any(|x| x == net) {
                n.bgp_networks.push(net.to_string());
            }
        }
        return vec![format!("Advertising BGP prefix {net}.")];
    }
    if trimmed_slash == "routing bgp peer print" || trimmed_slash == "show ip bgp summary" {
        let summary = compute_routing_summary(lab);
        let mut out = vec!["NEIGHBOR         REMOTE-AS  TYPE   STATE                     PFX".to_string()];
        for s in &summary.bgp_sessions {
            if s.local_node == node_id {
                out.push(format!(
                    "{:<16} {:<10} {:<6} {:<25} {}",
                    s.peer_ip,
                    s.remote_as,
                    if s.is_ebgp { "eBGP" } else { "iBGP" },
                    s.state,
                    s.prefixes_received
                ));
            }
        }
        if out.len() == 1 {
            out.push("(no BGP neighbors configured)".to_string());
        }
        return out;
    }
    if trimmed_slash == "show ip bgp" || trimmed_slash == "routing bgp advertisements print" {
        let summary = compute_routing_summary(lab);
        let mut out = vec!["   NETWORK             NEXT-HOP         LP   MED  PATH".to_string()];
        if let Some(entries) = summary.bgp_rib.get(&node_id) {
            for e in entries {
                let mark = if e.best { "*>" } else { "  " };
                let path = if e.is_local {
                    "i (local)".to_string()
                } else {
                    e.as_path.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ")
                };
                out.push(format!(
                    "{mark} {:<19} {:<16} {:<4} {:<4} {path}",
                    e.prefix, e.next_hop, e.local_pref, e.med
                ));
            }
        }
        if out.len() == 1 {
            out.push("(empty BGP table)".to_string());
        }
        return out;
    }
    if trimmed_slash == "routing ospf enable" || trimmed_slash == "ospf enable" {
        if let Some(n) = lab.node_mut(node_id) {
            n.ospf_enabled = true;
            n.logs.push(format!("ospf enabled (area {})", n.ospf_area));
        }
        return vec!["OSPF routing enabled.".to_string()];
    }
    if trimmed_slash == "routing ospf disable" || trimmed_slash == "ospf disable" {
        if let Some(n) = lab.node_mut(node_id) {
            n.ospf_enabled = false;
            n.logs.push("ospf disabled".to_string());
        }
        return vec!["OSPF routing disabled.".to_string()];
    }
    if trimmed_slash.starts_with("routing ospf set") {
        for tok in &tokens {
            if let Some(area) = tok.strip_prefix("area=") {
                if let Some(n) = lab.node_mut(node_id) {
                    n.ospf_area = area.to_string();
                    n.ospf_enabled = true;
                    return vec![format!("OSPF area set to {area}.")];
                }
            }
        }
        return vec!["Usage: routing ospf set area=0.0.0.0".to_string()];
    }
    if trimmed_slash.starts_with("routing ospf neighbor") || trimmed_slash.starts_with("ospf neighbor") {
        let summary = compute_routing_summary(lab);
        let mut out = vec!["NEIGHBOR          AREA        STATE".to_string()];
        for adj in &summary.ospf_adjacencies {
            if adj.node_a == node_id || adj.node_b == node_id {
                let peer_id = if adj.node_a == node_id { adj.node_b } else { adj.node_a };
                let pname = lab.node(peer_id).map(|n| n.name.clone()).unwrap_or_else(|| "?".to_string());
                out.push(format!("{:<17} {:<11} {}", pname, adj.area, adj.state));
            }
        }
        if out.len() == 1 {
            out.push("(no OSPF neighbors)".to_string());
        }
        return out;
    }

    if trimmed_slash.starts_with("system identity set") {
        for tok in &tokens {
            if let Some(name) = tok.strip_prefix("name=") {
                if !name.is_empty() {
                    let duplicate = lab
                        .nodes
                        .iter()
                        .any(|other| other.id != node_id && other.name.eq_ignore_ascii_case(name));
                    if duplicate {
                        return vec![format!("Error: another device is already named '{name}'.")];
                    }
                    if let Some(n) = lab.node_mut(node_id) {
                        n.name = name.to_string();
                    }
                    return vec![format!("System identity changed to {name}.")];
                }
            }
        }
        return vec!["Usage: system identity set name=R1".to_string()];
    }

    if lower.starts_with("system resource") {
        return vec![
            format!("  identity: {}", node_snapshot.name),
            format!("  version:  {}", node_snapshot.os_version),
            format!("  cpu-load: {:.1}% ({} vCPU)", node_snapshot.cpu_pct, node_snapshot.cpus),
            format!("  memory:   {} MiB / {} MiB", node_snapshot.mem_used_mb, node_snapshot.ram_mb),
            format!("  ospf:     {} (area {})", if node_snapshot.ospf_enabled { "enabled" } else { "disabled" }, node_snapshot.ospf_area),
        ];
    }

    if lower == "export" {
        let mut out = vec![format!("# Lab-ing configuration export — {}", node_snapshot.name)];
        out.push(format!("/system identity set name={}", node_snapshot.name));
        for iface in &node_snapshot.interfaces {
            if let Some(ip) = &iface.ip_cidr {
                out.push(format!("/ip address add address={ip} interface={}", iface.name));
            }
            if !iface.enabled {
                out.push(format!("/interface disable {}", iface.name));
            }
        }
        if let Some(lo) = &node_snapshot.loopback_ip {
            out.push(format!("/ip address add address={lo} interface=lo0"));
        }
        if let Some(gw) = &node_snapshot.default_gateway {
            out.push(format!("/ip route add dst-address=0.0.0.0/0 gateway={gw}"));
        }
        for sr in &node_snapshot.static_routes {
            out.push(format!("/ip route add dst-address={} gateway={}", sr.dst_cidr, sr.gateway));
        }
        if node_snapshot.ospf_enabled {
            out.push(format!("/routing ospf set enabled=yes area={}", node_snapshot.ospf_area));
        }
        return out;
    }

    vec![format!("Syntax error or unknown command: '{cmd}'. Type 'help'.")]
}

fn format_route_table(lab: &Lab, node_id: u32) -> Vec<String> {
    let summary = compute_routing_summary(lab);
    let mut out = vec![
        "Flags: C - connected, S - static, O - OSPF, Be - eBGP, Bi - iBGP, A - active".to_string(),
        "FLG  DST-ADDRESS         GATEWAY          INTERFACE  DIST  AS-PATH".to_string(),
    ];
    if let Some(routes) = summary.routes_by_node.get(&node_id) {
        for r in routes {
            let act = if r.active { "A" } else { " " };
            let asp = if r.as_path.is_empty() {
                String::new()
            } else {
                r.as_path.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ")
            };
            out.push(format!(
                "{}{:<2}  {:<19} {:<16} {:<10} {:<4}  {asp}",
                act, r.protocol, r.dst_cidr, r.gateway, r.interface, r.distance
            ));
        }
    }
    out
}
fn execute_pon_cli(
    lab: &mut Lab,
    node_id: u32,
    node_snapshot: &Node,
    tokens: &[&str],
    lower: &str,
) -> Option<Vec<String>> {
    if lower == "show autofind" || lower == "display ont autofind all" || lower == "show gpon onu uncfg" {
        let paths = crate::domain::physics::compute_pon_paths_for_lab(lab, 1490);
        let mut out = vec![format!(
            "Autofind ONUs discovered on {} ({}):",
            node_snapshot.name,
            node_snapshot.pon.vendor_profile.short_label()
        )];
        let mut count = 0usize;
        for pt in &paths {
            if pt.olt_id == node_id {
                if let Some(onu) = lab.node(pt.onu_id) {
                    count += 1;
                    let registered = node_snapshot
                        .pon
                        .find_provision_by_sn(&onu.pon.serial_number)
                        .is_some();
                    let rx = pt.onu_rx_dbm.map(|v| format!("{v:+.1} dBm")).unwrap_or_else(|| "LOS".into());
                    out.push(format!(
                        "  #{count} {}  SN={}  LOID={}  Rx={}  [{}]  ({})",
                        onu.name,
                        onu.pon.serial_number,
                        onu.pon.loid,
                        rx,
                        if registered { "REGISTERED" } else { "UNREGISTERED" },
                        pt.state_label
                    ));
                }
            }
        }
        if count == 0 {
            out.push("  (no ONUs discovered on this OLT)".to_string());
        }
        return Some(out);
    }

    if lower == "show onu"
        || lower == "show onu all"
        || lower.starts_with("display ont info")
        || lower == "show gpon onu state"
    {
        let paths = crate::domain::physics::compute_pon_paths_for_lab(lab, 1490);
        let relevant: Vec<_> = paths
            .iter()
            .filter(|pt| pt.olt_id == node_id || pt.onu_id == node_id)
            .collect();
        if relevant.is_empty() {
            return Some(vec![
                "No ONUs detected on PON ports.".to_string(),
                "Connect OLT -> Splitter -> ONU with cables to bring optical links online.".to_string(),
            ]);
        }
        let mut out = vec![
            "ONT  ONU        SN              AUTH  VLAN  RATE   ONU Rx     STATE".to_string(),
            "---  ---------  --------------  ----  ----  -----  ---------  -----------------------".to_string(),
        ];
        for pt in relevant {
            let ont_s = pt.ont_id.map(|id| id.to_string()).unwrap_or_else(|| "-".into());
            let auth_s = if pt.authorized { "OK" } else { "DENY" };
            let vlan_s = pt.service_vlan.map(|v| v.to_string()).unwrap_or_else(|| "untag".into());
            let orx = pt.onu_rx_dbm.map(|v| format!("{v:+.1} dBm")).unwrap_or_else(|| "LOS".into());
            out.push(format!(
                "{:<3}  {:<9}  {:<14}  {:<4}  {:<4}  {:>4}M  {:<9}  {}",
                ont_s,
                pt.onu_name,
                pt.onu_sn,
                auth_s,
                vlan_s,
                pt.rate_limit_mbps,
                orx,
                pt.state_label
            ));
        }
        return Some(out);
    }

    if lower == "show service-port" || lower == "display service-port all" {
        if node_snapshot.kind != NodeKind::Olt {
            return Some(vec!["Command only applies to an FTTH OLT.".to_string()]);
        }
        let mut out = vec![format!(
            "GPON Service-Ports on {} (Auth Mode: {}, Vendor: {}):",
            node_snapshot.name,
            if node_snapshot.pon.enforce_provisioning { "STRICT OMCI" } else { "OPEN" },
            node_snapshot.pon.vendor_profile.short_label()
        )];
        if node_snapshot.pon.provisioned_onus.is_empty() {
            out.push("  (no provisioned ONUs — use 'ont add <sn> vlan <vid> [rate <mbps>]')".to_string());
            return Some(out);
        }
        out.push("ONT  SERIAL          VLAN   MODE      RATE   STATUS   DESCRIPTION".to_string());
        out.push("---  --------------  -----  --------  -----  -------  ----------------".to_string());
        for pr in &node_snapshot.pon.provisioned_onus {
            let vlan_s = pr.service_vlan.map(|v| v.to_string()).unwrap_or_else(|| "untag".into());
            out.push(format!(
                "{:<3}  {:<14}  {:<5}  {:<8}  {:>4}M  {:<7}  {}",
                pr.ont_id,
                pr.serial_number,
                vlan_s,
                if pr.vlan_tagged_lan { "trunk" } else { "access" },
                pr.rate_limit_mbps,
                if pr.enabled { "active" } else { "suspend" },
                pr.description
            ));
        }
        return Some(out);
    }

    if lower == "show optical" || lower == "show pon power" {
        let paths = crate::domain::physics::compute_pon_paths_for_lab(lab, 1490);
        let relevant: Vec<_> = paths
            .iter()
            .filter(|pt| pt.olt_id == node_id || pt.onu_id == node_id)
            .collect();
        let mut out = vec![format!(
            "{} Optical Transceiver: TX {:+.1} dBm · SN {} · Adapter {}",
            node_snapshot.name,
            node_snapshot.pon.tx_power_dbm,
            node_snapshot.pon.serial_number,
            if node_snapshot.pon.power_adapter_on { "ON" } else { "OFF (Dying Gasp)" }
        )];
        if relevant.is_empty() {
            out.push("No active optical paths. Open FTTH Optical Lab -> OTDR for fiber analysis.".to_string());
        } else {
            for pt in relevant {
                let orx = pt.onu_rx_dbm.map(|v| format!("{v:+.1} dBm")).unwrap_or_else(|| "LOS".into());
                out.push(format!(
                    "  {} -> {}: loss -{:.2} dB @ 1490nm · ONU Rx {} · {:.0} m [{}]",
                    pt.olt_name,
                    pt.onu_name,
                    pt.downstream_loss_db,
                    orx,
                    pt.total_km * 1000.0,
                    pt.state_label
                ));
            }
        }
        return Some(out);
    }

    if lower == "show pon" || lower == "show interface" {
        let mut out = vec![
            format!(
                "PON DEVICE: {} ({}) · SN {}",
                node_snapshot.name,
                node_snapshot.kind.label(),
                node_snapshot.pon.serial_number
            ),
            format!("TX POWER:   {:+.1} dBm", node_snapshot.pon.tx_power_dbm),
            "PORTS:".to_string(),
        ];
        for iface in &node_snapshot.interfaces {
            let linked = lab.links.iter().any(|l| {
                l.up && ((l.a_node == node_id && l.a_port == iface.name)
                    || (l.b_node == node_id && l.b_port == iface.name))
            });
            out.push(format!(
                "  {:<8}  MAC {}  [{}]",
                iface.name,
                iface.mac,
                if linked { "OPTICAL-UP" } else { "NO-SIGNAL" }
            ));
        }
        return Some(out);
    }

    if lower.starts_with("pon tx-power ") {
        if let Some(val) = tokens.get(2).and_then(|s| s.parse::<f32>().ok()) {
            let clamped = val.clamp(-2.0, 9.0);
            if let Some(n) = lab.node_mut(node_id) {
                n.pon.tx_power_dbm = clamped;
            }
            return Some(vec![format!(
                "Set {} optical TX power to {:+.1} dBm.",
                node_snapshot.name, clamped
            )]);
        }
        return Some(vec!["Usage: pon tx-power <dBm> (e.g. pon tx-power 3.5)".to_string()]);
    }

    // OLT Provisioning & Policy Commands
    let first = tokens.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if first == "olt" {
        if node_snapshot.kind != NodeKind::Olt {
            return Some(vec!["Command 'olt' only applies to an FTTH OLT.".to_string()]);
        }
        let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let val = tokens.get(2).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        if sub == "auth" {
            let strict = match val.as_str() {
                "strict" | "on" | "enable" => true,
                "open" | "off" | "disable" => false,
                _ => return Some(vec!["Usage: olt auth strict | open".to_string()]),
            };
            if let Some(n) = lab.node_mut(node_id) {
                n.pon.enforce_provisioning = strict;
            }
            return Some(vec![format!(
                "{} OMCI ONU authorization set to {}.",
                node_snapshot.name,
                if strict { "STRICT (unregistered ONUs blocked)" } else { "OPEN (auto-pass)" }
            )]);
        }
        if sub == "vendor" {
            let vendor = match val.as_str() {
                "huawei" => PonOltVendor::Huawei,
                "zte" => PonOltVendor::Zte,
                "vsol" => PonOltVendor::Vsol,
                "generic" => PonOltVendor::Generic,
                _ => return Some(vec!["Usage: olt vendor huawei | zte | vsol | generic".to_string()]),
            };
            if let Some(n) = lab.node_mut(node_id) {
                n.pon.vendor_profile = vendor;
            }
            return Some(vec![format!(
                "{} vendor profile switched to {}.",
                node_snapshot.name,
                vendor.label()
            )]);
        }
        return Some(vec!["Usage: olt auth <strict|open>  |  olt vendor <huawei|zte|vsol|generic>".to_string()]);
    }

    if first == "service-port" {
        if node_snapshot.kind != NodeKind::Olt {
            return Some(vec!["Command 'service-port' only applies to an FTTH OLT.".to_string()]);
        }
        // Syntax: service-port vlan <vid|none> ont <sn|id>
        let mut vlan_opt: Option<Option<u16>> = None;
        let mut target_key: Option<String> = None;
        let mut i = 1usize;
        while i + 1 < tokens.len() {
            match tokens[i].to_ascii_lowercase().as_str() {
                "vlan" => {
                    let v = tokens[i + 1];
                    if v.eq_ignore_ascii_case("none") || v == "0" {
                        vlan_opt = Some(None);
                    } else if let Ok(vid) = v.parse::<u16>() {
                        if (1..=4094).contains(&vid) {
                            vlan_opt = Some(Some(vid));
                        } else {
                            return Some(vec!["VLAN ID must be between 1 and 4094.".to_string()]);
                        }
                    } else {
                        return Some(vec![format!("Invalid VLAN ID '{v}'.")]);
                    }
                    i += 2;
                }
                "ont" | "onu" => {
                    target_key = Some(tokens[i + 1].to_string());
                    i += 2;
                }
                _ => i += 1,
            }
        }
        let (Some(vlan_val), Some(key)) = (vlan_opt, target_key) else {
            return Some(vec!["Usage: service-port vlan <1..4094|none> ont <sn|ont_id>".to_string()]);
        };
        if let Some(n) = lab.node_mut(node_id) {
            if let Some(pr) = n.pon.find_provision_mut(&key) {
                pr.service_vlan = vlan_val;
                return Some(vec![format!(
                    "Mapped ONT {} ({}) to {}.",
                    pr.ont_id,
                    pr.serial_number,
                    vlan_val.map(|v| format!("VLAN {v}")).unwrap_or_else(|| "Untagged".into())
                )]);
            }
        }
        return Some(vec![format!("Provisioned ONT '{key}' not found. Run 'ont add {key} vlan ...' first.")]);
    }

    if first == "ont" || first == "onu" {
        if node_snapshot.kind != NodeKind::Olt {
            return Some(vec!["ONT/ONU provisioning commands must be run on an FTTH OLT.".to_string()]);
        }
        let sub = tokens.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        match sub.as_str() {
            "add" | "authorize" | "confirm" => {
                let Some(sn) = tokens.get(2).copied() else {
                    return Some(vec![
                        "Usage: ont add <serial_number> [vlan <1..4094>] [rate <mbps>] [tagged|untagged] [desc <text>]".to_string(),
                    ]);
                };
                let mut service_vlan: Option<u16> = None;
                let mut rate_limit_mbps = 1000u32;
                let mut vlan_tagged_lan = false;
                let mut description = String::new();
                let mut i = 3usize;
                while i < tokens.len() {
                    match tokens[i].to_ascii_lowercase().as_str() {
                        "vlan" if i + 1 < tokens.len() => {
                            if let Ok(vid) = tokens[i + 1].parse::<u16>() {
                                if (1..=4094).contains(&vid) {
                                    service_vlan = Some(vid);
                                } else {
                                    return Some(vec!["VLAN ID must be 1..4094.".to_string()]);
                                }
                            } else {
                                return Some(vec![format!("Invalid VLAN '{}'.", tokens[i + 1])]);
                            }
                            i += 2;
                        }
                        "rate" | "speed" if i + 1 < tokens.len() => {
                            if let Ok(r) = tokens[i + 1].parse::<u32>() {
                                rate_limit_mbps = r.clamp(1, 10000);
                            }
                            i += 2;
                        }
                        "desc" | "description" | "name" if i + 1 < tokens.len() => {
                            description = tokens[i + 1].to_string();
                            i += 2;
                        }
                        "tagged" | "trunk" => {
                            vlan_tagged_lan = true;
                            i += 1;
                        }
                        "untagged" | "access" => {
                            vlan_tagged_lan = false;
                            i += 1;
                        }
                        _ => i += 1,
                    }
                }
                if let Some(n) = lab.node_mut(node_id) {
                    if let Some(existing) = n.pon.find_provision_mut(sn) {
                        existing.service_vlan = service_vlan;
                        existing.rate_limit_mbps = rate_limit_mbps;
                        existing.line_profile = format!("{rate_limit_mbps}M-FTTH");
                        existing.vlan_tagged_lan = vlan_tagged_lan;
                        if !description.is_empty() {
                            existing.description = description;
                        }
                        existing.enabled = true;
                        return Some(vec![format!(
                            "Updated ONT {} ({}) · {} · {} Mbps.",
                            existing.ont_id,
                            existing.serial_number,
                            service_vlan.map(|v| format!("VLAN {v}")).unwrap_or_else(|| "Untagged".into()),
                            rate_limit_mbps
                        )]);
                    }
                    let ont_id = n.pon.next_ont_id();
                    n.pon.provisioned_onus.push(PonOnuProvision {
                        ont_id,
                        serial_number: sn.to_string(),
                        description,
                        service_vlan,
                        vlan_tagged_lan,
                        line_profile: format!("{rate_limit_mbps}M-FTTH"),
                        rate_limit_mbps,
                        enabled: true,
                    });
                    return Some(vec![format!(
                        "Authorized ONT {ont_id} ({sn}) · {} · {} Mbps ({}).",
                        service_vlan.map(|v| format!("VLAN {v}")).unwrap_or_else(|| "Untagged".into()),
                        rate_limit_mbps,
                        if vlan_tagged_lan { "trunk" } else { "access-untag" }
                    )]);
                }
                return Some(vec!["Error: OLT not found.".to_string()]);
            }
            "delete" | "remove" | "del" => {
                let Some(key) = tokens.get(2).copied() else {
                    return Some(vec!["Usage: ont delete <sn|ont_id>".to_string()]);
                };
                if let Some(n) = lab.node_mut(node_id) {
                    let before = n.pon.provisioned_onus.len();
                    let id_opt = key.parse::<u16>().ok();
                    n.pon.provisioned_onus.retain(|p| {
                        !(p.serial_number.eq_ignore_ascii_case(key) || id_opt == Some(p.ont_id))
                    });
                    if n.pon.provisioned_onus.len() < before {
                        return Some(vec![format!("De-authorized ONT '{key}'.")]);
                    }
                }
                return Some(vec![format!("ONT '{key}' not found in provisioning table.")]);
            }
            "set" => {
                let Some(key) = tokens.get(2).copied() else {
                    return Some(vec![
                        "Usage: ont set <sn|id> vlan <vid|none> | rate <mbps> | enable | disable | tagged | untagged".to_string(),
                    ]);
                };
                if let Some(n) = lab.node_mut(node_id) {
                    let Some(pr) = n.pon.find_provision_mut(key) else {
                        return Some(vec![format!("ONT '{key}' not found.")]);
                    };
                    let mut i = 3usize;
                    while i < tokens.len() {
                        match tokens[i].to_ascii_lowercase().as_str() {
                            "vlan" if i + 1 < tokens.len() => {
                                let v = tokens[i + 1];
                                if v.eq_ignore_ascii_case("none") || v == "0" {
                                    pr.service_vlan = None;
                                } else if let Ok(vid) = v.parse::<u16>() {
                                    if (1..=4094).contains(&vid) {
                                        pr.service_vlan = Some(vid);
                                    } else {
                                        return Some(vec!["VLAN ID must be 1..4094.".to_string()]);
                                    }
                                }
                                i += 2;
                            }
                            "rate" | "speed" if i + 1 < tokens.len() => {
                                if let Ok(r) = tokens[i + 1].parse::<u32>() {
                                    pr.rate_limit_mbps = r.clamp(1, 10000);
                                    pr.line_profile = format!("{}M-FTTH", pr.rate_limit_mbps);
                                }
                                i += 2;
                            }
                            "enable" | "active" => {
                                pr.enabled = true;
                                i += 1;
                            }
                            "disable" | "suspend" => {
                                pr.enabled = false;
                                i += 1;
                            }
                            "tagged" | "trunk" => {
                                pr.vlan_tagged_lan = true;
                                i += 1;
                            }
                            "untagged" | "access" => {
                                pr.vlan_tagged_lan = false;
                                i += 1;
                            }
                            _ => i += 1,
                        }
                    }
                    return Some(vec![format!("Updated ONT {} ({}).", pr.ont_id, pr.serial_number)]);
                }
                return Some(vec!["Error: OLT not found.".to_string()]);
            }
            _ => {
                return Some(vec![
                    "Usage: ont <add|set|delete> ... (type 'help' for full GPON OLT syntax)".to_string(),
                ]);
            }
        }
    }

    None
}
