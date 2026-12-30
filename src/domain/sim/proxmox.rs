//! Simulated Proxmox VE hypervisor bridges, guest ping, and qm/pct/pvesm/brctl CLI.

use crate::domain::model::*;
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use std::cmp::Ordering;
#[allow(unused_imports)]
use std::collections::{BTreeMap, BinaryHeap, HashSet, VecDeque};

/// Keeps `vmbr0` IP/gateway synchronized with physical port `eno1` on a Proxmox VE node.
pub fn sync_proxmox_vmbr0_from_eno1(node: &mut Node) {
    if node.kind != NodeKind::Proxmox {
        return;
    }
    let eno1_ip = node.interface("eno1").and_then(|i| i.ip_cidr.clone());
    let gw = node.default_gateway.clone();
    if let Some(br) = node.proxmox.bridges.iter_mut().find(|b| b.name == "vmbr0") {
        if br.bridge_ports.trim() == "eno1" {
            br.ip_cidr = eno1_ip;
            br.gateway = gw;
        }
    }
}

/// Keeps physical uplink (`eno1`) IP/gateway synchronized when `vmbr0` is edited from the Proxmox Web UI.
pub fn sync_proxmox_eno1_from_vmbr0(node: &mut Node) {
    if node.kind != NodeKind::Proxmox {
        return;
    }
    let br_info = node
        .proxmox
        .bridges
        .iter()
        .find(|b| b.name == "vmbr0")
        .map(|b| (b.bridge_ports.trim().to_string(), b.ip_cidr.clone(), b.gateway.clone()));
    if let Some((uplink, ip_cidr, gw)) = br_info {
        if !uplink.is_empty() {
            if let Some(iface) = node.interface_mut(&uplink) {
                iface.ip_cidr = ip_cidr;
            }
            if gw.is_some() {
                node.default_gateway = gw;
            }
        }
    }
}

/// Simulates a ping originating from inside a running Proxmox VE VM or LXC container out through its bridge.
pub fn simulate_proxmox_guest_ping(
    lab: &Lab,
    node_id: u32,
    vmid: u32,
    target: &str,
) -> Result<PingResult, String> {
    let node = lab
        .node(node_id)
        .ok_or_else(|| "Proxmox node not found.".to_string())?;
    if node.state != NodeState::Running {
        return Err(format!("{} is powered off.", node.name));
    }
    let guest = node
        .proxmox
        .guest(vmid)
        .ok_or_else(|| format!("Guest VMID {vmid} does not exist on {}.", node.name))?;
    if !guest.running {
        return Err(format!(
            "{} {vmid} ({}) is stopped. Start it first.",
            guest.kind.label(),
            guest.name
        ));
    }
    let guest_cidr = guest
        .ip_cidr
        .as_deref()
        .and_then(Ipv4Cidr::parse)
        .ok_or_else(|| {
            format!(
                "{} {vmid} ({}) has no IPv4 address assigned.",
                guest.kind.label(),
                guest.name
            )
        })?;
    let br = node
        .proxmox
        .bridge(&guest.bridge)
        .ok_or_else(|| format!("Bridge '{}' does not exist.", guest.bridge))?;
    if guest.vlan_tag.is_some() && !br.vlan_aware {
        return Err(format!(
            "Bridge '{}' is not VLAN-aware, so VLAN tag {} cannot pass.",
            br.name,
            guest.vlan_tag.unwrap_or(0)
        ));
    }
    let uplink = br.bridge_ports.trim();
    if uplink.is_empty() {
        return Err(format!(
            "Bridge '{}' is internal-only (no physical bridge_ports uplink).",
            br.name
        ));
    }
    // Check if target is another running guest on the same Proxmox bridge & VLAN
    if let Some((dst_ip, dst_name)) = resolve_target(lab, node_id, target) {
        if let Some(peer_g) = proxmox_guest_matches_ip(node, None, dst_ip) {
            if peer_g.bridge.eq_ignore_ascii_case(&guest.bridge)
                && peer_g.vlan_tag == guest.vlan_tag
                && guest_cidr.contains(dst_ip)
            {
                let mut lines = vec![format!(
                    "PING {} ({}) from {} {} ({}) via {}: 56 bytes of data.",
                    dst_name,
                    format_ipv4(dst_ip),
                    guest.kind.short_badge(),
                    guest.vmid,
                    guest_cidr.ip_string(),
                    guest.bridge
                )];
                for seq in 1..=4 {
                    lines.push(format!(
                        "64 bytes from {}: icmp_seq={seq} ttl=64 time=0.4 ms",
                        format_ipv4(dst_ip)
                    ));
                }
                lines.push("--- internal vmbr bridge ping statistics ---".to_string());
                lines.push("4 packets transmitted, 4 received, 0% packet loss".to_string());
                return Ok(PingResult {
                    from_node: node_id,
                    from_name: format!("{} / {} {} ({})", node.name, guest.kind.short_badge(), guest.vmid, guest.name),
                    to_name: dst_name,
                    target_ip: format_ipv4(dst_ip),
                    sent: 4,
                    received: 4,
                    avg_rtt_ms: 0.4,
                    lines,
                    path_links: Vec::new(),
                    success: true,
                });
            }
        }
    }
    // Build a temporary lab snapshot where the host's uplink takes the guest's IP/gw/VLAN so full L3/ACL/NAT/OSPF routing runs authentically
    let mut temp_lab = lab.clone();
    if let Some(n) = temp_lab.node_mut(node_id) {
        if let Some(iface) = n.interface_mut(uplink) {
            iface.ip_cidr = guest.ip_cidr.clone();
            if let Some(vid) = guest.vlan_tag {
                iface.vlan_id = Some(vid);
            }
        }
        if guest.gateway.is_some() {
            n.default_gateway = guest.gateway.clone();
        }
    }
    Ok(simulate_ping(&temp_lab, node_id, target, 4))
}

pub(super) fn execute_proxmox_cli(
    lab: &mut Lab,
    node_id: u32,
    tokens: &[&str],
    lower: &str,
) -> Option<Vec<String>> {
    let first = tokens.first()?.to_ascii_lowercase();
    match first.as_str() {
        "pveversion" => Some(vec![
            "pve-manager/8.3.2/3e76eec21c4a14a7 (running kernel: 6.8.12-5-pve)".to_string(),
            "qemu-server: 8.3.3 · pve-container: 5.2.3 · proxmox-ve: 8.3.0".to_string(),
        ]),
        "pvesm" => {
            let sub = tokens.get(1).copied().unwrap_or("status").to_ascii_lowercase();
            if sub != "status" {
                return Some(vec!["Usage: pvesm status".to_string()]);
            }
            let node = lab.node(node_id)?;
            let mut out = vec![
                "Name             Type     Status           Total (GB)     Used (GB)    Avail (GB)        %".to_string(),
                "---------------  -------  --------  -----------------  ------------  ------------  -------".to_string(),
            ];
            for st in &node.proxmox.storages {
                let used = node.proxmox.storage_used_gb(&st.name).min(st.total_gb);
                let avail = st.total_gb.saturating_sub(used);
                let pct = if st.total_gb > 0 {
                    (used as f32 / st.total_gb as f32) * 100.0
                } else {
                    0.0
                };
                out.push(format!(
                    "{:<15}  {:<7}  active    {:>17}  {:>12}  {:>12}  {:>6.1}%",
                    st.name, st.kind, st.total_gb, used, avail, pct
                ));
            }
            Some(out)
        }
        "brctl" => {
            let node = lab.node(node_id)?;
            let mut out = vec![
                "bridge name     VLAN-aware  IPv4 / CIDR         interfaces".to_string(),
                "--------------  ----------  ------------------  --------------------------------".to_string(),
            ];
            for br in &node.proxmox.bridges {
                let mut ifaces: Vec<String> = Vec::new();
                if !br.bridge_ports.trim().is_empty() {
                    ifaces.push(br.bridge_ports.trim().to_string());
                }
                for g in &node.proxmox.guests {
                    if g.running && g.bridge.eq_ignore_ascii_case(&br.name) {
                        let vnic = match g.kind {
                            ProxmoxGuestKind::QemuVm => format!("tap{}i0", g.vmid),
                            ProxmoxGuestKind::LxcContainer => format!("veth{}i0", g.vmid),
                        };
                        if let Some(vid) = g.vlan_tag {
                            ifaces.push(format!("{vnic}(vlan{vid})"));
                        } else {
                            ifaces.push(vnic);
                        }
                    }
                }
                let ip = br.ip_cidr.as_deref().unwrap_or("-");
                out.push(format!(
                    "{:<14}  {:<10}  {:<18}  {}",
                    br.name,
                    if br.vlan_aware { "yes" } else { "no" },
                    ip,
                    if ifaces.is_empty() { "(isolated)".to_string() } else { ifaces.join(", ") }
                ));
            }
            Some(out)
        }
        "pvesh" => {
            let node = lab.node(node_id)?;
            let used_ram = node.proxmox.used_ram_mb();
            let used_cpu = node.proxmox.allocated_vcpus();
            let running = node.proxmox.running_guest_count();
            let total = node.proxmox.guests.len();
            Some(vec![
                format!("Proxmox VE API GET /nodes/{}/status:", node.name),
                format!("  pveversion : {}", node.os_version),
                format!("  cluster    : {}", node.proxmox.cluster_name.as_deref().unwrap_or("standalone")),
                format!("  cpu        : {used_cpu} / {} vCPUs allocated", node.cpus),
                format!("  memory     : {used_ram} MB / {} MB", node.ram_mb),
                format!("  guests     : {running} running / {total} total"),
                format!("  web_ui     : https://{}:8006", node.first_ip().as_deref().unwrap_or("unassigned")),
            ])
        }
        "qm" => Some(handle_proxmox_guest_cmd(lab, node_id, ProxmoxGuestKind::QemuVm, &tokens[1..])),
        "pct" => Some(handle_proxmox_guest_cmd(lab, node_id, ProxmoxGuestKind::LxcContainer, &tokens[1..])),
        _ if lower == "ip link" || lower == "ip link show" => {
            let node = lab.node(node_id)?;
            let mut out = vec![format!("Network interfaces on {}:", node.name)];
            for (idx, iface) in node.interfaces.iter().enumerate() {
                let st = if iface.enabled { "UP" } else { "DOWN" };
                let ip = iface.ip_cidr.as_deref().unwrap_or("-");
                out.push(format!("{}: {}: <{st}> mac {} ip {}", idx + 1, iface.name, iface.mac, ip));
            }
            for br in &node.proxmox.bridges {
                out.push(format!(
                    "br: {}: <UP> ports=[{}] vlan-aware={} ip={}",
                    br.name,
                    br.bridge_ports,
                    if br.vlan_aware { "yes" } else { "no" },
                    br.ip_cidr.as_deref().unwrap_or("-")
                ));
            }
            Some(out)
        }
        _ => None,
    }
}

fn handle_proxmox_guest_cmd(
    lab: &mut Lab,
    node_id: u32,
    kind: ProxmoxGuestKind,
    args: &[&str],
) -> Vec<String> {
    let tool = match kind {
        ProxmoxGuestKind::QemuVm => "qm",
        ProxmoxGuestKind::LxcContainer => "pct",
    };
    let Some(sub) = args.first().map(|s| s.to_ascii_lowercase()) else {
        return vec![format!(
            "Usage: {tool} <list|start|stop|destroy|config|create|set|exec> ..."
        )];
    };

    match sub.as_str() {
        "list" => {
            let Some(node) = lab.node(node_id) else {
                return vec!["Error: node not found.".to_string()];
            };
            let mut out = vec![
                "VMID   NAME              STATUS    CPU  MEM(MB)  DISK(GB)  BRIDGE  VLAN  IPv4".to_string(),
                "-----  ----------------  --------  ---  -------  --------  ------  ----  ------------------".to_string(),
            ];
            let mut count = 0usize;
            for g in &node.proxmox.guests {
                if g.kind != kind {
                    continue;
                }
                count += 1;
                let vlan_s = g.vlan_tag.map(|v| v.to_string()).unwrap_or_else(|| "-".to_string());
                let ip_s = g.ip_cidr.as_deref().unwrap_or("-");
                out.push(format!(
                    "{:<5}  {:<16}  {:<8}  {:>3}  {:>7}  {:>8}  {:<6}  {:<4}  {}",
                    g.vmid,
                    g.name,
                    if g.running { "running" } else { "stopped" },
                    g.cpus,
                    g.ram_mb,
                    g.disk_gb,
                    g.bridge,
                    vlan_s,
                    ip_s
                ));
            }
            if count == 0 {
                out.push(format!("(no {} configured — use '{tool} create <vmid> --name <name>')", kind.label()));
            }
            out
        }
        "start" | "stop" | "shutdown" => {
            let Some(vmid) = args.get(1).and_then(|s| s.parse::<u32>().ok()) else {
                return vec![format!("Usage: {tool} {sub} <vmid>")];
            };
            let start = sub == "start";
            let Some(node) = lab.node_mut(node_id) else {
                return vec!["Error: node not found.".to_string()];
            };
            let Some(g) = node.proxmox.guest_mut(vmid) else {
                return vec![format!("Configuration file for VMID {vmid} does not exist.")];
            };
            if g.kind != kind {
                return vec![format!("VMID {vmid} is a {}, use the matching command.", g.kind.label())];
            }
            g.running = start;
            let gname = g.name.clone();
            let used_ram = node.proxmox.used_ram_mb();
            node.mem_used_mb = used_ram.min(node.ram_mb);
            node.logs.push(format!(
                "pve: {} {vmid} ({gname}) {}",
                kind.short_badge(),
                if start { "started" } else { "stopped" }
            ));
            vec![format!(
                "{} {vmid} ({gname}) is now {}.",
                kind.label(),
                if start { "running" } else { "stopped" }
            )]
        }
        "destroy" => {
            let Some(vmid) = args.get(1).and_then(|s| s.parse::<u32>().ok()) else {
                return vec![format!("Usage: {tool} destroy <vmid>")];
            };
            let Some(node) = lab.node_mut(node_id) else {
                return vec!["Error: node not found.".to_string()];
            };
            let Some(pos) = node.proxmox.guests.iter().position(|g| g.vmid == vmid && g.kind == kind) else {
                return vec![format!("{} {vmid} not found.", kind.label())];
            };
            if node.proxmox.guests[pos].running {
                return vec![format!("Cannot destroy running {} {vmid}. Stop it first.", kind.label())];
            }
            let removed = node.proxmox.guests.remove(pos);
            node.logs.push(format!("pve: destroyed {} {vmid} ({})", kind.short_badge(), removed.name));
            vec![format!("Destroyed {} {vmid} ({}).", kind.label(), removed.name)]
        }
        "config" => {
            let Some(vmid) = args.get(1).and_then(|s| s.parse::<u32>().ok()) else {
                return vec![format!("Usage: {tool} config <vmid>")];
            };
            let Some(node) = lab.node(node_id) else {
                return vec!["Error: node not found.".to_string()];
            };
            let Some(g) = node.proxmox.guest(vmid) else {
                return vec![format!("VMID {vmid} does not exist.")];
            };
            let vlan_part = g.vlan_tag.map(|v| format!(",tag={v}")).unwrap_or_default();
            vec![
                format!("# /etc/pve/{}/{vmid}.conf", if g.kind == ProxmoxGuestKind::QemuVm { "qemu-server" } else { "lxc" }),
                format!("name: {}", g.name),
                format!("ostype: {}", g.os_template),
                format!("cores: {}", g.cpus),
                format!("memory: {}", g.ram_mb),
                format!("scsi0: {}:{}-disk-0,size={}G", g.storage, g.vmid, g.disk_gb),
                format!("net0: virtio={},bridge={}{vlan_part}", g.mac, g.bridge),
                format!(
                    "ipconfig0: ip={}{}",
                    g.ip_cidr.as_deref().unwrap_or("dhcp"),
                    g.gateway.as_deref().map(|gw| format!(",gw={gw}")).unwrap_or_default()
                ),
            ]
        }
        "create" => {
            let Some(vmid) = args.get(1).and_then(|s| s.parse::<u32>().ok()) else {
                return vec![format!(
                    "Usage: {tool} create <vmid> --name <name> [--memory <mb>] [--cores <n>] [--disk <gb>] [--bridge <vmbr>] [--ip <cidr>] [--gw <ip>] [--vlan <vid>]"
                )];
            };
            let Some(node) = lab.node_mut(node_id) else {
                return vec!["Error: node not found.".to_string()];
            };
            if node.proxmox.guest(vmid).is_some() {
                return vec![format!("VMID {vmid} already exists on {}.", node.name)];
            }
            let mut name = format!("{}-{vmid}", if kind == ProxmoxGuestKind::QemuVm { "vm" } else { "ct" });
            let mut ram_mb = if kind == ProxmoxGuestKind::QemuVm { 1024 } else { 256 };
            let mut cpus = 1u8;
            let mut disk_gb = if kind == ProxmoxGuestKind::QemuVm { 20 } else { 8 };
            let mut bridge = "vmbr0".to_string();
            let mut vlan_tag: Option<u16> = None;
            let mut ip_cidr: Option<String> = None;
            let mut gateway: Option<String> = node.default_gateway.clone();

            let mut idx = 2usize;
            while idx + 1 < args.len() {
                let flag = args[idx].to_ascii_lowercase();
                let val = args[idx + 1];
                match flag.as_str() {
                    "--name" | "--hostname" => name = val.to_string(),
                    "--memory" => {
                        if let Ok(m) = val.parse::<u32>() {
                            ram_mb = m.clamp(64, 65536);
                        }
                    }
                    "--cores" => {
                        if let Ok(c) = val.parse::<u8>() {
                            cpus = c.clamp(1, 32);
                        }
                    }
                    "--disk" => {
                        if let Ok(d) = val.parse::<u32>() {
                            disk_gb = d.clamp(1, 2048);
                        }
                    }
                    "--bridge" | "--net0" => bridge = val.to_string(),
                    "--vlan" => {
                        if let Ok(v) = val.parse::<u16>() {
                            if (1..=4094).contains(&v) {
                                vlan_tag = Some(v);
                            }
                        }
                    }
                    "--ip" => {
                        if Ipv4Cidr::parse(val).is_none() {
                            return vec![format!("Invalid IPv4/CIDR '{val}'. Example: 192.168.10.100/24")];
                        }
                        ip_cidr = Some(val.to_string());
                    }
                    "--gw" | "--gateway" => {
                        if parse_ipv4(val).is_none() {
                            return vec![format!("Invalid gateway IP '{val}'.")];
                        }
                        gateway = Some(val.to_string());
                    }
                    _ => {}
                }
                idx += 2;
            }
            if node.proxmox.bridge(&bridge).is_none() {
                return vec![format!("Bridge '{bridge}' does not exist. Run 'brctl show' to list bridges.")];
            }
            let mac = ProxmoxNodeConfig::generate_mac(node.id, vmid);
            node.proxmox.guests.push(ProxmoxGuest {
                vmid,
                name: name.clone(),
                kind,
                os_template: if kind == ProxmoxGuestKind::QemuVm {
                    "Ubuntu 24.04".to_string()
                } else {
                    "Alpine 3.20".to_string()
                },
                running: false,
                cpus,
                ram_mb,
                disk_gb,
                bridge: bridge.clone(),
                vlan_tag,
                ip_cidr: ip_cidr.clone(),
                gateway,
                mac,
                storage: "local-lvm".to_string(),
            });
            node.logs.push(format!("pve: created {} {vmid} ({name})", kind.short_badge()));
            vec![format!(
                "Created {} {vmid} ({name}) · {cpus} vCPU · {ram_mb} MB · {disk_gb} GB · {bridge}{}",
                kind.label(),
                ip_cidr.map(|i| format!(" · {i}")).unwrap_or_default()
            )]
        }
        "set" => {
            let Some(vmid) = args.get(1).and_then(|s| s.parse::<u32>().ok()) else {
                return vec![format!(
                    "Usage: {tool} set <vmid> [--ip <cidr>] [--gw <ip>] [--bridge <vmbr>] [--vlan <vid|none>] [--memory <mb>] [--cores <n>]"
                )];
            };
            let Some(node) = lab.node_mut(node_id) else {
                return vec!["Error: node not found.".to_string()];
            };
            let bridges: Vec<String> = node.proxmox.bridges.iter().map(|b| b.name.clone()).collect();
            let Some(g) = node.proxmox.guest_mut(vmid) else {
                return vec![format!("VMID {vmid} does not exist.")];
            };
            let mut idx = 2usize;
            while idx + 1 < args.len() {
                let flag = args[idx].to_ascii_lowercase();
                let val = args[idx + 1];
                match flag.as_str() {
                    "--ip" => {
                        if val.eq_ignore_ascii_case("none") {
                            g.ip_cidr = None;
                        } else if Ipv4Cidr::parse(val).is_some() {
                            g.ip_cidr = Some(val.to_string());
                        } else {
                            return vec![format!("Invalid IPv4/CIDR '{val}'.")];
                        }
                    }
                    "--gw" | "--gateway" => {
                        if val.eq_ignore_ascii_case("none") {
                            g.gateway = None;
                        } else if parse_ipv4(val).is_some() {
                            g.gateway = Some(val.to_string());
                        } else {
                            return vec![format!("Invalid gateway IP '{val}'.")];
                        }
                    }
                    "--bridge" => {
                        if !bridges.iter().any(|b| b.eq_ignore_ascii_case(val)) {
                            return vec![format!("Bridge '{val}' does not exist.")];
                        }
                        g.bridge = val.to_string();
                    }
                    "--vlan" => {
                        if val.eq_ignore_ascii_case("none") || val == "0" {
                            g.vlan_tag = None;
                        } else if let Ok(v) = val.parse::<u16>() {
                            if (1..=4094).contains(&v) {
                                g.vlan_tag = Some(v);
                            } else {
                                return vec!["VLAN tag must be between 1 and 4094.".to_string()];
                            }
                        } else {
                            return vec![format!("Invalid VLAN tag '{val}'.")];
                        }
                    }
                    "--memory" => {
                        if let Ok(m) = val.parse::<u32>() {
                            g.ram_mb = m.clamp(64, 65536);
                        }
                    }
                    "--cores" => {
                        if let Ok(c) = val.parse::<u8>() {
                            g.cpus = c.clamp(1, 32);
                        }
                    }
                    _ => {}
                }
                idx += 2;
            }
            vec![format!("Updated {} {vmid} ({}).", g.kind.label(), g.name)]
        }
        "exec" | "guest" => {
            // Supports `pct exec <ctid> -- ping <target>` and `qm guest exec <vmid> -- ping <target>`
            let offset = if sub == "guest" && args.get(1).is_some_and(|s| s.eq_ignore_ascii_case("exec")) {
                2
            } else {
                1
            };
            let Some(vmid) = args.get(offset).and_then(|s| s.parse::<u32>().ok()) else {
                return vec![format!(
                    "Usage: {} <vmid> -- ping <target>",
                    if kind == ProxmoxGuestKind::QemuVm { "qm guest exec" } else { "pct exec" }
                )];
            };
            let rest: Vec<&str> = args
                .iter()
                .skip(offset + 1)
                .copied()
                .filter(|t| *t != "--")
                .collect();
            if rest.first().is_some_and(|s| s.eq_ignore_ascii_case("ping")) && rest.len() >= 2 {
                match simulate_proxmox_guest_ping(lab, node_id, vmid, rest[1]) {
                    Ok(res) => res.lines,
                    Err(e) => vec![format!("Error: {e}")],
                }
            } else {
                vec!["Supported guest exec command: ping <ip|node|vm>".to_string()]
            }
        }
        _ => vec![format!(
            "Unknown {tool} subcommand '{sub}'. Try: list, start, stop, destroy, config, create, set, exec."
        )],
    }
}
