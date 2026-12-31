//! Zero-Touch Provisioning (ZTP) & Startup Config Injection for Real QEMU VMs & Docker Containers.
//!
//! Translates structured `Node` interface IPs, VLANs, gateways, static routes, NAT, OSPF/BGP,
//! and optional custom `startup_script` into idempotent POSIX shell (Linux/Alpine/FRR),
//! MikroTik RouterOS `.rsc`, and NoCloud (`cidata`) cloud-init seed ISOs.

use crate::domain::model::{Node, NodeKind};
use crate::domain::sim::{parse_ipv4, Ipv4Cidr};
use crate::infra::qemu_engine::{find_binary, sanitize_path_component};
use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZtpFlavor {
    LinuxShell,
    FrrRouter,
    RouterOs,
    CiscoIos,
}

impl ZtpFlavor {
    pub fn label(self) -> &'static str {
        match self {
            Self::LinuxShell => "Linux / Alpine Shell",
            Self::FrrRouter => "FRRouting (Linux + vtysh)",
            Self::RouterOs => "MikroTik RouterOS (.rsc)",
            Self::CiscoIos => "Cisco IOS / EOS CLI",
        }
    }
}

/// Infers the best ZTP target syntax from the node's image tag, path, OS label, and role.
pub fn detect_ztp_flavor(node: &Node) -> ZtpFlavor {
    let hint = format!(
        "{} {} {} {}",
        node.docker_image.as_deref().unwrap_or(""),
        node.vm_image_path.as_deref().unwrap_or(""),
        node.vm_image_label.as_deref().unwrap_or(""),
        node.os_version
    )
    .to_ascii_lowercase();

    if hint.contains("chr") || hint.contains("routeros") || hint.contains("mikrotik") {
        ZtpFlavor::RouterOs
    } else if hint.contains("iosv")
        || hint.contains("vios")
        || hint.contains("cisco")
        || hint.contains("csr1000")
        || hint.contains("veos")
        || hint.contains("ceos")
        || hint.contains("arista")
    {
        ZtpFlavor::CiscoIos
    } else if hint.contains("frr") || (node.is_docker_node() && node.kind == NodeKind::Router) {
        ZtpFlavor::FrrRouter
    } else {
        ZtpFlavor::LinuxShell
    }
}

/// Returns `true` when this node has ZTP auto-provisioning enabled or carries a custom startup script.
pub fn has_ztp_payload(node: &Node) -> bool {
    node.ztp_enabled || !node.startup_script.trim().is_empty()
}

/// Generates an idempotent POSIX `/bin/sh` provisioning script for Linux / Alpine / FRR guests.
pub fn build_linux_ztp_script(node: &Node) -> String {
    let host = sanitize_path_component(&node.name).to_lowercase();
    let mut lines: Vec<String> = vec![
        "#!/bin/sh".to_string(),
        format!("# Lab-ing Zero-Touch Provisioning Script ({})", node.name),
        "set -u".to_string(),
        format!("hostname \"{host}\" 2>/dev/null || true"),
    ];

    // Wait briefly for TAP interfaces created by labing-tap-bridge.py in Docker containers
    let first_port = node.interfaces.first().map(|i| sanitize_iface(&i.name));
    if let Some(fp) = first_port {
        lines.push(format!(
            "for _i in 1 2 3 4 5 6 7 8 9 10; do ip link show \"{fp}\" >/dev/null 2>&1 && break; sleep 0.25; done"
        ));
    }

    // Configure each canvas interface (link state, optional 802.1Q VLAN subinterface, IPv4 CIDR)
    for iface in &node.interfaces {
        let dev = sanitize_iface(&iface.name);
        if dev.is_empty() {
            continue;
        }
        if !iface.enabled {
            lines.push(format!("ip link set dev \"{dev}\" down 2>/dev/null || true"));
            continue;
        }
        lines.push(format!("ip link set dev \"{dev}\" up 2>/dev/null || true"));

        let target_dev = if iface.vlan_tagged {
            if let Some(vid) = iface.vlan_id.filter(|v| (1..=4094).contains(v)) {
                let sub = format!("{dev}.{vid}");
                lines.push(format!(
                    "ip link show \"{sub}\" >/dev/null 2>&1 || ip link add link \"{dev}\" name \"{sub}\" type vlan id {vid} 2>/dev/null || true"
                ));
                lines.push(format!("ip link set dev \"{sub}\" up 2>/dev/null || true"));
                sub
            } else {
                dev.clone()
            }
        } else {
            dev.clone()
        };

        if let Some(cidr_raw) = iface.ip_cidr.as_deref() {
            if let Some(parsed) = Ipv4Cidr::parse(cidr_raw) {
                let cidr = format!("{}/{}", parsed.ip_string(), parsed.prefix);
                lines.push(format!(
                    "ip addr replace {cidr} dev \"{target_dev}\" 2>/dev/null || true"
                ));
            }
        }
    }

    // Loopback address
    if let Some(lo_raw) = node.loopback_ip.as_deref() {
        if let Some(parsed) = Ipv4Cidr::parse(lo_raw) {
            let cidr = format!("{}/{}", parsed.ip_string(), parsed.prefix);
            lines.push("ip link set dev lo up 2>/dev/null || true".to_string());
            lines.push(format!("ip addr replace {cidr} dev lo 2>/dev/null || true"));
        }
    }

    // Default gateway & static routes
    if let Some(gw_raw) = node.default_gateway.as_deref() {
        if parse_ipv4(gw_raw).is_some() {
            let gw = gw_raw.trim();
            lines.push(format!("ip route replace default via {gw} 2>/dev/null || true"));
        }
    }
    for sr in &node.static_routes {
        if let (Some(dst), Some(_)) = (Ipv4Cidr::parse(&sr.dst_cidr), parse_ipv4(&sr.gateway)) {
            let dst_s = format!("{}/{}", dst.network_string_no_mask(), dst.prefix);
            let gw = sr.gateway.trim();
            lines.push(format!(
                "ip route replace {dst_s} via {gw} 2>/dev/null || true"
            ));
        }
    }

    // Router IPv4 forwarding + NAT Masquerade
    if node.kind.is_l3_router() || node.nat_masquerade {
        lines.push("sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true".to_string());
    }
    if node.nat_masquerade {
        lines.push(
            "if command -v iptables >/dev/null 2>&1; then iptables -t nat -C POSTROUTING -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -j MASQUERADE 2>/dev/null || true; fi"
                .to_string(),
        );
    }

    // FRRouting OSPF / BGP injection when `vtysh` is available
    let has_frr_cfg = node.ospf_enabled || node.bgp_as.is_some();
    if has_frr_cfg {
        let mut vty_cmds: Vec<String> = vec!["configure terminal".to_string()];
        if node.ospf_enabled {
            let area = if node.ospf_area.trim().is_empty() {
                "0.0.0.0"
            } else {
                node.ospf_area.trim()
            };
            vty_cmds.push("router ospf".to_string());
            if let Some(lo) = node.loopback_ip.as_deref().and_then(Ipv4Cidr::parse) {
                vty_cmds.push(format!("ospf router-id {}", lo.ip_string()));
                vty_cmds.push(format!("network {}/{} area {area}", lo.ip_string(), lo.prefix));
            }
            for iface in &node.interfaces {
                if let Some(c) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                    vty_cmds.push(format!("network {} area {area}", c.network_string()));
                }
            }
            vty_cmds.push("exit".to_string());
        }
        if let Some(asn) = node.bgp_as {
            vty_cmds.push(format!("router bgp {asn}"));
            if let Some(rid) = node
                .bgp_router_id
                .as_deref()
                .filter(|s| parse_ipv4(s).is_some())
            {
                vty_cmds.push(format!("bgp router-id {}", rid.trim()));
            }
            for nb in &node.bgp_neighbors {
                if parse_ipv4(&nb.peer_ip).is_some() {
                    vty_cmds.push(format!(
                        "neighbor {} remote-as {}",
                        nb.peer_ip.trim(),
                        nb.remote_as
                    ));
                }
            }
            if !node.bgp_networks.is_empty() {
                vty_cmds.push("address-family ipv4 unicast".to_string());
                for net in &node.bgp_networks {
                    if let Some(c) = Ipv4Cidr::parse(net) {
                        vty_cmds.push(format!("network {}", c.network_string()));
                    }
                }
                vty_cmds.push("exit-address-family".to_string());
            }
            vty_cmds.push("exit".to_string());
        }
        vty_cmds.push("end".to_string());
        vty_cmds.push("write memory".to_string());

        let args_str: String = vty_cmds
            .iter()
            .map(|c| format!("-c '{}'", c.replace('\'', "")))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push(format!(
            "if command -v vtysh >/dev/null 2>&1; then vtysh {args_str} >/dev/null 2>&1 || true; fi"
        ));
    }

    // Custom user startup script
    if !node.startup_script.trim().is_empty() {
        lines.push("# --- Custom Startup Commands ---".to_string());
        for raw in node.startup_script.lines() {
            let trimmed = raw.trim_end();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_string());
            }
        }
    }

    lines.push(format!("echo \"[Lab-ing ZTP] Provisioning applied on {host}\""));
    lines.join("\n") + "\n"
}

/// Generates MikroTik RouterOS `.rsc` provisioning commands for serial injection or preview.
pub fn build_routeros_ztp_script(node: &Node) -> String {
    let host = sanitize_path_component(&node.name);
    let mut lines: Vec<String> = vec![format!("/system identity set name={host}")];

    for iface in &node.interfaces {
        let port = sanitize_iface(&iface.name);
        if port.is_empty() {
            continue;
        }
        if !iface.enabled {
            lines.push(format!("/interface set [find default-name={port}] disabled=yes"));
            continue;
        }
        if let Some(cidr_raw) = iface.ip_cidr.as_deref() {
            if let Some(parsed) = Ipv4Cidr::parse(cidr_raw) {
                let cidr = format!("{}/{}", parsed.ip_string(), parsed.prefix);
                lines.push(format!(
                    "/ip address add address={cidr} interface={port}"
                ));
            }
        }
    }

    if let Some(gw_raw) = node.default_gateway.as_deref() {
        if parse_ipv4(gw_raw).is_some() {
            lines.push(format!(
                "/ip route add dst-address=0.0.0.0/0 gateway={}",
                gw_raw.trim()
            ));
        }
    }
    for sr in &node.static_routes {
        if let (Some(dst), Some(_)) = (Ipv4Cidr::parse(&sr.dst_cidr), parse_ipv4(&sr.gateway)) {
            lines.push(format!(
                "/ip route add dst-address={} gateway={}",
                dst.network_string(),
                sr.gateway.trim()
            ));
        }
    }
    if node.nat_masquerade {
        lines.push("/ip firewall nat add chain=srcnat action=masquerade".to_string());
    }
    if !node.startup_script.trim().is_empty() {
        for raw in node.startup_script.lines() {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                lines.push(trimmed.to_string());
            }
        }
    }
    lines.join("\n") + "\n"
}

/// Generates Cisco IOS / IOSv / IOSvL2 / Arista EOS CLI configuration lines for serial injection.
pub fn build_cisco_ios_ztp_script(node: &Node) -> String {
    let host = sanitize_path_component(&node.name);
    let is_switch = node.kind == NodeKind::Switch;
    let mut lines: Vec<String> = vec![
        "enable".to_string(),
        "configure terminal".to_string(),
        format!("hostname {host}"),
    ];

    for (idx, iface) in node.interfaces.iter().enumerate() {
        let ios_if = format!("GigabitEthernet0/{idx}");
        let has_ip = iface
            .ip_cidr
            .as_deref()
            .and_then(Ipv4Cidr::parse)
            .is_some();
        let has_vlan = iface.vlan_id.is_some() || iface.vlan_tagged;
        if !has_ip && !has_vlan && iface.enabled {
            continue;
        }
        lines.push(format!("interface {ios_if}"));
        if is_switch {
            if iface.vlan_tagged {
                lines.push(" switchport trunk encapsulation dot1q".to_string());
                lines.push(" switchport mode trunk".to_string());
                if let Some(vid) = iface.vlan_id.filter(|v| (1..=4094).contains(v)) {
                    lines.push(format!(" switchport trunk allowed vlan {vid}"));
                }
            } else if let Some(vid) = iface.vlan_id.filter(|v| (1..=4094).contains(v)) {
                lines.push(" switchport mode access".to_string());
                lines.push(format!(" switchport access vlan {vid}"));
            }
            if let Some(c) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                lines.push(" no switchport".to_string());
                lines.push(format!(
                    " ip address {} {}",
                    c.ip_string(),
                    crate::domain::sim::format_ipv4(c.mask())
                ));
            }
        } else if let Some(c) = iface.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
            lines.push(format!(
                " ip address {} {}",
                c.ip_string(),
                crate::domain::sim::format_ipv4(c.mask())
            ));
        }
        if iface.enabled {
            lines.push(" no shutdown".to_string());
        } else {
            lines.push(" shutdown".to_string());
        }
        lines.push(" exit".to_string());
    }

    if let Some(lo) = node.loopback_ip.as_deref().and_then(Ipv4Cidr::parse) {
        lines.push("interface Loopback0".to_string());
        lines.push(format!(
            " ip address {} {}",
            lo.ip_string(),
            crate::domain::sim::format_ipv4(lo.mask())
        ));
        lines.push(" exit".to_string());
    }

    if let Some(gw_raw) = node.default_gateway.as_deref() {
        if parse_ipv4(gw_raw).is_some() {
            let gw = gw_raw.trim();
            if is_switch {
                lines.push(format!("ip default-gateway {gw}"));
            } else {
                lines.push(format!("ip route 0.0.0.0 0.0.0.0 {gw}"));
            }
        }
    }

    for sr in &node.static_routes {
        if let (Some(dst), Some(_)) = (Ipv4Cidr::parse(&sr.dst_cidr), parse_ipv4(&sr.gateway)) {
            lines.push(format!(
                "ip route {} {} {}",
                dst.network_string_no_mask(),
                crate::domain::sim::format_ipv4(dst.mask()),
                sr.gateway.trim()
            ));
        }
    }

    if !node.startup_script.trim().is_empty() {
        for raw in node.startup_script.lines() {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with('!') {
                lines.push(trimmed.to_string());
            }
        }
    }

    lines.push("end".to_string());
    lines.join("\n") + "\n"
}

/// Returns the formatted ZTP provisioning script matching `node`'s detected OS flavor.
pub fn build_ztp_preview(node: &Node) -> String {
    match detect_ztp_flavor(node) {
        ZtpFlavor::RouterOs => build_routeros_ztp_script(node),
        ZtpFlavor::CiscoIos => build_cisco_ios_ztp_script(node),
        ZtpFlavor::LinuxShell | ZtpFlavor::FrrRouter => build_linux_ztp_script(node),
    }
}

/// Generates NoCloud (`cidata`) `meta-data` and `user-data` payloads that execute `build_linux_ztp_script`
/// on first boot of cloud-init enabled QEMU VMs (Ubuntu, Debian, Alpine Cloud, VyOS).
pub fn build_ztp_cloud_init_files(node: &Node) -> (String, String) {
    let host = sanitize_path_component(&node.name).to_lowercase();
    let script = build_linux_ztp_script(node);
    let indented: String = script.lines().map(|l| format!("      {l}\n")).collect();
    let meta_data = format!(
        "instance-id: labing-ztp-{host}-{}\nlocal-hostname: {host}\n",
        node.id
    );
    let user_data = format!(
        "#cloud-config\nhostname: {host}\nmanage_etc_hosts: true\nwrite_files:\n  - path: /usr/local/bin/labing-ztp.sh\n    permissions: '0755'\n    content: |\n{indented}runcmd:\n  - [ sh, /usr/local/bin/labing-ztp.sh ]\n"
    );
    (meta_data, user_data)
}

/// Builds or updates a NoCloud (`cidata`) ZTP seed ISO for `node` in `vm_dir` when an ISO builder
/// (`xorriso`, `genisoimage`, `mkisofs`, or `cloud-localds`) is installed on the host.
/// Rebuilds automatically whenever the generated ZTP script changes.
pub fn ensure_ztp_seed_iso(vm_dir: &Path, node: &Node) -> Option<PathBuf> {
    let (meta_data, user_data) = build_ztp_cloud_init_files(node);
    let mut hasher = DefaultHasher::new();
    meta_data.hash(&mut hasher);
    user_data.hash(&mut hasher);
    let hash_hex = format!("{:016x}", hasher.finish());

    let iso_path = vm_dir.join(format!("node-{}-ztp-seed.iso", node.id));
    let hash_path = vm_dir.join(format!("node-{}-ztp-seed.hash", node.id));
    if iso_path.is_file()
        && fs::read_to_string(&hash_path).ok().as_deref() == Some(hash_hex.as_str())
    {
        return Some(iso_path);
    }

    let seed_dir = vm_dir.join(format!("ztp-seed-{}", node.id));
    fs::create_dir_all(&seed_dir).ok()?;
    let meta_file = seed_dir.join("meta-data");
    let user_file = seed_dir.join("user-data");
    let script_file = vm_dir.join(format!("node-{}-ztp.sh", node.id));
    let _ = fs::write(&script_file, build_linux_ztp_script(node));
    fs::write(&meta_file, &meta_data).ok()?;
    fs::write(&user_file, &user_data).ok()?;
    let _ = fs::remove_file(&iso_path);

    let status = if let Some(bin) = find_binary("xorriso", &[]) {
        Command::new(bin)
            .args([
                "-as",
                "mkisofs",
                "-output",
                &iso_path.to_string_lossy(),
                "-volid",
                "cidata",
                "-joliet",
                "-rock",
                &seed_dir.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()
    } else if let Some(bin) =
        find_binary("genisoimage", &[]).or_else(|| find_binary("mkisofs", &[]))
    {
        Command::new(bin)
            .args([
                "-output",
                &iso_path.to_string_lossy(),
                "-volid",
                "cidata",
                "-joliet",
                "-rock",
                &seed_dir.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()
    } else if let Some(bin) = find_binary("cloud-localds", &[]) {
        Command::new(bin)
            .args([
                iso_path.as_os_str(),
                user_file.as_os_str(),
                meta_file.as_os_str(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()
    } else {
        None
    };

    if status.map(|s| s.success()).unwrap_or(false) && iso_path.is_file() {
        let _ = fs::write(&hash_path, hash_hex);
        Some(iso_path)
    } else {
        None
    }
}

fn sanitize_iface(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(15)
        .collect()
}

trait CidrNetworkNoMask {
    fn network_string_no_mask(&self) -> String;
}

impl CidrNetworkNoMask for Ipv4Cidr {
    fn network_string_no_mask(&self) -> String {
        crate::domain::sim::format_ipv4(self.network())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::model::{Lab, StaticRoute};

    #[test]
    fn linux_ztp_script_generates_interfaces_vlans_routes_nat_and_frr() {
        let mut lab = Lab::empty("ztp-test".into(), "ZTP".into(), String::new());
        let r1 = lab.add_node("R1-FRR".into(), NodeKind::Router, 0.0, 0.0, 2, 256, 1);
        let n = lab.node_mut(r1).unwrap();
        n.docker_image = Some("labing/frr-router:latest".into());
        n.ztp_enabled = true;
        n.interfaces[0].ip_cidr = Some("10.0.12.1/30".into());
        n.interfaces[1].ip_cidr = Some("192.168.100.1/24".into());
        n.interfaces[1].vlan_id = Some(100);
        n.interfaces[1].vlan_tagged = true;
        n.loopback_ip = Some("10.255.0.1/32".into());
        n.default_gateway = Some("10.0.12.2".into());
        n.static_routes.push(StaticRoute {
            dst_cidr: "172.16.0.0/16".into(),
            gateway: "10.0.12.2".into(),
            distance: 1,
            comment: String::new(),
        });
        n.nat_masquerade = true;
        n.ospf_enabled = true;
        n.ospf_area = "0.0.0.0".into();
        n.startup_script = "echo custom-ready".into();

        assert_eq!(detect_ztp_flavor(n), ZtpFlavor::FrrRouter);
        let sh = build_linux_ztp_script(n);
        assert!(sh.contains("ip addr replace 10.0.12.1/30 dev \"ether1\""));
        assert!(sh.contains("type vlan id 100"));
        assert!(sh.contains("ip addr replace 192.168.100.1/24 dev \"ether2.100\""));
        assert!(sh.contains("ip addr replace 10.255.0.1/32 dev lo"));
        assert!(sh.contains("ip route replace default via 10.0.12.2"));
        assert!(sh.contains("ip route replace 172.16.0.0/16 via 10.0.12.2"));
        assert!(sh.contains("POSTROUTING -j MASQUERADE"));
        assert!(sh.contains("vtysh"));
        assert!(sh.contains("echo custom-ready"));
    }

    #[test]
    fn routeros_ztp_script_generates_identity_ips_routes_and_nat() {
        let mut lab = Lab::empty("ztp-ros".into(), "ROS".into(), String::new());
        let r1 = lab.add_node("R1-CHR".into(), NodeKind::Router, 0.0, 0.0, 2, 256, 1);
        let n = lab.node_mut(r1).unwrap();
        n.vm_image_path = Some("/images/chr-7.15.qcow2".into());
        n.interfaces[0].ip_cidr = Some("10.10.0.1/30".into());
        n.default_gateway = Some("10.10.0.2".into());
        n.nat_masquerade = true;
        n.startup_script = "/system note set note=\"Lab Ready\"".into();

        assert_eq!(detect_ztp_flavor(n), ZtpFlavor::RouterOs);
        let rsc = build_routeros_ztp_script(n);
        assert!(rsc.contains("/system identity set name=R1-CHR"));
        assert!(rsc.contains("/ip address add address=10.10.0.1/30 interface=ether1"));
        assert!(rsc.contains("/ip route add dst-address=0.0.0.0/0 gateway=10.10.0.2"));
        assert!(rsc.contains("/ip firewall nat add chain=srcnat action=masquerade"));
        assert!(rsc.contains("/system note set note=\"Lab Ready\""));
    }

    #[test]
    fn cisco_ios_ztp_script_generates_enable_config_interfaces_vlans_and_routes() {
        let mut lab = Lab::empty("ztp-ios".into(), "IOS".into(), String::new());
        let sw1 = lab.add_node("SW1".into(), NodeKind::Switch, 0.0, 0.0, 4, 512, 1);
        let n = lab.node_mut(sw1).unwrap();
        n.vm_image_path = Some("/images/vios_l2-adventerprisek9-m.qcow2".into());
        n.interfaces[0].vlan_id = Some(20);
        n.interfaces[1].vlan_tagged = true;
        n.interfaces[1].vlan_id = Some(20);
        n.interfaces[2].ip_cidr = Some("192.168.20.2/24".into());
        n.default_gateway = Some("192.168.20.1".into());

        assert_eq!(detect_ztp_flavor(n), ZtpFlavor::CiscoIos);
        let cli = build_cisco_ios_ztp_script(n);
        assert!(cli.contains("enable\nconfigure terminal\nhostname SW1"));
        assert!(cli.contains("interface GigabitEthernet0/0\n switchport mode access\n switchport access vlan 20"));
        assert!(cli.contains("interface GigabitEthernet0/1\n switchport trunk encapsulation dot1q\n switchport mode trunk"));
        assert!(cli.contains("interface GigabitEthernet0/2\n no switchport\n ip address 192.168.20.2 255.255.255.0"));
        assert!(cli.contains("ip default-gateway 192.168.20.1"));
        assert!(cli.ends_with("end\n"));
    }
}
