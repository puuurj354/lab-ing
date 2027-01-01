//! Vendor hardware presets, guest NIC mapping, QEMU CLI argument builders, and cloud-init provisioning.

#[allow(unused_imports)]
use crate::domain::model::{Lab, Node, NodeKind, PacketFrame, QemuMgmtNicMode};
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

/// Checks if `node`'s interface at `port_idx` is directly cabled to a `NodeKind::Internet` cloud node.
fn is_direct_internet_port(lab: &Lab, node: &Node, port_idx: usize) -> bool {
    let Some(iface) = node.interfaces.get(port_idx) else {
        return false;
    };
    lab.links.iter().any(|l| {
        if l.a_node == node.id && l.a_port == iface.name {
            lab.node(l.b_node).is_some_and(|n| n.kind == NodeKind::Internet)
        } else if l.b_node == node.id && l.b_port == iface.name {
            lab.node(l.a_node).is_some_and(|n| n.kind == NodeKind::Internet)
        } else {
            false
        }
    })
}

/// One-click QEMU vendor hardware preset profiles for realistic virtual appliances.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QemuHardwarePreset {
    MikrotikChr,
    CiscoIosv,
    OpnsenseFreebsd,
    AristaVeos,
    LinuxVyosFrr,
    ProxmoxVe,
    DesktopGui,
}

pub struct QemuHardwarePresetSpec {
    pub short_label: &'static str,
    pub nic_model: &'static str,
    pub disk_if: &'static str,
    pub machine: Option<&'static str>,
    pub cpu_model: Option<&'static str>,
    pub display: Option<&'static str>,
    pub mgmt_mode: QemuMgmtNicMode,
    pub ram_mb: u32,
    pub cpus: u8,
    pub ports: usize,
}

impl QemuHardwarePreset {
    pub const ALL: &'static [Self] = &[
        Self::MikrotikChr,
        Self::CiscoIosv,
        Self::OpnsenseFreebsd,
        Self::AristaVeos,
        Self::LinuxVyosFrr,
        Self::ProxmoxVe,
        Self::DesktopGui,
    ];

    pub fn spec(self) -> QemuHardwarePresetSpec {
        match self {
            Self::MikrotikChr => QemuHardwarePresetSpec {
                short_label: "CHR",
                nic_model: "virtio-net-pci",
                disk_if: "virtio",
                machine: None,
                cpu_model: Some("host"),
                display: Some("serial"),
                mgmt_mode: QemuMgmtNicMode::Trailing,
                ram_mb: 256,
                cpus: 1,
                ports: 4,
            },
            Self::CiscoIosv => QemuHardwarePresetSpec {
                short_label: "IOSv",
                nic_model: "e1000",
                disk_if: "virtio",
                machine: Some("pc"),
                cpu_model: Some("Westmere"),
                display: Some("serial"),
                mgmt_mode: QemuMgmtNicMode::Trailing,
                ram_mb: 512,
                cpus: 1,
                ports: 4,
            },
            Self::OpnsenseFreebsd => QemuHardwarePresetSpec {
                short_label: "OPNsense",
                nic_model: "e1000",
                disk_if: "sata",
                machine: Some("q35"),
                cpu_model: Some("host"),
                display: Some("vnc-std"),
                mgmt_mode: QemuMgmtNicMode::Trailing,
                ram_mb: 1024,
                cpus: 2,
                ports: 4,
            },
            Self::AristaVeos => QemuHardwarePresetSpec {
                short_label: "vEOS",
                nic_model: "e1000",
                disk_if: "ide",
                machine: Some("pc"),
                cpu_model: Some("qemu64"),
                display: Some("serial"),
                mgmt_mode: QemuMgmtNicMode::Leading,
                ram_mb: 2048,
                cpus: 2,
                ports: 8,
            },
            Self::LinuxVyosFrr => QemuHardwarePresetSpec {
                short_label: "Linux/VyOS",
                nic_model: "virtio-net-pci",
                disk_if: "virtio",
                machine: Some("q35"),
                cpu_model: Some("host"),
                display: Some("serial"),
                mgmt_mode: QemuMgmtNicMode::Trailing,
                ram_mb: 512,
                cpus: 1,
                ports: 4,
            },
            Self::ProxmoxVe => QemuHardwarePresetSpec {
                short_label: "Proxmox VE",
                nic_model: "virtio-net-pci",
                disk_if: "virtio",
                machine: Some("q35"),
                cpu_model: Some("host"),
                display: Some("vnc-std"),
                mgmt_mode: QemuMgmtNicMode::Trailing,
                ram_mb: 4096,
                cpus: 2,
                ports: 4,
            },
            Self::DesktopGui => QemuHardwarePresetSpec {
                short_label: "Desktop",
                nic_model: "virtio-net-pci",
                disk_if: "virtio",
                machine: Some("q35"),
                cpu_model: Some("host"),
                display: Some("vnc-virtio"),
                mgmt_mode: QemuMgmtNicMode::Trailing,
                ram_mb: 2048,
                cpus: 2,
                ports: 1,
            },
        }
    }
}

/// Exact mapping row between a QEMU PCI NIC slot, Canvas interface, and guest OS interface name.
#[derive(Debug, Clone)]
pub struct GuestPortMappingRow {
    pub pci_index: usize,
    pub canvas_port: String,
    pub guest_name: String,
    pub role: String,
    pub mac: String,
    pub is_mgmt: bool,
    pub is_wan_slirp: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuestOsFamily {
    MikroTik,
    Cisco,
    Arista,
    FreeBsd,
    Linux,
}

fn detect_guest_os_family(node: &Node) -> GuestOsFamily {
    let hay = format!(
        "{} {} {}",
        node.vm_image_label.as_deref().unwrap_or(""),
        node.vm_image_path.as_deref().unwrap_or(""),
        node.os_version
    )
    .to_ascii_lowercase();
    if hay.contains("opnsense") || hay.contains("pfsense") || hay.contains("freebsd") {
        GuestOsFamily::FreeBsd
    } else if hay.contains("veos") || hay.contains("arista") {
        GuestOsFamily::Arista
    } else if hay.contains("cisco") || hay.contains("ios") {
        GuestOsFamily::Cisco
    } else if hay.contains("mikrotik") || hay.contains("routeros") || hay.contains("chr") {
        GuestOsFamily::MikroTik
    } else if hay.contains("vyos")
        || hay.contains("frr")
        || hay.contains("ubuntu")
        || hay.contains("debian")
        || hay.contains("alpine")
        || hay.contains("kali")
        || hay.contains("openwrt")
        || hay.contains("linux")
    {
        GuestOsFamily::Linux
    } else if node.kind == NodeKind::Router {
        GuestOsFamily::MikroTik
    } else if node.kind == NodeKind::Firewall {
        GuestOsFamily::FreeBsd
    } else {
        GuestOsFamily::Linux
    }
}

fn format_guest_iface_name(
    family: GuestOsFamily,
    nic_model: &str,
    pci_index: usize,
    is_mgmt: bool,
    data_port_idx: usize,
) -> String {
    match family {
        GuestOsFamily::MikroTik => format!("ether{}", pci_index + 1),
        GuestOsFamily::Cisco => format!("Gi0/{pci_index}"),
        GuestOsFamily::Arista => {
            if is_mgmt {
                "Management1".to_string()
            } else {
                format!("Ethernet{}", data_port_idx + 1)
            }
        }
        GuestOsFamily::FreeBsd => {
            let prefix = if nic_model.contains("virtio") {
                "vtnet"
            } else if nic_model.contains("vmxnet3") {
                "vmx"
            } else if nic_model.contains("rtl8139") {
                "re"
            } else {
                "em"
            };
            format!("{prefix}{pci_index}")
        }
        GuestOsFamily::Linux => format!("eth{pci_index}"),
    }
}

/// Returns whether `node` exposes localhost host-forwarded ports (either via OOB Mgmt NIC or a direct `Internet` WAN SLIRP port).
pub fn node_has_host_port_forwards(lab: &Lab, node: &Node) -> bool {
    if node.effective_qemu_mgmt_mode() != QemuMgmtNicMode::Disabled {
        return true;
    }
    let data_ports = node.interfaces.len().min(16);
    (0..data_ports).any(|idx| is_direct_internet_port(lab, node, idx))
}

/// Computes the exact ordered PCI -> Canvas -> Guest OS interface table matching QEMU's launch arguments.
pub fn compute_guest_port_mapping(
    lab: &Lab,
    node: &Node,
    default_nic_model: &str,
) -> Vec<GuestPortMappingRow> {
    let eff_nic = node
        .qemu_nic_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_nic_model);
    let family = detect_guest_os_family(node);
    let mgmt_mode = node.effective_qemu_mgmt_mode();
    let data_ports = node.interfaces.len().min(16);
    let mgmt_mac = format!("02:4c:ab:{:02x}:{:02x}:00", (node.id >> 8) & 0xFF, node.id & 0xFF);
    let mut rows = Vec::with_capacity(data_ports + 1);

    let push_mgmt = |rows: &mut Vec<GuestPortMappingRow>, pci_idx: usize| {
        rows.push(GuestPortMappingRow {
            pci_index: pci_idx,
            canvas_port: "OOB Mgmt".to_string(),
            guest_name: format_guest_iface_name(family, eff_nic, pci_idx, true, 0),
            role: "OOB Mgmt (10.0.2.15)".to_string(),
            mac: mgmt_mac.clone(),
            is_mgmt: true,
            is_wan_slirp: false,
        });
    };

    let push_data = |rows: &mut Vec<GuestPortMappingRow>, pci_idx: usize, port_idx: usize| {
        let iface = &node.interfaces[port_idx];
        let is_wan = is_direct_internet_port(lab, node, port_idx);
        rows.push(GuestPortMappingRow {
            pci_index: pci_idx,
            canvas_port: iface.name.clone(),
            guest_name: format_guest_iface_name(family, eff_nic, pci_idx, false, port_idx),
            role: if is_wan {
                "WAN NAT (SLIRP)".to_string()
            } else {
                "L2Fabric".to_string()
            },
            mac: iface.mac.clone(),
            is_mgmt: false,
            is_wan_slirp: is_wan,
        });
    };

    let mut pci = 0usize;
    if mgmt_mode == QemuMgmtNicMode::Leading {
        push_mgmt(&mut rows, pci);
        pci += 1;
    }
    for port_idx in 0..data_ports {
        push_data(&mut rows, pci, port_idx);
        pci += 1;
    }
    if mgmt_mode == QemuMgmtNicMode::Trailing {
        push_mgmt(&mut rows, pci);
    }
    rows
}

/// Builds QEMU storage (disk bus + optional ISO), display/VNC, CPU model, and extra CLI arguments.
pub fn build_qemu_storage_cpu_display_args(
    node: &Node,
    overlay_path: &Path,
    default_disk_if: &str,
    chipset: &str,
    kvm_available: bool,
    vnc_disp: Option<u16>,
) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();

    if let Some(disp) = vnc_disp {
        let vga = match node.qemu_display.as_deref() {
            Some("vnc-std") => "std",
            Some("vnc-virtio") => "virtio",
            _ if is_proxmox_node(node) => "std",
            _ => "virtio",
        };
        args.extend([
            "-vga".into(),
            vga.into(),
            "-usb".into(),
            "-device".into(),
            "usb-tablet".into(),
            "-vnc".into(),
            format!("127.0.0.1:{disp}"),
        ]);
    } else {
        args.extend(["-display".into(), "none".into()]);
    }

    let eff_disk = node
        .qemu_disk_if
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_disk_if);
    if eff_disk == "sata" {
        if chipset == "q35" {
            args.extend([
                "-drive".into(),
                format!("file={},format=qcow2,if=none,id=disk0", overlay_path.display()),
                "-device".into(),
                "ide-hd,drive=disk0,bus=ide.0".into(),
            ]);
        } else {
            args.extend([
                "-device".into(),
                "ich9-ahci,id=ahci0".into(),
                "-drive".into(),
                format!("file={},format=qcow2,if=none,id=disk0", overlay_path.display()),
                "-device".into(),
                "ide-hd,drive=disk0,bus=ahci0.0".into(),
            ]);
        }
    } else {
        args.extend([
            "-drive".into(),
            format!("file={},format=qcow2,if={eff_disk}", overlay_path.display()),
        ]);
    }

    if let Some(iso) = node
        .qemu_iso_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.extend([
            "-drive".into(),
            format!("file={iso},media=cdrom,readonly=on"),
            "-boot".into(),
            "order=dc".into(),
        ]);
    }

    let eff_cpu = node
        .qemu_cpu_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(cpu) = eff_cpu {
        let safe_cpu = if cpu == "host" && !kvm_available {
            "qemu64"
        } else {
            cpu
        };
        args.push("-cpu".into());
        args.push(safe_cpu.into());
    } else if kvm_available {
        args.push("-cpu".into());
        args.push("host".into());
    }

    for tok in node.qemu_extra_args.split_whitespace() {
        args.push(tok.to_string());
    }

    args
}

/// Builds the `-machine` string and ordered `-netdev`/`-device` arguments for a QEMU VM.
/// Honors `node.effective_qemu_mgmt_mode()` (`Trailing` zero-shift, `Leading` mgmt-first, or `Disabled` air-gapped).
/// Returns `(machine_arg, net_args, needs_udp_relay_per_port)`.
#[cfg_attr(not(test), allow(dead_code))]
pub fn build_qemu_network_and_machine_args(
    lab: &Lab,
    node: &Node,
    default_nic_model: &str,
    kvm_available: bool,
) -> (String, Vec<String>, Vec<bool>) {
    network_args_for_slot(lab, node, default_nic_model, kvm_available, node.id)
}

pub(super) fn network_args_for_slot(
    lab: &Lab,
    node: &Node,
    default_nic_model: &str,
    kvm_available: bool,
    slot: u32,
) -> (String, Vec<String>, Vec<bool>) {
    let effective_nic = node
        .qemu_nic_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_nic_model);
    let data_ports = node.interfaces.len().min(16);
    let chipset = match node.qemu_machine.as_deref() {
        Some("q35") => "q35",
        Some("pc") => "pc",
        _ if data_ports > 6 => "q35",
        _ => "pc",
    };
    let machine_arg = if kvm_available {
        format!("{chipset},accel=kvm:tcg")
    } else {
        format!("{chipset},accel=tcg")
    };

    let mgmt_mode = node.effective_qemu_mgmt_mode();
    let mut net_args = Vec::with_capacity((data_ports + 1) * 4);
    let mut needs_udp_relay = Vec::with_capacity(data_ports);
    let mut hostfwd_assigned = mgmt_mode != QemuMgmtNicMode::Disabled;

    let push_mgmt = |args: &mut Vec<String>| {
        args.push("-netdev".into());
        args.push(build_mgmt_netdev_arg(node));
        args.push("-device".into());
        args.push(format!(
            "{effective_nic},id=nic_mgmt,netdev=mgmt,mac=02:4c:ab:{:02x}:{:02x}:00",
            (node.id >> 8) & 0xFF,
            node.id & 0xFF
        ));
    };

    if mgmt_mode == QemuMgmtNicMode::Leading {
        push_mgmt(&mut net_args);
    }

    for port_idx in 0..data_ports {
        let mac = &node.interfaces[port_idx].mac;
        if is_direct_internet_port(lab, node, port_idx) {
            let include_hostfwd = !hostfwd_assigned;
            let netdev = build_wan_slirp_netdev_arg(node, port_idx, include_hostfwd);
            hostfwd_assigned = true;
            net_args.push("-netdev".into());
            net_args.push(netdev);
            net_args.push("-device".into());
            net_args.push(format!("{effective_nic},id=nic_p{port_idx},netdev=p{port_idx},mac={mac}"));
            needs_udp_relay.push(false);
        } else {
            let vm_p = vm_udp_port(slot, port_idx);
            let fab_p = fabric_udp_port(slot, port_idx);
            net_args.push("-netdev".into());
            net_args.push(format!(
                "socket,id=p{port_idx},udp=127.0.0.1:{fab_p},localaddr=127.0.0.1:{vm_p}"
            ));
            net_args.push("-device".into());
            net_args.push(format!("{effective_nic},id=nic_p{port_idx},netdev=p{port_idx},mac={mac}"));
            needs_udp_relay.push(true);
        }
    }

    if mgmt_mode == QemuMgmtNicMode::Trailing {
        push_mgmt(&mut net_args);
    }

    (machine_arg, net_args, needs_udp_relay)
}

/// Builds the host-forwarding list suffix for QEMU SLIRP `user` netdev.
fn build_hostfwd_suffix(node: &Node) -> String {
    if let Some(op) = node.office_vm_ports() {
        match node.kind {
            NodeKind::Printer => format!(
                "hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:631,hostfwd=tcp:127.0.0.1:{}-:9100,hostfwd=tcp:127.0.0.1:{}-:80",
                op.ssh, op.web, op.service_primary, op.service_secondary
            ),
            NodeKind::Nas => format!(
                "hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:445,hostfwd=tcp:127.0.0.1:{}-:2049",
                op.ssh, op.web, op.service_primary, op.service_secondary
            ),
            NodeKind::IpCamera => format!(
                "hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:554,hostfwd=tcp:127.0.0.1:{}-:8080",
                op.ssh, op.web, op.service_primary, op.service_secondary
            ),
            NodeKind::IpPhone => format!(
                "hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:5060,hostfwd=udp:127.0.0.1:{}-:5060,hostfwd=tcp:127.0.0.1:{}-:5061",
                op.ssh, op.web, op.service_primary, op.service_primary, op.service_secondary
            ),
            NodeKind::Fingerprint => format!(
                "hostfwd=tcp:127.0.0.1:{}-:22,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:4370,hostfwd=tcp:127.0.0.1:{}-:8080",
                op.ssh, op.web, op.service_primary, op.service_secondary
            ),
            _ => unreachable!("office_vm_ports only returns Some for Office devices"),
        }
    } else if is_proxmox_node(node) {
        let base = node.management_port();
        let ssh_port = base + 1;
        let web_port = base + 2;
        format!(
            "hostfwd=tcp:127.0.0.1:{ssh_port}-:22,hostfwd=tcp:127.0.0.1:{web_port}-:8006,hostfwd=tcp:127.0.0.1:{base}-:80"
        )
    } else {
        let winbox_port = node.management_port();
        let ssh_port = winbox_port + 1;
        let web_port = winbox_port + 2;
        format!(
            "hostfwd=tcp:127.0.0.1:{winbox_port}-:8291,hostfwd=tcp:127.0.0.1:{ssh_port}-:22,hostfwd=tcp:127.0.0.1:{web_port}-:80"
        )
    }
}

/// Builds the QEMU `-netdev user,id=mgmt,...` host-forwarding argument for `node`.
/// Real-VM Printer & NAS nodes forward their dedicated service ports (CUPS/JetDirect or SMB/NFS)
/// alongside SSH and Web UI using `node.office_vm_ports()`.
pub fn build_mgmt_netdev_arg(node: &Node) -> String {
    format!("user,id=mgmt,{}", build_hostfwd_suffix(node))
}

/// Builds a SLIRP WAN `-netdev` when a QEMU data port is directly cabled to `NodeKind::Internet`.
/// Hands out DHCP `203.0.113.10/24` with gateway `203.0.113.2` and DNS `203.0.113.3`.
pub fn build_wan_slirp_netdev_arg(node: &Node, port_idx: usize, include_hostfwd: bool) -> String {
    let base = format!("user,id=p{port_idx},net=203.0.113.0/24,dhcpstart=203.0.113.10");
    if include_hostfwd {
        format!("{base},{}", build_hostfwd_suffix(node))
    } else {
        base
    }
}

/// Shell snippet ensuring multi-NIC Office VMs bring up the trailing OOB management NIC (`02:4c:ab:*:*:00`).
fn ensure_all_nics_dhcp_sh() -> &'static str {
    r#"# Ensure trailing OOB management NIC (MAC ending :00) requests DHCP even when it is not eth0
for iface_path in /sys/class/net/*; do
    iface="$(basename "$iface_path")"
    [ "$iface" = "lo" ] && continue
    ip link set "$iface" up 2>/dev/null || true
    mac="$(cat "$iface_path/address" 2>/dev/null || true)"
    case "$mac" in
        02:4c:ab:*:00)
            if ! ip -4 addr show "$iface" 2>/dev/null | grep -q "inet "; then
                (command -v dhclient >/dev/null 2>&1 && dhclient -1 "$iface" >/dev/null 2>&1) || \
                (command -v udhcpc >/dev/null 2>&1 && udhcpc -n -q -i "$iface" >/dev/null 2>&1) || true
            fi
            ;;
    esac
done
"#
}

/// Generates an idempotent POSIX shell provisioning script for a Real-VM Printer or NAS guest.
/// Supports both Debian/Ubuntu (`apt-get`) and Alpine (`apk`) base images.
pub fn build_office_vm_provision_script(kind: NodeKind, node_name: &str) -> String {
    let host = sanitize_path_component(node_name).to_lowercase();
    let nic_dhcp = ensure_all_nics_dhcp_sh();
    let body = match kind {
        NodeKind::Printer => format!(
            r#"#!/bin/sh
# Lab-ing Real-VM Network Printer Provisioning Script ({host})
set -eu
hostname "{host}" 2>/dev/null || true
mkdir -p /var/spool/lab-printer

if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y || true
    apt-get install -y cups cups-pdf socat python3 || true
    cupsctl --remote-admin --remote-any --share-printers 2>/dev/null || true
    systemctl enable --now cups 2>/dev/null || service cups start || true
    lpadmin -p LabPrinter -E -v cups-pdf:/ -m lsb/usr/cups-pdf/CUPS-PDF_opt.ppd 2>/dev/null || true
    lpoptions -d LabPrinter 2>/dev/null || true
elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache cups socat python3 || true
    rc-service cupsd start 2>/dev/null || cupsd || true
fi

# Start lightweight JetDirect RAW TCP 9100 spooler if port 9100 is not yet bound
if command -v socat >/dev/null 2>&1 && ! pgrep -f "TCP-LISTEN:9100" >/dev/null 2>&1; then
    nohup socat -u TCP-LISTEN:9100,reuseaddr,fork SYSTEM:'cat > /var/spool/lab-printer/job-$(date +%Y%m%d-%H%M%S)-$$.raw' >/var/log/jetdirect9100.log 2>&1 &
fi

# Expose a minimal HTTP status endpoint on port 80 if nothing is bound yet
if command -v python3 >/dev/null 2>&1 && ! pgrep -f "http.server 80" >/dev/null 2>&1; then
    nohup python3 -m http.server 80 --directory /var/spool/lab-printer >/var/log/printer-http.log 2>&1 &
fi
echo "[Lab-ing] Printer '{host}' ready: CUPS (:631), JetDirect RAW (:9100), Spool HTTP (:80)."
"#
        ),
        NodeKind::Nas => format!(
            r#"#!/bin/sh
# Lab-ing Real-VM NAS Storage Provisioning Script ({host})
set -eu
hostname "{host}" 2>/dev/null || true
mkdir -p /srv/nas

if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y || true
    apt-get install -y mdadm samba python3 || true
elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache mdadm e2fsprogs samba python3 || true
fi

# Auto-assemble 3-bay virtual RAID-5 (/dev/vdb, /dev/vdc, /dev/vdd) when attached by QEMU
if [ -b /dev/vdb ] && [ -b /dev/vdc ] && [ -b /dev/vdd ] && command -v mdadm >/dev/null 2>&1; then
    if [ ! -b /dev/md0 ]; then
        mdadm --assemble /dev/md0 /dev/vdb /dev/vdc /dev/vdd 2>/dev/null || \
        yes | mdadm --create /dev/md0 --level=5 --raid-devices=3 /dev/vdb /dev/vdc /dev/vdd
    fi
    if ! blkid /dev/md0 >/dev/null 2>&1; then
        mkfs.ext4 -F -L LABING_NAS /dev/md0
    fi
    mountpoint -q /srv/nas || mount /dev/md0 /srv/nas
fi

mkdir -p /srv/nas/public /srv/nas/backups /srv/nas/iso
chmod -R 0777 /srv/nas/public

# Configure Samba guest-accessible share on TCP 445
if [ -d /etc/samba ]; then
    cat > /etc/samba/smb.conf <<'EOF'
[global]
   workgroup = LABING
   server string = Lab-ing Real QEMU NAS
   security = user
   map to guest = Bad User
   dns proxy = no

[public]
   path = /srv/nas/public
   browsable = yes
   writable = yes
   guest ok = yes
   read only = no
   force user = root
EOF
    systemctl enable --now smbd 2>/dev/null || service smbd restart 2>/dev/null || smbd -D 2>/dev/null || true
fi

# Expose HTTP directory browser on port 80 if nothing is bound yet
if command -v python3 >/dev/null 2>&1 && ! pgrep -f "http.server 80" >/dev/null 2>&1; then
    nohup python3 -m http.server 80 --directory /srv/nas >/var/log/nas-http.log 2>&1 &
fi
echo "[Lab-ing] NAS '{host}' ready: RAID-5 (/srv/nas), Samba SMB (:445), HTTP (:80)."
"#
        ),
        NodeKind::IpCamera => format!(
            r#"#!/bin/sh
# Lab-ing Real-VM IP Camera / CCTV Provisioning Script ({host})
set -eu
hostname "{host}" 2>/dev/null || true
mkdir -p /srv/cctv

if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y || true
    apt-get install -y socat python3 ffmpeg || true
elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache socat python3 ffmpeg || true
fi

cat > /srv/cctv/status.json <<'EOF'
{{"device":"ip-camera","host":"{host}","rtsp_port":554,"onvif_port":8080,"status":"online"}}
EOF

if command -v socat >/dev/null 2>&1 && ! pgrep -f "TCP-LISTEN:554" >/dev/null 2>&1; then
    nohup socat -T 30 TCP-LISTEN:554,reuseaddr,fork EXEC:'/bin/sh -c "printf \"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY\r\n\r\n\""' >/var/log/cctv-rtsp.log 2>&1 &
fi

if command -v python3 >/dev/null 2>&1 && ! pgrep -f "http.server 8080" >/dev/null 2>&1; then
    nohup python3 -m http.server 8080 --directory /srv/cctv >/var/log/cctv-onvif.log 2>&1 &
fi
if command -v python3 >/dev/null 2>&1 && ! pgrep -f "http.server 80 " >/dev/null 2>&1; then
    nohup python3 -m http.server 80 --directory /srv/cctv >/var/log/cctv-http.log 2>&1 &
fi
echo "[Lab-ing] IP Camera '{host}' ready: RTSP (:554), ONVIF/HTTP (:8080), Web (:80)."
"#
        ),
        NodeKind::IpPhone => format!(
            r#"#!/bin/sh
# Lab-ing Real-VM VoIP / IP Phone Provisioning Script ({host})
set -eu
hostname "{host}" 2>/dev/null || true
mkdir -p /srv/voip

if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y || true
    apt-get install -y asterisk socat python3 || true
    systemctl enable --now asterisk 2>/dev/null || service asterisk start 2>/dev/null || true
elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache asterisk socat python3 || true
    rc-service asterisk start 2>/dev/null || true
fi

cat > /srv/voip/status.json <<'EOF'
{{"device":"ip-phone","host":"{host}","sip_port":5060,"sip_tls_port":5061,"status":"online"}}
EOF

if command -v socat >/dev/null 2>&1 && ! pgrep -f "UDP-LISTEN:5060" >/dev/null 2>&1 && ! pgrep -x asterisk >/dev/null 2>&1; then
    nohup socat -u UDP-LISTEN:5060,reuseaddr,fork SYSTEM:'cat >> /var/log/sip-rx.log' >/var/log/sip-udp.log 2>&1 &
fi

if command -v python3 >/dev/null 2>&1 && ! pgrep -f "http.server 80 " >/dev/null 2>&1; then
    nohup python3 -m http.server 80 --directory /srv/voip >/var/log/voip-http.log 2>&1 &
fi
echo "[Lab-ing] IP Phone '{host}' ready: SIP TCP/UDP (:5060), SIP TLS (:5061), Web (:80)."
"#
        ),
        NodeKind::Fingerprint => format!(
            r#"#!/bin/sh
# Lab-ing Real-VM Biometric Attendance Terminal Provisioning Script ({host})
set -eu
hostname "{host}" 2>/dev/null || true
mkdir -p /srv/attendance

if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y || true
    apt-get install -y python3 socat || true
elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache python3 socat || true
fi

cat > /srv/attendance/server.py <<'PYEOF'
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

LOGS = []

class Handler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/logs":
            return self._send(200, {{"logs": LOGS}})
        self._send(200, {{"device": "fingerprint", "host": "{host}", "port_biometric": 4370, "count": len(LOGS)}})

    def do_POST(self):
        if self.path == "/unlock":
            LOGS.append({{"event": "unlock"}})
            return self._send(200, {{"ok": True, "relay": "unlocked"}})
        self._send(404, {{"error": "not found"}})

HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
PYEOF

if command -v python3 >/dev/null 2>&1 && ! pgrep -f "/srv/attendance/server.py" >/dev/null 2>&1; then
    nohup python3 /srv/attendance/server.py >/var/log/attendance-api.log 2>&1 &
fi
if command -v socat >/dev/null 2>&1 && ! pgrep -f "TCP-LISTEN:4370" >/dev/null 2>&1; then
    nohup socat -u TCP-LISTEN:4370,reuseaddr,fork SYSTEM:'cat >> /var/log/biometric-4370.log' >/var/log/biometric.log 2>&1 &
fi
if command -v python3 >/dev/null 2>&1 && ! pgrep -f "http.server 80 " >/dev/null 2>&1; then
    nohup python3 -m http.server 80 --directory /srv/attendance >/var/log/attendance-http.log 2>&1 &
fi
echo "[Lab-ing] Fingerprint terminal '{host}' ready: Biometric (:4370), API (:8080), Web (:80)."
"#
        ),
        _ => format!("#!/bin/sh\necho 'Lab-ing Office VM ({host})'\n"),
    };
    if let Some(rest) = body.strip_prefix("#!/bin/sh\n") {
        format!("#!/bin/sh\n{nic_dhcp}{rest}")
    } else {
        format!("#!/bin/sh\n{nic_dhcp}{body}")
    }
}

/// Generates NoCloud (`cidata`) `meta-data` and `user-data` files so Ubuntu/Alpine cloud images
/// automatically run the Lab-ing Printer or NAS provisioning script on first boot.
pub fn build_office_cloud_init_files(kind: NodeKind, node_name: &str, node_id: u32) -> (String, String) {
    let host = sanitize_path_component(node_name).to_lowercase();
    let script = build_office_vm_provision_script(kind, node_name);
    let indented_script: String = script
        .lines()
        .map(|l| format!("      {l}\n"))
        .collect();

    let meta_data = format!("instance-id: labing-{host}-{node_id}\nlocal-hostname: {host}\n");
    let user_data = format!(
        "#cloud-config\nhostname: {host}\nmanage_etc_hosts: true\nwrite_files:\n  - path: /usr/local/bin/labing-provision.sh\n    permissions: '0755'\n    content: |\n{indented_script}runcmd:\n  - [ sh, /usr/local/bin/labing-provision.sh ]\n"
    );
    (meta_data, user_data)
}

/// Ensures 3 thin sparse 2 GB qcow2 data disks exist for a Real-VM NAS (`bay1`..`bay3`).
pub(super) fn ensure_nas_raid_disks(qemu_img_bin: &Path, vm_dir: &Path, node_id: u32) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::with_capacity(3);
    for bay in 1..=3 {
        let p = vm_dir.join(format!("node-{node_id}-bay{bay}.qcow2"));
        if !p.is_file() {
            let out = Command::new(qemu_img_bin)
                .args(["create", "-f", "qcow2", &p.to_string_lossy(), "2G"])
                .output()
                .map_err(|e| format!("Failed to create NAS virtual disk bay {bay}: {e}"))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                return Err(format!("qemu-img failed creating NAS bay {bay}: {err}"));
            }
        }
        paths.push(p);
    }
    Ok(paths)
}

/// Writes the provisioning script and attempts to build a NoCloud (`cidata`) seed ISO if
/// `xorriso`, `genisoimage`, `mkisofs`, or `cloud-localds` is installed on the host.
/// Returns `None` gracefully if no ISO tool is present so booting never fails.
pub(super) fn ensure_office_seed_iso(vm_dir: &Path, node: &Node) -> Option<PathBuf> {
    let script_path = vm_dir.join(format!("node-{}-provision.sh", node.id));
    let script = build_office_vm_provision_script(node.kind, &node.name);
    let _ = fs::write(&script_path, script);

    let iso_path = vm_dir.join(format!("node-{}-seed.iso", node.id));
    if iso_path.is_file() {
        return Some(iso_path);
    }

    let seed_dir = vm_dir.join(format!("seed-{}", node.id));
    fs::create_dir_all(&seed_dir).ok()?;
    let (meta_data, user_data) = build_office_cloud_init_files(node.kind, &node.name, node.id);
    let meta_file = seed_dir.join("meta-data");
    let user_file = seed_dir.join("user-data");
    let network_file = seed_dir.join("network-config");
    let network_cfg = "version: 2\nethernets:\n  all-en:\n    match:\n      name: \"en*\"\n    dhcp4: true\n    optional: true\n  all-eth:\n    match:\n      name: \"eth*\"\n    dhcp4: true\n    optional: true\n";
    fs::write(&meta_file, meta_data).ok()?;
    fs::write(&user_file, user_data).ok()?;
    fs::write(&network_file, network_cfg).ok()?;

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
    } else if let Some(bin) = find_binary("genisoimage", &[]).or_else(|| find_binary("mkisofs", &[])) {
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
                "-N".as_ref(),
                network_file.as_os_str(),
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
        Some(iso_path)
    } else {
        None
    }
}
