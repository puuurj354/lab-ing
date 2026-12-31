//! Real-Mode Auto-Grading Engine for Hybrid QEMU VM & Docker Container Labs.
//!
//! Evaluates `LabCheckSpec` items against live running runtimes:
//! - Checks actual QEMU PID / Docker container liveness for `NodeRunning`.
//! - Runs bounded `docker exec` ICMP ping, TCP/UDP port, and DNS probes from running Docker nodes.
//! - Probes real localhost-forwarded TCP service ports (SSH, HTTP, WinBox, Proxmox, CUPS, JetDirect, SMB)
//!   on running QEMU/Docker nodes using non-blocking socket timeouts.
//! - Falls back cleanly to L2Fabric physical/RF/GPON path evaluation when an endpoint has no exec channel.

use crate::domain::model::{
    CheckKind, CheckResult, Lab, Node, NodeKind, NodeState, PacketProto,
};
use crate::domain::physics::{
    analyze_lab_path, analyze_lab_path_for_service, compute_pon_paths_for_lab,
};
use crate::domain::sim::{evaluate_lab_checks, parse_ipv4};
use crate::infra::docker_engine::DockerRuntimeManager;
use crate::infra::qemu_engine::{is_proxmox_node, QemuRuntimeManager};
use std::collections::HashMap;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Immutable runtime snapshot passed into the background real-mode grading thread.
#[derive(Debug, Clone)]
pub struct RealGraderSnapshot {
    pub lab: Lab,
    pub docker_bin: Option<PathBuf>,
    pub running_qemu: HashMap<u32, u32>,
    pub running_docker: HashMap<u32, String>,
}

/// Completed asynchronous Real-Mode verification batch delivered back to the UI thread.
#[derive(Debug, Clone)]
pub struct RealVerifyResult {
    pub lab_id: String,
    pub results: Vec<CheckResult>,
    pub close_after_verify: bool,
}

pub type RealVerifySlot = Arc<Mutex<Option<RealVerifyResult>>>;

impl RealGraderSnapshot {
    pub fn capture(lab: &Lab, qemu: &QemuRuntimeManager, docker: &DockerRuntimeManager) -> Self {
        let mut running_qemu = HashMap::new();
        let mut running_docker = HashMap::new();
        for n in &lab.nodes {
            if let Some(vm) = qemu.vm_info(n.id) {
                running_qemu.insert(n.id, vm.pid);
            }
            if let Some(dc) = docker.container_info(n.id) {
                running_docker.insert(n.id, dc.container_name.clone());
            }
        }
        Self {
            lab: lab.clone(),
            docker_bin: docker.host.docker_bin.clone(),
            running_qemu,
            running_docker,
        }
    }
}

/// Spawns real-mode verification on a background worker thread so live probes never block the GUI.
pub fn spawn_real_lab_verification(
    snap: RealGraderSnapshot,
    slot: RealVerifySlot,
    close_after_verify: bool,
) {
    thread::spawn(move || {
        let lab_id = snap.lab.id.clone();
        let results = evaluate_real_lab_checks(&snap);
        if let Ok(mut guard) = slot.lock() {
            *guard = Some(RealVerifyResult {
                lab_id,
                results,
                close_after_verify,
            });
        }
    });
}

/// Maps a guest TCP service port to its localhost-forwarded host port on `node`, when forwarded.
pub fn host_forwarded_tcp_port(node: &Node, guest_port: u16) -> Option<u16> {
    if let Some(op) = node.office_vm_ports() {
        return match (node.kind, guest_port) {
            (NodeKind::Printer, 22) => Some(op.ssh),
            (NodeKind::Printer, 631) => Some(op.web),
            (NodeKind::Printer, 9100) => Some(op.service_primary),
            (NodeKind::Printer, 80) => Some(op.service_secondary),
            (NodeKind::Nas, 22) => Some(op.ssh),
            (NodeKind::Nas, 80) => Some(op.web),
            (NodeKind::Nas, 445) => Some(op.service_primary),
            (NodeKind::Nas, 2049) => Some(op.service_secondary),
            (NodeKind::IpCamera, 22) => Some(op.ssh),
            (NodeKind::IpCamera, 80) => Some(op.web),
            (NodeKind::IpCamera, 554) => Some(op.service_primary),
            (NodeKind::IpCamera, 8080) => Some(op.service_secondary),
            (NodeKind::IpPhone, 22) => Some(op.ssh),
            (NodeKind::IpPhone, 80) => Some(op.web),
            (NodeKind::IpPhone, 5060) => Some(op.service_primary),
            (NodeKind::IpPhone, 5061) => Some(op.service_secondary),
            (NodeKind::Fingerprint, 22) => Some(op.ssh),
            (NodeKind::Fingerprint, 80) => Some(op.web),
            (NodeKind::Fingerprint, 4370) => Some(op.service_primary),
            (NodeKind::Fingerprint, 8080) => Some(op.service_secondary),
            _ => None,
        };
    }
    let base = node.management_port();
    if is_proxmox_node(node) {
        return match guest_port {
            22 => Some(base + 1),
            8006 => Some(base + 2),
            80 => Some(base),
            _ => None,
        };
    }
    if node.is_docker_node() {
        return match (node.kind, guest_port) {
            (NodeKind::Server | NodeKind::Router | NodeKind::Switch, 22) => Some(base + 1),
            (NodeKind::Server, 80) => Some(base + 2),
            _ => None,
        };
    }
    match guest_port {
        8291 => Some(base),
        22 => Some(base + 1),
        80 => Some(base + 2),
        _ => None,
    }
}

/// Probes `127.0.0.1:<port>` with a short bounded timeout to confirm a real service is listening.
pub fn probe_localhost_tcp_port(port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, timeout).is_ok()
}

fn is_node_live(snap: &RealGraderSnapshot, node: &Node) -> (bool, String) {
    if let Some(&pid) = snap.running_qemu.get(&node.id) {
        return (true, format!("QEMU VM running (PID {pid})"));
    }
    if let Some(cname) = snap.running_docker.get(&node.id) {
        return (true, format!("Docker container '{cname}' running"));
    }
    if node.is_docker_node() {
        return (false, "Docker container is stopped".to_string());
    }
    if QemuRuntimeManager::is_vm_node(node) {
        return (false, "QEMU VM is stopped".to_string());
    }
    if node.state == NodeState::Running {
        (true, format!("{} is running", node.name))
    } else {
        (false, format!("{} is {}", node.name, node.state.label()))
    }
}

fn resolve_target_ip(lab: &Lab, target: &str) -> String {
    if let Some(dst) = lab.node_by_name(target) {
        if dst.kind == NodeKind::Internet {
            return "8.8.8.8".to_string();
        }
        if let Some(ip) = dst.first_ip() {
            return ip;
        }
    }
    target.trim().to_string()
}

fn sanitize_probe_arg(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
        .take(96)
        .collect()
}

/// Evaluates all automated checks for a Real QEMU / Docker Hybrid lab.
pub fn evaluate_real_lab_checks(snap: &RealGraderSnapshot) -> Vec<CheckResult> {
    let Some(course) = &snap.lab.course else {
        return Vec::new();
    };
    // Pre-compute baseline checks for structural/fallback kinds
    let baseline = evaluate_lab_checks(&snap.lab);
    let mut cached_pon = None;
    let mut results = Vec::with_capacity(course.checks.len());

    for (idx, check) in course.checks.iter().enumerate() {
        let (passed, detail) = match &check.kind {
            CheckKind::NodeRunning(name) => match snap.lab.node_by_name(name) {
                Some(n) => is_node_live(snap, n),
                None => (false, format!("Node {name} is missing")),
            },
            CheckKind::AllLinksUp => {
                let down = snap.lab.links.iter().filter(|l| !l.up).count();
                if down == 0 {
                    (true, "All physical fabric cables are UP".to_string())
                } else {
                    (false, format!("{down} cable(s) currently unplugged/down"))
                }
            }
            CheckKind::LinkUp { a, b } => {
                let found = snap.lab.links.iter().any(|l| {
                    let na = snap.lab.node(l.a_node).map(|n| n.name.as_str()).unwrap_or("");
                    let nb = snap.lab.node(l.b_node).map(|n| n.name.as_str()).unwrap_or("");
                    ((na.eq_ignore_ascii_case(a) && nb.eq_ignore_ascii_case(b))
                        || (na.eq_ignore_ascii_case(b) && nb.eq_ignore_ascii_case(a)))
                        && l.up
                });
                (
                    found,
                    if found {
                        format!("Fabric link {a} - {b} is UP")
                    } else {
                        format!("Fabric link {a} - {b} is missing or down")
                    },
                )
            }
            CheckKind::PingReachable { from, to } => eval_real_ping(snap, from, to, true),
            CheckKind::PingBlocked { from, to } => eval_real_ping(snap, from, to, false),
            CheckKind::ServicePortReachable {
                from,
                to,
                proto,
                port,
            } => eval_real_service_port(snap, from, to, *proto, *port, true),
            CheckKind::ServicePortBlocked {
                from,
                to,
                proto,
                port,
            } => eval_real_service_port(snap, from, to, *proto, *port, false),
            CheckKind::DnsResolves {
                from,
                query,
                expected_ip,
            } => eval_real_dns(snap, from, query, expected_ip, baseline.get(idx)),
            CheckKind::MinThroughputMbps {
                from,
                to,
                min_mbps,
            } => match (snap.lab.node_by_name(from), snap.lab.node_by_name(to)) {
                (Some(src), Some(dst)) => {
                    let telem = analyze_lab_path(&snap.lab, src.id, dst.id);
                    if !telem.reachable {
                        (
                            false,
                            format!(
                                "[Real Fabric] {from} -> {to} unreachable ({})",
                                telem.reason.unwrap_or_else(|| "no UP path".into())
                            ),
                        )
                    } else {
                        let observed_mbps = telem
                            .path_links
                            .iter()
                            .filter_map(|&lid| snap.lab.link(lid))
                            .map(|l| l.traffic_kbps / 1000.0)
                            .fold(0.0_f32, f32::max);
                        let effective = telem.bottleneck_mbps.max(observed_mbps);
                        let ok = effective >= *min_mbps;
                        (
                            ok,
                            format!(
                                "[Real Fabric] Capacity {:.1} Mbps (live {:.1} Mbps) vs target >= {:.1} Mbps",
                                telem.bottleneck_mbps, observed_mbps, min_mbps
                            ),
                        )
                    }
                }
                _ => (false, format!("Endpoint {from} or {to} not found")),
            },
            CheckKind::PonOnuOnline { onu } => {
                let paths =
                    cached_pon.get_or_insert_with(|| compute_pon_paths_for_lab(&snap.lab, 1490));
                match paths.iter().find(|p| p.onu_name.eq_ignore_ascii_case(onu)) {
                    Some(path) => (
                        path.data_plane_up,
                        format!(
                            "[Real GPON] {onu}: {} (loss {:.1} dB)",
                            path.state_label, path.downstream_loss_db
                        ),
                    ),
                    None => (false, format!("{onu} has no optical path to any OLT")),
                }
            }
            _ => match baseline.get(idx) {
                Some(b) => (b.passed, b.detail.clone()),
                None => (false, "Check could not be evaluated".to_string()),
            },
        };

        results.push(CheckResult {
            id: check.id.clone(),
            title: check.title.clone(),
            passed,
            detail,
        });
    }

    results
}

fn eval_real_ping(
    snap: &RealGraderSnapshot,
    from: &str,
    to: &str,
    expect_reachable: bool,
) -> (bool, String) {
    let Some(src) = snap.lab.node_by_name(from) else {
        return (false, format!("Source node {from} not found"));
    };
    let (src_live, src_msg) = is_node_live(snap, src);
    if !src_live {
        return (
            !expect_reachable,
            format!("Source {from} is not running ({src_msg})"),
        );
    }

    let target_ip = sanitize_probe_arg(&resolve_target_ip(&snap.lab, to));
    // 1. Genuine live ICMP ping from inside a running Docker container
    if let (Some(bin), Some(cname)) = (snap.docker_bin.as_ref(), snap.running_docker.get(&src.id)) {
        if !target_ip.is_empty() {
            let cmd = format!("ping -c 2 -W 1 {target_ip}");
            if let Ok((code, out)) =
                DockerRuntimeManager::exec_command_capture(bin, cname, &cmd, Duration::from_millis(2800))
            {
                let ok = code == 0;
                return if expect_reachable {
                    (
                        ok,
                        if ok {
                            format!("[Docker Ping] {from} -> {target_ip} OK")
                        } else {
                            let brief = out.lines().last().unwrap_or("no reply");
                            format!("[Docker Ping] {from} -> {target_ip} failed ({brief})")
                        },
                    )
                } else {
                    (
                        !ok,
                        if !ok {
                            format!("[Docker Ping] {from} properly isolated from {target_ip}")
                        } else {
                            format!("SECURITY LEAK [Docker Ping]: {from} reached {target_ip}!")
                        },
                    )
                };
            }
        }
    }

    // 2. Real L2Fabric operational path + endpoint liveness verification
    if let Some(dst) = snap.lab.node_by_name(to) {
        let (dst_live, dst_msg) = is_node_live(snap, dst);
        let telem = analyze_lab_path(&snap.lab, src.id, dst.id);
        let reachable = dst_live && telem.reachable;
        if expect_reachable {
            (
                reachable,
                if reachable {
                    format!("[Real Fabric] {from} -> {to} live path UP ({})", telem.path_summary)
                } else if !dst_live {
                    format!("[Real Fabric] Target {to} offline ({dst_msg})")
                } else {
                    format!(
                        "[Real Fabric] {from} -> {to} blocked ({})",
                        telem.reason.unwrap_or_else(|| "no UP path".into())
                    )
                },
            )
        } else {
            (
                !reachable,
                if !reachable {
                    format!("[Real Fabric] {from} isolated from {to}")
                } else {
                    format!("[Real Fabric] {from} still has an active path to {to}")
                },
            )
        }
    } else {
        (
            false,
            format!("Target {to} not found for Real-Mode probe (use a Docker source for raw IP ping)"),
        )
    }
}

fn eval_real_service_port(
    snap: &RealGraderSnapshot,
    from: &str,
    to: &str,
    proto: PacketProto,
    port: u16,
    expect_reachable: bool,
) -> (bool, String) {
    let Some(src) = snap.lab.node_by_name(from) else {
        return (false, format!("Source node {from} not found"));
    };
    let target_ip = sanitize_probe_arg(&resolve_target_ip(&snap.lab, to));

    // 1. Live L4 probe from inside a running Docker container (`nc -z`)
    if let (Some(bin), Some(cname)) = (snap.docker_bin.as_ref(), snap.running_docker.get(&src.id)) {
        if !target_ip.is_empty() {
            let udp_flag = if proto == PacketProto::Udp { "-u " } else { "" };
            let cmd = format!(
                "if command -v nc >/dev/null 2>&1; then nc -z {udp_flag}-w 2 {target_ip} {port}; else exit 127; fi"
            );
            if let Ok((code, _)) =
                DockerRuntimeManager::exec_command_capture(bin, cname, &cmd, Duration::from_millis(2600))
            {
                if code != 127 {
                    let ok = code == 0;
                    return if expect_reachable {
                        (
                            ok,
                            if ok {
                                format!(
                                    "[Docker Probe] {from} -> {target_ip}:{port}/{} OPEN",
                                    proto.label()
                                )
                            } else {
                                format!(
                                    "[Docker Probe] {from} -> {target_ip}:{port}/{} refused/filtered",
                                    proto.label()
                                )
                            },
                        )
                    } else {
                        (
                            !ok,
                            if !ok {
                                format!(
                                    "[Docker Probe] {from} -> {target_ip}:{port}/{} properly blocked",
                                    proto.label()
                                )
                            } else {
                                format!(
                                    "SECURITY LEAK [Docker Probe]: {from} reached {target_ip}:{port}/{}!",
                                    proto.label()
                                )
                            },
                        )
                    };
                }
            }
        }
    }

    // 2. Direct live TCP probe on localhost-forwarded port of a running QEMU VM / Docker service
    if proto == PacketProto::Tcp {
        if let Some(dst) = snap.lab.node_by_name(to) {
            let (dst_live, _) = is_node_live(snap, dst);
            let telem = analyze_lab_path_for_service(&snap.lab, src.id, dst.id, proto, Some(port));
            if let Some(host_port) = host_forwarded_tcp_port(dst, port) {
                let listening = dst_live && probe_localhost_tcp_port(host_port, Duration::from_millis(250));
                let ok = listening && telem.reachable;
                return if expect_reachable {
                    (
                        ok,
                        if ok {
                            format!(
                                "[Live TCP Probe] {to} TCP/{port} listening (127.0.0.1:{host_port}) & fabric path UP"
                            )
                        } else if !dst_live {
                            format!("[Live TCP Probe] {to} is stopped")
                        } else if !listening {
                            format!(
                                "[Live TCP Probe] {to} TCP/{port} not listening on 127.0.0.1:{host_port}"
                            )
                        } else {
                            format!(
                                "[Live TCP Probe] Fabric path {from} -> {to} is down ({})",
                                telem.reason.unwrap_or_else(|| "blocked".into())
                            )
                        },
                    )
                } else {
                    (
                        !ok,
                        if !ok {
                            format!("[Live TCP Probe] {from} -> {to} TCP/{port} blocked/closed")
                        } else {
                            format!("SECURITY LEAK: {to} TCP/{port} is still reachable from {from}!")
                        },
                    )
                };
            }
        }
    }

    // 3. Fallback to real L2Fabric path telemetry
    if let Some(dst) = snap.lab.node_by_name(to) {
        let telem = analyze_lab_path_for_service(&snap.lab, src.id, dst.id, proto, Some(port));
        if expect_reachable {
            (
                telem.reachable,
                if telem.reachable {
                    format!(
                        "[Real Fabric] {from} -> {to} ({}/{port}) path UP",
                        proto.label()
                    )
                } else {
                    format!(
                        "[Real Fabric] {from} -> {to} ({}/{port}) failed: {}",
                        proto.label(),
                        telem.reason.unwrap_or_else(|| "unreachable".into())
                    )
                },
            )
        } else {
            (
                !telem.reachable,
                if !telem.reachable {
                    format!("[Real Fabric] {from} -> {to} ({}/{port}) blocked", proto.label())
                } else {
                    format!("[Real Fabric] {from} -> {to} ({}/{port}) still open", proto.label())
                },
            )
        }
    } else {
        (false, format!("Target node {to} not found"))
    }
}

fn eval_real_dns(
    snap: &RealGraderSnapshot,
    from: &str,
    query: &str,
    expected_ip: &str,
    fallback: Option<&CheckResult>,
) -> (bool, String) {
    if let Some(src) = snap.lab.node_by_name(from) {
        if let (Some(bin), Some(cname)) = (snap.docker_bin.as_ref(), snap.running_docker.get(&src.id))
        {
            let safe_q = sanitize_probe_arg(query);
            if !safe_q.is_empty() && parse_ipv4(expected_ip).is_some() {
                let cmd = format!(
                    "getent hosts {safe_q} 2>/dev/null || nslookup {safe_q} 2>/dev/null"
                );
                if let Ok((_, out)) = DockerRuntimeManager::exec_command_capture(
                    bin,
                    cname,
                    &cmd,
                    Duration::from_millis(2400),
                ) {
                    let ok = out.contains(expected_ip.trim());
                    return (
                        ok,
                        if ok {
                            format!("[Docker DNS] {from}: {safe_q} -> {expected_ip} OK")
                        } else {
                            format!(
                                "[Docker DNS] {from}: {safe_q} did not resolve to {expected_ip}"
                            )
                        },
                    );
                }
            }
        }
    }
    match fallback {
        Some(b) => (b.passed, b.detail.clone()),
        None => (false, format!("DNS check for {query} unavailable")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::model::{CourseMetadata, LabCheckSpec, LabMode};
    use std::net::TcpListener;

    #[test]
    fn real_grader_probes_live_localhost_tcp_listener() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
        let open_port = listener.local_addr().unwrap().port();
        assert!(probe_localhost_tcp_port(open_port, Duration::from_millis(200)));
        drop(listener);
        assert!(!probe_localhost_tcp_port(open_port, Duration::from_millis(120)));
    }

    #[test]
    fn real_grader_verifies_running_qemu_docker_nodes_and_gpon_gate() {
        let mut lab = Lab::empty("real-grade".into(), "Hybrid Ticket".into(), String::new());
        lab.mode = LabMode::RealQemu;
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 2, 256, 1);
        let srv = lab.add_node("SRV1".into(), NodeKind::Server, 200.0, 0.0, 1, 128, 1);
        lab.node_mut(r1).unwrap().vm_image_path = Some("/tmp/chr.qcow2".into());
        lab.node_mut(srv).unwrap().docker_image = Some("labing/server:latest".into());
        let l1 = lab.add_link(r1, "ether1".into(), srv, "eth1".into()).unwrap();
        lab.start_all();

        lab.course = Some(CourseMetadata {
            catalog_id: "hybrid-test".into(),
            code: "HYB-01".into(),
            title: "Hybrid Test".into(),
            level: "Intermediate".into(),
            summary: "Hybrid Real QEMU + Docker verification test".into(),
            guide_steps: vec![],
            hints: vec![],
            checks: vec![
                LabCheckSpec {
                    id: "c1".into(),
                    title: "R1 QEMU Running".into(),
                    kind: CheckKind::NodeRunning("R1".into()),
                },
                LabCheckSpec {
                    id: "c2".into(),
                    title: "SRV1 Docker Running".into(),
                    kind: CheckKind::NodeRunning("SRV1".into()),
                },
                LabCheckSpec {
                    id: "c3".into(),
                    title: "Link R1-SRV1 UP".into(),
                    kind: CheckKind::LinkUp {
                        a: "R1".into(),
                        b: "SRV1".into(),
                    },
                },
            ],
            faults_count: 1,
        });

        // Initially neither QEMU nor Docker runtime is registered -> NodeRunning checks must FAIL
        let mut snap = RealGraderSnapshot {
            lab: lab.clone(),
            docker_bin: None,
            running_qemu: HashMap::new(),
            running_docker: HashMap::new(),
        };
        let r_stopped = evaluate_real_lab_checks(&snap);
        assert!(!r_stopped[0].passed);
        assert!(!r_stopped[1].passed);
        assert!(r_stopped[2].passed);

        // Register live QEMU PID & Docker container name -> all 3 checks PASS!
        snap.running_qemu.insert(r1, 4242);
        snap.running_docker.insert(srv, "labing-admin-real-grade-n2".into());
        let r_running = evaluate_real_lab_checks(&snap);
        assert!(r_running[0].passed && r_running[0].detail.contains("4242"));
        assert!(r_running[1].passed && r_running[1].detail.contains("labing-admin-real-grade-n2"));
        assert!(r_running[2].passed);

        // Unplugging cable fails LinkUp check
        snap.lab.link_mut(l1).unwrap().up = false;
        let r_cut = evaluate_real_lab_checks(&snap);
        assert!(!r_cut[2].passed);
    }
}
