//! Canvas action dispatcher, runtime/UI state reconciliation, and node wipe/delete handlers.

#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::domain::catalog_data::try_build_catalog_lab;
#[allow(unused_imports)]
use crate::domain::model::*;
#[allow(unused_imports)]
use crate::domain::sim::{
    compute_routing_summary, evaluate_lab_checks, generate_capture_frames, simulate_ping,
    simulate_traceroute,
};
#[allow(unused_imports)]
use crate::infra::accounts::{AccountRecord, AccountStore, AccountWorkspace};
#[allow(unused_imports)]
use crate::infra::docker_engine::{default_docker_profile_for, DockerLogSlot, DockerRuntimeManager};
#[allow(unused_imports)]
use crate::infra::office_engine::{wall_clock_date_hms, OfficeDeviceManager};
#[allow(unused_imports)]
use crate::infra::pcap_capture::{CaptureEncapsulation, CaptureTarget, WiresharkManager};
#[allow(unused_imports)]
use crate::infra::qemu_engine::{
    build_office_vm_provision_script, compute_guest_port_mapping, infer_kind_from_filename,
    is_proxmox_node, node_has_host_port_forwards, AsyncFilePicker, FilePickResult,
    FilePickerContext, QemuRuntimeManager,
};
#[allow(unused_imports)]
use crate::ui::canvas::{
    render_topology_canvas, render_topology_toolbar, zone_accent_color, CanvasAction,
    CanvasViewState,
};
#[allow(unused_imports)]
use crate::ui::catalog_pack::{
    render_catalog_yaml_modal, render_ticket_builder_modal, CatalogYamlModalState,
    ExternalCatalogStore, TicketBuilderState,
};
#[allow(unused_imports)]
use crate::ui::catalog_page::{render_catalog_page, CatalogPageAction, CatalogPageState};
#[allow(unused_imports)]
use crate::ui::inspector::{render_inspector_panel, InspectorCtx};
#[allow(unused_imports)]
use crate::ui::net_tools::{
    render_chaos_failover_window, render_subnet_planner_window, ChaosFailoverState,
    SubnetPlannerState,
};
#[allow(unused_imports)]
use crate::ui::office_panel::{render_office_device_panels, OfficePanelUiState};
#[allow(unused_imports)]
use crate::ui::pages::*;
#[allow(unused_imports)]
use crate::ui::pro_tools::{render_pro_tool_windows, ProToolsUiState};
#[allow(unused_imports)]
use crate::ui::proxmox_panel::{render_proxmox_panels, ProxmoxPanelState};
#[allow(unused_imports)]
use crate::ui::sim_advanced_ui::{
    render_net_services_window, render_packet_flow_window, NetServicesTab, NetServicesWindowState,
    PacketFlowTab, PacketFlowWindowState,
};
#[allow(unused_imports)]
use crate::ui::theme::{apply_theme, badge, primary_button, subtle_button, ThemeMode, ThemePalette};
#[allow(unused_imports)]
use crate::ui::ticket_window::{render_ticket_window, TicketWindowState, TicketWindowTab};
#[allow(unused_imports)]
use crate::ui::traffic_gen::{render_traffic_gen_window, TrafficGenState, TrafficTab};
#[allow(unused_imports)]
use crate::ui::ui_kit::{notice_banner, segmented_tabs, status_dot_pill};
#[allow(unused_imports)]
use crate::ui::view_3d::{render_topology_3d_canvas, CanvasViewMode};
#[allow(unused_imports)]
use egui::{Align2, Color32, CornerRadius, Margin, Pos2, Rect, RichText, Stroke, Vec2};
#[allow(unused_imports)]
use std::collections::HashMap;
#[allow(unused_imports)]
use std::path::PathBuf;

impl LabingApp {
    pub(super) fn handle_canvas_actions(&mut self, actions: Vec<CanvasAction>, now: f64) {
        for act in actions {
            match act {
                CanvasAction::OpenAddNodeModal => {
                    self.add_node_modal.open = true;
                    self.add_node_modal.name_prefix.clear();
                    self.add_node_modal.selected_image_path = None;
                    self.add_node_modal.use_fabric_switch = self.add_node_modal.kind == NodeKind::Switch;
                    self.add_node_modal.engine_mode = if self.add_node_modal.kind.is_office_device() {
                        DeviceEngineMode::BuiltIn
                    } else if self.add_node_modal.kind.supports_docker()
                        && self.qemu.host.images_for_kind(self.add_node_modal.kind).is_empty()
                    {
                        DeviceEngineMode::Docker
                    } else {
                        DeviceEngineMode::RealQemu
                    };
                    if let Some(prof) = default_docker_profile_for(self.add_node_modal.kind) {
                        self.add_node_modal.selected_docker_image = prof.image_tag.to_string();
                    }
                    self.docker.host.refresh();
                }
                CanvasAction::OpenConsole(nid) => {
                    self.open_or_focus_console(nid);
                }
                CanvasAction::OpenDesktop(nid) => {
                    let is_real = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
                    if is_real {
                        if let Some(n) = self.active_lab().and_then(|l| l.node(nid)) {
                            let name = n.name.clone();
                            match self.qemu.open_desktop_window(&name, nid) {
                                Ok(m) => self.set_toast(m, now),
                                Err(e) => self.set_toast(e, now),
                            }
                        }
                    } else if let Some(n) = self.active_lab().and_then(|l| l.node(nid)).cloned() {
                        self.sim_desktop = Some(SimDesktopState::new(&n));
                    }
                }
                CanvasAction::OpenAddZoneModal => {
                    self.zone_modal = ZoneModalState {
                        open: true,
                        editing_zone_id: None,
                        label: "Server Room".to_string(),
                        color_idx: (self.active_lab().map(|l| l.zones.len()).unwrap_or(0) % 6) as u8,
                    };
                }
                CanvasAction::OpenEditZoneModal(zid) => {
                    if let Some(z) = self.active_lab().and_then(|l| l.zones.iter().find(|z| z.id == zid)).cloned() {
                        self.zone_modal = ZoneModalState {
                            open: true,
                            editing_zone_id: Some(zid),
                            label: z.label,
                            color_idx: z.color_idx,
                        };
                    }
                }
                CanvasAction::DeleteZone(zid) => {
                    self.push_undo_snapshot();
                    if let Some(lab) = self.active_lab_mut() {
                        lab.delete_zone(zid);
                        self.workspace_dirty = true;
                        self.set_toast("Deleted room zone".to_string(), now);
                    }
                }
                CanvasAction::OpenRfWorld => {
                    self.pro.open_rf_world();
                }
                CanvasAction::OpenRfAntenna(nid) => {
                    self.pro.open_rf_antenna(nid);
                }
                CanvasAction::OpenPonStatus(nid) => {
                    self.pro.open_pon_status(nid);
                }
                CanvasAction::OpenPonSettings(nid) => {
                    self.pro.open_pon_settings(nid);
                }
                CanvasAction::OpenPonOtdr(onu_opt) => {
                    self.pro.open_pon_otdr(onu_opt);
                }
                CanvasAction::OpenFiberModal(lid) => {
                    self.pro.fiber_modal_link_id = Some(lid);
                }
                CanvasAction::OpenNmap(src_opt) => {
                    self.pro.nmap.open = true;
                    self.pro.nmap.source_node_id = src_opt;
                }
                CanvasAction::OpenSubnetPlanner => {
                    self.subnet_planner.open = true;
                }
                CanvasAction::OpenChaosTester(link_opt) => {
                    self.chaos_failover.open = true;
                    if let Some(lid) = link_opt {
                        self.chaos_failover.target_link_id = Some(lid);
                    }
                }
                CanvasAction::OpenTrafficGen(src_opt) => {
                    self.traffic_gen.open = true;
                    self.traffic_gen.tab = TrafficTab::LiveRun;
                    if let Some(nid) = src_opt {
                        self.traffic_gen.src_node_id = Some(nid);
                    }
                }
                CanvasAction::OpenDownloadSim(cli_opt) => {
                    self.traffic_gen.open = true;
                    self.traffic_gen.tab = TrafficTab::FileDownload;
                    if let Some(nid) = cli_opt {
                        self.traffic_gen.src_node_id = Some(nid);
                    }
                }
                CanvasAction::OpenPacketFlowDebugger {
                    src_node_id,
                    firewall_tab,
                } => {
                    self.packet_flow_win.open = true;
                    self.packet_flow_win.tab = if firewall_tab {
                        PacketFlowTab::FirewallAcls
                    } else {
                        PacketFlowTab::Debugger
                    };
                    if let Some(nid) = src_node_id {
                        if firewall_tab {
                            self.packet_flow_win.acl_node_id = Some(nid);
                        } else {
                            self.packet_flow_win.src_node_id = Some(nid);
                        }
                    }
                }
                CanvasAction::OpenNetServices { node_id, tab } => {
                    self.net_services_win.open = true;
                    self.net_services_win.tab = match tab {
                        1 => NetServicesTab::Dns,
                        2 => NetServicesTab::Bgp,
                        _ => NetServicesTab::Dhcp,
                    };
                    if let Some(nid) = node_id {
                        self.net_services_win.selected_node_id = Some(nid);
                        self.net_services_win.loaded_dhcp_node = None;
                        self.net_services_win.loaded_bgp_node = None;
                    }
                }
                CanvasAction::OpenRealConsole(nid) => {
                    if let Some(n) = self.active_lab().and_then(|l| l.node(nid)).cloned() {
                        self.real_console.open_tab(nid);
                        if n.is_docker_node() && self.docker.is_running(nid) {
                            if let Err(e) = self.docker.ensure_console_session(nid, &n.name) {
                                self.set_toast(e, now);
                            }
                        }
                    }
                }
                CanvasAction::ToggleRealConsoleDrawer => {
                    self.real_console.open = !self.real_console.open;
                    if self.real_console.open && self.real_console.tabs.is_empty() {
                        if let Some(lab) = self.active_lab() {
                            if let Some(first_running) = lab.nodes.iter().find(|n| {
                                (n.is_docker_node() && self.docker.is_running(n.id))
                                    || (QemuRuntimeManager::is_vm_node(n)
                                        && self.qemu.is_running(n.id))
                            }) {
                                self.real_console.open_tab(first_running.id);
                            }
                        }
                    }
                }
                CanvasAction::PushZtpNow(nid) => {
                    if let Some(n) = self.active_lab().and_then(|l| l.node(nid)).cloned() {
                        let res = if n.is_docker_node() {
                            self.docker.push_ztp_now(&n)
                        } else if QemuRuntimeManager::is_vm_node(&n) {
                            self.qemu.push_ztp_via_serial(&n)
                        } else {
                            Err(format!(
                                "{} does not support Real-Mode ZTP injection.",
                                n.name
                            ))
                        };
                        match res {
                            Ok(msg) => self.set_toast(msg, now),
                            Err(e) => self.set_toast(e, now),
                        }
                    }
                }
                CanvasAction::OpenOfficePanel(nid) => {
                    let is_real = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
                    if let Some(n) = self.active_lab().and_then(|l| l.node(nid)).cloned() {
                        if is_real && (n.is_real_vm_office() || n.is_docker_node()) {
                            self.login_info_node_id = Some(nid);
                            continue;
                        }
                        let st_arc = self.office_mgr.ensure_state(&n);
                        if let std::collections::hash_map::Entry::Vacant(e) = self.office_panels.entry(nid) {
                            if let Ok(st) = st_arc.lock() {
                                e.insert(OfficePanelUiState::new(nid, &st));
                            }
                        }
                    }
                }
                CanvasAction::OpenProxmoxPanel(nid) => {
                    if !self.open_proxmox_panels.contains(&nid) {
                        self.open_proxmox_panels.push(nid);
                    }
                }
                CanvasAction::BootAndOpenDesktop(nid) => {
                    if let Some(lab_snap) = self.active_lab().cloned() {
                        if let Some(node_snap) = lab_snap.node(nid).cloned() {
                            match self.qemu.start_node(&lab_snap, &node_snap) {
                                Ok(start_msg) => {
                                    if let Some(lab) = self.active_lab_mut() {
                                        if let Some(nm) = lab.node_mut(nid) {
                                            nm.state = NodeState::Running;
                                        }
                                        lab.running = true;
                                    }
                                    match self.qemu.open_desktop_window(&node_snap.name, nid) {
                                        Ok(dmsg) => self.set_toast(format!("{start_msg} · {dmsg}"), now),
                                        Err(e) => self.set_toast(format!("{start_msg} ({e})"), now),
                                    }
                                }
                                Err(e) => self.set_toast(format!("QEMU error: {e}"), now),
                            }
                        }
                    }
                }
                CanvasAction::OpenNativeTerminal { node_id, ssh } => {
                    if let Some(n) = self.active_lab().and_then(|l| l.node(node_id)).cloned() {
                        if n.is_docker_node() {
                            match self.docker.open_native_terminal(
                                &n.name,
                                node_id,
                                self.qemu.host.detected_terminal.as_deref(),
                                &self.qemu.host.detected_shell,
                            ) {
                                Ok(m) => self.set_toast(m, now),
                                Err(e) => self.set_toast(e, now),
                            }
                        } else {
                            match self.qemu.open_native_terminal(&n.name, node_id, ssh) {
                                Ok(m) => self.set_toast(m, now),
                                Err(e) => self.set_toast(e, now),
                            }
                        }
                    }
                }
                CanvasAction::BootAndOpenTerminal(nid) => {
                    if let Some(lab_snap) = self.active_lab().cloned() {
                        if let Some(node_snap) = lab_snap.node(nid).cloned() {
                            if node_snap.is_docker_node() {
                                match self.docker.start_node(
                                    &lab_snap,
                                    &node_snap,
                                    std::sync::Arc::clone(&self.qemu.fabric),
                                    self.qemu.fabric_started_at(),
                                ) {
                                    Ok(start_msg) => {
                                        if let Some(lab) = self.active_lab_mut() {
                                            if let Some(nm) = lab.node_mut(nid) {
                                                nm.state = NodeState::Running;
                                            }
                                            lab.running = true;
                                        }
                                        if let Some(lab) = self.active_lab() {
                                            self.qemu.sync_fabric(lab);
                                        }
                                        match self.docker.open_native_terminal(
                                            &node_snap.name,
                                            nid,
                                            self.qemu.host.detected_terminal.as_deref(),
                                            &self.qemu.host.detected_shell,
                                        ) {
                                            Ok(tmsg) => self.set_toast(format!("{start_msg} · {tmsg}"), now),
                                            Err(e) => self.set_toast(format!("{start_msg} ({e})"), now),
                                        }
                                    }
                                    Err(e) => self.set_toast(format!("Docker error: {e}"), now),
                                }
                            } else {
                                match self.qemu.start_node(&lab_snap, &node_snap) {
                                    Ok(start_msg) => {
                                        if let Some(lab) = self.active_lab_mut() {
                                            if let Some(nm) = lab.node_mut(nid) {
                                                nm.state = NodeState::Running;
                                            }
                                            lab.running = true;
                                        }
                                        match self.qemu.open_native_terminal(&node_snap.name, nid, false) {
                                            Ok(tmsg) => self.set_toast(format!("{start_msg} · {tmsg}"), now),
                                            Err(e) => self.set_toast(format!("{start_msg} ({e})"), now),
                                        }
                                    }
                                    Err(e) => self.set_toast(format!("QEMU error: {e}"), now),
                                }
                            }
                        }
                    }
                }
                CanvasAction::ShowLoginInfo(nid) => {
                    self.login_info_node_id = Some(nid);
                }
                CanvasAction::InspectNode(nid) => {
                    self.inspect_node_id = Some(nid);
                }
                CanvasAction::OpenQuickConfig(nid) => {
                    if let Some(n) = self.active_lab().and_then(|l| l.node(nid)) {
                        self.quick_cfg_modal = QuickConfigModalState {
                            open: true,
                            node_id: nid,
                            port_ips: n
                                .interfaces
                                .iter()
                                .map(|i| QuickConfigPortRow {
                                    port: i.name.clone(),
                                    ip: i.ip_cidr.clone().unwrap_or_default(),
                                    vlan: i.vlan_id.map(|v| v.to_string()).unwrap_or_default(),
                                    tagged: i.vlan_tagged,
                                    enabled: i.enabled,
                                })
                                .collect(),
                            loopback: n.loopback_ip.clone().unwrap_or_default(),
                            default_gw: n.default_gateway.clone().unwrap_or_default(),
                            ospf_enabled: n.ospf_enabled,
                            ospf_area: n.ospf_area.clone(),
                            nat_masquerade: n.nat_masquerade,
                            ztp_enabled: n.ztp_enabled,
                            startup_script: n.startup_script.clone(),
                            show_ztp_preview: false,
                            error: None,
                        };
                    }
                }
                CanvasAction::ClearSwitchMacTable(nid) => {
                    self.qemu.clear_switch_mac_table(nid);
                    self.set_toast("Cleared Switch MAC address table".to_string(), now);
                }
                CanvasAction::OpenRenameNode(nid) => {
                    if let Some(n) = self.active_lab().and_then(|l| l.node(nid)) {
                        self.rename_modal = RenameModalState {
                            open: true,
                            node_id: nid,
                            new_name: n.name.clone(),
                        };
                    }
                }
                CanvasAction::OpenEditEngine(nid) => {
                    if let Some(n) = self.active_lab().and_then(|l| l.node(nid)).cloned() {
                        self.edit_engine_modal = EditEngineModalState::from_node(&n);
                        self.docker.host.refresh();
                    }
                }
                CanvasAction::ExportNodeDiskAsBase(nid) => {
                    let info = self.active_lab().and_then(|l| {
                        l.node(nid).cloned().map(|n| (l.id.clone(), n))
                    });
                    if let Some((lab_id, node)) = info {
                        let acct = self
                            .signed_in_user
                            .as_ref()
                            .map(|u| u.username.as_str())
                            .unwrap_or("admin");
                        match self.runtime_page.start_background_export(
                            &mut self.qemu,
                            acct,
                            &lab_id,
                            node,
                            false,
                        ) {
                            Ok(msg) => self.set_toast(msg, now),
                            Err(err) => self.set_toast(err, now),
                        }
                    }
                }
                CanvasAction::NodePowerToggle(nid) => {
                    let is_real = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
                    let is_office = self
                        .active_lab()
                        .and_then(|l| l.node(nid))
                        .map(|n| n.is_builtin_office())
                        .unwrap_or(false);
                    let is_docker = self
                        .active_lab()
                        .and_then(|l| l.node(nid))
                        .map(|n| n.is_docker_node())
                        .unwrap_or(false);
                    let is_fiber = self
                        .active_lab()
                        .and_then(|l| l.node(nid))
                        .map(|n| n.kind.is_fiber_device())
                        .unwrap_or(false);
                    if is_real && is_docker {
                        if self.docker.is_running(nid) {
                            let msg = self.docker.stop_node(nid);
                            let any_rt = self.qemu.running_count() > 0 || self.docker.running_count() > 0;
                            if let Some(lab) = self.active_lab_mut() {
                                if let Some(n) = lab.node_mut(nid) {
                                    n.state = NodeState::Stopped;
                                    n.cpu_pct = 0.0;
                                    n.mem_used_mb = 0;
                                }
                                lab.running = any_rt || lab.nodes.iter().any(|n| n.state == NodeState::Running);
                            }
                            self.set_toast(msg, now);
                        } else if let Some(lab_snap) = self.active_lab().cloned() {
                            if let Some(node_snap) = lab_snap.node(nid).cloned() {
                                match self.docker.start_node(
                                    &lab_snap,
                                    &node_snap,
                                    std::sync::Arc::clone(&self.qemu.fabric),
                                    self.qemu.fabric_started_at(),
                                ) {
                                    Ok(msg) => {
                                        if let Some(lab) = self.active_lab_mut() {
                                            if let Some(n) = lab.node_mut(nid) {
                                                n.state = NodeState::Running;
                                            }
                                            lab.running = true;
                                        }
                                        if let Some(lab) = self.active_lab() {
                                            self.qemu.sync_fabric(lab);
                                        }
                                        self.set_toast(msg, now);
                                    }
                                    Err(e) => self.set_toast(format!("Docker error: {e}"), now),
                                }
                            }
                        }
                    } else if is_real && is_fiber {
                        let any_vms = self.qemu.running_count() > 0;
                        let msg = if let Some(lab) = self.active_lab_mut() {
                            let m = if let Some(n) = lab.node_mut(nid) {
                                if n.state == NodeState::Running {
                                    n.state = NodeState::Stopped;
                                    format!("Powered off {}", n.name)
                                } else {
                                    n.state = NodeState::Running;
                                    format!("Started {} (Optical PON online)", n.name)
                                }
                            } else {
                                String::new()
                            };
                            lab.running = any_vms || lab.nodes.iter().any(|n| n.state == NodeState::Running);
                            m
                        } else {
                            String::new()
                        };
                        self.workspace_dirty = true;
                        if !msg.is_empty() {
                            self.set_toast(msg, now);
                        }
                    } else if is_real && is_office {
                        if self.office_mgr.is_running(nid) {
                            self.office_mgr.stop_device(nid);
                            let any_vms = self.qemu.running_count() > 0;
                            if let Some(lab) = self.active_lab_mut() {
                                if let Some(n) = lab.node_mut(nid) {
                                    n.state = NodeState::Stopped;
                                }
                                lab.running = any_vms || lab.nodes.iter().any(|n| n.state == NodeState::Running);
                            }
                            self.set_toast("Powered off office device".to_string(), now);
                        } else if let Some(node_snap) = self.active_lab().and_then(|l| l.node(nid)).cloned() {
                            match self.office_mgr.start_device(
                                &node_snap,
                                std::sync::Arc::clone(&self.qemu.fabric),
                                self.qemu.fabric_started_at(),
                            ) {
                                Ok(msg) => {
                                    if let Some(lab) = self.active_lab_mut() {
                                        if let Some(n) = lab.node_mut(nid) {
                                            n.state = NodeState::Running;
                                        }
                                        lab.running = true;
                                    }
                                    if let Some(lab) = self.active_lab() {
                                        self.qemu.sync_fabric(lab);
                                    }
                                    self.set_toast(msg, now);
                                }
                                Err(e) => self.set_toast(e, now),
                            }
                        }
                    } else if is_real {
                        if self.qemu.is_running(nid) {
                            self.request_force_off(nid);
                        } else if let Some(lab_snap) = self.active_lab().cloned() {
                            if let Some(node_snap) = lab_snap.node(nid).cloned() {
                                match self.qemu.start_node(&lab_snap, &node_snap) {
                                    Ok(msg) => {
                                        if let Some(lab) = self.active_lab_mut() {
                                            if let Some(n) = lab.node_mut(nid) {
                                                n.state = NodeState::Running;
                                            }
                                            lab.running = true;
                                        }
                                        self.set_toast(msg, now);
                                    }
                                    Err(e) => self.set_toast(format!("QEMU error: {e}"), now),
                                }
                            }
                        }
                    } else if let Some(lab) = self.active_lab_mut() {
                        let msg = if let Some(n) = lab.node_mut(nid) {
                            if n.state == NodeState::Running {
                                n.state = NodeState::Stopped;
                                n.cpu_pct = 0.0;
                                n.mem_used_mb = 0;
                                format!("Powered off {}", n.name)
                            } else {
                                n.state = NodeState::Running;
                                n.cpu_pct = 4.2;
                                n.mem_used_mb = (n.ram_mb as f32 * 0.62) as u32;
                                format!("Started {}", n.name)
                            }
                        } else {
                            String::new()
                        };
                        lab.running = lab.nodes.iter().any(|n| n.state == NodeState::Running);
                        self.workspace_dirty = true;
                        if !msg.is_empty() {
                            self.set_toast(msg, now);
                        }
                    }
                }
                CanvasAction::NodeGracefulShutdown(nid) => {
                    let msg = self.qemu.stop_node(nid, true);
                    self.set_toast(msg, now);
                }
                CanvasAction::NodeReboot(nid) => {
                    let is_real = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
                    let is_docker = self
                        .active_lab()
                        .and_then(|l| l.node(nid))
                        .map(|n| n.is_docker_node())
                        .unwrap_or(false);
                    if is_real && is_docker {
                        self.docker.stop_node(nid);
                        if let Some(lab_snap) = self.active_lab().cloned() {
                            if let Some(node_snap) = lab_snap.node(nid).cloned() {
                                match self.docker.start_node(
                                    &lab_snap,
                                    &node_snap,
                                    std::sync::Arc::clone(&self.qemu.fabric),
                                    self.qemu.fabric_started_at(),
                                ) {
                                    Ok(_) => {
                                        if let Some(n) = self.active_lab_mut().and_then(|l| l.node_mut(nid)) {
                                            n.state = NodeState::Running;
                                        }
                                        if let Some(lab) = self.active_lab() {
                                            self.qemu.sync_fabric(lab);
                                        }
                                        self.set_toast(format!("Restarted Docker container {}", node_snap.name), now);
                                    }
                                    Err(e) => self.set_toast(format!("Docker restart error: {e}"), now),
                                }
                            }
                        }
                    } else if is_real {
                        match self.qemu.reset_node(nid) {
                            Ok(m) => self.set_toast(m, now),
                            Err(e) => self.set_toast(e, now),
                        }
                    } else if let Some(lab) = self.active_lab_mut() {
                        if let Some(n) = lab.node_mut(nid) {
                            let nm = n.name.clone();
                            n.state = NodeState::Running;
                            n.logs.push("system: rebooted".to_string());
                            self.set_toast(format!("Rebooted {nm}"), now);
                        }
                    }
                }
                CanvasAction::NodeWipe(nid) => {
                    let is_real = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
                    if let Some(node) = self.active_lab().and_then(|l| l.node(nid)) {
                        self.pending_confirm = Some(PendingConfirmAction::WipeNode {
                            node_id: nid,
                            name: node.name.clone(),
                            is_real,
                            is_docker: node.is_docker_node(),
                        });
                    }
                }
                CanvasAction::DeleteNode(nid) => {
                    if let Some(lab) = self.active_lab() {
                        if let Some(node) = lab.node(nid) {
                            let cables = lab
                                .links
                                .iter()
                                .filter(|l| l.a_node == nid || l.b_node == nid)
                                .count();
                            self.pending_confirm = Some(PendingConfirmAction::DeleteNode {
                                node_id: nid,
                                name: node.name.clone(),
                                cables,
                            });
                        }
                    }
                }
                CanvasAction::DeleteNodes(node_ids) => {
                    if let Some(lab) = self.active_lab() {
                        let valid_ids: Vec<u32> = node_ids
                            .into_iter()
                            .filter(|id| lab.node(*id).is_some())
                            .collect();
                        if valid_ids.len() == 1 {
                            let nid = valid_ids[0];
                            if let Some(node) = lab.node(nid) {
                                let cables = lab
                                    .links
                                    .iter()
                                    .filter(|l| l.a_node == nid || l.b_node == nid)
                                    .count();
                                self.pending_confirm = Some(PendingConfirmAction::DeleteNode {
                                    node_id: nid,
                                    name: node.name.clone(),
                                    cables,
                                });
                            }
                        } else if valid_ids.len() > 1 {
                            let cables = lab
                                .links
                                .iter()
                                .filter(|l| valid_ids.contains(&l.a_node) || valid_ids.contains(&l.b_node))
                                .count();
                            self.pending_confirm = Some(PendingConfirmAction::DeleteNodes {
                                node_ids: valid_ids,
                                cables,
                            });
                        }
                    }
                }
                CanvasAction::SetNodesFloor { node_ids, floor } => {
                    self.push_undo_snapshot();
                    let mut moved = 0usize;
                    let mut floor_lbl = String::new();
                    if let Some(lab) = self.active_lab_mut() {
                        lab.ensure_floors();
                        let clamped = floor.min(lab.floor_count().saturating_sub(1));
                        floor_lbl = lab.floor_label(clamped);
                        for nid in node_ids {
                            if let Some(n) = lab.node_mut(nid) {
                                n.floor = clamped;
                                moved += 1;
                            }
                        }
                    }
                    if moved > 0 {
                        if let Some(lab) = self.active_lab() {
                            if lab.mode == LabMode::RealQemu {
                                self.qemu.sync_fabric(lab);
                            }
                        }
                        self.workspace_dirty = true;
                        self.set_toast(format!("Moved {moved} device(s) to {floor_lbl}"), now);
                    }
                }
                CanvasAction::PowerNodes { node_ids, power_on } => {
                    let mut toggled = Vec::new();
                    if let Some(lab) = self.active_lab() {
                        for nid in node_ids {
                            if let Some(n) = lab.node(nid) {
                                let is_on = n.state == NodeState::Running;
                                if is_on != power_on {
                                    if !power_on && lab.mode == LabMode::RealQemu && QemuRuntimeManager::is_vm_node(n) {
                                        toggled.push(CanvasAction::NodeGracefulShutdown(nid));
                                    } else {
                                        toggled.push(CanvasAction::NodePowerToggle(nid));
                                    }
                                }
                            }
                        }
                    }
                    let cnt = toggled.len();
                    if cnt > 0 {
                        self.handle_canvas_actions(toggled, now);
                        self.set_toast(
                            format!(
                                "{} {cnt} selected device(s)",
                                if power_on { "Powered ON" } else { "Requested power off for" }
                            ),
                            now,
                        );
                    }
                }
                CanvasAction::AlignNodes { node_ids, horizontal } => {
                    if node_ids.len() >= 2 {
                        self.push_undo_snapshot();
                        if let Some(lab) = self.active_lab_mut() {
                            let mut coords: Vec<(u32, f32, f32)> = node_ids
                                .iter()
                                .filter_map(|&id| lab.node(id).map(|n| (id, n.x, n.y)))
                                .collect();
                            if coords.len() >= 2 {
                                if horizontal {
                                    coords.sort_by(|a, b| a.1.total_cmp(&b.1));
                                    let avg_y = (coords.iter().map(|c| c.2).sum::<f32>() / coords.len() as f32 / 20.0).round() * 20.0;
                                    let start_x = (coords[0].1 / 20.0).round() * 20.0;
                                    for (i, (id, _, _)) in coords.iter().enumerate() {
                                        if let Some(n) = lab.node_mut(*id) {
                                            n.x = start_x + (i as f32) * 240.0;
                                            n.y = avg_y;
                                        }
                                    }
                                } else {
                                    coords.sort_by(|a, b| a.2.total_cmp(&b.2));
                                    let avg_x = (coords.iter().map(|c| c.1).sum::<f32>() / coords.len() as f32 / 20.0).round() * 20.0;
                                    let start_y = (coords[0].2 / 20.0).round() * 20.0;
                                    for (i, (id, _, _)) in coords.iter().enumerate() {
                                        if let Some(n) = lab.node_mut(*id) {
                                            n.x = avg_x;
                                            n.y = start_y + (i as f32) * 100.0;
                                        }
                                    }
                                }
                                self.workspace_dirty = true;
                                self.set_toast(
                                    format!(
                                        "Aligned {} devices {}",
                                        coords.len(),
                                        if horizontal { "horizontally" } else { "vertically" }
                                    ),
                                    now,
                                );
                            }
                        }
                    }
                }
                CanvasAction::CaptureUndoPoint => {
                    self.push_undo_snapshot();
                }
                CanvasAction::Undo => {
                    let did = if let Some(idx) = self.active_lab_idx {
                        self.undo_stack.undo(&mut self.saved_labs[idx])
                    } else {
                        false
                    };
                    if did {
                        self.canvas_view.selected_nodes.clear();
                        self.canvas_view.selected_node = None;
                        self.canvas_view.selected_link = None;
                        self.reconcile_runtime_after_lab_mutation();
                        self.refresh_active_ticket_checks();
                        self.workspace_dirty = true;
                        self.set_toast("Undid last topology edit".to_string(), now);
                    }
                }
                CanvasAction::Redo => {
                    let did = if let Some(idx) = self.active_lab_idx {
                        self.undo_stack.redo(&mut self.saved_labs[idx])
                    } else {
                        false
                    };
                    if did {
                        self.canvas_view.selected_nodes.clear();
                        self.canvas_view.selected_node = None;
                        self.canvas_view.selected_link = None;
                        self.reconcile_runtime_after_lab_mutation();
                        self.refresh_active_ticket_checks();
                        self.workspace_dirty = true;
                        self.set_toast("Redid topology edit".to_string(), now);
                    }
                }
                CanvasAction::OpenTicketBuilder => {
                    if let Some(lab) = self.active_lab().cloned() {
                        let next_seq = self.external_catalog.entries.len() + 1;
                        self.ticket_builder.open_from_lab(&lab, next_seq);
                    } else {
                        self.set_toast("Open a lab first to package it as a custom ticket.".to_string(), now);
                    }
                }
                CanvasAction::ToggleInspector => {
                    self.inspector_open = !self.inspector_open;
                }
                CanvasAction::AddFloor => {
                    self.push_undo_snapshot();
                    let res = self.active_lab_mut().map(|lab| lab.add_floor(None));
                    match res {
                        Some(Ok(fi)) => {
                            self.workspace_dirty = true;
                            self.set_toast(
                                format!("Added Floor {} — switch to 3D View or assign devices from Inspector", fi + 1),
                                now,
                            );
                        }
                        Some(Err(e)) => self.set_toast(e, now),
                        None => {}
                    }
                }
                CanvasAction::RemoveTopFloor => {
                    self.push_undo_snapshot();
                    let res = self.active_lab_mut().map(|lab| lab.remove_top_floor());
                    match res {
                        Some(Ok(removed)) => {
                            let max_f = self
                                .active_lab()
                                .map(|lab| lab.floor_count().saturating_sub(1))
                                .unwrap_or(0);
                            if let Some(af) = self.canvas_view.active_floor {
                                if af > max_f {
                                    self.canvas_view.active_floor = None;
                                }
                            }
                            if let Some(lab) = self.active_lab() {
                                if lab.mode == LabMode::RealQemu {
                                    self.qemu.sync_fabric(lab);
                                }
                            }
                            self.workspace_dirty = true;
                            self.set_toast(format!("Removed {removed} (items moved cleanly to lower floor)"), now);
                        }
                        Some(Err(e)) => self.set_toast(e, now),
                        None => {}
                    }
                }
                CanvasAction::SetNodeFloor { node_id, floor } => {
                    self.push_undo_snapshot();
                    let mut moved_name = None;
                    if let Some(lab) = self.active_lab_mut() {
                        lab.ensure_floors();
                        let clamped = floor.min(lab.floor_count().saturating_sub(1));
                        if let Some(n) = lab.node_mut(node_id) {
                            n.floor = clamped;
                            moved_name = Some((n.name.clone(), lab.floor_label(clamped)));
                        }
                    }
                    if let Some((nm, flbl)) = moved_name {
                        if let Some(lab) = self.active_lab() {
                            if lab.mode == LabMode::RealQemu {
                                self.qemu.sync_fabric(lab);
                            }
                        }
                        self.workspace_dirty = true;
                        self.set_toast(format!("Moved {nm} to {flbl}"), now);
                    }
                }
                CanvasAction::SetViewMode(mode) => {
                    self.canvas_view.view_mode = mode;
                }
                CanvasAction::ToggleLinkUp(lid) => {
                    self.push_undo_snapshot();
                    let is_real = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
                    let msg = if let Some(l) = self.active_lab_mut().and_then(|lab| lab.link_mut(lid)) {
                        l.up = !l.up;
                        if l.up {
                            format!("Cable #{lid} plugged back in")
                        } else {
                            format!("Cable #{lid} unplugged")
                        }
                    } else {
                        String::new()
                    };
                    if is_real {
                        if let Some(lab) = self.active_lab() {
                            self.qemu.sync_fabric(lab);
                        }
                    }
                    self.workspace_dirty = true;
                    if !msg.is_empty() {
                        self.set_toast(msg, now);
                    }
                }
                CanvasAction::OpenLinkImpairment(lid) => {
                    if let Some(l) = self.active_lab().and_then(|lab| lab.link(lid)) {
                        self.impair_modal = LinkImpairModalState {
                            open: true,
                            link_id: lid,
                            delay_ms: l.impairment.delay_ms,
                            jitter_ms: l.impairment.jitter_ms,
                            loss_pct: l.impairment.loss_pct,
                            bandwidth_mbps: l.impairment.bandwidth_mbps,
                            mtu: l.impairment.mtu,
                        };
                    }
                }
                CanvasAction::OpenPacketCapture(lid) => {
                    let is_real = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
                    let frames = if is_real {
                        self.qemu.set_capture_link(Some(lid));
                        Vec::new()
                    } else if let Some(lab) = self.active_lab() {
                        generate_capture_frames(lab, lid, self.sim_tick)
                    } else {
                        Vec::new()
                    };
                    self.capture_win = CaptureWindowState {
                        open: true,
                        link_id: lid,
                        paused: false,
                        filter: String::new(),
                        frames,
                    };
                }
                CanvasAction::ToggleWiresharkCable(lid) => {
                    let target = CaptureTarget::Cable(lid);
                    if self.wireshark.is_capturing(target) {
                        let msg = self.wireshark.stop_capture(target, &self.qemu.fabric);
                        self.set_toast(msg, now);
                    } else if let Some(lab_snap) = self.active_lab().cloned() {
                        let is_sim = lab_snap.mode == LabMode::Simulation;
                        match self.wireshark.start_cable_capture(
                            &lab_snap,
                            lid,
                            std::sync::Arc::clone(&self.qemu.fabric),
                            is_sim,
                        ) {
                            Ok(msg) => self.set_toast(msg, now),
                            Err(e) => self.set_toast(format!("Wireshark error: {e}"), now),
                        }
                    }
                }
                CanvasAction::ToggleWiresharkWifi { node_id, radiotap } => {
                    let target = CaptureTarget::WifiAp(node_id);
                    if self.wireshark.is_capturing(target) {
                        let msg = self.wireshark.stop_capture(target, &self.qemu.fabric);
                        self.set_toast(msg, now);
                    } else if let Some(lab_snap) = self.active_lab().cloned() {
                        if let Some(node_snap) = lab_snap.node(node_id).cloned() {
                            let is_sim = lab_snap.mode == LabMode::Simulation;
                            let enc = if radiotap {
                                CaptureEncapsulation::WifiRadiotap
                            } else {
                                CaptureEncapsulation::Ethernet
                            };
                            match self.wireshark.start_wifi_capture(
                                &lab_snap,
                                &node_snap,
                                enc,
                                std::sync::Arc::clone(&self.qemu.fabric),
                                is_sim,
                            ) {
                                Ok(msg) => self.set_toast(msg, now),
                                Err(e) => self.set_toast(format!("Wireshark WiFi error: {e}"), now),
                            }
                        }
                    }
                }
                CanvasAction::StopAllWireshark => {
                    self.wireshark.stop_all(&self.qemu.fabric);
                    self.set_toast("Stopped all live Wireshark captures".to_string(), now);
                }
                CanvasAction::ExportCapturePcap(lid) => {
                    if let Some(lab_id) = self.active_lab().map(|l| l.id.clone()) {
                        let raw_pkts = self.qemu.snapshot_raw_captured_packets();
                        if raw_pkts.is_empty() {
                            self.set_toast(
                                "No raw Ethernet packets buffered yet — run traffic on the cable or start live Wireshark capture".to_string(),
                                now,
                            );
                        } else {
                            match self.wireshark.export_pcap_snapshot(&lab_id, lid, &raw_pkts) {
                                Ok(path) => self.set_toast(
                                    format!("Exported {} packets to {}", raw_pkts.len(), path.display()),
                                    now,
                                ),
                                Err(e) => self.set_toast(format!("PCAP export failed: {e}"), now),
                            }
                        }
                    }
                }
                CanvasAction::DeleteLink(lid) => {
                    self.push_undo_snapshot();
                    if self.wireshark.is_capturing(CaptureTarget::Cable(lid)) {
                        self.wireshark
                            .stop_capture(CaptureTarget::Cable(lid), &self.qemu.fabric);
                    }
                    let is_real = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
                    if let Some(lab) = self.active_lab_mut() {
                        lab.delete_link(lid);
                    }
                    if let Some(lab) = self.active_lab() {
                        if is_real {
                            self.qemu.sync_fabric(lab);
                        }
                        self.wireshark.sync_wifi_links(lab, &self.qemu.fabric);
                    }
                    self.canvas_view.selected_link = None;
                    self.workspace_dirty = true;
                    self.set_toast(format!("Deleted cable #{lid}"), now);
                }
                CanvasAction::CreateLink { a_node, a_port, b_node, b_port } => {
                    let undo_snap = self.active_lab().cloned();
                    let is_real = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
                    let added = self
                        .active_lab_mut()
                        .and_then(|lab| lab.add_link(a_node, a_port.clone(), b_node, b_port.clone()))
                        .is_some();
                    if added {
                        if let Some(s) = undo_snap {
                            self.undo_stack.push(s);
                        }
                        if let Some(lab) = self.active_lab() {
                            if is_real {
                                self.qemu.sync_fabric(lab);
                            }
                            self.wireshark.sync_wifi_links(lab, &self.qemu.fabric);
                        }
                        self.workspace_dirty = true;
                        self.set_toast(format!("Connected {a_port} <-> {b_port}"), now);
                    } else {
                        self.set_toast("Port is already connected".to_string(), now);
                    }
                }
                CanvasAction::SelectNode(nid) => {
                    self.canvas_view.selected_nodes.clear();
                    self.canvas_view.selected_nodes.insert(nid);
                    self.canvas_view.selected_node = Some(nid);
                    self.canvas_view.selected_link = None;
                    self.inspector_open = true;
                }
                CanvasAction::SelectLink(lid) => {
                    self.canvas_view.selected_nodes.clear();
                    self.canvas_view.selected_link = Some(lid);
                    self.canvas_view.selected_node = None;
                    self.inspector_open = true;
                }
                CanvasAction::OpenTicketWindow => {
                    self.ticket_window.open = true;
                }
                CanvasAction::ToggleTicketWindow => {
                    self.ticket_window.open = !self.ticket_window.open;
                    if !self.ticket_window.open {
                        self.ticket_window.maximized = false;
                    }
                }
                CanvasAction::VerifyActiveTicket => {
                    if let Some(lab) = self.active_lab_mut() {
                        if let Some(tkt) = &mut lab.ticket {
                            if !tkt.resolved {
                                tkt.verify_attempts = tkt.verify_attempts.saturating_add(1);
                                self.workspace_dirty = true;
                            }
                        }
                    }
                    if let Some(lab) = self.active_lab() {
                        if lab.mode == LabMode::RealQemu {
                            let snap = RealGraderSnapshot::capture(lab, &self.qemu, &self.docker);
                            self.real_verify_running = true;
                            self.ticket_window.tab = TicketWindowTab::Verify;
                            spawn_real_lab_verification(
                                snap,
                                std::sync::Arc::clone(&self.real_verify_slot),
                                false,
                            );
                            self.set_toast(
                                "Running Real-Mode live probes on QEMU VMs & Docker containers…"
                                    .to_string(),
                                now,
                            );
                        } else {
                            let results = evaluate_lab_checks(lab);
                            let passed = results.iter().filter(|r| r.passed).count();
                            let total = results.len();
                            self.ticket_checks = results;
                            self.ticket_window.tab = TicketWindowTab::Verify;
                            if total == 0 {
                                self.set_toast(
                                    "No automated checks configured on this lab.".to_string(),
                                    now,
                                );
                            } else if passed == total {
                                self.set_toast(
                                    format!("All {passed}/{total} checks PASSED! Select the root cause to close the ticket."),
                                    now,
                                );
                            } else {
                                self.set_toast(
                                    format!("Verification: {passed}/{total} passed — check failing items in Ticket Window."),
                                    now,
                                );
                            }
                        }
                    }
                }
                CanvasAction::RevealTicketHint => {
                    let mut revealed_msg: Option<String> = None;
                    if let Some(lab) = self.active_lab_mut() {
                        let total_hints = lab.course.as_ref().map(|c| c.hints.len()).unwrap_or(0);
                        if let Some(tkt) = &mut lab.ticket {
                            if tkt.revealed_hints < total_hints {
                                tkt.revealed_hints += 1;
                                revealed_msg = Some(format!(
                                    "Revealed Hint {}/{total_hints} for {}",
                                    tkt.revealed_hints, tkt.ticket_id
                                ));
                                self.workspace_dirty = true;
                            }
                        }
                    }
                    if let Some(msg) = revealed_msg {
                        self.set_toast(msg, now);
                    }
                }
                CanvasAction::SelectTicketRootCause(choice_idx) => {
                    if let Some(lab) = self.active_lab_mut() {
                        if let Some(tkt) = &mut lab.ticket {
                            if choice_idx < tkt.root_cause_options.len() {
                                tkt.selected_root_cause_idx = Some(choice_idx);
                                self.workspace_dirty = true;
                            }
                        }
                    }
                }
                CanvasAction::CloseActiveTicket => {
                    if let Some(lab) = self.active_lab() {
                        if lab.mode == LabMode::RealQemu {
                            let snap = RealGraderSnapshot::capture(lab, &self.qemu, &self.docker);
                            self.real_verify_running = true;
                            spawn_real_lab_verification(
                                snap,
                                std::sync::Arc::clone(&self.real_verify_slot),
                                true,
                            );
                            self.set_toast(
                                "Verifying live Real-Mode checks before closing ticket…"
                                    .to_string(),
                                now,
                            );
                        } else {
                            let checks = evaluate_lab_checks(lab);
                            self.finalize_close_active_ticket(checks, now);
                        }
                    }
                }
                CanvasAction::ResetActiveTicket => {
                    if let Some(reason) = self.lab_change_blocker() {
                        self.set_toast(reason.to_string(), now);
                        continue;
                    }
                    let reset_meta = self.active_lab().and_then(|l| {
                        l.ticket
                            .as_ref()
                            .map(|t| (l.id.clone(), t.catalog_id.clone(), t.ticket_id.clone()))
                            .or_else(|| {
                                l.course
                                    .as_ref()
                                    .map(|c| (l.id.clone(), c.catalog_id.clone(), c.code.clone()))
                            })
                    });
                    if let Some((orig_id, catalog_id, code)) = reset_meta {
                        let rebuilt = try_build_catalog_lab(&catalog_id, false)
                            .or_else(|| self.external_catalog.build_lab(&catalog_id));
                        if let Some(mut fresh) = rebuilt {
                            fresh.id = orig_id;
                            if let Some(idx) = self.active_lab_idx {
                                self.saved_labs[idx] = fresh;
                            }
                            self.reset_lab_runtime_state(true);
                            if let Some(lab) = self.active_lab() {
                                self.ticket_checks = evaluate_lab_checks(lab);
                            }
                            self.ticket_window.open = true;
                            self.workspace_dirty = true;
                            self.set_toast(format!("Reset {code} back to initial state"), now);
                        }
                    }
                }
                CanvasAction::RunPing(src, dst) => {
                    if let Some(lab) = self.active_lab() {
                        let dst_name = lab.node(dst).map(|n| n.name.clone()).unwrap_or_default();
                        let res = simulate_ping(lab, src, &dst_name, 5);
                        self.canvas_view.highlighted_links = res.path_links.clone();
                        self.canvas_view.highlight_label = Some(format!(
                            "Ping {} -> {}: {} ({:.1}ms)",
                            res.from_name,
                            res.to_name,
                            if res.success { "OK" } else { "FAILED" },
                            res.avg_rtt_ms
                        ));
                        self.ping_popup = Some(res);
                    }
                }
                CanvasAction::RunTrace(src, dst) => {
                    if let Some(lab) = self.active_lab() {
                        let dst_name = lab.node(dst).map(|n| n.name.clone()).unwrap_or_default();
                        let res = simulate_traceroute(lab, src, &dst_name);
                        self.canvas_view.highlighted_links = res.path_links.clone();
                        self.canvas_view.highlight_label = Some(format!(
                            "Traceroute {} -> {}: {} hop(s)",
                            res.from_name,
                            res.to_name,
                            res.hops.len()
                        ));
                        self.trace_popup = Some(res);
                    }
                }
                CanvasAction::ToggleLabPower => {
                    let Some(lab_snap) = self.active_lab().cloned() else {
                        continue;
                    };
                    if !lab_snap.running && lab_snap.nodes.is_empty() {
                        self.set_toast("Add a device before starting the lab.".into(), now);
                        continue;
                    }
                    if lab_snap.mode == LabMode::RealQemu {
                        if lab_snap.running {
                            self.docker.stop_all();
                            self.office_mgr.stop_all();
                            let msg = if self.qemu.all_vms_shutting_down() {
                                self.qemu.cancel_queue();
                                "Shutdown pending. Use VM Runtime to confirm a forced stop."
                            } else if self.qemu.running_count() > 0 {
                                self.qemu.shutdown_all();
                                "Graceful VM shutdown requested; Docker & office devices stopped"
                            } else {
                                self.qemu.cancel_queue();
                                "Cancelled VM boot queue; Docker & office devices stopped"
                            };
                            let running_vms: std::collections::HashSet<u32> =
                                self.qemu.running_node_ids().into_iter().collect();
                            if let Some(lab) = self.active_lab_mut() {
                                for n in &mut lab.nodes {
                                    if !running_vms.contains(&n.id) {
                                        n.state = NodeState::Stopped;
                                        n.cpu_pct = 0.0;
                                        n.mem_used_mb = 0;
                                    }
                                }
                                lab.running = !running_vms.is_empty()
                                    || lab.nodes.iter().any(|n| n.state == NodeState::Running);
                            }
                            self.set_toast(msg.to_string(), now);
                        } else {
                            if !std::mem::take(&mut self.preflight_cleared) {
                                let items = self.run_lab_preflight(&lab_snap);
                                if items.iter().any(|i| i.level != PreflightLevel::Ok) {
                                    self.preflight_modal = Some(items);
                                    continue;
                                }
                            }
                            let mut started = 0usize;
                            let mut skipped = 0usize;
                            let mut docker_started = 0usize;
                            let mut built_in_started = 0usize;
                            let mut first_err: Option<String> = None;
                            for n in &lab_snap.nodes {
                                if n.is_docker_node() {
                                    match self.docker.start_node(
                                        &lab_snap,
                                        n,
                                        std::sync::Arc::clone(&self.qemu.fabric),
                                        self.qemu.fabric_started_at(),
                                    ) {
                                        Ok(_) => {
                                            if let Some(nm) = self.active_lab_mut().and_then(|l| l.node_mut(n.id)) {
                                                nm.state = NodeState::Running;
                                            }
                                            docker_started += 1;
                                        }
                                        Err(e) => {
                                            if first_err.is_none() {
                                                first_err = Some(e);
                                            }
                                        }
                                    }
                                    continue;
                                }
                                if n.is_builtin_office() {
                                    match self.office_mgr.start_device(
                                        n,
                                        std::sync::Arc::clone(&self.qemu.fabric),
                                        self.qemu.fabric_started_at(),
                                    ) {
                                        Ok(_) => {
                                            if let Some(nm) = self.active_lab_mut().and_then(|l| l.node_mut(n.id)) {
                                                nm.state = NodeState::Running;
                                            }
                                            built_in_started += 1;
                                        }
                                        Err(e) => {
                                            if first_err.is_none() {
                                                first_err = Some(e);
                                            }
                                        }
                                    }
                                    continue;
                                }
                                if !QemuRuntimeManager::is_vm_node(n) {
                                    if let Some(nm) = self.active_lab_mut().and_then(|l| l.node_mut(n.id)) {
                                        nm.state = NodeState::Running;
                                    }
                                    built_in_started += 1;
                                    continue;
                                }
                                if self.qemu.schedule(&lab_snap, n) {
                                    started += 1;
                                } else {
                                    skipped += 1;
                                }
                            }
                            let vm_busy = self.qemu.has_queue() || self.qemu.running_count() > 0;
                            if let Some(lab) = self.active_lab_mut() {
                                lab.running = vm_busy || docker_started > 0 || built_in_started > 0;
                            }
                            if let Some(lab) = self.active_lab() {
                                self.qemu.sync_fabric(lab);
                            }
                            if let Some(err) = first_err {
                                self.set_toast(
                                    format!("Queued {started} VM(s), {docker_started} Docker; error: {err}"),
                                    now,
                                );
                            } else if started + skipped + docker_started > 0 {
                                self.set_toast(
                                    format!(
                                        "Queued {started} QEMU VM(s), skipped {skipped}; started {docker_started} Docker container(s)"
                                    ),
                                    now,
                                );
                            } else {
                                self.set_toast(
                                    format!("Started {built_in_started} virtual network device(s)"),
                                    now,
                                );
                            }
                        }
                    } else if let Some(lab) = self.active_lab_mut() {
                        if lab.running {
                            lab.stop_all();
                            self.workspace_dirty = true;
                            self.set_toast("Lab stopped".to_string(), now);
                        } else {
                            lab.start_all();
                            self.workspace_dirty = true;
                            self.set_toast("Simulation started".to_string(), now);
                        }
                    }
                }
                CanvasAction::TakeSnapshot => self.take_snapshot(now),
                CanvasAction::MarkWorkspaceDirty => {
                    self.workspace_dirty = true;
                    if let Some(lab) = self.active_lab() {
                        if lab.mode == LabMode::RealQemu {
                            self.qemu.sync_fabric(lab);
                        }
                    }
                }
                CanvasAction::ShowToast(msg) => self.set_toast(msg, now),
            }
        }
    }

    /// Writes a device's console output to `<data dir>/console-logs/` and reports the path.
    pub(super) fn save_console_log(&mut self, node_id: u32, text: String, now: f64) {
        let Some((lab_name, node_name)) = self
            .active_lab()
            .and_then(|l| l.node(node_id).map(|n| (l.name.clone(), n.name.clone())))
        else {
            return;
        };
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let dir = self.qemu.host.data_dir.join("console-logs");
        let path = dir.join(console_log_file_name(&lab_name, &node_name, stamp));
        let msg = match std::fs::create_dir_all(&dir).and_then(|_| std::fs::write(&path, text)) {
            Ok(()) => format!("Saved console log: {}", path.display()),
            Err(e) => format!("Could not save console log: {e}"),
        };
        self.set_toast(msg, now);
    }

    pub(super) fn execute_wipe_node(&mut self, nid: u32, now: f64) {
        let is_real = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
        let is_docker = self
            .active_lab()
            .and_then(|l| l.node(nid))
            .map(|n| n.is_docker_node())
            .unwrap_or(false);
        if is_real && is_docker {
            if let Some(lid) = self.active_lab().map(|l| l.id.clone()) {
                match self.docker.wipe_node_data(&lid, nid) {
                    Ok(m) => {
                        if let Some(n) = self.active_lab_mut().and_then(|l| l.node_mut(nid)) {
                            n.state = NodeState::Stopped;
                        }
                        self.set_toast(m, now);
                    }
                    Err(e) => self.set_toast(e, now),
                }
            }
        } else if is_real {
            if let Some(lid) = self.active_lab().map(|l| l.id.clone()) {
                match self.qemu.wipe_node_disk(&lid, nid) {
                    Ok(m) => {
                        if let Some(n) = self.active_lab_mut().and_then(|l| l.node_mut(nid)) {
                            n.state = NodeState::Stopped;
                        }
                        self.set_toast(m, now);
                    }
                    Err(e) => self.set_toast(e, now),
                }
            }
        } else if let Some(n) = self.active_lab_mut().and_then(|l| l.node_mut(nid)) {
            let nm = n.name.clone();
            for i in &mut n.interfaces {
                i.ip_cidr = None;
                i.enabled = true;
            }
            n.loopback_ip = None;
            n.static_routes.clear();
            n.default_gateway = None;
            n.ospf_enabled = false;
            self.workspace_dirty = true;
            self.set_toast(format!("Wiped configuration on {nm}"), now);
        }
    }

    /// Synchronizes live runtimes (QEMU, Docker, Office NIC workers, Wireshark captures)
    /// and floating UI panels against the current active `Lab` topology after Undo/Redo
    /// or node/link deletions. Prevents orphaned background processes and ghost Running states.
    pub(super) fn reconcile_runtime_after_lab_mutation(&mut self) {
        use std::collections::HashSet;

        let Some((is_real, node_runtime_kinds, valid_link_ids)) = self.active_lab().map(|lab| {
            let kinds: HashMap<u32, (bool, bool, bool)> = lab
                .nodes
                .iter()
                .map(|n| {
                    (
                        n.id,
                        (
                            QemuRuntimeManager::is_vm_node(n),
                            n.is_docker_node(),
                            n.is_builtin_office(),
                        ),
                    )
                })
                .collect();
            let links: HashSet<u32> = lab.links.iter().map(|l| l.id).collect();
            (lab.mode == LabMode::RealQemu, kinds, links)
        }) else {
            return;
        };

        // 1. Stop any orphaned or engine-mismatched live QEMU VMs
        for nid in self.qemu.running_node_ids() {
            let valid_vm = is_real
                && node_runtime_kinds
                    .get(&nid)
                    .is_some_and(|&(is_vm, _, _)| is_vm);
            if !valid_vm {
                let _ = self.qemu.stop_node(nid, false);
            }
        }

        // 2. Stop any orphaned or engine-mismatched live Docker containers
        for nid in self.docker.running_node_ids() {
            let valid_docker = is_real
                && node_runtime_kinds
                    .get(&nid)
                    .is_some_and(|&(_, is_docker, _)| is_docker);
            if !valid_docker {
                let _ = self.docker.stop_node(nid);
            }
        }

        // 3. Stop any orphaned or engine-mismatched built-in Office NIC workers
        for nid in self.office_mgr.running_node_ids() {
            let valid_office = is_real
                && node_runtime_kinds
                    .get(&nid)
                    .is_some_and(|&(_, _, is_builtin)| is_builtin);
            if !valid_office {
                self.office_mgr.stop_device(nid);
            }
        }

        // 4. Stop orphaned Wireshark captures for deleted cables or Wi-Fi APs
        for target in self.wireshark.active_targets() {
            let keep = match target {
                CaptureTarget::Cable(lid) => valid_link_ids.contains(&lid),
                CaptureTarget::WifiAp(nid) => node_runtime_kinds.contains_key(&nid),
            };
            if !keep {
                let _ = self.wireshark.stop_capture(target, &self.qemu.fabric);
            }
        }

        // 5. Reconcile RealQemu node states against live runtime truth & resync fabric
        let live_qemu: HashSet<u32> = self.qemu.running_node_ids().into_iter().collect();
        let live_docker: HashSet<u32> = self.docker.running_node_ids().into_iter().collect();
        let live_office: HashSet<u32> = self.office_mgr.running_node_ids().into_iter().collect();
        if let Some(lab) = self.active_lab_mut() {
            if lab.mode == LabMode::RealQemu {
                reconcile_real_lab_node_states(lab, &live_qemu, &live_docker, &live_office);
            }
        }
        if let Some(lab) = self.active_lab() {
            if lab.mode == LabMode::RealQemu {
                self.qemu.sync_fabric(lab);
            }
            self.wireshark.sync_wifi_links(lab, &self.qemu.fabric);
        }

        // 6. Prune dangling floating panels, selections, and active tool references
        self.consoles.retain(|c| node_runtime_kinds.contains_key(&c.node_id));
        self.office_panels.retain(|nid, _| node_runtime_kinds.contains_key(nid));
        self.open_proxmox_panels.retain(|nid| node_runtime_kinds.contains_key(nid));
        self.proxmox_panel_states.retain(|nid, _| node_runtime_kinds.contains_key(nid));
        if self.inspect_node_id.is_some_and(|id| !node_runtime_kinds.contains_key(&id)) {
            self.inspect_node_id = None;
        }
        if self.login_info_node_id.is_some_and(|id| !node_runtime_kinds.contains_key(&id)) {
            self.login_info_node_id = None;
        }
        if self.docker_logs_node_id.is_some_and(|id| !node_runtime_kinds.contains_key(&id)) {
            self.docker_logs_node_id = None;
            self.docker_logs_text.clear();
            self.docker_logs_loading = false;
        }
        if self.sim_desktop.as_ref().is_some_and(|d| !node_runtime_kinds.contains_key(&d.node_id)) {
            self.sim_desktop = None;
        }
        if self.capture_win.open && !valid_link_ids.contains(&self.capture_win.link_id) {
            self.capture_win.open = false;
            self.qemu.set_capture_link(None);
        }
        if self.canvas_view.selected_node.is_some_and(|id| !node_runtime_kinds.contains_key(&id)) {
            self.canvas_view.selected_node = None;
        }
        self.canvas_view.selected_nodes.retain(|id| node_runtime_kinds.contains_key(id));
        if self.canvas_view.selected_link.is_some_and(|id| !valid_link_ids.contains(&id)) {
            self.canvas_view.selected_link = None;
        }

        // 7. Reconcile Traffic Generator & Chaos Failover references
        let tg_src_gone = self
            .traffic_gen
            .src_node_id
            .is_some_and(|id| !node_runtime_kinds.contains_key(&id));
        let tg_dst_gone = self
            .traffic_gen
            .dst_node_id
            .is_some_and(|id| !node_runtime_kinds.contains_key(&id));
        if tg_src_gone || tg_dst_gone {
            if let Some(idx) = self.active_lab_idx {
                let lab = &mut self.saved_labs[idx];
                self.traffic_gen.stop_run(lab);
                self.traffic_gen.stop_download(lab);
            }
            if tg_src_gone {
                self.traffic_gen.src_node_id = None;
            }
            if tg_dst_gone {
                self.traffic_gen.dst_node_id = None;
            }
        }
        self.chaos_failover
            .active_faults
            .retain(|f| valid_link_ids.contains(&f.link_id));
        if self
            .chaos_failover
            .target_link_id
            .is_some_and(|id| !valid_link_ids.contains(&id))
        {
            self.chaos_failover.target_link_id = None;
        }
        let probe_src_gone = self
            .chaos_failover
            .probe_src_node_id
            .is_some_and(|id| !node_runtime_kinds.contains_key(&id));
        let probe_dst_gone = self
            .chaos_failover
            .probe_dst_node_id
            .is_some_and(|id| !node_runtime_kinds.contains_key(&id));
        if probe_src_gone || probe_dst_gone {
            self.chaos_failover.probe_running = false;
            if probe_src_gone {
                self.chaos_failover.probe_src_node_id = None;
            }
            if probe_dst_gone {
                self.chaos_failover.probe_dst_node_id = None;
            }
        }
    }

    pub(super) fn execute_delete_node(&mut self, nid: u32, now: f64) {
        self.push_undo_snapshot();
        let name = self
            .active_lab()
            .and_then(|l| l.node(nid))
            .map(|n| n.name.clone())
            .unwrap_or_default();
        self.office_mgr.remove_device(nid);
        if let Some(lab) = self.active_lab_mut() {
            lab.delete_node(nid);
        }
        self.reconcile_runtime_after_lab_mutation();
        self.workspace_dirty = true;
        self.set_toast(format!("Deleted {name}"), now);
    }

    pub(super) fn execute_delete_nodes(&mut self, node_ids: Vec<u32>, now: f64) {
        if node_ids.is_empty() {
            return;
        }
        self.push_undo_snapshot();
        let count = node_ids.len();
        for &nid in &node_ids {
            self.office_mgr.remove_device(nid);
            if let Some(lab) = self.active_lab_mut() {
                lab.delete_node(nid);
            }
        }
        self.canvas_view.selected_node = None;
        self.reconcile_runtime_after_lab_mutation();
        self.workspace_dirty = true;
        self.set_toast(format!("Deleted {count} selected device(s) (Ctrl+Z to undo)"), now);
    }
}

/// Reconciles `NodeState` of process-backed nodes in a `RealQemu` lab against the actual live
/// QEMU/Docker/Office process sets so Undo/Redo never leaves ghost `Running` or stale `Stopped` badges.
/// Log file name such as `lab-1-r1-1700000000.log`, safe on every filesystem.
pub(super) fn console_log_file_name(lab: &str, node: &str, unix_secs: u64) -> String {
    format!(
        "{}-{}-{unix_secs}.log",
        crate::infra::qemu_engine::sanitize_path_component(lab),
        crate::infra::qemu_engine::sanitize_path_component(node)
    )
}

pub(crate) fn reconcile_real_lab_node_states(
    lab: &mut Lab,
    live_qemu: &std::collections::HashSet<u32>,
    live_docker: &std::collections::HashSet<u32>,
    live_office: &std::collections::HashSet<u32>,
) {
    if lab.mode != LabMode::RealQemu {
        return;
    }
    for node in &mut lab.nodes {
        let live_opt = if node.is_docker_node() {
            Some(live_docker.contains(&node.id))
        } else if node.is_builtin_office() {
            Some(live_office.contains(&node.id))
        } else if QemuRuntimeManager::is_vm_node(node) {
            Some(live_qemu.contains(&node.id))
        } else {
            None // Fabric switches, hubs, internet clouds, and fiber devices have no external OS process
        };
        if let Some(is_live) = live_opt {
            if is_live {
                node.state = NodeState::Running;
            } else if node.state == NodeState::Running || node.state == NodeState::Booting {
                node.state = NodeState::Stopped;
                node.cpu_pct = 0.0;
                node.mem_used_mb = 0;
            }
        }
    }
    lab.running = !live_qemu.is_empty()
        || !live_docker.is_empty()
        || !live_office.is_empty()
        || lab.nodes.iter().any(|n| n.state == NodeState::Running);
}

