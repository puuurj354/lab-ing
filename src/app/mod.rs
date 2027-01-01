//! Application Orchestrator Layer: Root state (`LabingApp`), workspace lifecycle, and sub-controllers.

mod actions;
mod chrome;
mod palette;
mod popups;
mod update;

#[cfg(test)]
mod tests;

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
    PreflightItem, PreflightLevel,
    build_office_vm_provision_script, compute_guest_port_mapping, infer_kind_from_filename,
    is_proxmox_node, node_has_host_port_forwards, AsyncFilePicker, FilePickResult,
    FilePickerContext, QemuRuntimeManager,
};
#[allow(unused_imports)]
use crate::infra::real_grader::{
    spawn_real_lab_verification, RealGraderSnapshot, RealVerifySlot,
};
#[allow(unused_imports)]
use crate::ui::real_console::{
    render_real_console_window, RealConsoleAction, RealConsoleDrawerState,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Topology,
    BulkActions,
    Runtime,
    Labs,
    Catalog,
    Images,
    Snapshots,
    Profile,
    Settings,
}

impl Page {
    pub fn title(&self) -> &'static str {
        match self {
            Self::Topology => "Topology",
            Self::BulkActions => "Bulk Actions",
            Self::Labs => "My Labs",
            Self::Catalog => "Catalog & Tickets",
            Self::Images => "Device Images",
            Self::Snapshots => "Snapshots",
            Self::Profile => "Profile",
            Self::Runtime => "VM Runtime",
            Self::Settings => "Settings",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthTab {
    SignIn,
    CreateAccount,
}

struct AuthScreenState {
    tab: AuthTab,
    username: String,
    display_name: String,
    password: String,
    confirm_password: String,
    error: Option<String>,
}

impl Default for AuthScreenState {
    fn default() -> Self {
        Self {
            tab: AuthTab::SignIn,
            username: "admin".to_string(),
            display_name: String::new(),
            password: String::new(),
            confirm_password: String::new(),
            error: None,
        }
    }
}

struct ZoneModalState {
    open: bool,
    editing_zone_id: Option<u32>,
    label: String,
    color_idx: u8,
}

#[derive(Debug, Clone)]
enum PendingConfirmAction {
    ForceOff { node_id: u32, pid: u32, name: String },
    DeleteNode {
        node_id: u32,
        name: String,
        cables: usize,
    },
    DeleteNodes {
        node_ids: Vec<u32>,
        cables: usize,
    },
    WipeNode {
        node_id: u32,
        name: String,
        is_real: bool,
        is_docker: bool,
    },
}

const MAX_UNDO_STEPS: usize = 40;

#[derive(Default)]
pub struct LabUndoStack {
    pub undo: Vec<Lab>,
    pub redo: Vec<Lab>,
}

impl LabUndoStack {
    pub fn push(&mut self, snapshot: Lab) {
        self.undo.push(snapshot);
        if self.undo.len() > MAX_UNDO_STEPS {
            self.undo.remove(0);
        }
        self.redo.clear();
    }

    pub fn undo(&mut self, current: &mut Lab) -> bool {
        let Some(prev) = self.undo.pop() else {
            return false;
        };
        let cur_snap = current.clone();
        self.redo.push(cur_snap);
        if self.redo.len() > MAX_UNDO_STEPS {
            self.redo.remove(0);
        }
        *current = prev;
        true
    }

    pub fn redo(&mut self, current: &mut Lab) -> bool {
        let Some(next) = self.redo.pop() else {
            return false;
        };
        let cur_snap = current.clone();
        self.undo.push(cur_snap);
        if self.undo.len() > MAX_UNDO_STEPS {
            self.undo.remove(0);
        }
        *current = next;
        true
    }

    pub fn clear(&mut self) {
        self.undo.clear();
        self.redo.clear();
    }
}

impl Default for ZoneModalState {
    fn default() -> Self {
        Self {
            open: false,
            editing_zone_id: None,
            label: "Server Room".to_string(),
            color_idx: 0,
        }
    }
}

pub struct LabingApp {
    pub theme: ThemeMode,
    pub ui_scale: f32,
    pub page: Page,
    pub sidebar_collapsed: bool,
    command_palette: crate::ui::command_palette::CommandPaletteState,
    explorer_filter: String,
    pub inspector_open: bool,

    // Per-account authentication & isolated storage
    pub account_store: AccountStore,
    pub signed_in_user: Option<AccountRecord>,
    auth_ui: AuthScreenState,
    auth_theme_applied: bool,
    pub profile_state: ProfilePageState,

    // Active account's own workspace (starts 100% empty for every fresh account!)
    pub saved_labs: Vec<Lab>,
    pub active_lab_idx: Option<usize>,
    pub preferred_mode: LabMode,
    pub last_sim_lab_id: Option<String>,
    pub last_qemu_lab_id: Option<String>,
    pub snapshots: Vec<LabSnapshot>,
    pub next_snap_id: u32,
    pub completed_tickets: Vec<String>,
    pub ticket_history: Vec<TicketResolutionRecord>,
    pub ticket_checks: Vec<CheckResult>,
    pub ticket_window: TicketWindowState,
    pub external_catalog: ExternalCatalogStore,
    pub ticket_builder: TicketBuilderState,
    pub catalog_yaml_modal: CatalogYamlModalState,
    pub undo_stack: LabUndoStack,
    pub workspace_dirty: bool,
    pub last_saved_label: String,
    last_persist_time: f64,
    startup_notice: Option<String>,

    pub runtime_page: RuntimePageState,
    pub qemu: QemuRuntimeManager,
    pub docker: DockerRuntimeManager,
    pub wireshark: WiresharkManager,
    pub office_mgr: OfficeDeviceManager,
    pub pro: ProToolsUiState,
    pub subnet_planner: SubnetPlannerState,
    pub chaos_failover: ChaosFailoverState,
    pub traffic_gen: TrafficGenState,
    pub packet_flow_win: PacketFlowWindowState,
    pub net_services_win: NetServicesWindowState,
    pub file_picker: AsyncFilePicker,
    pub custom_img_input: CustomImageInputState,

    pub canvas_view: CanvasViewState,
    pub bulk_state: BulkPageState,
    pub labs_state: LabsPageState,
    pub catalog_state: CatalogPageState,

    // Floating windows & modals
    pub consoles: Vec<ConsoleWindowState>,
    pub real_console: RealConsoleDrawerState,
    pub real_verify_slot: RealVerifySlot,
    pub real_verify_running: bool,
    pub office_panels: HashMap<u32, OfficePanelUiState>,
    pub open_proxmox_panels: Vec<u32>,
    pub proxmox_panel_states: HashMap<u32, ProxmoxPanelState>,
    pub sim_desktop: Option<SimDesktopState>,
    pub ping_popup: Option<PingResult>,
    pub trace_popup: Option<TraceResult>,
    pub inspect_node_id: Option<u32>,
    pub login_info_node_id: Option<u32>,
    docker_logs_node_id: Option<u32>,
    docker_logs_text: String,
    docker_logs_loading: bool,
    docker_logs_slot: DockerLogSlot,

    pub add_node_modal: AddNodeModalState,
    pub edit_engine_modal: EditEngineModalState,
    pub new_lab_modal: NewLabModalState,
    pub yaml_modal: YamlModalState,
    pub impair_modal: LinkImpairModalState,
    pub quick_cfg_modal: QuickConfigModalState,
    pub rename_modal: RenameModalState,
    zone_modal: ZoneModalState,
    pending_confirm: Option<PendingConfirmAction>,
    preflight_modal: Option<Vec<PreflightItem>>,
    preflight_cleared: bool,
    pub capture_win: CaptureWindowState,

    pub toast: Option<(String, f64)>,
    pub sim_tick: u32,
    pub last_tick_time: f64,
    pub last_sla_frame_time: f64,

    // Mandatory --screenshot support
    pub screenshot_path: Option<PathBuf>,
    pub screenshot_frames: u32,
    pub screenshot_requested: bool,
    pub screenshot_saved: bool,
}

impl LabingApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        screenshot_path: Option<PathBuf>,
        start_qemu_canvas: bool,
        force_login_screen: bool,
    ) -> Self {
        let qemu = QemuRuntimeManager::new();
        let docker = DockerRuntimeManager::new(qemu.host.data_dir.clone());
        let wireshark = WiresharkManager::new(qemu.host.data_dir.clone());
        let account_store = AccountStore::load(qemu.host.data_dir.clone());
        let external_catalog = ExternalCatalogStore::load(&qemu.host.data_dir);

        let mut app = Self {
            theme: ThemeMode::Day,
            ui_scale: 1.0,
            page: Page::Topology,
            sidebar_collapsed: false,
            command_palette: Default::default(),
            explorer_filter: String::new(),
            inspector_open: true,
            account_store,
            signed_in_user: None,
            auth_ui: AuthScreenState::default(),
            auth_theme_applied: false,
            profile_state: ProfilePageState::default(),
            saved_labs: Vec::new(),
            active_lab_idx: None,
            preferred_mode: if start_qemu_canvas {
                LabMode::RealQemu
            } else {
                LabMode::Simulation
            },
            last_sim_lab_id: None,
            last_qemu_lab_id: None,
            snapshots: Vec::new(),
            next_snap_id: 1,
            completed_tickets: Vec::new(),
            ticket_history: Vec::new(),
            ticket_checks: Vec::new(),
            ticket_window: TicketWindowState::default(),
            external_catalog,
            ticket_builder: TicketBuilderState::default(),
            catalog_yaml_modal: CatalogYamlModalState::default(),
            undo_stack: LabUndoStack::default(),
            workspace_dirty: false,
            last_saved_label: "Synced".to_string(),
            last_persist_time: f64::NEG_INFINITY,
            startup_notice: None,
            runtime_page: RuntimePageState::default(),
            qemu,
            docker,
            wireshark,
            office_mgr: OfficeDeviceManager::new(),
            pro: ProToolsUiState::default(),
            subnet_planner: SubnetPlannerState::default(),
            chaos_failover: ChaosFailoverState::default(),
            traffic_gen: TrafficGenState::default(),
            packet_flow_win: PacketFlowWindowState::default(),
            net_services_win: NetServicesWindowState::default(),
            file_picker: AsyncFilePicker::default(),
            custom_img_input: CustomImageInputState::default(),
            canvas_view: CanvasViewState::default(),
            bulk_state: BulkPageState::default(),
            labs_state: LabsPageState::default(),
            catalog_state: CatalogPageState::default(),
            consoles: Vec::new(),
            real_console: RealConsoleDrawerState::default(),
            real_verify_slot: std::sync::Arc::new(std::sync::Mutex::new(None)),
            real_verify_running: false,
            office_panels: HashMap::new(),
            open_proxmox_panels: Vec::new(),
            proxmox_panel_states: HashMap::new(),
            sim_desktop: None,
            ping_popup: None,
            trace_popup: None,
            inspect_node_id: None,
            login_info_node_id: None,
            docker_logs_node_id: None,
            docker_logs_text: String::new(),
            docker_logs_loading: false,
            docker_logs_slot: std::sync::Arc::new(std::sync::Mutex::new(None)),
            add_node_modal: AddNodeModalState::default(),
            edit_engine_modal: EditEngineModalState::default(),
            new_lab_modal: NewLabModalState::default(),
            yaml_modal: YamlModalState::default(),
            impair_modal: LinkImpairModalState::default(),
            quick_cfg_modal: QuickConfigModalState::default(),
            rename_modal: RenameModalState::default(),
            zone_modal: ZoneModalState::default(),
            pending_confirm: None,
            preflight_modal: None,
            preflight_cleared: false,
            capture_win: CaptureWindowState::default(),
            toast: None,
            sim_tick: 0,
            last_tick_time: 0.0,
            last_sla_frame_time: 0.0,
            screenshot_path: screenshot_path.clone(),
            screenshot_frames: 0,
            screenshot_requested: false,
            screenshot_saved: false,
        };

        // Restore remembered session, or auto-enter admin workspace for default screenshot checks
        if !force_login_screen {
            let auto_user = app
                .account_store
                .registry
                .last_signed_in
                .clone()
                .or_else(|| {
                    if screenshot_path.is_some() {
                        Some("admin".to_string())
                    } else {
                        None
                    }
                });
            if let Some(uname) = auto_user {
                if let Some(rec) = app.account_store.account(&uname).cloned() {
                    app.enter_account(rec, &cc.egui_ctx);
                    if start_qemu_canvas {
                        app.preferred_mode = LabMode::RealQemu;
                    }
                }
            }
        }

        apply_theme(&cc.egui_ctx, app.theme);
        app
    }

    pub(super) fn enter_account(&mut self, rec: AccountRecord, ctx: &egui::Context) {
        self.qemu.set_active_account(&rec.username);
        self.docker.set_account(&rec.username);
        let loaded = self.account_store.load_workspace_checked(&rec.username);
        self.startup_notice = loaded.notice;
        let ws = loaded.workspace;
        self.saved_labs = ws.labs;
        self.last_sim_lab_id = ws.last_sim_lab_id;
        self.last_qemu_lab_id = ws.last_qemu_lab_id;
        self.preferred_mode = ws.preferred_mode;
        let preferred_mode_id = match self.preferred_mode {
            LabMode::Simulation => self.last_sim_lab_id.as_deref(),
            LabMode::RealQemu => self.last_qemu_lab_id.as_deref(),
        };
        self.active_lab_idx = resolve_startup_lab_index(
            &self.saved_labs,
            ws.active_lab_id.as_deref(),
            self.preferred_mode,
            preferred_mode_id,
        );
        self.snapshots = ws.snapshots;
        self.next_snap_id = ws.next_snap_id.max(1);
        self.completed_tickets = ws.completed_tickets;
        self.ticket_history = ws.ticket_history;
        self.ticket_checks.clear();
        self.theme = ws.theme;
        self.ui_scale = ws.ui_scale.clamp(0.85, 1.40);
        self.canvas_view.label_scale = ws.canvas_label_scale.clamp(0.80, 1.80);
        self.ticket_window.font_scale = ws.ticket_font_scale;
        self.ticket_window.clamp_font();
        if let Some(lab) = self.active_lab() {
            self.preferred_mode = lab.mode;
        }
        self.record_active_lab_for_mode();
        self.signed_in_user = Some(rec);
        self.auth_theme_applied = false;
        self.page = Page::Topology;
        self.reset_lab_runtime_state(true);
        if let Some(lab) = self.active_lab() {
            if lab.mode == LabMode::RealQemu {
                self.qemu.sync_fabric(lab);
            }
        }
        self.refresh_active_ticket_checks();
        self.profile_state.feedback = None;
        self.workspace_dirty = false;
        self.last_saved_label = "Synced".to_string();
        apply_theme(ctx, self.theme);
        ctx.set_zoom_factor(self.ui_scale);
        ctx.request_repaint();
    }

    /// Lab-wide readiness report for starting a Real VM lab (QEMU, Docker).
    fn run_lab_preflight(&mut self, lab: &Lab) -> Vec<PreflightItem> {
        let mut items = self.qemu.preflight_lab(lab);
        let containers = lab.nodes.iter().filter(|n| n.is_docker_node() && !self.docker.is_running(n.id)).count();
        if containers > 0 {
            if self.docker.host.docker_bin.is_none() {
                items.push(PreflightItem::new(
                    PreflightLevel::Error,
                    "Docker",
                    format!("Docker CLI not found; {containers} container device(s) cannot start"),
                ));
            } else {
                if !self.docker.host.daemon_ready {
                    self.docker.host.refresh();
                }
                if self.docker.host.daemon_ready {
                    items.push(PreflightItem::new(PreflightLevel::Ok, "Docker", "Daemon reachable"));
                } else {
                    let why = self.docker.host.daemon_error.clone().unwrap_or_else(|| "daemon not running".into());
                    items.push(PreflightItem::new(
                        PreflightLevel::Error,
                        "Docker",
                        format!("{why}; {containers} container device(s) cannot start"),
                    ));
                }
            }
        }
        items
    }

    fn request_force_off(&mut self, node_id: u32) {
        if let (Some(vm), Some(node)) = (
            self.qemu.vm_info(node_id),
            self.active_lab().and_then(|lab| lab.node(node_id)),
        ) {
            self.pending_confirm = Some(PendingConfirmAction::ForceOff {
                node_id,
                pid: vm.pid,
                name: node.name.clone(),
            });
        }
    }

    // Runtime handles use lab-local node IDs. Never rebind them to a different topology.
    fn lab_change_blocker(&self) -> Option<&'static str> {
        if self.runtime_page.export_active() {
            Some("Wait for the disk export to finish before continuing.")
        } else if self.qemu.running_count() > 0 || self.qemu.has_queue()
            || self.docker.running_count() > 0 || !self.office_mgr.running_node_ids().is_empty()
        {
            Some("Stop the current lab and wait for shutdown before continuing.")
        } else {
            None
        }
    }

    /// Stops active runtime engines and clears all lab-scoped floating windows/selections cleanly.
    pub(super) fn reset_lab_runtime_state(&mut self, stop_qemu: bool) {
        self.pending_confirm = None;
        self.preflight_modal = None;
        if stop_qemu {
            self.wireshark.stop_all(&self.qemu.fabric);
            self.qemu.stop_all();
            self.docker.stop_all();
            for l in &mut self.saved_labs {
                if l.mode == LabMode::RealQemu {
                    l.stop_all();
                }
            }
        }
        self.qemu.set_capture_link(None);
        self.office_mgr.clear_states();
        self.office_panels.clear();
        self.open_proxmox_panels.clear();
        self.proxmox_panel_states.clear();
        self.consoles.clear();
        self.real_console.reset();
        self.runtime_page.reset_ui_only();
        self.real_verify_running = false;
        if let Ok(mut g) = self.real_verify_slot.lock() {
            *g = None;
        }
        self.sim_desktop = None;
        self.ping_popup = None;
        self.trace_popup = None;
        self.inspect_node_id = None;
        self.login_info_node_id = None;
        self.edit_engine_modal.open = false;
        self.docker_logs_node_id = None;
        self.docker_logs_text.clear();
        self.docker_logs_loading = false;
        self.capture_win.open = false;
        self.capture_win.frames.clear();
        self.traffic_gen.reset_for_lab_switch();
        self.packet_flow_win.reset_for_lab_switch();
        self.net_services_win.reset_for_lab_switch();
        self.pro.reset_for_lab_switch();
        if let Some(idx) = self.active_lab_idx {
            self.chaos_failover.heal_all(&mut self.saved_labs[idx]);
        }
        self.chaos_failover.reset_runtime();
        self.canvas_view.selected_node = None;
        self.canvas_view.selected_nodes.clear();
        self.canvas_view.selected_link = None;
        self.canvas_view.marquee_start = None;
        self.canvas_view.context_menu = None;
        self.canvas_view.highlighted_links.clear();
        self.canvas_view.highlight_label = None;
        self.canvas_view.active_floor = None;
        self.canvas_view.request_fit();
        self.ticket_checks.clear();
        self.ticket_window.open = false;
        self.ticket_window.maximized = false;
        self.undo_stack.clear();
    }

    pub(super) fn persist_active_workspace(&mut self) {
        let Some(username) = self.signed_in_user.as_ref().map(|u| u.username.clone()) else {
            return;
        };
        if let Some(idx) = self.active_lab_idx {
            self.office_mgr.sync_states_to_lab(&mut self.saved_labs[idx]);
        }
        let active_lab_id = self.active_lab().map(|l| l.id.clone());
        let ws = AccountWorkspace {
            labs: self.saved_labs.clone(),
            active_lab_id,
            snapshots: self.snapshots.clone(),
            next_snap_id: self.next_snap_id,
            theme: self.theme,
            prefer_native_terminal: true,
            preferred_mode: self.preferred_mode,
            completed_tickets: self.completed_tickets.clone(),
            ticket_history: self.ticket_history.clone(),
            ui_scale: self.ui_scale.clamp(0.85, 1.40),
            canvas_label_scale: self.canvas_view.label_scale.clamp(0.80, 1.80),
            ticket_font_scale: self.ticket_window.font_scale,
            last_sim_lab_id: self.last_sim_lab_id.clone(),
            last_qemu_lab_id: self.last_qemu_lab_id.clone(),
        };
        self.workspace_dirty = false;
        match self.account_store.save_workspace(&username, &ws) {
            Ok(()) => {
                self.last_saved_label = "Saved".to_string();
            }
            Err(err) => {
                self.last_saved_label = "Save failed".to_string();
                let now = self.last_tick_time;
                self.set_toast(format!("Failed to save workspace: {err}"), now);
            }
        }
    }

    pub(super) fn sign_out(&mut self) {
        if let Some(reason) = self.lab_change_blocker() {
            self.set_toast(reason.to_string(), self.last_tick_time);
            return;
        }
        self.persist_active_workspace();
        self.reset_lab_runtime_state(true);
        self.auth_theme_applied = false;
        if let Err(err) = self.account_store.set_signed_out() {
            let now = self.last_tick_time;
            self.set_toast(format!("Warning: could not update sign-out state: {err}"), now);
        }
        if let Some(u) = &self.signed_in_user {
            self.auth_ui.username = u.username.clone();
        }
        self.auth_ui.password.clear();
        self.auth_ui.error = None;
        self.signed_in_user = None;
        self.saved_labs.clear();
        self.active_lab_idx = None;
        self.last_sim_lab_id = None;
        self.last_qemu_lab_id = None;
        self.snapshots.clear();
        self.completed_tickets.clear();
        self.ticket_history.clear();
        self.ticket_checks.clear();
        self.undo_stack.clear();
    }

    pub(super) fn active_lab(&self) -> Option<&Lab> {
        self.active_lab_idx.and_then(|i| self.saved_labs.get(i))
    }

    pub(super) fn active_lab_mut(&mut self) -> Option<&mut Lab> {
        self.active_lab_idx.and_then(|i| self.saved_labs.get_mut(i))
    }

    pub(super) fn push_undo_snapshot(&mut self) {
        if let Some(lab) = self.active_lab().cloned() {
            self.undo_stack.push(lab);
        }
    }

    pub(super) fn current_canvas_mode(&self) -> LabMode {
        self.active_lab().map(|l| l.mode).unwrap_or(self.preferred_mode)
    }

    pub(super) fn set_toast(&mut self, msg: String, now: f64) {
        self.toast = Some((msg, now + 4.0));
    }

    pub(super) fn take_snapshot(&mut self, now: f64) {
        if let Some(idx) = self.active_lab_idx {
            self.office_mgr.sync_states_to_lab(&mut self.saved_labs[idx]);
        }
        let Some(lab_clone) = self.active_lab().cloned() else {
            return;
        };
        let id = self.next_snap_id;
        self.next_snap_id += 1;
        let snap = LabSnapshot {
            id,
            name: format!("Checkpoint #{id} — {}", lab_clone.name),
            timestamp: wall_clock_date_hms(),
            lab_state: lab_clone,
        };
        self.snapshots.insert(0, snap);
        self.workspace_dirty = true;
        self.set_toast(format!("Saved snapshot #{id}"), now);
    }

    pub(super) fn open_or_focus_console(&mut self, node_id: u32) {
        if let Some(c) = self.consoles.iter_mut().find(|c| c.node_id == node_id) {
            c.open = true;
            return;
        }
        if let Some(node) = self.active_lab().and_then(|l| l.node(node_id)) {
            self.consoles.push(ConsoleWindowState::new(node));
        }
    }

    /// Remembers the currently open lab as the last active lab for its mode (Simulation vs Real VM).
    pub(super) fn record_active_lab_for_mode(&mut self) {
        if let Some(lab) = self.active_lab() {
            let id = lab.id.clone();
            match lab.mode {
                LabMode::Simulation => self.last_sim_lab_id = Some(id),
                LabMode::RealQemu => self.last_qemu_lab_id = Some(id),
            }
        }
    }

    /// Evaluates automated checks immediately whenever the active lab carries a Ticket.
    pub(super) fn refresh_active_ticket_checks(&mut self) {
        if let Some(lab) = self.active_lab() {
            if lab.ticket.is_some() {
                if lab.mode == LabMode::RealQemu {
                    let snap = RealGraderSnapshot::capture(lab, &self.qemu, &self.docker);
                    self.real_verify_running = true;
                    spawn_real_lab_verification(
                        snap,
                        std::sync::Arc::clone(&self.real_verify_slot),
                        false,
                    );
                } else {
                    self.ticket_checks = evaluate_lab_checks(lab);
                }
            } else {
                self.ticket_checks.clear();
            }
        } else {
            self.ticket_checks.clear();
        }
    }

    /// Finalizes ticket closure once verification checks (either Simulation or Real-Mode) complete.
    pub(super) fn finalize_close_active_ticket(&mut self, checks: Vec<CheckResult>, now: f64) {
        let all_passed = !checks.is_empty() && checks.iter().all(|r| r.passed);
        self.ticket_checks = checks;

        if !all_passed {
            self.set_toast(
                "Some verification checks are still failing — fix them before closing the ticket."
                    .to_string(),
                now,
            );
            return;
        }
        if let Some(lab) = self.active_lab_mut() {
            let lab_title = lab.name.clone();
            if let Some(tkt) = &mut lab.ticket {
                if tkt.selected_root_cause_idx == Some(tkt.correct_root_cause_idx) {
                    let elapsed = tkt.elapsed_secs.max(0.0) as u32;
                    let sla_secs = (tkt.sla_minutes.max(1) as u32) * 60;
                    let within_sla = elapsed <= sla_secs;
                    let score = compute_ticket_score(
                        elapsed,
                        tkt.sla_minutes,
                        tkt.revealed_hints,
                        tkt.wrong_root_causes,
                        tkt.verify_attempts.max(1),
                    );
                    tkt.final_score = Some(score);
                    tkt.resolved = true;

                    let cid = tkt.catalog_id.clone();
                    let tid = tkt.ticket_id.clone();
                    let rec = TicketResolutionRecord {
                        catalog_id: cid.clone(),
                        ticket_id: tid.clone(),
                        title: lab_title,
                        department: tkt.department.clone(),
                        resolved_at: wall_clock_date_hms(),
                        elapsed_secs: elapsed,
                        sla_minutes: tkt.sla_minutes,
                        within_sla,
                        hints_used: tkt.revealed_hints,
                        verify_attempts: tkt.verify_attempts.max(1),
                        wrong_root_causes: tkt.wrong_root_causes,
                        score,
                    };
                    if !self.completed_tickets.iter().any(|c| c == &cid) {
                        self.completed_tickets.push(cid);
                    }
                    self.ticket_history.insert(0, rec);
                    self.workspace_dirty = true;
                    self.set_toast(
                        format!(
                            "Ticket {tid} CLOSED! Score {score}/100 (Grade {}) · {}",
                            ticket_score_grade(score),
                            format_duration_mmss(elapsed)
                        ),
                        now,
                    );
                } else {
                    tkt.wrong_root_causes = tkt.wrong_root_causes.saturating_add(1);
                    self.workspace_dirty = true;
                    self.set_toast(
                        "Root cause kurang tepat — tinjau kembali hasil verifikasi sebelum menutup tiket."
                            .to_string(),
                        now,
                    );
                }
            }
        }
    }

    pub(super) fn switch_canvas_mode(&mut self, target_mode: LabMode, now: f64) {
        if let Some(reason) = self.lab_change_blocker() {
            self.set_toast(reason.to_string(), now);
            return;
        }
        // Save the lab currently open in the previous mode before switching away
        self.record_active_lab_for_mode();
        self.reset_lab_runtime_state(true);
        self.preferred_mode = target_mode;

        let preferred_id = match target_mode {
            LabMode::Simulation => self.last_sim_lab_id.as_deref(),
            LabMode::RealQemu => self.last_qemu_lab_id.as_deref(),
        };
        self.active_lab_idx = resolve_mode_switch_target(&self.saved_labs, target_mode, preferred_id);
        self.record_active_lab_for_mode();
        self.refresh_active_ticket_checks();
        self.workspace_dirty = true;

        let mode_name = if target_mode == LabMode::RealQemu {
            "Real VM Canvas"
        } else {
            "Simulation Canvas"
        };
        if let Some(lab) = self.active_lab() {
            let nm = lab.name.clone();
            self.set_toast(format!("Switched to {mode_name} — resumed '{nm}'"), now);
        } else {
            self.set_toast(format!("Switched to {mode_name}"), now);
        }
    }

}

impl Drop for LabingApp {
    fn drop(&mut self) {
        self.wireshark.stop_all(&self.qemu.fabric);
        self.persist_active_workspace();
    }
}


/// Resolves which lab index should open on startup when restoring an account workspace:
/// 1. Exact `active_lab_id` saved when closing,
/// 2. Last active lab remembered for `preferred_mode`,
/// 3. Most recently created non-empty lab,
/// 4. Newest saved lab.
pub(super) fn resolve_startup_lab_index(
    labs: &[Lab],
    active_lab_id: Option<&str>,
    preferred_mode: LabMode,
    preferred_mode_lab_id: Option<&str>,
) -> Option<usize> {
    if let Some(id) = active_lab_id {
        if let Some(pos) = labs.iter().position(|l| l.id == id) {
            return Some(pos);
        }
    }
    if let Some(pos) = resolve_mode_switch_target(labs, preferred_mode, preferred_mode_lab_id) {
        return Some(pos);
    }
    labs.iter()
        .rposition(|l| !l.nodes.is_empty())
        .or_else(|| labs.len().checked_sub(1))
}

/// Resolves which lab index should become active when switching between Simulation and Real VM mode.
/// Prefers the last active lab remembered for `target_mode`; if absent or deleted, falls back to the
/// most recently created lab matching `target_mode` (never jumping back to the oldest index 0 lab).
pub(super) fn resolve_mode_switch_target(
    labs: &[Lab],
    target_mode: LabMode,
    preferred_id: Option<&str>,
) -> Option<usize> {
    if let Some(pid) = preferred_id {
        if let Some(pos) = labs.iter().position(|l| l.id == pid && l.mode == target_mode) {
            return Some(pos);
        }
    }
    labs.iter().rposition(|l| l.mode == target_mode)
}

