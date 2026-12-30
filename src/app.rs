use crate::accounts::{AccountRecord, AccountStore, AccountWorkspace};
use crate::canvas::{
    render_topology_canvas, render_topology_toolbar, zone_accent_color, CanvasAction,
    CanvasViewState,
};
use crate::catalog_data::try_build_catalog_lab;
use crate::catalog_pack::{
    render_catalog_yaml_modal, render_ticket_builder_modal, CatalogYamlModalState,
    ExternalCatalogStore, TicketBuilderState,
};
use crate::catalog_page::{render_catalog_page, CatalogPageAction, CatalogPageState};
use crate::docker_engine::{default_docker_profile_for, DockerLogSlot, DockerRuntimeManager};
use crate::inspector::{render_inspector_panel, InspectorCtx};
use crate::model::*;
use crate::net_tools::{
    render_chaos_failover_window, render_subnet_planner_window, ChaosFailoverState,
    SubnetPlannerState,
};
use crate::office_engine::{wall_clock_date_hms, OfficeDeviceManager};
use crate::office_panel::{render_office_device_panels, OfficePanelUiState};
use crate::proxmox_panel::{render_proxmox_panels, ProxmoxPanelState};
use crate::pages::*;
use crate::pcap_capture::{CaptureEncapsulation, CaptureTarget, WiresharkManager};
use crate::pro_tools::{render_pro_tool_windows, ProToolsUiState};
use crate::qemu_engine::{
    build_office_vm_provision_script, compute_guest_port_mapping, infer_kind_from_filename,
    is_proxmox_node, node_has_host_port_forwards, AsyncFilePicker, FilePickResult,
    FilePickerContext, QemuRuntimeManager,
};
use crate::sim::{
    compute_routing_summary, evaluate_lab_checks, generate_capture_frames, simulate_ping,
    simulate_traceroute,
};
use crate::sim_advanced_ui::{
    render_net_services_window, render_packet_flow_window, NetServicesTab, NetServicesWindowState,
    PacketFlowTab, PacketFlowWindowState,
};
use crate::theme::{apply_theme, badge, primary_button, subtle_button, ThemeMode, ThemePalette};
use crate::ticket_window::{render_ticket_window, TicketWindowState, TicketWindowTab};
use crate::traffic_gen::{render_traffic_gen_window, TrafficGenState, TrafficTab};
use crate::ui_kit::{notice_banner, segmented_tabs, status_dot_pill};
use crate::view_3d::{render_topology_3d_canvas, CanvasViewMode};
use egui::{Align2, Color32, CornerRadius, Margin, Pos2, Rect, RichText, Stroke, Vec2};
use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Topology,
    BulkActions,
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

    fn enter_account(&mut self, rec: AccountRecord, ctx: &egui::Context) {
        self.qemu.set_active_account(&rec.username);
        self.docker.set_account(&rec.username);
        let ws = self.account_store.load_workspace(&rec.username);
        self.saved_labs = ws.labs;
        self.active_lab_idx = ws
            .active_lab_id
            .as_ref()
            .and_then(|id| self.saved_labs.iter().position(|l| &l.id == id))
            .or(if self.saved_labs.is_empty() { None } else { Some(0) });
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
        self.last_sim_lab_id = ws.last_sim_lab_id;
        self.last_qemu_lab_id = ws.last_qemu_lab_id;
        self.preferred_mode = ws.preferred_mode;
        if let Some(lab) = self.active_lab() {
            self.preferred_mode = lab.mode;
        }
        self.record_active_lab_for_mode();
        self.signed_in_user = Some(rec);
        self.auth_theme_applied = false;
        self.page = Page::Topology;
        self.reset_lab_runtime_state(true);
        self.refresh_active_ticket_checks();
        self.profile_state.feedback = None;
        self.workspace_dirty = false;
        self.last_saved_label = "Synced".to_string();
        apply_theme(ctx, self.theme);
        ctx.set_zoom_factor(self.ui_scale);
    }

    /// Stops active runtime engines and clears all lab-scoped floating windows/selections cleanly.
    fn reset_lab_runtime_state(&mut self, stop_qemu: bool) {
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
        self.pro.rf_antenna_node_id = None;
        self.pro.rf_wall_tool_active = false;
        self.pro.rf_wall_start_world = None;
        self.pro.pon_status_node_id = None;
        self.pro.pon_settings_node_id = None;
        self.pro.pon_otdr_onu_id = None;
        self.pro.fiber_modal_link_id = None;
        self.pro.nmap.source_node_id = None;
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
        self.canvas_view.needs_fit = true;
        self.ticket_checks.clear();
        self.ticket_window.open = false;
        self.ticket_window.maximized = false;
        self.undo_stack.clear();
    }

    fn persist_active_workspace(&mut self) {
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

    fn sign_out(&mut self) {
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

    fn active_lab(&self) -> Option<&Lab> {
        self.active_lab_idx.and_then(|i| self.saved_labs.get(i))
    }

    fn active_lab_mut(&mut self) -> Option<&mut Lab> {
        self.active_lab_idx.and_then(|i| self.saved_labs.get_mut(i))
    }

    fn push_undo_snapshot(&mut self) {
        if let Some(lab) = self.active_lab().cloned() {
            self.undo_stack.push(lab);
        }
    }

    fn current_canvas_mode(&self) -> LabMode {
        self.active_lab().map(|l| l.mode).unwrap_or(self.preferred_mode)
    }

    fn set_toast(&mut self, msg: String, now: f64) {
        self.toast = Some((msg, now + 4.0));
    }

    fn take_snapshot(&mut self, now: f64) {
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

    fn open_or_focus_console(&mut self, node_id: u32) {
        if let Some(c) = self.consoles.iter_mut().find(|c| c.node_id == node_id) {
            c.open = true;
            return;
        }
        if let Some(node) = self.active_lab().and_then(|l| l.node(node_id)) {
            self.consoles.push(ConsoleWindowState::new(node));
        }
    }

    /// Remembers the currently open lab as the last active lab for its mode (Simulation vs Real VM).
    fn record_active_lab_for_mode(&mut self) {
        if let Some(lab) = self.active_lab() {
            let id = lab.id.clone();
            match lab.mode {
                LabMode::Simulation => self.last_sim_lab_id = Some(id),
                LabMode::RealQemu => self.last_qemu_lab_id = Some(id),
            }
        }
    }

    /// Evaluates automated checks immediately whenever the active lab carries a Ticket.
    fn refresh_active_ticket_checks(&mut self) {
        if let Some(lab) = self.active_lab() {
            if lab.ticket.is_some() {
                self.ticket_checks = evaluate_lab_checks(lab);
            } else {
                self.ticket_checks.clear();
            }
        } else {
            self.ticket_checks.clear();
        }
    }

    fn switch_canvas_mode(&mut self, target_mode: LabMode, now: f64) {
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

    fn handle_canvas_actions(&mut self, actions: Vec<CanvasAction>, now: f64) {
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
                    self.pro.rf_window_open = true;
                }
                CanvasAction::OpenRfAntenna(nid) => {
                    self.pro.rf_antenna_node_id = Some(nid);
                }
                CanvasAction::ToggleWalkMode(nid) => {
                    if let Some(n) = self.active_lab_mut().and_then(|l| l.node_mut(nid)) {
                        n.rf.walk_mode = !n.rf.walk_mode;
                        if n.rf.walk_mode {
                            n.rf.radio_enabled = true;
                        }
                        let on = n.rf.walk_mode;
                        let nm = n.name.clone();
                        self.workspace_dirty = true;
                        self.set_toast(
                            if on {
                                format!("Walk Mode ON for {nm}: drag it to test Wi-Fi signal & MCS speed")
                            } else {
                                format!("Walk Mode OFF for {nm}")
                            },
                            now,
                        );
                    }
                }
                CanvasAction::OpenPonStatus(nid) => {
                    self.pro.pon_status_node_id = Some(nid);
                }
                CanvasAction::OpenPonSettings(nid) => {
                    self.pro.pon_settings_node_id = Some(nid);
                }
                CanvasAction::OpenPonOtdr(onu_opt) => {
                    self.pro.pon_otdr_open = true;
                    if onu_opt.is_some() {
                        self.pro.pon_otdr_onu_id = onu_opt;
                    }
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
                        match self.qemu.export_node_disk_as_base_image(&lab_id, &node) {
                            Ok(img) => {
                                self.toast = Some((
                                    format!(
                                        "Saved reusable base image '{}' ({} MB) — ready in Device Images!",
                                        img.label, img.size_mb
                                    ),
                                    now + 5.0,
                                ));
                            }
                            Err(err) => {
                                self.toast = Some((err, now + 5.0));
                            }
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
                            let msg = self.qemu.stop_node(nid, false);
                            let any_vms = self.qemu.running_count() > 0;
                            if let Some(lab) = self.active_lab_mut() {
                                if let Some(n) = lab.node_mut(nid) {
                                    n.state = NodeState::Stopped;
                                    n.cpu_pct = 0.0;
                                    n.mem_used_mb = 0;
                                }
                                lab.running = any_vms || lab.nodes.iter().any(|n| n.state == NodeState::Running);
                            }
                            self.set_toast(msg, now);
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
                    let any_vms = self.qemu.running_count() > 0;
                    if let Some(lab) = self.active_lab_mut() {
                        if let Some(n) = lab.node_mut(nid) {
                            n.state = NodeState::Stopped;
                            n.cpu_pct = 0.0;
                            n.mem_used_mb = 0;
                        }
                        lab.running = any_vms || lab.nodes.iter().any(|n| n.state == NodeState::Running);
                    }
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
                                    toggled.push(CanvasAction::NodePowerToggle(nid));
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
                                if power_on { "Powered ON" } else { "Powered OFF" }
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
                        if let Some(lab) = self.active_lab() {
                            if lab.mode == LabMode::RealQemu {
                                self.qemu.sync_fabric(lab);
                            }
                            self.wireshark.sync_wifi_links(lab, &self.qemu.fabric);
                        }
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
                        if let Some(lab) = self.active_lab() {
                            if lab.mode == LabMode::RealQemu {
                                self.qemu.sync_fabric(lab);
                            }
                            self.wireshark.sync_wifi_links(lab, &self.qemu.fabric);
                        }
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
                        let results = evaluate_lab_checks(lab);
                        let passed = results.iter().filter(|r| r.passed).count();
                        let total = results.len();
                        self.ticket_checks = results;
                        self.ticket_window.tab = TicketWindowTab::Verify;
                        if total == 0 {
                            self.set_toast("No automated checks configured on this lab.".to_string(), now);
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
                    // Defensively re-verify all automated checks before permitting closure
                    let checks = self
                        .active_lab()
                        .map(evaluate_lab_checks)
                        .unwrap_or_default();
                    let all_passed = !checks.is_empty() && checks.iter().all(|r| r.passed);
                    self.ticket_checks = checks;

                    if !all_passed {
                        self.set_toast(
                            "Some verification checks are still failing — fix them before closing the ticket."
                                .to_string(),
                            now,
                        );
                    } else if let Some(lab) = self.active_lab_mut() {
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
                CanvasAction::ResetActiveTicket => {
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
                    if lab_snap.mode == LabMode::RealQemu {
                        if lab_snap.running {
                            self.qemu.stop_all();
                            self.docker.stop_all();
                            self.office_mgr.stop_all();
                            if let Some(lab) = self.active_lab_mut() {
                                lab.stop_all();
                            }
                            self.set_toast("Stopped all VMs, Docker containers & office devices cleanly".to_string(), now);
                        } else {
                            let mut started = 0usize;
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
                                match self.qemu.start_node(&lab_snap, n) {
                                    Ok(_) => {
                                        if let Some(nm) = self.active_lab_mut().and_then(|l| l.node_mut(n.id)) {
                                            nm.state = NodeState::Running;
                                        }
                                        started += 1;
                                    }
                                    Err(e) => {
                                        if first_err.is_none() {
                                            first_err = Some(e);
                                        }
                                    }
                                }
                            }
                            if let Some(lab) = self.active_lab_mut() {
                                lab.running = started > 0 || docker_started > 0 || built_in_started > 0;
                            }
                            if let Some(lab) = self.active_lab() {
                                self.qemu.sync_fabric(lab);
                            }
                            if let Some(err) = first_err {
                                self.set_toast(
                                    format!("Started {started} VM(s), {docker_started} Docker; error: {err}"),
                                    now,
                                );
                            } else if started > 0 || docker_started > 0 {
                                self.set_toast(
                                    format!(
                                        "Started {started} QEMU VM(s) & {docker_started} Docker container(s)"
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
                            self.set_toast("Lab started — all devices online".to_string(), now);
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

    fn handle_screenshot_lifecycle(&mut self, ctx: &egui::Context) {
        let Some(target_path) = self.screenshot_path.clone() else {
            return;
        };

        ctx.request_repaint();
        ctx.request_repaint_after(std::time::Duration::from_millis(16));
        self.screenshot_frames = self.screenshot_frames.saturating_add(1);

        let captured = ctx.input(|i| {
            i.events.iter().find_map(|ev| {
                if let egui::Event::Screenshot { image, .. } = ev {
                    Some(image.clone())
                } else {
                    None
                }
            })
        });

        if let Some(color_img) = captured {
            if !self.screenshot_saved {
                let w = color_img.width() as u32;
                let h = color_img.height() as u32;
                let rgba: Vec<u8> = color_img.as_raw().to_vec();
                if let Some(parent) = target_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                }
                match image::save_buffer(&target_path, &rgba, w, h, image::ColorType::Rgba8) {
                    Ok(()) => {
                        eprintln!(
                            "Lab-ing: saved screenshot {} ({}x{}) at frame {}",
                            target_path.display(),
                            w,
                            h,
                            self.screenshot_frames
                        );
                        self.screenshot_saved = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    Err(err) => {
                        eprintln!("Lab-ing: failed to save screenshot: {err}");
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
            return;
        }

        if (!self.screenshot_requested && self.screenshot_frames >= 115)
            || (self.screenshot_requested && self.screenshot_frames == 145)
        {
            self.screenshot_requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
        }

        if self.screenshot_frames >= 240 && !self.screenshot_saved {
            eprintln!("Lab-ing: screenshot event timed out after 240 frames");
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    /// Sleek centered Sign In / Create Account screen inspired by SILAB's login shell.
    fn render_auth_screen(&mut self, ctx: &egui::Context) {
        let p = ThemePalette::for_mode(ThemeMode::Night);
        // Apply Night theme once when entering the Login screen rather than every frame
        if !self.auth_theme_applied {
            apply_theme(ctx, ThemeMode::Night);
            self.auth_theme_applied = true;
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(Color32::from_rgb(0x06, 0x0A, 0x14)).inner_margin(Margin::ZERO))
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                let painter = ui.painter();

                // Soft multi-layered radial aurora glow orbs
                for (center, max_r, rgb) in [
                    (Pos2::new(rect.max.x - 140.0, rect.min.y + 90.0), 340.0_f32, (37u8, 99u8, 235u8)),
                    (Pos2::new(rect.min.x + 150.0, rect.max.y - 90.0), 320.0_f32, (16u8, 185u8, 129u8)),
                    (Pos2::new(rect.center().x - 220.0, rect.center().y - 30.0), 250.0_f32, (124u8, 58u8, 237u8)),
                ] {
                    for step in (1..=8).rev() {
                        let frac = step as f32 / 8.0;
                        let r = max_r * frac;
                        let alpha = ((1.0 - frac * 0.72) * 11.0).round() as u8;
                        painter.circle_filled(
                            center,
                            r,
                            Color32::from_rgba_unmultiplied(rgb.0, rgb.1, rgb.2, alpha),
                        );
                    }
                }

                // Subtle architectural grid lines
                let g_stroke = Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 6));
                let mut gx = rect.min.x;
                while gx < rect.max.x {
                    painter.line_segment([Pos2::new(gx, rect.min.y), Pos2::new(gx, rect.max.y)], g_stroke);
                    gx += 48.0;
                }
                let mut gy = rect.min.y;
                while gy < rect.max.y {
                    painter.line_segment([Pos2::new(rect.min.x, gy), Pos2::new(rect.max.x, gy)], g_stroke);
                    gy += 48.0;
                }

                let card_w = 420.0_f32;
                let top_pad = ((rect.height() - 470.0) * 0.45).max(32.0);
                ui.add_space(top_pad);

                let mut signed_in_rec: Option<AccountRecord> = None;

                ui.vertical_centered(|ui| {
                    ui.allocate_ui(Vec2::new(card_w, 460.0), |ui| {
                        egui::Frame::new()
                            .fill(Color32::from_rgb(0x0E, 0x15, 0x26))
                            .stroke(Stroke::new(1.2_f32, Color32::from_rgba_unmultiplied(59, 130, 246, 85)))
                            .corner_radius(CornerRadius::same(16))
                            .inner_margin(Margin::same(28))
                            .show(ui, |ui| {
                                ui.vertical_centered(|ui| {
                                    let (lr, _) = ui.allocate_exact_size(Vec2::splat(48.0), egui::Sense::hover());
                                    draw_labing_logo(ui.painter(), lr, &p);
                                    ui.add_space(10.0);
                                    ui.label(RichText::new("Lab-ing").size(22.0).strong().color(p.fg));
                                    ui.label(
                                        RichText::new("Interactive Network & QEMU Laboratory")
                                            .size(12.5)
                                            .color(p.fg_muted),
                                    );
                                });

                                ui.add_space(16.0);

                                // Left-aligned form content inside the card
                                ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                                    // Mode tabs: Sign In | Create Account
                                    egui::Frame::new()
                                        .fill(Color32::from_rgb(0x16, 0x1F, 0x33))
                                        .corner_radius(CornerRadius::same(9))
                                        .inner_margin(Margin::same(3))
                                        .show(ui, |ui| {
                                            ui.columns(2, |cols| {
                                                let s_act = self.auth_ui.tab == AuthTab::SignIn;
                                                let b1 = egui::Button::new(
                                                    RichText::new("Sign In")
                                                        .strong()
                                                        .color(if s_act { Color32::WHITE } else { p.fg_muted }),
                                                )
                                                .fill(if s_act { p.primary } else { Color32::TRANSPARENT })
                                                .stroke(Stroke::NONE)
                                                .corner_radius(CornerRadius::same(7))
                                                .min_size(Vec2::new(cols[0].available_width(), 30.0));
                                                if cols[0].add(b1).clicked() {
                                                    self.auth_ui.tab = AuthTab::SignIn;
                                                    self.auth_ui.error = None;
                                                }

                                                let c_act = self.auth_ui.tab == AuthTab::CreateAccount;
                                                let b2 = egui::Button::new(
                                                    RichText::new("Create Account")
                                                        .strong()
                                                        .color(if c_act { Color32::WHITE } else { p.fg_muted }),
                                                )
                                                .fill(if c_act { p.primary } else { Color32::TRANSPARENT })
                                                .stroke(Stroke::NONE)
                                                .corner_radius(CornerRadius::same(7))
                                                .min_size(Vec2::new(cols[1].available_width(), 30.0));
                                                if cols[1].add(b2).clicked() {
                                                    self.auth_ui.tab = AuthTab::CreateAccount;
                                                    self.auth_ui.username.clear();
                                                    self.auth_ui.password.clear();
                                                    self.auth_ui.confirm_password.clear();
                                                    self.auth_ui.error = None;
                                                }
                                            });
                                        });

                                    ui.add_space(14.0);

                                    // Quick account selector chips on Sign In tab
                                    if self.auth_ui.tab == AuthTab::SignIn
                                        && !self.account_store.registry.accounts.is_empty()
                                    {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(RichText::new("Accounts:").size(11.5).color(p.fg_dim));
                                            for acc in &self.account_store.registry.accounts {
                                                let sel =
                                                    self.auth_ui.username.eq_ignore_ascii_case(&acc.username);
                                                if subtle_button(ui, &p, &acc.username, sel).clicked() {
                                                    self.auth_ui.username = acc.username.clone();
                                                    self.auth_ui.error = None;
                                                }
                                            }
                                        });
                                        ui.add_space(10.0);
                                    }

                                    ui.label(RichText::new("Username").size(12.0).strong().color(p.fg_muted));
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.auth_ui.username)
                                            .margin(Margin::symmetric(10, 7))
                                            .hint_text("e.g. admin or purnama")
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.add_space(10.0);

                                    if self.auth_ui.tab == AuthTab::CreateAccount {
                                        ui.label(
                                            RichText::new("Display Name (optional)")
                                                .size(12.0)
                                                .strong()
                                                .color(p.fg_muted),
                                        );
                                        ui.add(
                                            egui::TextEdit::singleline(&mut self.auth_ui.display_name)
                                                .margin(Margin::symmetric(10, 7))
                                                .hint_text("e.g. Purnama Lab")
                                                .desired_width(f32::INFINITY),
                                        );
                                        ui.add_space(10.0);
                                    }

                                    ui.label(RichText::new("Password").size(12.0).strong().color(p.fg_muted));
                                    let pw_resp = ui.add(
                                        egui::TextEdit::singleline(&mut self.auth_ui.password)
                                            .password(true)
                                            .margin(Margin::symmetric(10, 7))
                                            .hint_text(if self.auth_ui.tab == AuthTab::SignIn {
                                                "Enter password (default admin: admin)"
                                            } else {
                                                "Minimum 4 characters"
                                            })
                                            .desired_width(f32::INFINITY),
                                    );
                                    let mut enter_submit = pw_resp.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter));

                                    if self.auth_ui.tab == AuthTab::CreateAccount {
                                        ui.add_space(10.0);
                                        ui.label(
                                            RichText::new("Confirm Password")
                                                .size(12.0)
                                                .strong()
                                                .color(p.fg_muted),
                                        );
                                        let confirm_resp = ui.add(
                                            egui::TextEdit::singleline(&mut self.auth_ui.confirm_password)
                                                .password(true)
                                                .margin(Margin::symmetric(10, 7))
                                                .desired_width(f32::INFINITY),
                                        );
                                        if confirm_resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                        {
                                            enter_submit = true;
                                        }
                                    }

                                    if let Some(err) = &self.auth_ui.error {
                                        ui.add_space(8.0);
                                        notice_banner(ui, &p, err, p.danger);
                                    }

                                    ui.add_space(16.0);
                                    let submit_lbl = if self.auth_ui.tab == AuthTab::SignIn {
                                        "Sign In to My Workspace"
                                    } else {
                                        "Create Account & Start Clean Lab"
                                    };
                                    let submit_btn = egui::Button::new(
                                        RichText::new(submit_lbl).size(13.5).strong().color(Color32::WHITE),
                                    )
                                    .fill(p.primary)
                                    .stroke(Stroke::new(1.0_f32, p.primary_hov))
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(ui.available_width(), 38.0));

                                    if ui.add(submit_btn).clicked() || enter_submit {
                                        match self.auth_ui.tab {
                                            AuthTab::SignIn => {
                                                match self.account_store.authenticate(
                                                    &self.auth_ui.username,
                                                    &self.auth_ui.password,
                                                ) {
                                                    Ok(rec) => signed_in_rec = Some(rec),
                                                    Err(e) => self.auth_ui.error = Some(e),
                                                }
                                            }
                                            AuthTab::CreateAccount => {
                                                if self.auth_ui.password != self.auth_ui.confirm_password {
                                                    self.auth_ui.error =
                                                        Some("Passwords do not match.".to_string());
                                                } else {
                                                    match self.account_store.create_account(
                                                        &self.auth_ui.username,
                                                        &self.auth_ui.display_name,
                                                        &self.auth_ui.password,
                                                    ) {
                                                        Ok(rec) => signed_in_rec = Some(rec),
                                                        Err(e) => self.auth_ui.error = Some(e),
                                                    }
                                                }
                                            }
                                        }
                                    }
                                });

                                ui.add_space(12.0);
                                ui.vertical_centered(|ui| {
                                    ui.label(
                                        RichText::new("Each account keeps its own private labs, progress, and QEMU overlays.")
                                            .size(11.0)
                                            .color(p.fg_dim),
                                    );
                                    if self.auth_ui.tab == AuthTab::SignIn {
                                        ui.label(
                                            RichText::new("Default owner account: admin / admin")
                                                .size(11.0)
                                                .color(p.fg_dim),
                                        );
                                    }
                                });
                            });
                    });
                });

                if let Some(rec) = signed_in_rec {
                    self.enter_account(rec, ctx);
                }
            });
    }

    fn render_sidebar(&mut self, ctx: &egui::Context, p: &ThemePalette) {
        let width = if self.sidebar_collapsed { 60.0 } else { 232.0 };

        egui::SidePanel::left("labing_sidebar")
            .exact_width(width)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(p.bg_elev)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::symmetric(10, 12)),
            )
            .show(ctx, |ui| {
                // Brand Header
                ui.horizontal(|ui| {
                    let (logo_r, _) = ui.allocate_exact_size(Vec2::splat(34.0), egui::Sense::hover());
                    draw_labing_logo(ui.painter(), logo_r, p);
                    if !self.sidebar_collapsed {
                        ui.vertical(|ui| {
                            ui.label(RichText::new("Lab-ing").size(16.5).strong().color(p.fg));
                            ui.label(RichText::new("Interactive Network Lab").size(10.5).color(p.fg_dim));
                        });
                    }
                });

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);

                // Section: LAB
                if !self.sidebar_collapsed {
                    ui.label(RichText::new("LAB").size(10.0).strong().color(p.fg_dim));
                    ui.add_space(4.0);
                }
                for (pg, label) in [
                    (Page::Topology, "Topology"),
                    (Page::Catalog, "Catalog & Tickets"),
                    (Page::BulkActions, "Bulk Actions"),
                    (Page::Labs, "My Labs"),
                ] {
                    self.sidebar_nav_item(ui, p, pg, label);
                }

                ui.add_space(14.0);
                if !self.sidebar_collapsed {
                    ui.label(RichText::new("SYSTEM").size(10.0).strong().color(p.fg_dim));
                    ui.add_space(4.0);
                }
                for (pg, label) in [
                    (Page::Images, "Device Images"),
                    (Page::Snapshots, "Snapshots"),
                    (Page::Profile, "Profile"),
                    (Page::Settings, "Settings"),
                ] {
                    self.sidebar_nav_item(ui, p, pg, label);
                }

                // Bottom footer: collapse toggle & version label
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    let col_lbl = if self.sidebar_collapsed { ">" } else { "< Collapse" };
                    if subtle_button(ui, p, col_lbl, false).clicked() {
                        self.sidebar_collapsed = !self.sidebar_collapsed;
                    }
                    if !self.sidebar_collapsed {
                        ui.add_space(6.0);
                        ui.label(RichText::new("Lab-ing v1.0").size(10.5).color(p.fg_dim));
                    }
                });
            });
    }

    fn sidebar_nav_item(&mut self, ui: &mut egui::Ui, p: &ThemePalette, target: Page, label: &str) {
        let active = self.page == target;
        let desired = Vec2::new(ui.available_width(), 35.0);
        let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
        let hovered = resp.hovered();

        let fill = if active {
            p.tint(p.primary, if p.is_dark() { 44 } else { 26 })
        } else if hovered {
            p.bg_hover
        } else {
            Color32::TRANSPARENT
        };
        let stroke = if active {
            Stroke::new(1.0_f32, p.tint(p.primary, 110))
        } else {
            Stroke::NONE
        };
        ui.painter().rect(rect, CornerRadius::same(8), fill, stroke, egui::StrokeKind::Inside);

        if active {
            let pill = Rect::from_min_max(
                Pos2::new(rect.min.x + 2.5, rect.center().y - 8.5),
                Pos2::new(rect.min.x + 5.5, rect.center().y + 8.5),
            );
            ui.painter().rect_filled(pill, CornerRadius::same(2), p.primary);
        }

        let fg = if active {
            p.readable_accent(p.primary)
        } else if hovered {
            p.fg
        } else {
            p.fg_muted
        };
        let icon_center = if self.sidebar_collapsed {
            rect.center()
        } else {
            Pos2::new(rect.min.x + 19.0, rect.center().y)
        };
        draw_nav_icon(ui.painter(), target, icon_center, fg);

        if !self.sidebar_collapsed {
            ui.painter().text(
                Pos2::new(rect.min.x + 36.0, rect.center().y),
                Align2::LEFT_CENTER,
                label,
                egui::FontId::proportional(13.0),
                fg,
            );
        } else {
            resp.clone().on_hover_text(label);
        }

        if resp.clicked() {
            self.page = target;
        }
    }

    fn render_topbar(&mut self, ctx: &egui::Context, p: &ThemePalette, now: f64) {
        let mut switch_mode_to: Option<LabMode> = None;
        let mut sign_out_clicked = false;
        let cur_user = self
            .signed_in_user
            .as_ref()
            .map(|u| u.username.clone())
            .unwrap_or_else(|| "admin".to_string());

        egui::TopBottomPanel::top("labing_topbar")
            .exact_height(50.0)
            .frame(
                egui::Frame::new()
                    .fill(p.bg_elev)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::symmetric(16, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let heading = if self.page == Page::Topology {
                        self.active_lab()
                            .map(|l| l.name.clone())
                            .unwrap_or_else(|| "No Lab Open".to_string())
                    } else {
                        self.page.title().to_string()
                    };
                    ui.label(RichText::new(heading).size(15.5).strong().color(p.fg));

                    if self.page == Page::Topology {
                        ui.add_space(10.0);
                        let is_real_vm = self.current_canvas_mode() == LabMode::RealQemu;
                        let accel = self.qemu.host.accel_label();
                        // Canvas Mode Separator
                        egui::Frame::new()
                            .fill(p.bg_elev_2)
                            .stroke(Stroke::new(1.0_f32, p.border_strong))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::same(2))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 2.0;
                                    let sim_btn = egui::Button::new(
                                        RichText::new("Simulation")
                                            .size(11.5)
                                            .strong()
                                            .color(if !is_real_vm { Color32::WHITE } else { p.fg_muted }),
                                    )
                                    .fill(if !is_real_vm { p.primary } else { Color32::TRANSPARENT })
                                    .stroke(Stroke::NONE)
                                    .corner_radius(CornerRadius::same(6));
                                    if ui.add(sim_btn).clicked() && is_real_vm {
                                        switch_mode_to = Some(LabMode::Simulation);
                                    }

                                    let vm_btn = egui::Button::new(
                                        RichText::new(format!("Real VM ({accel})"))
                                            .size(11.5)
                                            .strong()
                                            .color(if is_real_vm { Color32::WHITE } else { p.fg_muted }),
                                    )
                                    .fill(if is_real_vm { p.violet } else { Color32::TRANSPARENT })
                                    .stroke(Stroke::NONE)
                                    .corner_radius(CornerRadius::same(6));
                                    if ui.add(vm_btn).clicked() && !is_real_vm {
                                        switch_mode_to = Some(LabMode::RealQemu);
                                    }
                                });
                            });

                        if let Some(lab) = self.active_lab() {
                            ui.add_space(6.0);
                            if lab.running {
                                status_dot_pill(
                                    ui,
                                    p,
                                    &format!("Running · {}/{} up", lab.running_count(), lab.nodes.len()),
                                    p.accent,
                                    true,
                                );
                            } else {
                                status_dot_pill(ui, p, "Stopped", p.fg_dim, false);
                            }
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if subtle_button(ui, p, "Sign Out", false)
                            .on_hover_text("Sign out and switch account")
                            .clicked()
                        {
                            sign_out_clicked = true;
                        }

                        // Clickable User Pill -> Profile
                        if subtle_button(ui, p, &format!("@{cur_user}"), self.page == Page::Profile)
                            .on_hover_text("Open My Profile & Account Settings")
                            .clicked()
                        {
                            self.page = Page::Profile;
                        }

                        // Theme toggle
                        let theme_lbl = match self.theme {
                            ThemeMode::Day => "Night Mode",
                            ThemeMode::Night => "Day Mode",
                        };
                        if subtle_button(ui, p, theme_lbl, false)
                            .on_hover_text("Switch between Day and Night theme")
                            .clicked()
                        {
                            self.theme = match self.theme {
                                ThemeMode::Day => ThemeMode::Night,
                                ThemeMode::Night => ThemeMode::Day,
                            };
                            self.workspace_dirty = true;
                            apply_theme(ctx, self.theme);
                        }

                        // Quick UI / Inspector Font Scale controls (A- / 100% / A+)
                        egui::Frame::new()
                            .fill(p.bg_elev_2)
                            .stroke(Stroke::new(1.0_f32, p.border_strong))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(3, 2))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 2.0;
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("A+").size(11.0).strong().color(p.fg))
                                                .fill(Color32::TRANSPARENT)
                                                .stroke(Stroke::NONE)
                                                .min_size(Vec2::new(22.0, 22.0)),
                                        )
                                        .on_hover_text("Enlarge UI & Inspector font size (Ctrl +)")
                                        .clicked()
                                    {
                                        self.ui_scale = ((self.ui_scale + 0.05).min(1.40) * 20.0).round() / 20.0;
                                        self.workspace_dirty = true;
                                    }
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(format!("{:.0}%", self.ui_scale * 100.0))
                                                    .monospace()
                                                    .size(10.5)
                                                    .color(p.fg_muted),
                                            )
                                            .fill(Color32::TRANSPARENT)
                                            .stroke(Stroke::NONE)
                                            .min_size(Vec2::new(34.0, 22.0)),
                                        )
                                        .on_hover_text("Reset UI & Inspector zoom to 100% (Ctrl 0)")
                                        .clicked()
                                    {
                                        self.ui_scale = 1.0;
                                        self.workspace_dirty = true;
                                    }
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("A-").size(11.0).strong().color(p.fg))
                                                .fill(Color32::TRANSPARENT)
                                                .stroke(Stroke::NONE)
                                                .min_size(Vec2::new(22.0, 22.0)),
                                        )
                                        .on_hover_text("Shrink UI & Inspector font size (Ctrl -)")
                                        .clicked()
                                    {
                                        self.ui_scale = ((self.ui_scale - 0.05).max(0.85) * 20.0).round() / 20.0;
                                        self.workspace_dirty = true;
                                    }
                                });
                            });

                        if let Some(lab) = self.active_lab() {
                            badge(ui, &format!("RAM {} MB", lab.total_ram_mb()), p.info, p.tint(p.info, 24));
                        }
                    });
                });
            });

        if let Some(m) = switch_mode_to {
            self.switch_canvas_mode(m, now);
        }
        if sign_out_clicked {
            self.sign_out();
        }
    }

    fn render_footer(&self, ctx: &egui::Context, p: &ThemePalette) {
        egui::TopBottomPanel::bottom("labing_footer")
            .exact_height(26.0)
            .frame(
                egui::Frame::new()
                    .fill(p.bg_elev)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::symmetric(16, 4)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let uname = self
                        .signed_in_user
                        .as_ref()
                        .map(|u| u.username.as_str())
                        .unwrap_or("guest");
                    ui.label(
                        RichText::new(format!("Lab-ing · Account @{uname} · {}", self.last_saved_label))
                            .size(11.0)
                            .color(p.fg_dim),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let status_line = if let Some(lab) = self.active_lab() {
                            if lab.mode == LabMode::RealQemu {
                                format!(
                                    "Labs: {} · Running VMs: {} · Snapshots: {} · {}",
                                    self.saved_labs.len(),
                                    self.qemu.running_count(),
                                    self.snapshots.len(),
                                    self.qemu.host.accel_label()
                                )
                            } else {
                                let summary = compute_routing_summary(lab);
                                format!(
                                    "Labs: {} · OSPF: {} · Issues: {} · Snapshots: {}",
                                    self.saved_labs.len(),
                                    summary.ospf_adjacencies.len(),
                                    summary.address_issues.len(),
                                    self.snapshots.len()
                                )
                            }
                        } else {
                            format!(
                                "Labs: {} · Snapshots: {} · QEMU: {}",
                                self.saved_labs.len(),
                                self.snapshots.len(),
                                self.qemu.host.accel_label()
                            )
                        };
                        ui.label(RichText::new(status_line).size(11.0).color(p.fg_dim));
                    });
                });
            });
    }

    fn execute_wipe_node(&mut self, nid: u32, now: f64) {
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

    fn execute_delete_node(&mut self, nid: u32, now: f64) {
        self.push_undo_snapshot();
        let is_real = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
        if self.wireshark.is_capturing(CaptureTarget::WifiAp(nid)) {
            self.wireshark
                .stop_capture(CaptureTarget::WifiAp(nid), &self.qemu.fabric);
        }
        if is_real {
            self.qemu.stop_node(nid, false);
            self.docker.stop_node(nid);
        }
        self.office_mgr.remove_device(nid);
        self.office_panels.remove(&nid);
        self.open_proxmox_panels.retain(|&id| id != nid);
        self.proxmox_panel_states.remove(&nid);
        let name = self
            .active_lab()
            .and_then(|l| l.node(nid))
            .map(|n| n.name.clone())
            .unwrap_or_default();
        if let Some(lab) = self.active_lab_mut() {
            lab.delete_node(nid);
        }
        if let Some(lab) = self.active_lab() {
            if is_real {
                self.qemu.sync_fabric(lab);
            }
            self.wireshark.sync_wifi_links(lab, &self.qemu.fabric);
        }
        self.consoles.retain(|c| c.node_id != nid);
        if self.canvas_view.selected_node == Some(nid) {
            self.canvas_view.selected_node = None;
        }
        self.canvas_view.selected_nodes.remove(&nid);
        self.workspace_dirty = true;
        self.set_toast(format!("Deleted {name}"), now);
    }

    fn execute_delete_nodes(&mut self, node_ids: Vec<u32>, now: f64) {
        if node_ids.is_empty() {
            return;
        }
        self.push_undo_snapshot();
        let is_real = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
        let count = node_ids.len();
        for &nid in &node_ids {
            if self.wireshark.is_capturing(CaptureTarget::WifiAp(nid)) {
                self.wireshark
                    .stop_capture(CaptureTarget::WifiAp(nid), &self.qemu.fabric);
            }
            if is_real {
                self.qemu.stop_node(nid, false);
                self.docker.stop_node(nid);
            }
            self.office_mgr.remove_device(nid);
            self.office_panels.remove(&nid);
            if let Some(lab) = self.active_lab_mut() {
                lab.delete_node(nid);
            }
            self.consoles.retain(|c| c.node_id != nid);
            self.canvas_view.selected_nodes.remove(&nid);
        }
        self.canvas_view.selected_node = None;
        if let Some(lab) = self.active_lab() {
            if is_real {
                self.qemu.sync_fabric(lab);
            }
            self.wireshark.sync_wifi_links(lab, &self.qemu.fabric);
        }
        self.workspace_dirty = true;
        self.set_toast(format!("Deleted {count} selected device(s) (Ctrl+Z to undo)"), now);
    }

    fn render_auxiliary_popups(&mut self, ctx: &egui::Context, p: &ThemePalette, now: f64) {
        // Ping result popup
        let mut close_ping = false;
        if let Some(ping) = &self.ping_popup {
            let mut open = true;
            egui::Window::new(format!("Ping: {} -> {}", ping.from_name, ping.to_name))
                .id(egui::Id::new("ping_result_win"))
                .open(&mut open)
                .collapsible(false)
                .default_size([480.0, 230.0])
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        let (lbl, col) = if ping.success {
                            (format!("OK · {}/{} replies · avg {:.1}ms", ping.received, ping.sent, ping.avg_rtt_ms), p.accent)
                        } else {
                            ("FAILED · Unreachable (100% loss)".to_string(), p.danger)
                        };
                        badge(ui, &lbl, col, p.tint(col, 28));
                        ui.label(RichText::new(&ping.target_ip).monospace().color(p.fg_dim));
                    });
                    ui.add_space(6.0);
                    egui::Frame::new()
                        .fill(p.term_bg)
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            for line in &ping.lines {
                                ui.label(RichText::new(line).monospace().size(11.5).color(p.term_fg));
                            }
                        });
                });
            if !open {
                close_ping = true;
            }
        }
        if close_ping {
            self.ping_popup = None;
        }

        // Traceroute result popup
        let mut close_trace = false;
        if let Some(tr) = &self.trace_popup {
            let mut open = true;
            egui::Window::new(format!("Traceroute: {} -> {}", tr.from_name, tr.to_name))
                .id(egui::Id::new("trace_result_win"))
                .open(&mut open)
                .collapsible(false)
                .default_size([460.0, 230.0])
                .show(ctx, |ui| {
                    let (lbl, col) = if tr.reached {
                        (format!("OK · Reached in {} hop(s)", tr.hops.len()), p.accent)
                    } else {
                        ("FAILED · Destination unreachable".to_string(), p.danger)
                    };
                    badge(ui, &lbl, col, p.tint(col, 28));
                    ui.add_space(6.0);
                    egui::Grid::new("trace_hops_grid").striped(true).spacing([16.0, 5.0]).show(ui, |ui| {
                        for h in ["Hop", "Device", "IP Address", "RTT"] {
                            ui.label(RichText::new(h).strong().size(11.5).color(p.fg_dim));
                        }
                        ui.end_row();
                        for (i, hop) in tr.hops.iter().enumerate() {
                            ui.label(RichText::new(format!("{}", i + 1)).monospace());
                            ui.label(RichText::new(&hop.node_name).strong());
                            ui.label(RichText::new(&hop.ip).monospace().color(p.readable_accent(p.primary)));
                            ui.label(RichText::new(format!("{:.1} ms", hop.rtt_ms)).monospace());
                            ui.end_row();
                        }
                    });
                });
            if !open {
                close_trace = true;
            }
        }
        if close_trace {
            self.trace_popup = None;
        }

        // Node Inspector (Show Routes & Addresses)
        if let Some(nid) = self.inspect_node_id {
            let mut open = true;
            if let Some(lab) = self.active_lab() {
                let summary = compute_routing_summary(lab);
                if let Some(node) = lab.node(nid).cloned() {
                    egui::Window::new(format!("Routes & Addresses — {} ({})", node.name, node.kind.label()))
                        .id(egui::Id::new(("inspect_node", nid)))
                        .open(&mut open)
                        .collapsible(false)
                        .default_size([490.0, 340.0])
                        .show(ctx, |ui| {
                            ui.horizontal(|ui| {
                                badge(ui, node.state.label(), p.accent, p.tint(p.accent, 26));
                                ui.label(RichText::new(format!("OS: {} · Mgmt :{}", node.os_version, node.management_port())).size(11.5).color(p.fg_dim));
                            });
                            ui.add_space(8.0);
                            ui.label(RichText::new("INTERFACES").size(11.0).strong().color(p.fg_dim));
                            ui.separator();
                            egui::Grid::new("insp_ifs").striped(true).spacing([14.0, 5.0]).show(ui, |ui| {
                                for iface in &node.interfaces {
                                    ui.label(RichText::new(&iface.name).monospace().strong());
                                    ui.label(
                                        RichText::new(iface.ip_cidr.as_deref().unwrap_or("—"))
                                            .monospace()
                                            .color(p.readable_accent(p.primary)),
                                    );
                                    ui.label(RichText::new(&iface.mac).monospace().size(11.0).color(p.fg_dim));
                                    ui.end_row();
                                }
                            });
                            ui.add_space(8.0);
                            ui.label(RichText::new("ROUTING TABLE").size(11.0).strong().color(p.fg_dim));
                            ui.separator();
                            if let Some(routes) = summary.routes_by_node.get(&nid) {
                                egui::Grid::new("insp_rt").striped(true).spacing([14.0, 5.0]).show(ui, |ui| {
                                    for r in routes {
                                        ui.label(RichText::new(r.protocol).strong().color(p.readable_accent(p.violet)));
                                        ui.label(RichText::new(&r.dst_cidr).monospace());
                                        ui.label(RichText::new(&r.gateway).monospace());
                                        ui.label(RichText::new(&r.interface).monospace().color(p.fg_dim));
                                        let asp = if r.as_path.is_empty() {
                                            String::new()
                                        } else {
                                            format!(
                                                "AS[{}]",
                                                r.as_path.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ")
                                            )
                                        };
                                        ui.label(RichText::new(asp).monospace().size(10.5).color(p.fg_muted));
                                        ui.end_row();
                                    }
                                });
                            }
                            let node_bgp: Vec<_> = summary
                                .bgp_sessions
                                .iter()
                                .filter(|s| s.local_node == nid)
                                .collect();
                            if !node_bgp.is_empty() {
                                ui.add_space(8.0);
                                ui.label(RichText::new("BGP SESSIONS").size(11.0).strong().color(p.fg_dim));
                                ui.separator();
                                egui::Grid::new("insp_bgp").striped(true).spacing([12.0, 4.0]).show(ui, |ui| {
                                    for s in node_bgp {
                                        ui.label(RichText::new(&s.peer_ip).monospace());
                                        ui.label(RichText::new(format!("AS {}", s.remote_as)).monospace());
                                        ui.label(RichText::new(if s.is_ebgp { "eBGP" } else { "iBGP" }).size(11.0));
                                        ui.label(
                                            RichText::new(&s.state)
                                                .size(11.0)
                                                .color(if s.established { p.readable_accent(p.accent) } else { p.readable_accent(p.danger) }),
                                        );
                                        ui.end_row();
                                    }
                                });
                            }
                        });
                } else {
                    open = false;
                }
            } else {
                open = false;
            }
            if !open {
                self.inspect_node_id = None;
            }
        }

        // Poll async Docker container log fetch
        if self.docker_logs_loading {
            if let Ok(mut g) = self.docker_logs_slot.lock() {
                if let Some((log_nid, res)) = g.take() {
                    self.docker_logs_loading = false;
                    self.docker_logs_node_id = Some(log_nid);
                    self.docker_logs_text = match res {
                        Ok(txt) => txt,
                        Err(e) => format!("(could not read logs: {e})"),
                    };
                }
            }
            if self.docker_logs_loading {
                ctx.request_repaint_after(std::time::Duration::from_millis(120));
            }
        }

        // Unified Login & Access Info Modal (Credentials + Host Ports + Live VM/Docker Runtime & Logs)
        if let Some(nid) = self.login_info_node_id {
            let mut open = true;
            let is_real_vm = self.active_lab().map(|l| l.mode == LabMode::RealQemu).unwrap_or(false);
            if let Some(node) = self.active_lab().and_then(|l| l.node(nid)).cloned() {
                let creds = DeviceLoginInfo::for_node(&node, is_real_vm);
                let vm_info = self.qemu.vm_info(nid).cloned();
                let docker_info = self.docker.container_info(nid).cloned();
                let mut copied_msg: Option<String> = None;
                let mut launch_term = false;
                let mut launch_desktop = false;
                let mut launch_office_panel = false;
                let mut launch_sim_console = false;
                let mut open_edit_engine = false;
                let mut refresh_docker_logs = false;
                let mut close_clicked = false;
                let is_desktop_pc = QemuRuntimeManager::is_desktop_node(&node);
                let is_docker = is_real_vm && node.is_docker_node();
                let is_vm = is_real_vm && QemuRuntimeManager::is_vm_node(&node);
                let has_host_ports = is_docker
                    || (is_vm
                        && self
                            .active_lab()
                            .is_some_and(|l| node_has_host_port_forwards(l, &node)));
                let vm_port_map = if is_vm {
                    self.active_lab()
                        .map(|l| {
                            let def_nic = node.qemu_nic_model.as_deref().unwrap_or("virtio-net-pci");
                            compute_guest_port_mapping(l, &node, def_nic)
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };

                // Auto-fetch live container logs the first time this modal opens for a running Docker node
                if is_docker
                    && docker_info.is_some()
                    && self.docker_logs_node_id != Some(nid)
                    && !self.docker_logs_loading
                {
                    refresh_docker_logs = true;
                }

                egui::Window::new(format!("Login & Access Info — {}", node.name))
                    .id(egui::Id::new(("login_info_modal", nid)))
                    .open(&mut open)
                    .collapsible(false)
                    .resizable(false)
                    .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        ui.set_min_width(490.0);
                        ui.horizontal_wrapped(|ui| {
                            badge(ui, &creds.os_family, p.primary, p.tint(p.primary, 26));
                            if let Some(info) = &vm_info {
                                badge(ui, &format!("Running · PID {} · {}", info.pid, info.accel), p.accent, p.tint(p.accent, 28));
                                badge(ui, &format!("RSS {} MB", info.rss_mb), p.info, p.tint(p.info, 24));
                            } else if let Some(dinfo) = &docker_info {
                                badge(ui, &format!("Running · {}", dinfo.container_name), p.accent, p.tint(p.accent, 28));
                                if !dinfo.mem_usage_label.is_empty() {
                                    badge(
                                        ui,
                                        &format!("CPU {:.1}% · {}", dinfo.cpu_pct, dinfo.mem_usage_label),
                                        p.info,
                                        p.tint(p.info, 24),
                                    );
                                }
                            } else if is_real_vm {
                                badge(ui, "Stopped", p.fg_dim, p.bg_elev_2);
                            } else {
                                badge(ui, "Simulation", p.info, p.tint(p.info, 24));
                            }
                        });
                        ui.add_space(10.0);

                        ui.label(RichText::new("DEFAULT LOGIN").size(10.5).strong().color(p.fg_dim));
                        ui.separator();
                        egui::Grid::new("creds_grid").striped(true).spacing([14.0, 6.0]).show(ui, |ui| {
                            ui.label(RichText::new("Username").strong());
                            ui.label(RichText::new(&creds.username).monospace().strong().color(p.readable_accent(p.primary)));
                            if !creds.username.starts_with('(') && ui.small_button("Copy").clicked() {
                                ctx.copy_text(creds.username.clone());
                                copied_msg = Some("Copied username".to_string());
                            }
                            ui.end_row();

                            ui.label(RichText::new("Password").strong());
                            ui.label(RichText::new(&creds.password).monospace().strong().color(p.readable_accent(p.accent)));
                            if !creds.password.starts_with('(') && ui.small_button("Copy").clicked() {
                                ctx.copy_text(creds.password.clone());
                                copied_msg = Some("Copied password".to_string());
                            }
                            ui.end_row();

                            if let Some(en) = &creds.enable_or_sudo {
                                ui.label(RichText::new("Admin / Root").strong());
                                ui.label(RichText::new(en).monospace().color(p.readable_accent(p.warn)));
                                ui.label("");
                                ui.end_row();
                            }
                        });

                        if has_host_ports {
                            let wb = node.management_port();
                            let ssh = wb + 1;
                            let web = wb + 2;
                            let fam_lower = creds.os_family.to_lowercase();
                            let show_winbox = fam_lower.contains("mikrotik") || fam_lower.contains("routeros");
                            let show_web = show_winbox
                                || fam_lower.contains("openwrt")
                                || fam_lower.contains("opnsense")
                                || fam_lower.contains("pfsense")
                                || matches!(node.kind, NodeKind::Server | NodeKind::Proxmox);
                            ui.add_space(10.0);
                            ui.label(RichText::new("HOST ACCESS PORTS").size(10.5).strong().color(p.fg_dim));
                            ui.separator();
                            egui::Grid::new("unified_ports_grid").striped(true).spacing([14.0, 5.0]).show(ui, |ui| {
                                if let Some(op) = node.office_vm_ports() {
                                    let ssh_user = creds.username.split_whitespace().next().unwrap_or("ubuntu");
                                    let ssh_cmd = format!("ssh -p {} {}@127.0.0.1", op.ssh, ssh_user);
                                    ui.label(RichText::new("SSH").strong());
                                    ui.label(RichText::new(&ssh_cmd).monospace().color(p.readable_accent(p.primary)));
                                    if ui.small_button("Copy").clicked() {
                                        ctx.copy_text(ssh_cmd);
                                        copied_msg = Some("Copied SSH command".to_string());
                                    }
                                    ui.end_row();

                                    match node.kind {
                                        NodeKind::Printer => {
                                            let cups_url = format!("http://127.0.0.1:{}", op.web);
                                            ui.label(RichText::new("CUPS / IPP").strong());
                                            ui.label(RichText::new(&cups_url).monospace().color(p.readable_accent(p.primary)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(cups_url);
                                                copied_msg = Some("Copied CUPS Web URL".to_string());
                                            }
                                            ui.end_row();

                                            let raw_cmd = format!("echo 'Lab-ing Test Print' | nc 127.0.0.1 {}", op.service_primary);
                                            ui.label(RichText::new("JetDirect 9100").strong());
                                            ui.label(RichText::new(&raw_cmd).monospace().color(p.readable_accent(p.accent)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(raw_cmd);
                                                copied_msg = Some("Copied JetDirect print command".to_string());
                                            }
                                            ui.end_row();

                                            let http_url = format!("http://127.0.0.1:{}", op.service_secondary);
                                            ui.label(RichText::new("Spool HTTP").strong());
                                            ui.label(RichText::new(&http_url).monospace().color(p.readable_accent(p.info)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(http_url);
                                                copied_msg = Some("Copied HTTP Spool URL".to_string());
                                            }
                                            ui.end_row();
                                        }
                                        NodeKind::Nas => {
                                            let web_url = format!("http://127.0.0.1:{}", op.web);
                                            ui.label(RichText::new("NAS Web / HTTP").strong());
                                            ui.label(RichText::new(&web_url).monospace().color(p.readable_accent(p.primary)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(web_url);
                                                copied_msg = Some("Copied NAS Web URL".to_string());
                                            }
                                            ui.end_row();

                                            let smb_url = format!("smb://127.0.0.1:{}/public", op.service_primary);
                                            ui.label(RichText::new("Samba SMB").strong());
                                            ui.label(RichText::new(&smb_url).monospace().color(p.readable_accent(p.accent)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(smb_url);
                                                copied_msg = Some("Copied SMB share URI".to_string());
                                            }
                                            ui.end_row();

                                            let nfs_addr = format!("127.0.0.1:{}", op.service_secondary);
                                            ui.label(RichText::new("NFS").strong());
                                            ui.label(RichText::new(&nfs_addr).monospace().color(p.readable_accent(p.info)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(nfs_addr);
                                                copied_msg = Some("Copied NFS address".to_string());
                                            }
                                            ui.end_row();
                                        }
                                        NodeKind::IpCamera => {
                                            let web_url = format!("http://127.0.0.1:{}", op.web);
                                            ui.label(RichText::new("Camera Web UI").strong());
                                            ui.label(RichText::new(&web_url).monospace().color(p.readable_accent(p.primary)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(web_url);
                                                copied_msg = Some("Copied Camera Web URL".to_string());
                                            }
                                            ui.end_row();

                                            let rtsp_url = format!("rtsp://127.0.0.1:{}/live", op.service_primary);
                                            ui.label(RichText::new("RTSP Stream").strong());
                                            ui.label(RichText::new(&rtsp_url).monospace().color(p.readable_accent(p.accent)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(rtsp_url);
                                                copied_msg = Some("Copied RTSP stream URL".to_string());
                                            }
                                            ui.end_row();

                                            let onvif_url = format!("http://127.0.0.1:{}/status.json", op.service_secondary);
                                            ui.label(RichText::new("ONVIF / Status").strong());
                                            ui.label(RichText::new(&onvif_url).monospace().color(p.readable_accent(p.info)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(onvif_url);
                                                copied_msg = Some("Copied ONVIF status URL".to_string());
                                            }
                                            ui.end_row();
                                        }
                                        NodeKind::IpPhone => {
                                            let web_url = format!("http://127.0.0.1:{}", op.web);
                                            ui.label(RichText::new("VoIP Web UI").strong());
                                            ui.label(RichText::new(&web_url).monospace().color(p.readable_accent(p.primary)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(web_url);
                                                copied_msg = Some("Copied VoIP Web URL".to_string());
                                            }
                                            ui.end_row();

                                            let sip_addr = format!("127.0.0.1:{} (TCP/UDP)", op.service_primary);
                                            ui.label(RichText::new("SIP Signaling").strong());
                                            ui.label(RichText::new(&sip_addr).monospace().color(p.readable_accent(p.accent)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(format!("127.0.0.1:{}", op.service_primary));
                                                copied_msg = Some("Copied SIP endpoint".to_string());
                                            }
                                            ui.end_row();

                                            let tls_addr = format!("127.0.0.1:{}", op.service_secondary);
                                            ui.label(RichText::new("SIP TLS").strong());
                                            ui.label(RichText::new(&tls_addr).monospace().color(p.readable_accent(p.info)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(tls_addr);
                                                copied_msg = Some("Copied SIP TLS address".to_string());
                                            }
                                            ui.end_row();
                                        }
                                        NodeKind::Fingerprint => {
                                            let web_url = format!("http://127.0.0.1:{}", op.web);
                                            ui.label(RichText::new("Terminal Web").strong());
                                            ui.label(RichText::new(&web_url).monospace().color(p.readable_accent(p.primary)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(web_url);
                                                copied_msg = Some("Copied terminal Web URL".to_string());
                                            }
                                            ui.end_row();

                                            let bio_addr = format!("127.0.0.1:{}", op.service_primary);
                                            ui.label(RichText::new("Biometric 4370").strong());
                                            ui.label(RichText::new(&bio_addr).monospace().color(p.readable_accent(p.accent)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(bio_addr);
                                                copied_msg = Some("Copied biometric port address".to_string());
                                            }
                                            ui.end_row();

                                            let unlock_cmd = format!("curl -X POST http://127.0.0.1:{}/unlock", op.service_secondary);
                                            ui.label(RichText::new("Door Relay API").strong());
                                            ui.label(RichText::new(&unlock_cmd).monospace().color(p.readable_accent(p.info)));
                                            if ui.small_button("Copy").clicked() {
                                                ctx.copy_text(unlock_cmd);
                                                copied_msg = Some("Copied door relay curl command".to_string());
                                            }
                                            ui.end_row();
                                        }
                                        _ => {}
                                    }
                                } else {
                                    if show_winbox {
                                        let wb_addr = format!("127.0.0.1:{wb}");
                                        ui.label(RichText::new("WinBox").strong());
                                        ui.label(RichText::new(&wb_addr).monospace().color(p.readable_accent(p.primary)));
                                        if ui.small_button("Copy").clicked() {
                                            ctx.copy_text(wb_addr);
                                            copied_msg = Some("Copied WinBox address".to_string());
                                        }
                                        ui.end_row();
                                    }

                                    let ssh_user = creds.username.split_whitespace().next().unwrap_or("admin");
                                    let ssh_cmd = format!("ssh -p {ssh} {ssh_user}@127.0.0.1");
                                    ui.label(RichText::new("SSH").strong());
                                    ui.label(RichText::new(&ssh_cmd).monospace().color(p.readable_accent(p.primary)));
                                    if ui.small_button("Copy").clicked() {
                                        ctx.copy_text(ssh_cmd);
                                        copied_msg = Some("Copied SSH command".to_string());
                                    }
                                    ui.end_row();

                                    if show_web {
                                        let is_pve = is_vm && is_proxmox_node(&node);
                                        let web_lbl = if is_pve { "Proxmox Web (:8006)" } else { "Web UI" };
                                        let web_url = if is_pve {
                                            format!("https://127.0.0.1:{web}")
                                        } else {
                                            format!("http://127.0.0.1:{web}")
                                        };
                                        ui.label(RichText::new(web_lbl).strong());
                                        ui.label(RichText::new(&web_url).monospace().color(p.readable_accent(p.primary)));
                                        if ui.small_button("Copy").clicked() {
                                            ctx.copy_text(web_url);
                                            copied_msg = Some("Copied Web URL".to_string());
                                        }
                                        ui.end_row();
                                    }
                                }

                                if let Some(vp) = vm_info.as_ref().and_then(|i| i.vnc_port) {
                                    let vnc_addr = format!("127.0.0.1:{vp}");
                                    ui.label(RichText::new("Desktop (VNC)").strong());
                                    ui.label(RichText::new(&vnc_addr).monospace().color(p.readable_accent(p.violet)));
                                    if ui.small_button("Copy").clicked() {
                                        ctx.copy_text(vnc_addr);
                                        copied_msg = Some("Copied VNC address".to_string());
                                    }
                                    ui.end_row();
                                }
                            });
                            if node.is_real_vm_office() {
                                ui.add_space(6.0);
                                ui.horizontal_wrapped(|ui| {
                                    let cap_badge = match node.kind {
                                        NodeKind::Nas => "3× 2 GB RAID Bays (/dev/vdb–vdd)",
                                        NodeKind::Printer => "Cloud-init CUPS + JetDirect 9100",
                                        NodeKind::IpCamera => "Cloud-init RTSP 554 + ONVIF API",
                                        NodeKind::IpPhone => "Cloud-init Asterisk + SIP 5060",
                                        NodeKind::Fingerprint => "Cloud-init Biometric 4370 + /unlock",
                                        _ => "Real QEMU Office VM",
                                    };
                                    badge(ui, cap_badge, p.accent, p.tint(p.accent, 24));
                                    if subtle_button(ui, p, "Copy Provision Script", false).clicked() {
                                        ctx.copy_text(build_office_vm_provision_script(node.kind, &node.name));
                                        copied_msg = Some("Copied guest provisioning script to clipboard".to_string());
                                    }
                                });
                            }
                        } else if is_vm {
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new("Air-gapped: OOB Mgmt NIC disabled — connect via Serial Console.")
                                    .size(11.0)
                                    .color(p.fg_dim),
                            );
                        }

                        if is_vm && !vm_port_map.is_empty() {
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("CANVAS <-> GUEST PORT MAPPING")
                                        .size(10.5)
                                        .strong()
                                        .color(p.fg_dim),
                                );
                                if let Some(info) = &vm_info {
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui.small_button("Copy QEMU Cmdline").clicked() {
                                            ctx.copy_text(info.cmdline_preview.clone());
                                            copied_msg = Some("Copied QEMU command line".to_string());
                                        }
                                    });
                                }
                            });
                            ui.separator();
                            egui::ScrollArea::vertical()
                                .id_salt(("login_pmap", nid))
                                .max_height(130.0)
                                .show(ui, |ui| {
                                    egui::Grid::new("login_pmap_grid")
                                        .striped(true)
                                        .spacing([12.0, 3.0])
                                        .show(ui, |ui| {
                                            for h in ["PCI", "CANVAS", "GUEST OS", "MAC", "ROLE"] {
                                                ui.label(RichText::new(h).size(9.5).strong().color(p.fg_dim));
                                            }
                                            ui.end_row();
                                            for row in &vm_port_map {
                                                ui.label(RichText::new(format!("#{}", row.pci_index)).monospace().size(11.0));
                                                ui.label(RichText::new(&row.canvas_port).monospace().size(11.0));
                                                ui.label(
                                                    RichText::new(&row.guest_name)
                                                        .monospace()
                                                        .strong()
                                                        .size(11.0)
                                                        .color(if row.is_mgmt {
                                                            p.readable_accent(p.warn)
                                                        } else if row.is_wan_slirp {
                                                            p.readable_accent(p.info)
                                                        } else {
                                                            p.readable_accent(p.primary)
                                                        }),
                                                );
                                                ui.label(RichText::new(&row.mac).monospace().size(10.0).color(p.fg_dim));
                                                ui.label(RichText::new(&row.role).size(11.0).color(p.fg_muted));
                                                ui.end_row();
                                            }
                                        });
                                });
                        }

                        if is_docker {
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("LIVE CONTAINER LOGS (DOCKER LOGS)")
                                        .size(10.5)
                                        .strong()
                                        .color(p.fg_dim),
                                );
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if !self.docker_logs_text.is_empty()
                                        && ui.small_button("Copy Logs").clicked()
                                    {
                                        ctx.copy_text(self.docker_logs_text.clone());
                                        copied_msg = Some("Copied container logs".to_string());
                                    }
                                    ui.add_enabled_ui(docker_info.is_some() && !self.docker_logs_loading, |ui| {
                                        if ui.small_button("Refresh").clicked() {
                                            refresh_docker_logs = true;
                                        }
                                    });
                                });
                            });
                            ui.separator();
                            egui::Frame::new()
                                .fill(p.term_bg)
                                .stroke(Stroke::new(1.0_f32, p.border))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::same(8))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    if docker_info.is_none() {
                                        ui.label(
                                            RichText::new("Container is stopped. Start it to inspect live logs.")
                                                .monospace()
                                                .size(11.0)
                                                .color(p.fg_dim),
                                        );
                                    } else if self.docker_logs_loading {
                                        ui.horizontal(|ui| {
                                            ui.spinner();
                                            ui.label(
                                                RichText::new("Fetching docker logs…")
                                                    .monospace()
                                                    .size(11.0)
                                                    .color(p.readable_accent(p.info)),
                                            );
                                        });
                                    } else {
                                        egui::ScrollArea::vertical()
                                            .id_salt(("docker_logs_scroll", nid))
                                            .max_height(145.0)
                                            .stick_to_bottom(true)
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(&self.docker_logs_text)
                                                        .monospace()
                                                        .size(10.5)
                                                        .color(p.term_fg),
                                                );
                                            });
                                    }
                                });
                        }

                        ui.add_space(10.0);
                        egui::Frame::new()
                            .fill(p.bg_elev_2)
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::same(9))
                            .show(ui, |ui| {
                                ui.label(RichText::new(&creds.notes).size(12.0).color(p.fg_muted));
                            });

                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if node.is_builtin_office()
                                && primary_button(ui, p, "Open Device Panel").clicked() {
                                    launch_office_panel = true;
                                }
                            if is_vm || is_docker {
                                if is_desktop_pc {
                                    let d_lbl = if node.state == NodeState::Running {
                                        "Open Desktop"
                                    } else {
                                        "Start & Open Desktop"
                                    };
                                    if primary_button(ui, p, d_lbl).clicked() {
                                        launch_desktop = true;
                                    }
                                }
                                let btn_lbl = if is_docker {
                                    if node.state == NodeState::Running {
                                        "Open Docker Shell"
                                    } else {
                                        "Start & Open Shell"
                                    }
                                } else if node.state == NodeState::Running {
                                    "Open Terminal"
                                } else {
                                    "Start & Open Terminal"
                                };
                                if subtle_button(ui, p, btn_lbl, !is_desktop_pc).clicked() {
                                    launch_term = true;
                                }
                            } else if !is_real_vm && node.kind.has_console() {
                                if node.kind == NodeKind::Pc && primary_button(ui, p, "Open Desktop").clicked() {
                                    launch_desktop = true;
                                }
                                if subtle_button(ui, p, "Open Console", node.kind != NodeKind::Pc).clicked() {
                                    launch_sim_console = true;
                                }
                            }
                            if is_real_vm
                                && !matches!(node.kind, NodeKind::Hub | NodeKind::Internet)
                                && !node.kind.is_fiber_device()
                                && subtle_button(ui, p, "Change Engine…", false).clicked()
                            {
                                open_edit_engine = true;
                            }
                            if ui.button("Close").clicked() {
                                close_clicked = true;
                            }
                        });
                    });

                if refresh_docker_logs {
                    self.docker_logs_loading = true;
                    if let Err(e) = self.docker.fetch_container_logs_async(
                        nid,
                        60,
                        std::sync::Arc::clone(&self.docker_logs_slot),
                    ) {
                        self.docker_logs_loading = false;
                        self.docker_logs_node_id = Some(nid);
                        self.docker_logs_text = format!("({e})");
                    }
                }
                if open_edit_engine {
                    self.handle_canvas_actions(vec![CanvasAction::OpenEditEngine(nid)], now);
                    open = false;
                }
                if close_clicked {
                    open = false;
                }
                if let Some(m) = copied_msg {
                    self.set_toast(m, now);
                }
                if launch_office_panel {
                    self.handle_canvas_actions(vec![CanvasAction::OpenOfficePanel(nid)], now);
                    open = false;
                }
                if launch_desktop {
                    if is_real_vm && node.state != NodeState::Running {
                        self.handle_canvas_actions(vec![CanvasAction::BootAndOpenDesktop(nid)], now);
                    } else {
                        self.handle_canvas_actions(vec![CanvasAction::OpenDesktop(nid)], now);
                    }
                    open = false;
                }
                if launch_term {
                    if node.state == NodeState::Running {
                        self.handle_canvas_actions(vec![CanvasAction::OpenNativeTerminal { node_id: nid, ssh: false }], now);
                    } else {
                        self.handle_canvas_actions(vec![CanvasAction::BootAndOpenTerminal(nid)], now);
                    }
                    open = false;
                }
                if launch_sim_console {
                    self.open_or_focus_console(nid);
                    open = false;
                }
            } else {
                open = false;
            }
            if !open {
                self.login_info_node_id = None;
            }
        }

        // Rename Node modal
        if self.rename_modal.open {
            let mut open = true;
            let mut submit_rename = false;
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                open = false;
            }
            egui::Window::new("Rename Device")
                .id(egui::Id::new("rename_node_modal"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("New device label:");
                    let resp = ui.add(egui::TextEdit::singleline(&mut self.rename_modal.new_name).desired_width(240.0));
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit_rename = true;
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, p, "Rename").clicked() {
                            submit_rename = true;
                        }
                        if ui.button("Cancel").clicked() {
                            self.rename_modal.open = false;
                        }
                    });
                });
            if submit_rename {
                let new_n = self.rename_modal.new_name.trim().to_string();
                let rename_id = self.rename_modal.node_id;
                if !new_n.is_empty() {
                    let dup = self
                        .active_lab()
                        .map(|l| {
                            l.nodes
                                .iter()
                                .any(|other| other.id != rename_id && other.name.eq_ignore_ascii_case(&new_n))
                        })
                        .unwrap_or(false);
                    if dup {
                        self.set_toast(format!("Another device is already named '{new_n}'"), now);
                    } else {
                        if let Some(n) = self.active_lab_mut().and_then(|l| l.node_mut(rename_id)) {
                            n.name = new_n.clone();
                        }
                        self.workspace_dirty = true;
                        self.set_toast(format!("Renamed device to {new_n}"), now);
                        self.rename_modal.open = false;
                    }
                }
            }
            if !open {
                self.rename_modal.open = false;
            }
        }

        // New Lab modal
        if self.new_lab_modal.open {
            let mut open = true;
            let mut submit_new_lab = false;
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                open = false;
            }
            egui::Window::new("Create New Lab")
                .id(egui::Id::new("new_lab_modal"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(380.0);
                    ui.label(RichText::new("Canvas Engine Mode").size(12.0).color(p.fg_muted));
                    ui.add_space(4.0);
                    segmented_tabs(
                        ui,
                        p,
                        &mut self.new_lab_modal.mode,
                        &[
                            (LabMode::Simulation, "Simulation Canvas"),
                            (LabMode::RealQemu, "Real VM Canvas (QEMU)"),
                        ],
                    );
                    ui.add_space(10.0);
                    ui.label(RichText::new("Lab Name").size(12.0).color(p.fg_muted));
                    let name_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.new_lab_modal.name)
                            .hint_text("e.g. My RouterOS OSPF Lab")
                            .desired_width(360.0),
                    );
                    if name_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit_new_lab = true;
                    }
                    ui.add_space(8.0);
                    ui.label(RichText::new("Description (optional)").size(12.0).color(p.fg_muted));
                    let desc_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.new_lab_modal.description)
                            .hint_text("What this topology practices")
                            .desired_width(360.0),
                    );
                    if desc_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit_new_lab = true;
                    }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, p, "Create & Open").clicked() {
                            submit_new_lab = true;
                        }
                        if ui.button("Cancel").clicked() {
                            self.new_lab_modal.open = false;
                        }
                    });
                });
            if submit_new_lab {
                let name = self.new_lab_modal.name.trim().to_string();
                if !name.is_empty() {
                    self.reset_lab_runtime_state(true);
                    let id = unique_lab_id(&self.saved_labs, "lab");
                    let mut new_lab = Lab::empty(
                        id,
                        name.clone(),
                        self.new_lab_modal.description.trim().to_string(),
                    );
                    new_lab.mode = self.new_lab_modal.mode;
                    new_lab.running = self.new_lab_modal.mode == LabMode::Simulation;
                    self.saved_labs.push(new_lab);
                    self.active_lab_idx = Some(self.saved_labs.len() - 1);
                    self.preferred_mode = self.new_lab_modal.mode;
                    self.record_active_lab_for_mode();
                    self.refresh_active_ticket_checks();
                    self.page = Page::Topology;
                    self.canvas_view.needs_fit = true;
                    self.new_lab_modal.open = false;
                    self.workspace_dirty = true;
                    self.set_toast(format!("Created clean lab '{name}'"), now);
                }
            }
            if !open {
                self.new_lab_modal.open = false;
            }
        }

        // YAML Export / Import modal
        if self.yaml_modal.open {
            let mut open = true;
            egui::Window::new(&self.yaml_modal.title)
                .id(egui::Id::new("yaml_modal"))
                .open(&mut open)
                .collapsible(false)
                .default_size([540.0, 390.0])
                .resizable(true)
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut self.yaml_modal.text)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY)
                                .desired_rows(16),
                        );
                    });
                    if let Some(err) = &self.yaml_modal.error {
                        ui.add_space(6.0);
                        notice_banner(ui, p, err, p.danger);
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if self.yaml_modal.is_import {
                            if primary_button(ui, p, "Import Lab").clicked() {
                                match serde_yaml::from_str::<Lab>(&self.yaml_modal.text) {
                                    Ok(mut imported) => {
                                        self.reset_lab_runtime_state(true);
                                        if imported.id.trim().is_empty()
                                            || self.saved_labs.iter().any(|l| l.id == imported.id)
                                        {
                                            let base = if imported.id.trim().is_empty() {
                                                "imported-lab".to_string()
                                            } else {
                                                imported.id.clone()
                                            };
                                            imported.id = unique_lab_id(&self.saved_labs, &base);
                                        }
                                        if imported.mode == LabMode::RealQemu {
                                            imported.stop_all();
                                        }
                                        let nm = imported.name.clone();
                                        let m = imported.mode;
                                        self.saved_labs.push(imported);
                                        self.active_lab_idx = Some(self.saved_labs.len() - 1);
                                        self.preferred_mode = m;
                                        self.record_active_lab_for_mode();
                                        self.refresh_active_ticket_checks();
                                        self.page = Page::Topology;
                                        self.canvas_view.needs_fit = true;
                                        self.yaml_modal.open = false;
                                        self.workspace_dirty = true;
                                        self.set_toast(format!("Imported lab '{nm}'"), now);
                                    }
                                    Err(e) => {
                                        self.yaml_modal.error = Some(format!("Invalid YAML lab format: {e}"));
                                    }
                                }
                            }
                        } else if primary_button(ui, p, "Copy to Clipboard").clicked() {
                            ctx.copy_text(self.yaml_modal.text.clone());
                            self.set_toast("Lab YAML copied to clipboard".to_string(), now);
                        }
                        if ui.button("Close").clicked() {
                            self.yaml_modal.open = false;
                        }
                    });
                });
            if !open {
                self.yaml_modal.open = false;
            }
        }

        // Add / Edit Room Zone Modal
        if self.zone_modal.open {
            let mut open = true;
            let mut submit_zone = false;
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                open = false;
            }
            let is_edit = self.zone_modal.editing_zone_id.is_some();
            egui::Window::new(if is_edit { "Edit Room / Network Zone" } else { "Add Room / Network Zone" })
                .id(egui::Id::new("canvas_zone_modal"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(340.0);
                    ui.label("Room / Zone Name:");
                    let zresp = ui.add(egui::TextEdit::singleline(&mut self.zone_modal.label).desired_width(310.0));
                    if zresp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit_zone = true;
                    }
                    ui.add_space(6.0);
                    ui.label(RichText::new("Quick Presets:").size(11.0).color(p.fg_dim));
                    ui.horizontal_wrapped(|ui| {
                        for (preset, cidx) in [
                            ("Server Room", 0u8),
                            ("Finance", 1u8),
                            ("Lobby", 2u8),
                            ("VoIP / Staff", 3u8),
                            ("Security / CCTV", 4u8),
                            ("DMZ", 5u8),
                        ] {
                            if subtle_button(ui, p, preset, self.zone_modal.label == preset).clicked() {
                                self.zone_modal.label = preset.to_string();
                                self.zone_modal.color_idx = cidx;
                            }
                        }
                    });
                    ui.add_space(8.0);
                    ui.label(RichText::new("Zone Color:").size(11.0).color(p.fg_dim));
                    ui.horizontal(|ui| {
                        for cidx in 0u8..6 {
                            let col = zone_accent_color(cidx, p);
                            let selected = self.zone_modal.color_idx == cidx;
                            let (r, resp) = ui.allocate_exact_size(Vec2::splat(24.0), egui::Sense::click());
                            ui.painter().circle_filled(r.center(), 9.0, col);
                            if selected {
                                ui.painter().circle_stroke(r.center(), 11.5, Stroke::new(2.0_f32, p.fg));
                            }
                            if resp.clicked() {
                                self.zone_modal.color_idx = cidx;
                            }
                        }
                    });
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        let btn_lbl = if is_edit { "Save Zone" } else { "+ Add Zone" };
                        if primary_button(ui, p, btn_lbl).clicked() {
                            submit_zone = true;
                        }
                        if ui.button("Cancel").clicked() {
                            self.zone_modal.open = false;
                        }
                    });
                });
            if submit_zone {
                let lbl = self.zone_modal.label.trim().to_string();
                if !lbl.is_empty() {
                    self.push_undo_snapshot();
                    let cidx = self.zone_modal.color_idx;
                    if let Some(zid) = self.zone_modal.editing_zone_id {
                        if let Some(z) = self.active_lab_mut().and_then(|l| l.zone_mut(zid)) {
                            z.label = lbl.clone();
                            z.color_idx = cidx;
                        }
                        self.workspace_dirty = true;
                        self.set_toast(format!("Updated zone '{lbl}'"), now);
                    } else {
                        let target_floor = self.canvas_view.active_floor.unwrap_or(0);
                        if let Some(lab) = self.active_lab_mut() {
                            let offset = (lab.zones.len() as f32) * 35.0;
                            lab.add_zone_on_floor(
                                lbl.clone(),
                                80.0 + offset,
                                70.0 + offset,
                                360.0,
                                220.0,
                                cidx,
                                target_floor,
                            );
                            self.workspace_dirty = true;
                            self.set_toast(
                                format!("Added zone '{lbl}' — drag header to move, corner to resize"),
                                now,
                            );
                        }
                    }
                    self.zone_modal.open = false;
                }
            }
            if !open {
                self.zone_modal.open = false;
            }
        }

        // Destructive action confirmation dialog (Delete Device / Wipe Disk or Config)
        if let Some(pending) = self.pending_confirm.clone() {
            let mut open = true;
            let mut confirmed = false;
            let mut cancelled = false;
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                cancelled = true;
            }
            if !ctx.wants_keyboard_input() && ctx.input(|i| i.key_pressed(egui::Key::Enter)) {
                confirmed = true;
            }
            let (title, body, cta) = match &pending {
                PendingConfirmAction::DeleteNode { name, cables, .. } => {
                    let cable_note = if *cables == 0 {
                        "This device has no connected cables.".to_string()
                    } else {
                        format!("This will also remove {cables} connected cable(s) and stop any active VM/container.")
                    };
                    (
                        format!("Delete Device — {name}"),
                        format!("Remove '{name}' from this lab? {cable_note}"),
                        "Delete Device",
                    )
                }
                PendingConfirmAction::DeleteNodes { node_ids, cables } => {
                    let count = node_ids.len();
                    let cable_note = if *cables == 0 {
                        "No connected cables will be affected.".to_string()
                    } else {
                        format!("This will also remove {cables} connected cable(s).")
                    };
                    (
                        format!("Delete {count} Selected Devices"),
                        format!("Remove all {count} selected devices from this lab? {cable_note} (You can undo with Ctrl+Z.)"),
                        "Delete Selected",
                    )
                }
                PendingConfirmAction::WipeNode { name, is_real, is_docker, .. } => {
                    let detail = if *is_real && *is_docker {
                        format!("Reset all persistent container storage on '{name}' back to a clean image?")
                    } else if *is_real {
                        format!("Reset the QEMU overlay disk on '{name}' back to a fresh factory boot?")
                    } else {
                        format!("Clear all IP addresses, routes, and OSPF settings on '{name}'?")
                    };
                    (format!("Confirm Reset — {name}"), detail, "Reset Now")
                }
            };
            egui::Window::new(title)
                .id(egui::Id::new("labing_confirm_modal"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(360.0);
                    notice_banner(ui, p, &body, p.danger);
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if crate::theme::danger_button(ui, p, cta).clicked() {
                            confirmed = true;
                        }
                        if subtle_button(ui, p, "Cancel", false).clicked() {
                            cancelled = true;
                        }
                    });
                });
            if confirmed {
                self.pending_confirm = None;
                match pending {
                    PendingConfirmAction::DeleteNode { node_id, .. } => self.execute_delete_node(node_id, now),
                    PendingConfirmAction::DeleteNodes { node_ids, .. } => self.execute_delete_nodes(node_ids, now),
                    PendingConfirmAction::WipeNode { node_id, .. } => self.execute_wipe_node(node_id, now),
                }
            } else if cancelled || !open {
                self.pending_confirm = None;
            }
        }

        // Toast notification overlay at bottom-right
        if let Some((msg, expires)) = &self.toast {
            if now < *expires {
                egui::Area::new(egui::Id::new("labing_toast"))
                    .anchor(Align2::RIGHT_BOTTOM, [-18.0, -38.0])
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        egui::Frame::new()
                            .fill(p.bg_elev)
                            .stroke(Stroke::new(1.2_f32, p.primary))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(14, 8))
                            .show(ui, |ui| {
                                ui.label(RichText::new(msg).strong().size(12.5).color(p.fg));
                            });
                    });
            } else {
                self.toast = None;
            }
        }
    }
}

impl Drop for LabingApp {
    fn drop(&mut self) {
        self.wireshark.stop_all(&self.qemu.fabric);
        self.persist_active_workspace();
    }
}

impl eframe::App for LabingApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = ctx.input(|i| i.time);

        // If signed out, render the clean Login / Create Account screen
        if self.signed_in_user.is_none() {
            self.render_auth_screen(ctx);
            self.handle_screenshot_lifecycle(ctx);
            return;
        }

        // Global UI & Inspector font zoom shortcuts (Ctrl +/- / Ctrl 0) and smooth zoom_factor sync
        if !ctx.wants_keyboard_input() {
            let (z_in, z_out, z_reset) = ctx.input(|i| {
                let ctrl = i.modifiers.ctrl || i.modifiers.command;
                (
                    ctrl && (i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals)),
                    ctrl && i.key_pressed(egui::Key::Minus),
                    ctrl && i.key_pressed(egui::Key::Num0),
                )
            });
            if z_in {
                self.ui_scale = ((self.ui_scale + 0.05).min(1.40) * 20.0).round() / 20.0;
                self.workspace_dirty = true;
            } else if z_out {
                self.ui_scale = ((self.ui_scale - 0.05).max(0.85) * 20.0).round() / 20.0;
                self.workspace_dirty = true;
            } else if z_reset {
                self.ui_scale = 1.0;
                self.workspace_dirty = true;
            }
        }
        let target_zoom = self.ui_scale.clamp(0.85, 1.40);
        if (ctx.zoom_factor() - target_zoom).abs() > 1e-3 {
            ctx.set_zoom_factor(target_zoom);
        }

        // Poll native OS file picker dialog
        if let Some((pick_ctx, res)) = self.file_picker.poll() {
            match res {
                FilePickResult::Selected(path) => {
                    let guessed = infer_kind_from_filename(&path);
                    match pick_ctx {
                        FilePickerContext::ImagesPage => {
                            self.custom_img_input.path = path.to_string_lossy().to_string();
                            self.custom_img_input.kind = guessed;
                            self.set_toast(
                                format!(
                                    "Selected '{}' — detected as {}. Click '+ Add Image' to register.",
                                    path.file_name().and_then(|s| s.to_str()).unwrap_or("image"),
                                    guessed.label()
                                ),
                                now,
                            );
                        }
                        FilePickerContext::AddNodeModal => {
                            let target_kind = self.add_node_modal.kind;
                            match self.qemu.host.add_custom_image(&path.to_string_lossy(), target_kind) {
                                Ok(added) => {
                                    self.add_node_modal.selected_image_path =
                                        Some(added.path.to_string_lossy().to_string());
                                    self.add_node_modal.ram_mb = added.recommended_ram_mb;
                                    self.add_node_modal.cpus = added.recommended_cpus;
                                    self.add_node_modal.ports = added.recommended_ports;
                                    self.add_node_modal.use_fabric_switch = false;
                                    self.add_node_modal.engine_mode = DeviceEngineMode::RealQemu;
                                    self.set_toast(format!("Uploaded & selected '{}'", added.label), now);
                                }
                                Err(e) => self.set_toast(e, now),
                            }
                        }
                        FilePickerContext::DockerTarImagesPage => {
                            if let Some(bin) = self.docker.host.docker_bin.clone() {
                                if let Err(e) = self.docker.image_op.start_import_tar(bin, path, None) {
                                    self.set_toast(e, now);
                                }
                            } else {
                                self.set_toast("Docker CLI not found on this machine.".to_string(), now);
                            }
                        }
                        FilePickerContext::DockerTarAddNodeModal => {
                            if let Some(bin) = self.docker.host.docker_bin.clone() {
                                let target_kind = self.add_node_modal.kind;
                                if let Err(e) = self
                                    .docker
                                    .image_op
                                    .start_import_tar(bin, path, Some(target_kind))
                                {
                                    self.set_toast(e, now);
                                }
                            } else {
                                self.set_toast("Docker CLI not found on this machine.".to_string(), now);
                            }
                        }
                        FilePickerContext::EditEngineQemu => {
                            let target_kind = self.edit_engine_modal.kind;
                            match self.qemu.host.add_custom_image(&path.to_string_lossy(), target_kind) {
                                Ok(added) => {
                                    self.edit_engine_modal.selected_image_path =
                                        Some(added.path.to_string_lossy().to_string());
                                    self.edit_engine_modal.ram_mb = added.recommended_ram_mb;
                                    self.edit_engine_modal.cpus = added.recommended_cpus;
                                    self.edit_engine_modal.use_fabric_switch = false;
                                    self.edit_engine_modal.engine_mode = DeviceEngineMode::RealQemu;
                                    self.set_toast(format!("Uploaded & selected '{}'", added.label), now);
                                }
                                Err(e) => self.set_toast(e, now),
                            }
                        }
                        FilePickerContext::EditEngineDockerTar => {
                            if let Some(bin) = self.docker.host.docker_bin.clone() {
                                let target_kind = self.edit_engine_modal.kind;
                                if let Err(e) = self
                                    .docker
                                    .image_op
                                    .start_import_tar(bin, path, Some(target_kind))
                                {
                                    self.set_toast(e, now);
                                }
                            } else {
                                self.set_toast("Docker CLI not found on this machine.".to_string(), now);
                            }
                        }
                        FilePickerContext::AddNodeIso => {
                            self.add_node_modal.qemu_iso_path = path.to_string_lossy().to_string();
                            self.set_toast("Selected Boot ISO for new VM".to_string(), now);
                        }
                        FilePickerContext::EditEngineIso => {
                            self.edit_engine_modal.qemu_iso_path = path.to_string_lossy().to_string();
                            self.set_toast("Selected Boot ISO for VM".to_string(), now);
                        }
                        FilePickerContext::CatalogYamlImport => {
                            match self.external_catalog.import_yaml_file(&path) {
                                Ok(codes) => {
                                    self.catalog_yaml_modal.open = false;
                                    self.set_toast(
                                        format!(
                                            "Imported {} YAML catalog item(s): {}",
                                            codes.len(),
                                            codes.join(", ")
                                        ),
                                        now,
                                    );
                                }
                                Err(e) => {
                                    self.catalog_yaml_modal.error = Some(e.clone());
                                    self.set_toast(e, now);
                                }
                            }
                        }
                    }
                }
                FilePickResult::Cancelled => {}
                FilePickResult::Error(e) => self.set_toast(e, now),
            }
        }
        if self.file_picker.active {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }

        // Poll background Docker image build / pull / tar-import task
        if let Some(op_res) = self.docker.image_op.poll() {
            self.docker.host.refresh();
            if op_res.success {
                if let Some(tag) = op_res.image_tag {
                    self.docker.host.register_custom_image(&tag);
                    if self.add_node_modal.open
                        && op_res.target_kind.map(|k| k == self.add_node_modal.kind).unwrap_or(true)
                    {
                        self.add_node_modal.selected_docker_image = tag.clone();
                        self.add_node_modal.engine_mode = DeviceEngineMode::Docker;
                    }
                    if self.edit_engine_modal.open
                        && op_res.target_kind.map(|k| k == self.edit_engine_modal.kind).unwrap_or(true)
                    {
                        self.edit_engine_modal.selected_docker_image = tag;
                        self.edit_engine_modal.engine_mode = DeviceEngineMode::Docker;
                    }
                }
            }
            self.set_toast(op_res.message, now);
        }
        if self.docker.image_op.active {
            ctx.request_repaint_after(std::time::Duration::from_millis(180));
        }

        // Smooth live Helpdesk SLA timer while an unresolved Incident Ticket lab is open
        let sla_dt = if self.last_sla_frame_time > 0.0 {
            (now - self.last_sla_frame_time).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };
        self.last_sla_frame_time = now;
        let mut active_ticket_ticking = false;
        if let Some(idx) = self.active_lab_idx {
            if let Some(tkt) = &mut self.saved_labs[idx].ticket {
                if !tkt.resolved {
                    tkt.elapsed_secs += sla_dt;
                    active_ticket_ticking = true;
                }
            }
        }
        if active_ticket_ticking && (self.ticket_window.open || (self.page == Page::Topology && self.inspector_open)) {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }

        // Periodic live simulation tick
        if now - self.last_tick_time >= 0.45 {
            self.last_tick_time = now;
            self.sim_tick = self.sim_tick.wrapping_add(1);
            let tick = self.sim_tick;
            self.wireshark.poll(&self.qemu.fabric);
            if let Some(idx) = self.active_lab_idx {
                let is_real_vm = self.saved_labs[idx].mode == LabMode::RealQemu;
                if self.office_mgr.sync_states_to_lab(&mut self.saved_labs[idx]) {
                    self.workspace_dirty = true;
                }
                if is_real_vm {
                    self.qemu.poll_processes(&mut self.saved_labs[idx]);
                    self.docker.poll_containers(&mut self.saved_labs[idx]);
                    if self.capture_win.open && !self.capture_win.paused {
                        let real_frames = self.qemu.drain_captured_frames();
                        self.capture_win.frames.extend(real_frames);
                        if self.capture_win.frames.len() > 120 {
                            let excess = self.capture_win.frames.len() - 120;
                            self.capture_win.frames.drain(0..excess);
                        }
                    }
                } else {
                    for n in &mut self.saved_labs[idx].nodes {
                        if n.state == NodeState::Running && n.ram_mb > 0 {
                            let jitter = ((tick as f32 * 0.7 + n.id as f32).sin()) * 0.9;
                            let base = if n.kind.is_l3_router() { 4.5 } else { 1.4 };
                            n.cpu_pct = (base + jitter).clamp(0.4, 95.0);
                        }
                    }
                    if self.capture_win.open && !self.capture_win.paused {
                        let new_frames =
                            generate_capture_frames(&self.saved_labs[idx], self.capture_win.link_id, tick);
                        self.capture_win.frames.extend(new_frames);
                        if self.capture_win.frames.len() > 80 {
                            let excess = self.capture_win.frames.len() - 80;
                            self.capture_win.frames.drain(0..excess);
                        }
                    }
                }
            }
        }

        if let Some(idx) = self.active_lab_idx {
            if !self.chaos_failover.active_faults.is_empty() || self.chaos_failover.probe_running {
                let changed = self.chaos_failover.tick(&mut self.saved_labs[idx], now);
                if changed {
                    if self.saved_labs[idx].mode == LabMode::RealQemu {
                        self.qemu.sync_fabric(&self.saved_labs[idx]);
                    }
                    self.workspace_dirty = true;
                }
            }
            if self.saved_labs[idx].mode == LabMode::RealQemu && self.canvas_view.dragging_node.is_some() {
                // Keep L2Fabric wireless RF distance/wall shaping live while dragging a device!
                self.qemu.sync_fabric(&self.saved_labs[idx]);
            }
            if self.traffic_gen.running {
                if let Some(path_links) = self.traffic_gen.tick(
                    &mut self.saved_labs[idx],
                    now,
                    &self.qemu.fabric,
                    self.qemu.fabric_started_at(),
                ) {
                    if self.traffic_gen.highlight_path_on_canvas {
                        self.canvas_view.highlighted_links = path_links;
                    }
                }
            }
            if self.traffic_gen.download.active && !self.traffic_gen.download.paused {
                if let Some(path_links) = self.traffic_gen.tick_download(
                    &mut self.saved_labs[idx],
                    now,
                    &self.qemu.fabric,
                    self.qemu.fabric_started_at(),
                ) {
                    if self.traffic_gen.highlight_path_on_canvas {
                        self.canvas_view.highlighted_links = path_links;
                    }
                }
            }
        }

        let canvas_activities = self
            .active_lab()
            .map(|l| self.office_mgr.canvas_activity_snapshot(l, now))
            .unwrap_or_default();
        let active_captures = self.wireshark.active_targets();
        let chaos_badges = self.chaos_failover.active_fault_badges(now);
        let wireshark_available = self.wireshark.wireshark_bin.is_some();

        if let Some(lab) = self.active_lab() {
            if (self.page == Page::Topology && lab.running && self.canvas_view.show.traffic_flow)
                || (lab.mode == LabMode::RealQemu && self.qemu.running_count() > 0 && !self.consoles.is_empty())
                || canvas_activities.values().any(|a| a.pulsing)
                || !active_captures.is_empty()
                || !chaos_badges.is_empty()
                || self.chaos_failover.probe_running
                || self.traffic_gen.is_busy()
            {
                ctx.request_repaint_after(std::time::Duration::from_millis(60));
            }
        }

        let p = ThemePalette::for_mode(self.theme);

        // Shell layout
        self.render_sidebar(ctx, &p);
        self.render_topbar(ctx, &p, now);
        self.render_footer(ctx, &p);

        let mut canvas_actions = Vec::new();
        let mut go_topology = false;
        let mut take_snap_now = false;
        let mut page_toast: Option<String> = None;
        let mut create_empty_mode: Option<LabMode> = None;
        let mut open_labs_page = false;
        let mut sign_out_req = false;

        // Docked right-hand Inspector on the Topology workspace (rendered before CentralPanel)
        if self.page == Page::Topology {
            if let Some(idx) = self.active_lab_idx {
                let insp_ctx = InspectorCtx {
                    lab: &self.saved_labs[idx],
                    qemu: &self.qemu,
                    docker: &self.docker,
                    active_captures: &active_captures,
                    chaos_badges: &chaos_badges,
                    ticket_checks: &self.ticket_checks,
                    selected_node: self.canvas_view.selected_node,
                    selected_nodes: &self.canvas_view.selected_nodes,
                    selected_link: self.canvas_view.selected_link,
                };
                render_inspector_panel(
                    ctx,
                    &p,
                    &insp_ctx,
                    &mut self.inspector_open,
                    &mut canvas_actions,
                );
            }
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.bg).inner_margin(
                if self.page == Page::Topology && self.active_lab_idx.is_some() {
                    Margin::ZERO
                } else {
                    Margin::same(16)
                },
            ))
            .show(ctx, |ui| match self.page {
                Page::Topology => {
                    if let Some(idx) = self.active_lab_idx {
                        self.saved_labs[idx].ensure_floors();
                        render_topology_toolbar(
                            ui,
                            &p,
                            &self.saved_labs[idx],
                            &mut self.canvas_view,
                            &active_captures,
                            wireshark_available,
                            &mut self.inspector_open,
                            self.ticket_window.open,
                            self.undo_stack.undo.len(),
                            self.undo_stack.redo.len(),
                            &mut canvas_actions,
                        );
                        if self.canvas_view.view_mode == CanvasViewMode::Mode3D {
                            render_topology_3d_canvas(
                                ui,
                                &p,
                                &self.saved_labs[idx],
                                &mut self.canvas_view,
                                &active_captures,
                                &chaos_badges,
                                now,
                                &mut canvas_actions,
                            );
                        } else {
                            render_topology_canvas(
                                ui,
                                &p,
                                &mut self.saved_labs[idx],
                                &mut self.canvas_view,
                                &mut self.pro,
                                &canvas_activities,
                                &active_captures,
                                &chaos_badges,
                                now,
                                &mut canvas_actions,
                            );
                        }
                    } else {
                        let mode = self.preferred_mode;
                        let subtitle = if mode == LabMode::RealQemu {
                            "No Real VM (QEMU) lab is open in this account yet. Create a fresh QEMU lab to boot RouterOS, OpenWrt, Ubuntu, or Firewall images."
                        } else {
                            "Your workspace is clean and ready. Create a new Simulation lab or Real VM (QEMU) lab — all progress is saved automatically to your account."
                        };
                        render_empty_workspace_card(
                            ui,
                            &p,
                            "No lab is open",
                            subtitle,
                            mode,
                            &mut create_empty_mode,
                            &mut open_labs_page,
                            !self.saved_labs.is_empty(),
                        );
                    }
                }
                Page::BulkActions => {
                    if let Some(idx) = self.active_lab_idx {
                        render_bulk_page(
                            ui,
                            &p,
                            &mut self.saved_labs[idx],
                            &mut self.qemu,
                            &mut self.docker,
                            &mut self.bulk_state,
                            &mut go_topology,
                            &mut self.workspace_dirty,
                            &mut page_toast,
                        );
                    } else {
                        render_empty_workspace_card(
                            ui,
                            &p,
                            "No active lab for Bulk Actions",
                            "Create or open a lab first to run batch addressing, routing deployment, or QEMU VM controls.",
                            self.preferred_mode,
                            &mut create_empty_mode,
                            &mut open_labs_page,
                            !self.saved_labs.is_empty(),
                        );
                    }
                }
                Page::Labs => {
                    let mut lab_context_changed = false;
                    render_labs_page(
                        ui,
                        &p,
                        &mut self.saved_labs,
                        &mut self.active_lab_idx,
                        &mut self.labs_state,
                        &mut self.new_lab_modal,
                        &mut self.yaml_modal,
                        &mut go_topology,
                        &mut lab_context_changed,
                        &mut self.workspace_dirty,
                        &mut page_toast,
                    );
                    if lab_context_changed {
                        self.reset_lab_runtime_state(true);
                        if let Some(lab) = self.active_lab() {
                            self.preferred_mode = lab.mode;
                        }
                        self.record_active_lab_for_mode();
                        self.refresh_active_ticket_checks();
                    }
                }
                Page::Catalog => {
                    let has_active_lab = self.active_lab().is_some();
                    if let Some(cat_act) = render_catalog_page(
                        ui,
                        &p,
                        &mut self.catalog_state,
                        &self.completed_tickets,
                        &self.ticket_history,
                        &self.external_catalog,
                        has_active_lab,
                    ) {
                        match cat_act {
                            CatalogPageAction::LaunchItem {
                                catalog_id,
                                prefers_3d,
                                is_ticket,
                                is_custom,
                            } => {
                                let built = if is_custom {
                                    self.external_catalog.build_lab(&catalog_id)
                                } else {
                                    try_build_catalog_lab(&catalog_id, false)
                                };
                                if let Some(mut lab) = built {
                                    lab.id = unique_lab_id(&self.saved_labs, &catalog_id);
                                    let lab_title = lab.name.clone();
                                    let initial_checks = if is_ticket {
                                        evaluate_lab_checks(&lab)
                                    } else {
                                        Vec::new()
                                    };
                                    self.record_active_lab_for_mode();
                                    self.reset_lab_runtime_state(true);
                                    self.saved_labs.push(lab);
                                    self.active_lab_idx = Some(self.saved_labs.len() - 1);
                                    self.preferred_mode = LabMode::Simulation;
                                    self.record_active_lab_for_mode();
                                    self.ticket_checks = initial_checks;
                                    self.ticket_window.open = true;
                                    self.ticket_window.maximized = false;
                                    self.ticket_window.tab = TicketWindowTab::Brief;
                                    self.canvas_view.view_mode = if prefers_3d {
                                        CanvasViewMode::Mode3D
                                    } else {
                                        CanvasViewMode::Mode2D
                                    };
                                    self.canvas_view.active_floor = None;
                                    self.canvas_view.needs_fit = true;
                                    self.inspector_open = true;
                                    self.page = Page::Topology;
                                    self.workspace_dirty = true;
                                    page_toast = Some(if is_ticket {
                                        format!("Accepted ticket: {lab_title}")
                                    } else {
                                        format!("Launched blueprint: {lab_title}")
                                    });
                                } else {
                                    page_toast = Some(format!("Catalog template '{catalog_id}' not found."));
                                }
                            }
                            CatalogPageAction::OpenTicketBuilder => {
                                if let Some(lab) = self.active_lab().cloned() {
                                    let next_seq = self.external_catalog.entries.len() + 1;
                                    self.ticket_builder.open_from_lab(&lab, next_seq);
                                }
                            }
                            CatalogPageAction::OpenImportYaml => {
                                self.catalog_yaml_modal = CatalogYamlModalState {
                                    open: true,
                                    is_import: true,
                                    title: "Import External YAML Catalog / Ticket Pack".to_string(),
                                    text: String::new(),
                                    error: None,
                                };
                            }
                            CatalogPageAction::ExportCustomPack => {
                                let author = self
                                    .signed_in_user
                                    .as_ref()
                                    .map(|u| u.display_name.clone())
                                    .unwrap_or_else(|| "Lab-ing User".to_string());
                                match self.external_catalog.export_all_pack_yaml(&author) {
                                    Ok(yaml) => {
                                        self.catalog_yaml_modal = CatalogYamlModalState {
                                            open: true,
                                            is_import: false,
                                            title: "Export All Custom YAML Packs".to_string(),
                                            text: yaml,
                                            error: None,
                                        };
                                    }
                                    Err(e) => page_toast = Some(e),
                                }
                            }
                            CatalogPageAction::ExportCustomEntry(id) => {
                                match self.external_catalog.export_entry_yaml(&id) {
                                    Ok(yaml) => {
                                        self.catalog_yaml_modal = CatalogYamlModalState {
                                            open: true,
                                            is_import: false,
                                            title: format!("Export YAML — {id}"),
                                            text: yaml,
                                            error: None,
                                        };
                                    }
                                    Err(e) => page_toast = Some(e),
                                }
                            }
                            CatalogPageAction::DeleteCustomEntry(id) => {
                                match self.external_catalog.delete_entry(&id) {
                                    Ok(()) => page_toast = Some(format!("Deleted custom catalog '{id}'")),
                                    Err(e) => page_toast = Some(e),
                                }
                            }
                            CatalogPageAction::ReloadExternalCatalog => {
                                self.external_catalog.reload();
                                page_toast = Some(format!(
                                    "Reloaded {} custom YAML pack(s) from {}",
                                    self.external_catalog.entries.len(),
                                    self.external_catalog.catalog_dir.display()
                                ));
                            }
                            CatalogPageAction::ResetTicketProgress => {
                                self.completed_tickets.clear();
                                self.ticket_history.clear();
                                self.workspace_dirty = true;
                                page_toast = Some("Cleared all resolved ticket progress & scorecards.".to_string());
                            }
                        }
                    }
                }
                Page::Images => {
                    render_images_page(
                        ui,
                        &p,
                        &mut self.qemu,
                        &mut self.docker,
                        &mut self.custom_img_input,
                        &mut self.file_picker,
                        &mut page_toast,
                    );
                }
                Page::Snapshots => {
                    let mut restored_snapshot = false;
                    let active_mut = self.active_lab_idx.and_then(|i| self.saved_labs.get_mut(i));
                    render_snapshots_page(
                        ui,
                        &p,
                        active_mut,
                        &mut self.snapshots,
                        &mut take_snap_now,
                        &mut restored_snapshot,
                        &mut self.workspace_dirty,
                        &mut page_toast,
                    );
                    if restored_snapshot {
                        self.reset_lab_runtime_state(true);
                        if let Some(m) = self.active_lab().map(|l| l.mode) {
                            self.preferred_mode = m;
                            if m == LabMode::RealQemu {
                                if let Some(lab) = self.active_lab() {
                                    self.qemu.sync_fabric(lab);
                                }
                            }
                        }
                    }
                }
                Page::Profile => {
                    if let Some(u) = self.signed_in_user.clone() {
                        render_profile_page(
                            ui,
                            &p,
                            &u,
                            &mut self.account_store,
                            self.saved_labs.len(),
                            self.snapshots.len(),
                            &mut self.profile_state,
                            &mut sign_out_req,
                            &mut page_toast,
                        );
                    }
                }
                Page::Settings => {
                    let prev_theme = self.theme;
                    let prev_ui_scale = self.ui_scale;
                    let prev_lbl_scale = self.canvas_view.label_scale;
                    render_settings_page(
                        ui,
                        &p,
                        &mut self.theme,
                        &mut self.ui_scale,
                        &mut self.canvas_view.label_scale,
                        &mut self.canvas_view.grid_snap,
                        &mut self.canvas_view.show,
                        &self.qemu,
                        &self.docker,
                        &mut page_toast,
                    );
                    if self.theme != prev_theme {
                        apply_theme(ctx, self.theme);
                        self.workspace_dirty = true;
                    }
                    if (self.ui_scale - prev_ui_scale).abs() > 1e-4
                        || (self.canvas_view.label_scale - prev_lbl_scale).abs() > 1e-4
                    {
                        self.workspace_dirty = true;
                    }
                }
            });

        if sign_out_req {
            self.sign_out();
            self.handle_screenshot_lifecycle(ctx);
            return;
        }
        if let Some(mode) = create_empty_mode {
            self.new_lab_modal.open = true;
            self.new_lab_modal.mode = mode;
            self.new_lab_modal.name.clear();
            self.new_lab_modal.description.clear();
        }
        if open_labs_page {
            self.page = Page::Labs;
        }
        if go_topology {
            self.page = Page::Topology;
            self.canvas_view.needs_fit = true;
        }
        if take_snap_now {
            self.take_snapshot(now);
        }

        self.handle_canvas_actions(canvas_actions, now);

        // Floating windows & modals scoped to the open lab
        if let Some(idx) = self.active_lab_idx {
            let nodes_before = self.saved_labs[idx].nodes.len();
            render_console_windows(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.consoles,
                &mut self.workspace_dirty,
            );
            let office_panel_res = render_office_device_panels(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.office_mgr,
                &mut self.office_panels,
                now,
                &mut page_toast,
            );
            if office_panel_res.workspace_dirty {
                self.workspace_dirty = true;
            }
            if !self.open_proxmox_panels.is_empty() {
                let pve_res = render_proxmox_panels(
                    ctx,
                    &p,
                    &mut self.saved_labs[idx],
                    &mut self.open_proxmox_panels,
                    &mut self.proxmox_panel_states,
                );
                if pve_res.workspace_dirty {
                    self.workspace_dirty = true;
                }
                if let Some(msg) = pve_res.toast {
                    page_toast = Some(msg);
                }
            }
            if !office_panel_res.power_toggle_ids.is_empty() {
                let pwr_actions: Vec<CanvasAction> = office_panel_res
                    .power_toggle_ids
                    .into_iter()
                    .map(CanvasAction::NodePowerToggle)
                    .collect();
                self.handle_canvas_actions(pwr_actions, now);
            }
            let dirty_before_pro = self.workspace_dirty;
            render_pro_tool_windows(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.pro,
                &mut self.workspace_dirty,
                &mut page_toast,
            );
            if self.workspace_dirty != dirty_before_pro && self.saved_labs[idx].mode == LabMode::RealQemu {
                self.qemu.sync_fabric(&self.saved_labs[idx]);
            }
            render_subnet_planner_window(
                ctx,
                &p,
                &self.saved_labs[idx],
                &mut self.subnet_planner,
                &mut page_toast,
            );
            if render_chaos_failover_window(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.chaos_failover,
                now,
                &mut page_toast,
            ) {
                if self.saved_labs[idx].mode == LabMode::RealQemu {
                    self.qemu.sync_fabric(&self.saved_labs[idx]);
                }
                self.workspace_dirty = true;
            }
            render_traffic_gen_window(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.traffic_gen,
                now,
                &mut page_toast,
            );
            let (pflow_mut, pflow_links) = render_packet_flow_window(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.packet_flow_win,
                &mut page_toast,
            );
            if pflow_mut {
                self.workspace_dirty = true;
            }
            if let Some(links) = pflow_links {
                self.canvas_view.highlighted_links = links;
            }
            if render_net_services_window(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.net_services_win,
                &mut page_toast,
            ) {
                self.workspace_dirty = true;
            }
            let mut ticket_actions = Vec::new();
            if render_ticket_window(
                ctx,
                &p,
                &self.saved_labs[idx],
                &self.ticket_checks,
                &mut self.ticket_window,
                &mut ticket_actions,
            ) {
                self.workspace_dirty = true;
            }
            if !ticket_actions.is_empty() {
                self.handle_canvas_actions(ticket_actions, now);
            }
            let add_undo_snap = if self.add_node_modal.open {
                Some(self.saved_labs[idx].clone())
            } else {
                None
            };
            render_add_node_modal(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.qemu,
                &mut self.docker,
                &mut self.add_node_modal,
                &mut self.file_picker,
                &mut page_toast,
            );
            if self.saved_labs[idx].nodes.len() > nodes_before {
                if let Some(snap) = add_undo_snap {
                    self.undo_stack.push(snap);
                }
            }
            if let Some(change) = render_edit_engine_modal(
                ctx,
                &p,
                &self.saved_labs[idx],
                &self.qemu,
                &mut self.docker,
                &mut self.edit_engine_modal,
                &mut self.file_picker,
                &mut page_toast,
            ) {
                // Gracefully stop any running runtime for this node before switching engines
                let nid = change.node_id;
                if self.qemu.is_running(nid) {
                    let _ = self.qemu.stop_node(nid, false);
                }
                if self.docker.is_running(nid) {
                    let _ = self.docker.stop_node(nid);
                }
                if self.office_mgr.is_running(nid) {
                    self.office_mgr.stop_device(nid);
                }
                if change.engine_mode != DeviceEngineMode::BuiltIn {
                    self.office_panels.remove(&nid);
                }
                if self.docker_logs_node_id == Some(nid) {
                    self.docker_logs_node_id = None;
                    self.docker_logs_text.clear();
                }

                let mut updated_name = String::new();
                let mut resize_warn: Option<String> = None;
                let links_snap = self.saved_labs[idx].links.clone();
                if let Some(n) = self.saved_labs[idx].node_mut(nid) {
                    updated_name = n.name.clone();
                    n.state = NodeState::Stopped;
                    n.cpu_pct = 0.0;
                    n.mem_used_mb = 0;
                    n.vm_image_path = change.vm_image_path;
                    n.vm_image_label = change.vm_image_label;
                    n.docker_image = change.docker_image;
                    n.os_version = change.os_version;
                    n.ram_mb = change.ram_mb;
                    n.cpus = change.cpus;
                    if let Err(err) = n.resize_ports(change.ports, &links_snap) {
                        resize_warn = Some(err);
                    }
                    n.qemu_nic_model = change.qemu_nic_model;
                    n.qemu_machine = change.qemu_machine;
                    n.qemu_mgmt_mode = Some(change.qemu_mgmt_mode);
                    n.qemu_oob_mgmt = change.qemu_mgmt_mode != QemuMgmtNicMode::Disabled;
                    n.qemu_disk_if = change.qemu_disk_if;
                    n.qemu_cpu_model = change.qemu_cpu_model;
                    n.qemu_display = change.qemu_display;
                    n.qemu_iso_path = change.qemu_iso_path;
                    n.qemu_extra_args = change.qemu_extra_args;
                }
                self.qemu.sync_fabric(&self.saved_labs[idx]);
                let any_rt = self.qemu.running_count() > 0 || self.docker.running_count() > 0;
                self.saved_labs[idx].running =
                    any_rt || self.saved_labs[idx].nodes.iter().any(|n| n.state == NodeState::Running);
                self.workspace_dirty = true;
                let mode_desc = match change.engine_mode {
                    DeviceEngineMode::BuiltIn => "Built-in Engine (0 MB)",
                    DeviceEngineMode::Docker => "Docker (Light)",
                    DeviceEngineMode::RealQemu => "Real QEMU VM",
                };
                page_toast = Some(match resize_warn {
                    Some(w) => format!("Updated '{updated_name}' ({mode_desc}). Note: {w}"),
                    None => format!("Updated '{updated_name}' to {mode_desc} (cables preserved)"),
                });
            }
            if self.saved_labs[idx].nodes.len() > nodes_before {
                let target_floor = self.canvas_view.active_floor.unwrap_or(0);
                for n in &mut self.saved_labs[idx].nodes[nodes_before..] {
                    n.floor = target_floor;
                }
                self.workspace_dirty = true;
            } else if self.saved_labs[idx].nodes.len() != nodes_before {
                self.workspace_dirty = true;
            }
            let impair_was_open = self.impair_modal.open;
            let impair_snap = if impair_was_open {
                Some(self.saved_labs[idx].clone())
            } else {
                None
            };
            let toast_before_impair = page_toast.is_some();
            render_impair_modal(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.impair_modal,
                &mut page_toast,
            );
            if impair_was_open && !self.impair_modal.open {
                if !toast_before_impair && page_toast.is_some() {
                    if let Some(s) = impair_snap {
                        self.undo_stack.push(s);
                    }
                }
                self.workspace_dirty = true;
                if self.saved_labs[idx].mode == LabMode::RealQemu {
                    self.qemu.sync_fabric(&self.saved_labs[idx]);
                }
            }
            let qcfg_was_open = self.quick_cfg_modal.open;
            let qcfg_snap = if qcfg_was_open {
                Some(self.saved_labs[idx].clone())
            } else {
                None
            };
            let toast_before_qcfg = page_toast.is_some();
            render_quick_config_modal(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.quick_cfg_modal,
                &mut page_toast,
            );
            if qcfg_was_open && !self.quick_cfg_modal.open {
                if !toast_before_qcfg && page_toast.is_some() {
                    if let Some(s) = qcfg_snap {
                        self.undo_stack.push(s);
                    }
                }
                self.workspace_dirty = true;
                if self.saved_labs[idx].mode == LabMode::RealQemu {
                    self.qemu.sync_fabric(&self.saved_labs[idx]);
                }
            }
            let cap_ws_active = self
                .wireshark
                .is_capturing(CaptureTarget::Cable(self.capture_win.link_id));
            let cap_actions = render_capture_window(
                ctx,
                &p,
                &self.saved_labs[idx],
                &mut self.capture_win,
                cap_ws_active,
            );
            if cap_actions.clear_raw {
                self.qemu.clear_raw_captured_packets();
            }
            let mut late_cap_actions = Vec::new();
            if let Some(lid) = cap_actions.toggle_wireshark {
                late_cap_actions.push(CanvasAction::ToggleWiresharkCable(lid));
            }
            if let Some(lid) = cap_actions.export_pcap {
                late_cap_actions.push(CanvasAction::ExportCapturePcap(lid));
            }
            if !late_cap_actions.is_empty() {
                self.handle_canvas_actions(late_cap_actions, now);
            }
            render_sim_desktop_popup(
                ctx,
                &p,
                &mut self.saved_labs[idx],
                &mut self.office_mgr,
                &mut self.sim_desktop,
                &mut self.workspace_dirty,
            );
        }

        // Global External YAML Catalog Builder & Import/Export Modals
        let active_lab_snap = self.active_lab().cloned();
        render_ticket_builder_modal(
            ctx,
            &p,
            active_lab_snap.as_ref(),
            &mut self.ticket_builder,
            &mut self.external_catalog,
            &mut page_toast,
        );
        render_catalog_yaml_modal(
            ctx,
            &p,
            &mut self.catalog_yaml_modal,
            &mut self.external_catalog,
            &mut self.file_picker,
            &mut page_toast,
        );

        if let Some(t) = page_toast {
            self.set_toast(t, now);
        }

        self.render_auxiliary_popups(ctx, &p, now);

        if self.workspace_dirty {
            self.persist_active_workspace();
        }

        self.handle_screenshot_lifecycle(ctx);
    }
}

/// Custom neutral geometric Lab-ing brand mark.
fn draw_labing_logo(painter: &egui::Painter, rect: Rect, p: &ThemePalette) {
    painter.rect_filled(rect, CornerRadius::same(10), p.primary);
    let c = rect.center();
    let scale = rect.width() / 34.0;
    let top = Pos2::new(c.x, c.y - 8.5 * scale);
    let bl = Pos2::new(c.x - 8.0 * scale, c.y + 6.5 * scale);
    let br = Pos2::new(c.x + 8.0 * scale, c.y + 6.5 * scale);
    let edge = Stroke::new(1.8_f32 * scale, Color32::from_rgba_unmultiplied(255, 255, 255, 215));
    painter.line_segment([top, bl], edge);
    painter.line_segment([top, br], edge);
    painter.line_segment([bl, br], edge);
    for pt in [top, bl, br] {
        painter.circle_filled(pt, 3.3 * scale, Color32::WHITE);
    }
    painter.circle_filled(c + Vec2::new(0.0, 1.5 * scale), 2.1 * scale, p.accent);
}

/// Crisp vector icons for the sidebar navigation.
fn draw_nav_icon(painter: &egui::Painter, page: Page, c: Pos2, col: Color32) {
    let s = Stroke::new(1.5_f32, col);
    match page {
        Page::Topology => {
            let t = c + Vec2::new(0.0, -4.5);
            let bl = c + Vec2::new(-5.0, 4.5);
            let br = c + Vec2::new(5.0, 4.5);
            painter.line_segment([t, bl], s);
            painter.line_segment([t, br], s);
            painter.line_segment([bl, br], s);
            for pt in [t, bl, br] {
                painter.circle_filled(pt, 2.1, col);
            }
        }
        Page::BulkActions => {
            let pts = vec![
                c + Vec2::new(1.0, -6.0),
                c + Vec2::new(-4.0, 0.5),
                c + Vec2::new(0.5, 0.5),
                c + Vec2::new(-1.0, 6.0),
                c + Vec2::new(4.0, -0.5),
                c + Vec2::new(-0.5, -0.5),
            ];
            painter.add(egui::Shape::line(pts, s));
        }
        Page::Labs => {
            for dy in [-4.0_f32, 0.0, 4.0] {
                painter.line_segment([c + Vec2::new(-5.5, dy), c + Vec2::new(5.5, dy)], s);
            }
        }
        Page::Catalog => {
            // Ticket / Blueprint clipboard icon
            let r = Rect::from_center_size(c + Vec2::new(0.0, 0.8), Vec2::new(10.0, 11.5));
            painter.rect_stroke(r, CornerRadius::same(2), s, egui::StrokeKind::Middle);
            let clip = Rect::from_center_size(c + Vec2::new(0.0, -5.0), Vec2::new(5.0, 2.2));
            painter.rect_filled(clip, CornerRadius::same(1), col);
            painter.line_segment([c + Vec2::new(-2.8, -0.8), c + Vec2::new(2.8, -0.8)], s);
            painter.line_segment([c + Vec2::new(-2.8, 2.4), c + Vec2::new(1.8, 2.4)], s);
        }
        Page::Images => {
            let r = Rect::from_center_size(c, Vec2::new(11.0, 10.0));
            painter.rect_stroke(r, CornerRadius::same(2), s, egui::StrokeKind::Middle);
            painter.line_segment([r.min + Vec2::new(0.0, 4.0), Pos2::new(r.max.x, r.min.y + 4.0)], s);
        }
        Page::Snapshots => {
            painter.circle_stroke(c, 5.5, s);
            painter.line_segment([c, c + Vec2::new(0.0, -3.2)], s);
            painter.line_segment([c, c + Vec2::new(2.8, 1.5)], s);
        }
        Page::Profile => {
            painter.circle_stroke(c + Vec2::new(0.0, -2.8), 2.8, s);
            let pts = vec![
                c + Vec2::new(-5.2, 5.5),
                c + Vec2::new(-3.6, 2.2),
                c + Vec2::new(3.6, 2.2),
                c + Vec2::new(5.2, 5.5),
            ];
            painter.add(egui::Shape::line(pts, s));
        }
        Page::Settings => {
            painter.circle_stroke(c, 5.0, s);
            painter.circle_filled(c, 2.0, col);
        }
    }
}


/// Resolves which lab index should become active when switching between Simulation and Real VM mode.
/// Prefers the last active lab remembered for `target_mode`; if absent or deleted, falls back to the
/// most recently created lab matching `target_mode` (never jumping back to the oldest index 0 lab).
fn resolve_mode_switch_target(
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

#[cfg(test)]
mod mode_switch_tests {
    use super::*;

    #[test]
    fn mode_switch_remembers_last_active_lab_per_mode_and_falls_back_to_newest() {
        let mut sim1 = Lab::empty("inc-101".into(), "INC-101".into(), "".into());
        sim1.mode = LabMode::Simulation;
        let mut vm1 = Lab::empty("vm-lab-1".into(), "VM Lab 1".into(), "".into());
        vm1.mode = LabMode::RealQemu;
        let mut sim2 = Lab::empty("inc-201".into(), "INC-201".into(), "".into());
        sim2.mode = LabMode::Simulation;
        let mut vm2 = Lab::empty("vm-lab-2".into(), "VM Lab 2".into(), "".into());
        vm2.mode = LabMode::RealQemu;

        let labs = vec![sim1, vm1, sim2, vm2];

        // Switching back to Simulation with remembered `inc-201` returns index 2 (NOT index 0!)
        assert_eq!(
            resolve_mode_switch_target(&labs, LabMode::Simulation, Some("inc-201")),
            Some(2)
        );
        // Switching to Real VM with remembered `vm-lab-1` returns index 1
        assert_eq!(
            resolve_mode_switch_target(&labs, LabMode::RealQemu, Some("vm-lab-1")),
            Some(1)
        );
        // If remembered lab was deleted or unset, falls back to the NEWEST lab of that mode
        assert_eq!(
            resolve_mode_switch_target(&labs, LabMode::Simulation, Some("deleted-id")),
            Some(2)
        );
        assert_eq!(
            resolve_mode_switch_target(&labs, LabMode::RealQemu, None),
            Some(3)
        );
    }
}


#[cfg(test)]
mod undo_stack_tests {
    use super::*;

    #[test]
    fn undo_and_redo_preserve_topology_edits_and_truncate_redo_on_new_push() {
        let mut stack = LabUndoStack::default();
        let mut lab = Lab::empty("u1".into(), "Undo Test".into(), String::new());

        stack.push(lab.clone());
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 100.0, 100.0, 4, 256, 1);
        assert_eq!(lab.nodes.len(), 1);

        stack.push(lab.clone());
        let _r2 = lab.add_node("R2".into(), NodeKind::Router, 300.0, 100.0, 4, 256, 1);
        assert_eq!(lab.nodes.len(), 2);

        // Undo removes R2
        assert!(stack.undo(&mut lab));
        assert_eq!(lab.nodes.len(), 1);
        assert!(lab.node(r1).is_some());

        // Redo restores R2
        assert!(stack.redo(&mut lab));
        assert_eq!(lab.nodes.len(), 2);

        // Undo twice back to empty, then new mutation clears redo stack
        assert!(stack.undo(&mut lab));
        assert!(stack.undo(&mut lab));
        assert_eq!(lab.nodes.len(), 0);
        assert!(!stack.undo(&mut lab));

        stack.push(lab.clone());
        lab.add_node("PC1".into(), NodeKind::Pc, 50.0, 50.0, 1, 64, 1);
        assert!(!stack.redo(&mut lab));
        assert_eq!(lab.nodes.len(), 1);
    }
}
