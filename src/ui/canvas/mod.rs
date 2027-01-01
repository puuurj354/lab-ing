//! 2D Topology Canvas Package:
//! - `toolbar`: Unified 2D/3D topology toolbar, floor switcher, Wireshark & engineering Tools menu
//! - `render`: Interactive 2D topology viewport, hit-testing, drag/box-select & overlay rendering
//! - `menus`: Shared 2D/3D keyboard shortcuts, click handlers, port picker & context menus
//! - `drawing`: Vector device symbols, zones, RF heatmap cache, cables, and grid primitives

mod drawing;
mod menus;
mod render;
mod toolbar;

pub use crate::domain::model::{NODE_H, NODE_W};
pub use drawing::{draw_device_symbol, zone_accent_color};
pub(crate) use menus::{
    active_canvas_tool_banner, handle_canvas_primary_click, handle_canvas_secondary_click,
    handle_canvas_shortcuts, render_canvas_port_picker_and_context_menus,
};
pub use render::render_topology_canvas;
pub use toolbar::render_topology_toolbar;

use crate::domain::model::{CanvasInsightFlags, CanvasShowFlags, Lab, Node};
use crate::ui::view_3d::{Camera3DState, CanvasViewMode};
use egui::{Color32, Pos2, Vec2};
use std::collections::HashSet;

pub const GLOBE_R: f32 = 34.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanvasTool {
    Select,
    BoxSelect,
    Connect {
        first: Option<(u32, String)>,
        picking_port_for: Option<u32>,
    },
    Ping {
        source: Option<u32>,
    },
    Trace {
        source: Option<u32>,
    },
}

#[derive(Debug, Clone)]
pub enum CanvasContextMenu {
    Node { node_id: u32, pos: Pos2 },
    Link { link_id: u32, pos: Pos2 },
    Zone { zone_id: u32, pos: Pos2 },
}

#[derive(Debug, Clone)]
pub enum CanvasAction {
    OpenAddNodeModal,
    OpenAddZoneModal,
    OpenEditZoneModal(u32),
    DeleteZone(u32),
    OpenRfWorld,
    OpenRfAntenna(u32),
    OpenPonStatus(u32),
    OpenPonSettings(u32),
    OpenPonOtdr(Option<u32>),
    OpenFiberModal(u32),
    OpenNmap(Option<u32>),
    OpenSubnetPlanner,
    OpenChaosTester(Option<u32>),
    OpenTrafficGen(Option<u32>),
    OpenPacketFlowDebugger {
        src_node_id: Option<u32>,
        firewall_tab: bool,
    },
    OpenNetServices {
        node_id: Option<u32>,
        tab: u8,
    },
    OpenDownloadSim(Option<u32>),
    OpenConsole(u32),
    OpenRealConsole(u32),
    ToggleRealConsoleDrawer,
    PushZtpNow(u32),
    OpenDesktop(u32),
    OpenOfficePanel(u32),
    OpenProxmoxPanel(u32),
    BootAndOpenDesktop(u32),
    OpenNativeTerminal {
        node_id: u32,
        ssh: bool,
    },
    BootAndOpenTerminal(u32),
    ShowLoginInfo(u32),
    InspectNode(u32),
    OpenQuickConfig(u32),
    ClearSwitchMacTable(u32),
    OpenRenameNode(u32),
    OpenEditEngine(u32),
    ExportNodeDiskAsBase(u32),
    NodePowerToggle(u32),
    NodeGracefulShutdown(u32),
    NodeReboot(u32),
    NodeWipe(u32),
    DeleteNode(u32),
    DeleteNodes(Vec<u32>),
    SetNodesFloor {
        node_ids: Vec<u32>,
        floor: u8,
    },
    PowerNodes {
        node_ids: Vec<u32>,
        power_on: bool,
    },
    AlignNodes {
        node_ids: Vec<u32>,
        horizontal: bool,
    },
    CaptureUndoPoint,
    Undo,
    Redo,
    OpenTicketBuilder,
    ToggleLinkUp(u32),
    OpenLinkImpairment(u32),
    OpenPacketCapture(u32),
    ToggleWiresharkCable(u32),
    ToggleWiresharkWifi {
        node_id: u32,
        radiotap: bool,
    },
    StopAllWireshark,
    ExportCapturePcap(u32),
    DeleteLink(u32),
    RunPing(u32, u32),
    RunTrace(u32, u32),
    CreateLink {
        a_node: u32,
        a_port: String,
        b_node: u32,
        b_port: String,
    },
    SelectNode(u32),
    SelectLink(u32),
    OpenTicketWindow,
    ToggleTicketWindow,
    VerifyActiveTicket,
    RevealTicketHint,
    SelectTicketRootCause(usize),
    CloseActiveTicket,
    ResetActiveTicket,
    ToggleInspector,
    AddFloor,
    RemoveTopFloor,
    SetNodeFloor {
        node_id: u32,
        floor: u8,
    },
    SetViewMode(CanvasViewMode),
    ToggleLabPower,
    TakeSnapshot,
    MarkWorkspaceDirty,
    ShowToast(String),
}

#[derive(Default)]
pub(super) struct RfHeatmapCache {
    pub(super) fingerprint: u64,
    pub(super) cells: Vec<(f32, f32, Color32)>,
}

pub struct CanvasViewState {
    pub pan: Vec2,
    pub zoom: f32,
    pub tool: CanvasTool,
    pub selected_node: Option<u32>,
    pub selected_nodes: HashSet<u32>,
    pub selected_link: Option<u32>,
    pub marquee_start: Option<Pos2>,
    pub dragging_node: Option<u32>,
    pub dragging_zone: Option<u32>,
    pub resizing_zone: Option<u32>,
    pub context_menu: Option<CanvasContextMenu>,
    pub show: CanvasShowFlags,
    pub insights: CanvasInsightFlags,
    pub highlighted_links: Vec<u32>,
    pub highlight_label: Option<String>,
    pub grid_snap: bool,
    /// Running VMs whose guest has not shown a prompt yet (filled by the app every frame).
    pub booting_nodes: HashSet<u32>,
    pub needs_fit: bool,
    /// Device the 2D canvas should scroll to on the next frame (set by search / explorer).
    pub focus_node: Option<u32>,
    pub fit_settle_frames: u8,
    pub label_scale: f32,
    pub view_mode: CanvasViewMode,
    pub active_floor: Option<u8>,
    pub cam_3d: Camera3DState,
    pub(super) rf_cache: RfHeatmapCache,
}

impl Default for CanvasViewState {
    fn default() -> Self {
        Self {
            pan: Vec2::new(40.0, 26.0),
            zoom: 1.0,
            tool: CanvasTool::Select,
            selected_node: None,
            selected_nodes: HashSet::new(),
            selected_link: None,
            marquee_start: None,
            dragging_node: None,
            dragging_zone: None,
            resizing_zone: None,
            context_menu: None,
            show: CanvasShowFlags::default(),
            insights: CanvasInsightFlags {
                address_check: true,
                protocol_neighbors: true,
                vlan_tags: false,
                traffic_heatmap: false,
            },
            highlighted_links: Vec::new(),
            highlight_label: None,
            grid_snap: true,
            booting_nodes: HashSet::new(),
            needs_fit: true,
            focus_node: None,
            fit_settle_frames: 3,
            label_scale: 1.15,
            view_mode: CanvasViewMode::Mode2D,
            active_floor: None,
            cam_3d: Camera3DState::default(),
            rf_cache: RfHeatmapCache::default(),
        }
    }
}

impl CanvasViewState {
    pub fn world_to_screen(&self, canvas_origin: Pos2, world: Pos2) -> Pos2 {
        Pos2::new(
            canvas_origin.x + self.pan.x + world.x * self.zoom,
            canvas_origin.y + self.pan.y + world.y * self.zoom,
        )
    }

    pub fn screen_to_world(&self, canvas_origin: Pos2, screen: Pos2) -> Pos2 {
        Pos2::new(
            (screen.x - canvas_origin.x - self.pan.x) / self.zoom,
            (screen.y - canvas_origin.y - self.pan.y) / self.zoom,
        )
    }

    /// Schedules a resilient topology auto-fit that survives Frame-0 panel layout,
    /// `ui_scale` zoom factor updates, and OS window configure events.
    pub fn request_fit(&mut self) {
        self.needs_fit = true;
        self.fit_settle_frames = 3;
    }

    /// Cancels any remaining startup settle fits once the user manually pans, zooms, or drags.
    pub fn cancel_auto_fit(&mut self) {
        self.needs_fit = false;
        self.fit_settle_frames = 0;
    }

    /// Fits the 2D camera to `lab`. Returns `false` when the canvas rect has not settled yet
    /// (`< 120px` in either dimension) so the caller retries on the next frame instead of clearing `needs_fit`.
    pub fn fit_to_lab(&mut self, lab: &Lab, canvas_size: Vec2) -> bool {
        if !canvas_size.x.is_finite()
            || !canvas_size.y.is_finite()
            || canvas_size.x < 120.0
            || canvas_size.y < 120.0
        {
            return false;
        }
        if lab.nodes.is_empty() {
            self.pan = Vec2::new(40.0, 30.0);
            self.zoom = 1.0;
            return true;
        }
        let mut min_x = f32::MAX;
        let mut min_y = f32::MAX;
        let mut max_x = f32::MIN;
        let mut max_y = f32::MIN;
        let consider_node = |n: &Node,
                             min_x: &mut f32,
                             min_y: &mut f32,
                             max_x: &mut f32,
                             max_y: &mut f32| {
            if !n.x.is_finite() || !n.y.is_finite() {
                return;
            }
            *min_x = min_x.min(n.x);
            *min_y = min_y.min(n.y);
            *max_x = max_x.max(n.x + NODE_W);
            *max_y = max_y.max(n.y + NODE_H + 24.0);
        };
        for n in &lab.nodes {
            if self.active_floor.map(|af| n.floor == af).unwrap_or(true) {
                consider_node(n, &mut min_x, &mut min_y, &mut max_x, &mut max_y);
            }
        }
        if min_x == f32::MAX {
            for n in &lab.nodes {
                consider_node(n, &mut min_x, &mut min_y, &mut max_x, &mut max_y);
            }
        }
        if min_x == f32::MAX {
            self.pan = Vec2::new(40.0, 30.0);
            self.zoom = 1.0;
            return true;
        }
        let margin = 64.0;
        let content_w = (max_x - min_x).max(200.0);
        let content_h = (max_y - min_y).max(160.0);
        let zx = (canvas_size.x - margin * 2.0).max(80.0) / content_w;
        let zy = (canvas_size.y - margin * 2.0).max(80.0) / content_h;
        self.zoom = zx.min(zy).clamp(0.30, 1.15);
        let scaled_w = content_w * self.zoom;
        let scaled_h = content_h * self.zoom;
        self.pan = Vec2::new(
            (canvas_size.x - scaled_w) * 0.5 - min_x * self.zoom,
            (canvas_size.y - scaled_h) * 0.5 - min_y * self.zoom,
        );
        true
    }
}
