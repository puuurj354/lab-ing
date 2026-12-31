//! Unified Pro Tools UI Layer:
//! 1. Wi-Fi & RF Radio World (`rf_ui`)
//! 2. FTTH / GPON Optical Lab & OTDR (`pon_ui`)
//! 3. Pentest & Nmap Security Scanner (`nmap`)

mod nmap;
mod pon_ui;
mod rf_ui;
#[cfg(test)]
mod tests;

pub use nmap::*;
pub use rf_ui::{compute_rf_signal_between_floors, rf_signal_color, rf_tone_solid, rf_wall_color};

use crate::domain::model::{Lab, RfWallMaterial};
use crate::ui::theme::ThemePalette;
use egui::{Color32, CornerRadius, Margin, Pos2, RichText, Stroke};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfPanelTab {
    World,
    Antenna,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PonPanelTab {
    Status,
    Provisioning,
    Settings,
    Otdr,
}

pub struct ProToolsUiState {
    // Unified RF Radio World & Antenna window
    pub rf_window_open: bool,
    pub rf_tab: RfPanelTab,
    pub rf_selected_node_id: Option<u32>,
    pub rf_wall_tool_active: bool,
    pub rf_wall_material: RfWallMaterial,
    pub rf_wall_start_world: Option<Pos2>,

    // Unified FTTH / GPON Optical Lab window
    pub pon_window_open: bool,
    pub pon_tab: PonPanelTab,
    pub pon_selected_node_id: Option<u32>,
    pub pon_prov_olt_id: Option<u32>,
    pub pon_prov_vlan_input: String,
    pub pon_prov_rate_mbps: u32,
    pub pon_prov_tagged_lan: bool,
    pub pon_otdr_onu_id: Option<u32>,
    pub pon_otdr_wavelength: u16,
    pub pon_otdr_pulse_ns: u16,
    pub fiber_modal_link_id: Option<u32>,

    // Nmap Pentest Scanner
    pub nmap: NmapProState,
}

impl Default for ProToolsUiState {
    fn default() -> Self {
        Self {
            rf_window_open: false,
            rf_tab: RfPanelTab::World,
            rf_selected_node_id: None,
            rf_wall_tool_active: false,
            rf_wall_material: RfWallMaterial::Brick,
            rf_wall_start_world: None,
            pon_window_open: false,
            pon_tab: PonPanelTab::Status,
            pon_selected_node_id: None,
            pon_prov_olt_id: None,
            pon_prov_vlan_input: "100".to_string(),
            pon_prov_rate_mbps: 100,
            pon_prov_tagged_lan: false,
            pon_otdr_onu_id: None,
            pon_otdr_wavelength: 1650,
            pon_otdr_pulse_ns: 100,
            fiber_modal_link_id: None,
            nmap: NmapProState::default(),
        }
    }
}

impl ProToolsUiState {
    pub fn open_rf_world(&mut self) {
        self.rf_window_open = true;
        self.rf_tab = RfPanelTab::World;
    }

    pub fn open_rf_antenna(&mut self, node_id: u32) {
        self.rf_window_open = true;
        self.rf_tab = RfPanelTab::Antenna;
        self.rf_selected_node_id = Some(node_id);
    }

    pub fn open_pon_status(&mut self, node_id: u32) {
        self.pon_window_open = true;
        self.pon_tab = PonPanelTab::Status;
        self.pon_selected_node_id = Some(node_id);
    }

    pub fn open_pon_settings(&mut self, node_id: u32) {
        self.pon_window_open = true;
        self.pon_tab = PonPanelTab::Settings;
        self.pon_selected_node_id = Some(node_id);
    }

    pub fn open_pon_otdr(&mut self, onu_id: Option<u32>) {
        self.pon_window_open = true;
        self.pon_tab = PonPanelTab::Otdr;
        if onu_id.is_some() {
            self.pon_otdr_onu_id = onu_id;
        }
    }

    pub fn reset_for_lab_switch(&mut self) {
        self.rf_window_open = false;
        self.rf_selected_node_id = None;
        self.rf_wall_tool_active = false;
        self.rf_wall_start_world = None;
        self.pon_window_open = false;
        self.pon_selected_node_id = None;
        self.pon_prov_olt_id = None;
        self.pon_otdr_onu_id = None;
        self.fiber_modal_link_id = None;
        self.nmap.open = false;
        self.nmap.source_node_id = None;
        self.nmap.output_lines.clear();
        self.nmap.host_summaries.clear();
    }
}

pub(super) fn pro_segmented_tabs<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    current: &mut T,
    accent: Color32,
    items: &[(T, &str)],
) {
    egui::Frame::new()
        .fill(p.bg_elev_2)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for &(val, label) in items {
                    let active = *current == val;
                    let (fill, stroke, text_col) = if active {
                        (accent, Stroke::new(1.0_f32, accent), Color32::WHITE)
                    } else {
                        (Color32::TRANSPARENT, Stroke::NONE, p.fg_muted)
                    };
                    let btn =
                        egui::Button::new(RichText::new(label).size(12.0).strong().color(text_col))
                            .fill(fill)
                            .stroke(stroke)
                            .corner_radius(CornerRadius::same(6));
                    if ui.add(btn).clicked() {
                        *current = val;
                    }
                }
            });
        });
}

/// Renders all open Pro Lab floating windows (Unified RF World, Unified FTTH Optical Lab, Fiber Link Props, Nmap).
pub fn render_pro_tool_windows(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    pro: &mut ProToolsUiState,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    rf_ui::render_rf_window(ctx, p, lab, pro, workspace_dirty, toast);
    pon_ui::render_pon_lab_window(ctx, p, lab, pro, workspace_dirty, toast);
    pon_ui::render_fiber_link_modal(ctx, p, lab, pro, workspace_dirty, toast);
    nmap::render_nmap_window(ctx, p, lab, &mut pro.nmap);
}
