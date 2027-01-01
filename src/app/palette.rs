//! Command palette (Ctrl+K) wiring: builds the searchable entries and executes the chosen one.

use super::*;
use crate::ui::command_palette::{
    render_command_palette, PaletteChoice, PaletteCommand, PaletteEntry,
};

/// Sort key that orders "R2" before "R10" instead of plain alphabetical order.
pub(super) fn natural_name_key(name: &str) -> (String, u32, String) {
    let lower = name.to_lowercase();
    let digits: String = lower.chars().rev().take_while(|c| c.is_ascii_digit()).collect::<Vec<_>>().into_iter().rev().collect();
    let prefix = lower[..lower.len() - digits.len()].to_string();
    (prefix, digits.parse().unwrap_or(0), lower)
}

#[cfg(test)]
mod tests {
    use super::natural_name_key;

    #[test]
    fn device_names_sort_naturally() {
        let mut names = vec!["SW10", "R2", "sw2", "R10", "R1", "Core"];
        names.sort_by_key(|n| natural_name_key(n));
        assert_eq!(names, vec!["Core", "R1", "R2", "R10", "sw2", "SW10"]);
    }
}

impl LabingApp {
    pub(super) fn render_command_palette_overlay(&mut self, ctx: &egui::Context, p: &ThemePalette, now: f64) {
        if !self.command_palette.open {
            return;
        }
        let entries = self.palette_entries();
        if let Some(choice) = render_command_palette(ctx, p, &mut self.command_palette, &entries) {
            self.run_palette_choice(choice, now);
        }
    }

    fn palette_entries(&self) -> Vec<PaletteEntry> {
        use PaletteCommand::*;
        let mut out = Vec::new();
        if let Some(lab) = self.active_lab() {
            for n in &lab.nodes {
                out.push(PaletteEntry {
                    title: n.name.clone(),
                    detail: format!("{} · {}", n.kind.label(), n.state.label()),
                    keywords: format!("device node {}", n.os_version),
                    choice: PaletteChoice::Device(n.id),
                });
            }
            out.push(PaletteEntry::command("Add Device", "Topology", "new router switch server pc", AddDevice));
            out.push(PaletteEntry::command(
                if lab.running { "Stop Lab" } else { "Start Lab" },
                "Topology",
                "power run boot",
                ToggleLab,
            ));
            out.push(PaletteEntry::command("Save Checkpoint Snapshot", "Topology", "backup restore point", TakeSnapshot));
            out.push(PaletteEntry::command("Fit Topology to Screen", "Topology", "zoom center view", FitTopology));
            out.push(PaletteEntry::command("Toggle Inspector", "Topology", "panel properties details", ToggleInspector));
            if lab.mode == LabMode::RealQemu {
                out.push(PaletteEntry::command("Toggle Console Tabs", "Topology", "terminal serial shell", ToggleConsole));
            }
        }
        match self.current_canvas_mode() {
            LabMode::Simulation => {
                out.push(PaletteEntry::command("Switch to Real VM Mode", "Mode", "qemu kvm", SwitchToRealVm))
            }
            LabMode::RealQemu => {
                out.push(PaletteEntry::command("Switch to Simulation Mode", "Mode", "simulator", SwitchToSimulation))
            }
        }
        for (title, cmd, kw) in [
            ("Go to Topology", GoTopology, "canvas map"),
            ("Go to Catalog & Tickets", GoCatalog, "practice exercises"),
            ("Go to Bulk Actions", GoBulk, "many devices"),
            ("Go to My Labs", GoLabs, "projects"),
            ("Open VM Runtime", GoRuntime, "qemu boot queue memory"),
            ("Open Device Images", GoImages, "disk qcow2 iso"),
            ("Open Snapshots", GoSnapshots, "restore checkpoint"),
            ("Open Profile", GoProfile, "account password"),
            ("Open Settings", GoSettings, "preferences appearance"),
            ("Toggle Day / Night Theme", ToggleTheme, "dark light appearance"),
        ] {
            out.push(PaletteEntry::command(title, "Command", kw, cmd));
        }
        out
    }

    fn run_palette_choice(&mut self, choice: PaletteChoice, now: f64) {
        use PaletteCommand::*;
        match choice {
            PaletteChoice::Device(id) => self.focus_device(id, now),
            PaletteChoice::Command(cmd) => match cmd {
                GoTopology => self.page = Page::Topology,
                GoCatalog => self.page = Page::Catalog,
                GoBulk => self.page = Page::BulkActions,
                GoLabs => self.page = Page::Labs,
                GoRuntime => self.page = Page::Runtime,
                GoImages => self.page = Page::Images,
                GoSnapshots => self.page = Page::Snapshots,
                GoProfile => self.page = Page::Profile,
                GoSettings => self.page = Page::Settings,
                AddDevice => self.topology_action(CanvasAction::OpenAddNodeModal, now),
                ToggleLab => self.topology_action(CanvasAction::ToggleLabPower, now),
                TakeSnapshot => self.topology_action(CanvasAction::TakeSnapshot, now),
                ToggleConsole => self.topology_action(CanvasAction::ToggleRealConsoleDrawer, now),
                FitTopology => {
                    self.page = Page::Topology;
                    self.canvas_view.request_fit();
                }
                ToggleInspector => {
                    self.page = Page::Topology;
                    self.inspector_open = !self.inspector_open;
                }
                SwitchToSimulation => self.switch_canvas_mode(LabMode::Simulation, now),
                SwitchToRealVm => self.switch_canvas_mode(LabMode::RealQemu, now),
                ToggleTheme => {
                    self.theme = match self.theme {
                        ThemeMode::Day => ThemeMode::Night,
                        ThemeMode::Night => ThemeMode::Day,
                    };
                    self.workspace_dirty = true;
                }
            },
        }
    }

    fn topology_action(&mut self, action: CanvasAction, now: f64) {
        self.page = Page::Topology;
        self.handle_canvas_actions(vec![action], now);
    }

    /// Selects a device, opens the inspector and scrolls the canvas to it.
    pub(super) fn focus_device(&mut self, id: u32, now: f64) {
        if self.active_lab().and_then(|l| l.node(id)).is_none() {
            return;
        }
        self.page = Page::Topology;
        self.handle_canvas_actions(vec![CanvasAction::SelectNode(id)], now);
        self.canvas_view.focus_node = Some(id);
    }
}
