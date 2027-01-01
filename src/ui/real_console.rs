//! Integrated Multi-Tab Console Drawer for Live Real QEMU VMs and Docker Containers.
//!
//! Connects directly to each QEMU VM's live TCP serial session (`QemuRuntimeManager`) and each
//! Docker container's interactive `docker exec -i` shell (`DockerRuntimeManager`) inside a single
//! tabbed floating window, while preserving one-click Pop-Out to the user's native OS terminal.

use crate::domain::model::{Lab, LabMode, Node, NodeKind};
use crate::infra::docker_engine::DockerRuntimeManager;
use crate::infra::qemu_engine::QemuRuntimeManager;
use crate::ui::theme::{primary_button, soft_badge, subtle_button, ThemePalette};
use crate::ui::ui_kit::{notice_banner, status_dot_pill, SP_S, SP_XS};
use egui::{Color32, CornerRadius, Margin, RichText, Stroke, Vec2};
use std::collections::HashMap;

pub struct RealConsoleDrawerState {
    pub open: bool,
    pub tabs: Vec<u32>,
    pub active_node_id: Option<u32>,
    pub inputs: HashMap<u32, String>,
    pub histories: HashMap<u32, Vec<String>>,
    pub history_idx: HashMap<u32, Option<usize>>,
    pub filter: String,
    /// Hide lines that do not match the search instead of only highlighting matches.
    pub only_matches: bool,
    pub split: bool,
    pub compare_node_id: Option<u32>,
    pub font_size: f32,
    pub maximized: bool,
    /// Freeze the visible output of the active tab so fast-scrolling text can be read.
    pub paused: bool,
    /// Send typed commands to every running tab at once.
    pub broadcast: bool,
    /// Test seam: treat every tab as powered on so the live-console UI can be rendered headlessly.
    #[cfg(test)]
    pub(crate) force_up: bool,
    find_pos: usize,
    find_jump: bool,
    frozen: HashMap<u32, Vec<String>>,
    seen: HashMap<u32, (usize, u64)>,
}

impl Default for RealConsoleDrawerState {
    fn default() -> Self {
        Self {
            open: false,
            tabs: Vec::new(),
            active_node_id: None,
            inputs: HashMap::new(),
            histories: HashMap::new(),
            history_idx: HashMap::new(),
            filter: String::new(),
            only_matches: false,
            split: false,
            compare_node_id: None,
            font_size: 12.0,
            maximized: false,
            paused: false,
            broadcast: false,
            #[cfg(test)]
            force_up: false,
            find_pos: 0,
            find_jump: false,
            frozen: HashMap::new(),
            seen: HashMap::new(),
        }
    }
}

impl RealConsoleDrawerState {
    pub fn open_tab(&mut self, node_id: u32) {
        self.open = true;
        if !self.tabs.contains(&node_id) {
            self.tabs.push(node_id);
        }
        self.active_node_id = Some(node_id);
    }

    pub fn close_tab(&mut self, node_id: u32) {
        self.tabs.retain(|&id| id != node_id);
        if self.active_node_id == Some(node_id) {
            self.active_node_id = self.tabs.last().copied();
        }
        if self.tabs.is_empty() {
            self.open = false;
        }
    }

    pub fn reset(&mut self) {
        self.open = false;
        self.filter.clear();
        self.split = false;
        self.compare_node_id = None;
        self.tabs.clear();
        self.active_node_id = None;
        self.inputs.clear();
        self.histories.clear();
        self.history_idx.clear();
        self.paused = false;
        self.broadcast = false;
        self.find_pos = 0;
        self.frozen.clear();
        self.seen.clear();
    }
}

#[derive(Debug, Clone)]
pub enum RealConsoleAction {
    PopOutTerminal { node_id: u32, ssh: bool },
    PushZtp(u32),
    StartNode(u32),
    /// Write the full buffered output of a device to a log file.
    SaveLog { node_id: u32, text: String },
}

fn quick_commands_for_node(node: &Node) -> &'static [&'static str] {
    if node.is_docker_node() {
        let img_low = node
            .docker_image
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        if img_low.contains("frr") || node.kind == NodeKind::Router {
            &[
                "ip -br addr",
                "ip route",
                "vtysh -c \"show ip route\"",
                "vtysh -c \"show ip bgp summary\"",
                "vtysh -c \"show ip ospf neighbor\"",
            ]
        } else if node.kind == NodeKind::Switch {
            &[
                "ip -br addr",
                "bridge vlan show",
                "bridge fdb show",
                "lldpctl",
            ]
        } else {
            &["ip -br addr", "ip route", "ss -tulnp", "cat /etc/resolv.conf"]
        }
    } else {
        let img_low = node
            .vm_image_path
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        if img_low.contains("chr") || img_low.contains("routeros") || img_low.contains("mikrotik") {
            &[
                "/ip address print",
                "/ip route print",
                "/interface print",
                "/routing ospf neighbor print",
                "/export terse",
            ]
        } else if img_low.contains("vyos") {
            &[
                "show interfaces",
                "show ip route",
                "show ip ospf neighbor",
                "show bgp summary",
            ]
        } else if img_low.contains("iosv")
            || img_low.contains("vios")
            || img_low.contains("cisco")
            || img_low.contains("csr1000")
            || img_low.contains("veos")
            || img_low.contains("arista")
        {
            &[
                "show ip interface brief",
                "show vlan brief",
                "show ip route",
                "show mac address-table",
                "show running-config",
            ]
        } else {
            &["ip -br addr", "ip route", "uname -a", "ss -tulnp"]
        }
    }
}


// ---------------------------------------------------------------------------
// Pure helpers (unit-tested; no UI)
// ---------------------------------------------------------------------------

/// Case-insensitive (ASCII) substring test; an empty query matches every line.
pub(crate) fn line_matches(line: &str, query: &str) -> bool {
    query.is_empty() || line.to_ascii_lowercase().contains(&query.to_ascii_lowercase())
}

/// Indices of lines containing `query`; empty when there is no query.
pub(crate) fn match_indices_of(lines: &[String], query: &str) -> Vec<usize> {
    if query.is_empty() {
        return Vec::new();
    }
    lines.iter().enumerate().filter(|(_, l)| line_matches(l, query)).map(|(i, _)| i).collect()
}

/// Splits `line` into contiguous `(start, end, is_match)` byte ranges that cover the whole line.
/// ASCII lowercasing never changes byte offsets, so the ranges are valid char boundaries of `line`.
pub(crate) fn split_highlight(line: &str, query: &str) -> Vec<(usize, usize, bool)> {
    if query.is_empty() {
        return vec![(0, line.len(), false)];
    }
    let hay = line.to_ascii_lowercase();
    let needle = query.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(off) = hay[pos..].find(&needle) {
        let start = pos + off;
        let end = start + needle.len();
        if start > pos {
            out.push((pos, start, false));
        }
        out.push((start, end, true));
        pos = end;
    }
    if pos < line.len() || out.is_empty() {
        out.push((pos, line.len(), false));
    }
    out
}

/// Cheap fingerprint of a console buffer. The buffer is capped, so the length alone stops changing;
/// the hash of the last line keeps the fingerprint moving while new output arrives.
pub(crate) fn activity_signature(lines: &[String]) -> (usize, u64) {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    lines.last().hash(&mut h);
    (lines.len(), h.finish())
}

fn fetch_lines(
    qemu: &QemuRuntimeManager,
    docker: &DockerRuntimeManager,
    id: u32,
    is_docker: bool,
) -> (bool, Vec<String>) {
    let snap = if is_docker {
        docker.console_lines_snapshot(id)
    } else {
        qemu.serial_lines_snapshot(id)
    };
    snap.unwrap_or((false, Vec::new()))
}

fn node_up(qemu: &QemuRuntimeManager, docker: &DockerRuntimeManager, n: &Node, state: &RealConsoleDrawerState) -> bool {
    #[cfg(test)]
    if state.force_up {
        return true;
    }
    let _ = state;
    if n.is_docker_node() {
        docker.is_running(n.id)
    } else {
        qemu.is_running(n.id)
    }
}

fn line_color(p: &ThemePalette, line: &str) -> Color32 {
    if line.starts_with("[Lab-ing") || line.starts_with("$ ") {
        p.term_prompt
    } else if line.contains("error") || line.contains("Error") || line.contains("failed") {
        Color32::from_rgb(0xFB, 0x71, 0x85)
    } else {
        p.term_fg
    }
}

struct TermView<'a> {
    font: f32,
    query: &'a str,
    only_matches: bool,
    current: Option<usize>,
    jump: bool,
}

fn render_terminal(ui: &mut egui::Ui, p: &ThemePalette, id: u32, lines: &[String], v: &TermView) {
    egui::Frame::new()
        .fill(p.term_bg)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            let scroll_h = (ui.available_height() - 38.0).max(140.0);
            egui::ScrollArea::vertical()
                .id_salt(("real_cons_scroll", id))
                .max_height(scroll_h)
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    if lines.is_empty() {
                        ui.label(
                            RichText::new("Waiting for console output… press Enter to wake the prompt.")
                                .monospace()
                                .size(v.font)
                                .color(p.fg_dim),
                        );
                        return;
                    }
                    let font = egui::FontId::monospace(v.font);
                    let mut shown = 0usize;
                    for (i, line) in lines.iter().enumerate() {
                        if v.only_matches && !line_matches(line, v.query) {
                            continue;
                        }
                        shown += 1;
                        let base = line_color(p, line);
                        let is_current = v.current == Some(i);
                        let mut job = egui::text::LayoutJob::default();
                        for (a, b, hit) in split_highlight(line, v.query) {
                            let text = if a == b && line.is_empty() { " " } else { &line[a..b] };
                            let mut fmt = egui::TextFormat::simple(font.clone(), if hit { Color32::BLACK } else { base });
                            if hit {
                                fmt.background = if is_current { p.accent } else { p.warn };
                            }
                            job.append(text, 0.0, fmt);
                        }
                        let resp = ui.label(job);
                        if is_current && v.jump {
                            resp.scroll_to_me(Some(egui::Align::Center));
                        }
                    }
                    if shown == 0 {
                        ui.label(
                            RichText::new(format!("No lines match '{}' ({} total lines).", v.query, lines.len()))
                                .monospace()
                                .size(v.font)
                                .color(p.fg_dim),
                        );
                    }
                });
        });
}

/// Renders the integrated multi-tab console window for live QEMU VMs and Docker containers.
pub fn render_real_console_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &Lab,
    qemu: &QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    state: &mut RealConsoleDrawerState,
) -> Vec<RealConsoleAction> {
    let mut out_actions = Vec::new();
    if lab.mode != LabMode::RealQemu || !state.open {
        return out_actions;
    }

    // Drop tabs for deleted nodes
    state.tabs.retain(|&nid| lab.node(nid).is_some());
    if state.active_node_id.is_none_or(|id| !state.tabs.contains(&id)) {
        state.active_node_id = state.tabs.first().copied();
    }
    state.seen.retain(|id, _| state.tabs.contains(id));

    let mut is_open = state.open;
    let tab_count = state.tabs.len();
    let title = if tab_count == 0 {
        "Integrated Console — Real QEMU & Docker".to_string()
    } else {
        format!("Integrated Console ({tab_count} tab)")
    };

    // One buffer snapshot per tab per frame: reused for activity dots and the active terminal.
    let mut snaps: HashMap<u32, (bool, Vec<String>)> = HashMap::new();
    for &nid in &state.tabs {
        if let Some(n) = lab.node(nid) {
            snaps.insert(nid, fetch_lines(qemu, docker, nid, n.is_docker_node()));
        }
    }
    if let Some(active) = state.active_node_id {
        if let Some((_, lines)) = snaps.get_mut(&active) {
            if state.paused {
                let frozen = state.frozen.entry(active).or_insert_with(|| lines.clone());
                *lines = frozen.clone();
            } else {
                state.frozen.remove(&active);
            }
            state.seen.insert(active, activity_signature(lines));
        }
    }

    let mut window = egui::Window::new(title)
        .id(egui::Id::new("labing_real_console_tabs_win"))
        .open(&mut is_open)
        .collapsible(false)
        .min_size([520.0, 300.0]);
    window = if state.maximized {
        let size = (ctx.screen_rect().size() * 0.94).max(egui::vec2(520.0, 300.0));
        window.anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).fixed_size(size)
    } else {
        window.default_size([740.0, 440.0]).resizable(true)
    };

    window.show(ctx, |ui| {
        // ---- Top Tab Bar + "+ Open Node" Picker + Font Size Controls ----
        let mut tab_to_close: Option<u32> = None;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            for &nid in &state.tabs {
                let Some(node) = lab.node(nid) else {
                    continue;
                };
                let active = state.active_node_id == Some(nid);
                let running = node_up(qemu, docker, node, state);
                let unread = !active
                    && snaps
                        .get(&nid)
                        .is_some_and(|(_, l)| state.seen.get(&nid) != Some(&activity_signature(l)));
                let kind_tag = if node.is_docker_node() { "DKR" } else { "VM" };
                let fill = if active {
                    p.tint(p.primary, if p.is_dark() { 55 } else { 32 })
                } else {
                    p.bg_elev_2
                };
                let border = if active { p.primary } else { p.border };
                egui::Frame::new()
                    .fill(fill)
                    .stroke(Stroke::new(1.0_f32, border))
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::symmetric(7, 3))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            let (dr, _) = ui.allocate_exact_size(Vec2::splat(7.0), egui::Sense::hover());
                            ui.painter().circle_filled(dr.center(), 3.2, if running { p.accent } else { p.fg_dim });
                            let lbl = if unread {
                                format!("{} [{}] •", node.name, kind_tag)
                            } else {
                                format!("{} [{}]", node.name, kind_tag)
                            };
                            let color = if active {
                                p.fg
                            } else if unread {
                                p.readable_accent(p.primary)
                            } else {
                                p.fg_muted
                            };
                            let resp = ui.add(egui::Button::new(RichText::new(lbl).size(11.5).strong().color(color)).frame(false));
                            if resp.clicked() {
                                state.active_node_id = Some(nid);
                            }
                            if resp.middle_clicked() {
                                tab_to_close = Some(nid);
                            }
                            if ui
                                .add(egui::Button::new(RichText::new("×").size(12.0).color(p.fg_dim)).frame(false))
                                .on_hover_text("Close tab")
                                .clicked()
                            {
                                tab_to_close = Some(nid);
                            }
                        });
                    });
            }

            // "+ Open Tab" menu for any QEMU VM / Docker container in this lab
            ui.menu_button(
                RichText::new("+ Open Tab").size(11.5).strong().color(p.readable_accent(p.primary)),
                |ui| {
                    ui.set_min_width(210.0);
                    let mut any = false;
                    for n in &lab.nodes {
                        if !(n.is_docker_node() || QemuRuntimeManager::is_vm_node(n)) {
                            continue;
                        }
                        any = true;
                        let running = if n.is_docker_node() {
                            docker.is_running(n.id)
                        } else {
                            qemu.is_running(n.id)
                        };
                        let tag = if n.is_docker_node() { "Docker" } else { "QEMU" };
                        let st = if running { "Running" } else { "Stopped" };
                        if ui
                            .selectable_label(state.active_node_id == Some(n.id), format!("{} ({tag} · {st})", n.name))
                            .clicked()
                        {
                            state.open_tab(n.id);
                            ui.close_menu();
                        }
                    }
                    if !any {
                        ui.label(RichText::new("No QEMU VMs or Docker containers in this lab.").size(11.0).color(p.fg_dim));
                    }
                },
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let max_lbl = if state.maximized { "Restore" } else { "Maximize" };
                if ui.small_button(max_lbl).on_hover_text("Toggle a near-fullscreen console").clicked() {
                    state.maximized = !state.maximized;
                }
                if ui.small_button("A+").on_hover_text("Increase terminal font").clicked() {
                    state.font_size = (state.font_size + 1.0).min(18.0);
                }
                if ui.small_button("A-").on_hover_text("Decrease terminal font").clicked() {
                    state.font_size = (state.font_size - 1.0).max(9.5);
                }
            });
        });

        if let Some(cid) = tab_to_close {
            docker.close_console_session(cid);
            state.close_tab(cid);
            state.frozen.remove(&cid);
        }

        ui.separator();

        let Some(active_id) = state.active_node_id else {
            ui.add_space(SP_S);
            notice_banner(
                ui,
                p,
                "Click '+ Open Tab' above (or right-click any QEMU VM / Docker container -> 'In-App Console') to attach an interactive console tab.",
                p.info,
            );
            return;
        };
        let Some(node) = lab.node(active_id) else {
            return;
        };

        let is_docker = node.is_docker_node();
        let running = node_up(qemu, docker, node, state);

        if is_docker && running {
            let _ = docker.ensure_console_session(active_id, &node.name);
        }
        let (conn, lines) = snaps.get(&active_id).cloned().unwrap_or((false, Vec::new()));

        // ---- Active Tab Control Strip ----
        ui.horizontal_wrapped(|ui| {
            if is_docker {
                soft_badge(ui, p, "DOCKER SHELL", p.info);
            } else {
                soft_badge(ui, p, "QEMU SERIAL", p.violet);
            }
            if !running {
                status_dot_pill(ui, p, "Stopped", p.fg_dim, false);
            } else if conn {
                status_dot_pill(ui, p, "Connected", p.accent, true);
            } else {
                status_dot_pill(ui, p, "Connecting…", p.warn, true);
            }
            if running && !is_docker {
                if let Some(gs) = qemu.guest_status(active_id) {
                    crate::ui::ui_kit::guest_readiness_pill(ui, p, &gs);
                }
            }

            if running {
                if subtle_button(ui, p, "Enter", false).on_hover_text("Send a bare Enter/CR to wake login prompt").clicked() {
                    if is_docker {
                        let _ = docker.send_console_bytes(active_id, b"\n");
                    } else {
                        let _ = qemu.send_serial_input(active_id, b"\r");
                    }
                }
                if subtle_button(ui, p, "Ctrl+C", false).on_hover_text("Send interrupt (0x03)").clicked() {
                    if is_docker {
                        let _ = docker.send_console_bytes(active_id, &[0x03]);
                    } else {
                        let _ = qemu.send_serial_input(active_id, &[0x03]);
                    }
                }
                if subtle_button(ui, p, "Clear", false).clicked() {
                    if is_docker {
                        docker.clear_console_output(active_id);
                    } else {
                        qemu.clear_serial_output(active_id);
                    }
                    state.frozen.remove(&active_id);
                }
                if subtle_button(ui, p, "Push ZTP", false)
                    .on_hover_text("Inject configured IPs, gateway, routing & startup script now")
                    .clicked()
                {
                    out_actions.push(RealConsoleAction::PushZtp(active_id));
                }
                if subtle_button(ui, p, "Pop-Out Terminal", false)
                    .on_hover_text("Open this device in your native OS terminal window")
                    .clicked()
                {
                    out_actions.push(RealConsoleAction::PopOutTerminal { node_id: active_id, ssh: false });
                }
            } else if primary_button(ui, p, if is_docker { "Start Container" } else { "Start VM" }).clicked() {
                out_actions.push(RealConsoleAction::StartNode(active_id));
            }
        });

        if !running {
            ui.add_space(SP_S);
            notice_banner(
                ui,
                p,
                &format!(
                    "{} is currently {} — click Start above to boot and attach the integrated console.",
                    node.name,
                    node.state.label()
                ),
                p.warn,
            );
            return;
        }

        // Quick OS-aware command shortcut chips
        ui.add_space(SP_XS);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Quick:").size(10.5).strong().color(p.fg_dim));
            for &cmd in quick_commands_for_node(node) {
                if ui.small_button(cmd).clicked() {
                    send_command_to_real_node(active_id, &node.name, is_docker, cmd, qemu, docker, state);
                }
            }
        });
        ui.add_space(SP_XS);

        // ---- Find / Output tools / Split-Tab Compare Bar ----
        let other_tabs: Vec<u32> = state.tabs.iter().copied().filter(|id| *id != active_id).collect();
        let other = state
            .compare_node_id
            .filter(|id| other_tabs.contains(id))
            .or_else(|| other_tabs.first().copied());
        state.compare_node_id = other;

        let matches = match_indices_of(&lines, &state.filter);
        if !matches.is_empty() {
            state.find_pos %= matches.len();
        } else {
            state.find_pos = 0;
        }
        ui.horizontal_wrapped(|ui| {
            let find = ui.add(
                egui::TextEdit::singleline(&mut state.filter)
                    .hint_text("Find in output…")
                    .desired_width(170.0),
            );
            if find.changed() {
                state.find_pos = matches_last(&lines, &state.filter);
                state.find_jump = true;
            }
            if !state.filter.is_empty() {
                let n = matches.len();
                let label = if n == 0 { "0 matches".to_string() } else { format!("{} / {n}", state.find_pos + 1) };
                ui.label(RichText::new(label).size(11.0).color(if n == 0 { p.warn } else { p.fg_muted }));
                let enter_next = find.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if n > 0 {
                    if ui.small_button("▲").on_hover_text("Previous match").clicked() {
                        state.find_pos = (state.find_pos + n - 1) % n;
                        state.find_jump = true;
                    }
                    if ui.small_button("▼").on_hover_text("Next match").clicked() || enter_next {
                        state.find_pos = (state.find_pos + 1) % n;
                        state.find_jump = true;
                    }
                }
                ui.checkbox(&mut state.only_matches, "Only matches");
                if ui.small_button("×").on_hover_text("Clear search").clicked() {
                    state.filter.clear();
                }
            }
            ui.separator();
            let pause_lbl = if state.paused { "Resume" } else { "Pause" };
            if subtle_button(ui, p, pause_lbl, state.paused)
                .on_hover_text("Freeze the visible output so it can be read while the device keeps printing")
                .clicked()
            {
                state.paused = !state.paused;
                state.frozen.remove(&active_id);
            }
            if subtle_button(ui, p, "Copy", false).on_hover_text("Copy the visible output to the clipboard").clicked() {
                let text: Vec<&str> = lines
                    .iter()
                    .filter(|l| !state.only_matches || line_matches(l, &state.filter))
                    .map(String::as_str)
                    .collect();
                ui.ctx().copy_text(text.join("\n"));
            }
            if subtle_button(ui, p, "Save Log", false).on_hover_text("Save the full buffered output to a log file").clicked() {
                out_actions.push(RealConsoleAction::SaveLog { node_id: active_id, text: lines.join("\n") });
            }
            if other.is_some() {
                ui.separator();
                ui.checkbox(&mut state.split, "Compare tabs");
                if state.split && other_tabs.len() > 1 {
                    let cmp_label = other.and_then(|id| lab.node(id)).map(|n| n.name.as_str()).unwrap_or("Offline");
                    egui::ComboBox::from_id_salt("real_cons_compare_pick")
                        .selected_text(cmp_label)
                        .width(110.0)
                        .show_ui(ui, |ui| {
                            for &tid in &other_tabs {
                                let tname = lab.node(tid).map(|n| n.name.as_str()).unwrap_or("Offline");
                                ui.selectable_value(&mut state.compare_node_id, Some(tid), tname);
                            }
                        });
                }
            }
        });
        if state.paused {
            ui.label(RichText::new("Output paused — the device keeps running. Press Resume to follow live output.").size(11.0).color(p.warn));
        }

        let view = TermView {
            font: state.font_size,
            query: &state.filter,
            only_matches: state.only_matches,
            current: matches.get(state.find_pos).copied(),
            jump: state.find_jump,
        };
        if let Some(other_id) = state.compare_node_id.filter(|_| state.split) {
            let other_docker = lab.node(other_id).is_some_and(|n| n.is_docker_node());
            let other_lines = snaps
                .get(&other_id)
                .map(|s| s.1.clone())
                .unwrap_or_else(|| fetch_lines(qemu, docker, other_id, other_docker).1);
            let other_name = lab.node(other_id).map(|n| n.name.as_str()).unwrap_or("Offline");
            let other_view = TermView { current: None, jump: false, ..view };
            ui.columns(2, |cols| {
                cols[0].small(format!("{} · active", node.name));
                cols[1].small(format!("{other_name} · view only"));
                render_terminal(&mut cols[0], p, active_id, &lines, &view);
                render_terminal(&mut cols[1], p, other_id, &other_lines, &other_view);
            });
        } else {
            render_terminal(ui, p, active_id, &lines, &view);
        }
        state.find_jump = false;
        ui.add_space(SP_XS);

        // ---- Interactive Command Input with History ----
        let running_tabs = state
            .tabs
            .iter()
            .filter(|id| lab.node(**id).is_some_and(|n| node_up(qemu, docker, n, state)))
            .count();
        if running_tabs > 1 {
            ui.checkbox(&mut state.broadcast, format!("Send to all {running_tabs} running tabs"));
        } else {
            state.broadcast = false;
        }
        if state.broadcast {
            notice_banner(ui, p, "Broadcast is on: every command is sent to all running tabs.", p.warn);
        }
        ui.horizontal(|ui| {
            let prompt = if state.broadcast {
                "ALL>".to_string()
            } else if is_docker {
                format!("{}#", node.name)
            } else {
                format!("{}>", node.name)
            };
            ui.label(
                RichText::new(prompt)
                    .monospace()
                    .strong()
                    .color(if state.broadcast { p.warn } else { p.readable_accent(p.primary) }),
            );
            let input_buf = state.inputs.entry(active_id).or_default();
            let resp = ui.add(
                egui::TextEdit::singleline(input_buf)
                    .font(egui::TextStyle::Monospace)
                    .desired_width((ui.available_width() - 68.0).max(80.0))
                    .hint_text("Type command and press Enter (Up/Down for history, empty Enter wakes prompt)…"),
            );
            if resp.has_focus() {
                let hist = state.histories.entry(active_id).or_default();
                let hidx = state.history_idx.entry(active_id).or_insert(None);
                if !hist.is_empty() {
                    if ui.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
                        let next = match *hidx {
                            None => hist.len() - 1,
                            Some(0) => 0,
                            Some(i) => i - 1,
                        };
                        *hidx = Some(next);
                        *state.inputs.entry(active_id).or_default() = hist[next].clone();
                    } else if ui.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
                        match *hidx {
                            Some(i) if i + 1 < hist.len() => {
                                *hidx = Some(i + 1);
                                *state.inputs.entry(active_id).or_default() = hist[i + 1].clone();
                            }
                            Some(_) => {
                                *hidx = None;
                                state.inputs.entry(active_id).or_default().clear();
                            }
                            None => {}
                        }
                    }
                }
            }
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let send_btn = primary_button(ui, p, "Send").clicked();
            if enter || send_btn {
                let cmd = state.inputs.get_mut(&active_id).map(std::mem::take).unwrap_or_default();
                let targets: Vec<u32> = if state.broadcast {
                    state
                        .tabs
                        .iter()
                        .copied()
                        .filter(|id| lab.node(*id).is_some_and(|n| node_up(qemu, docker, n, state)))
                        .collect()
                } else {
                    vec![active_id]
                };
                for id in targets {
                    if let Some(n) = lab.node(id) {
                        send_command_to_real_node(id, &n.name, n.is_docker_node(), &cmd, qemu, docker, state);
                    }
                }
                resp.request_focus();
            }
        });
    });

    state.open = is_open;
    out_actions
}

/// Position of the last match (most recent output), where a new search starts.
fn matches_last(lines: &[String], query: &str) -> usize {
    match_indices_of(lines, query).len().saturating_sub(1)
}

fn send_command_to_real_node(
    node_id: u32,
    node_name: &str,
    is_docker: bool,
    raw_cmd: &str,
    qemu: &QemuRuntimeManager,
    docker: &mut DockerRuntimeManager,
    state: &mut RealConsoleDrawerState,
) {
    let trimmed = raw_cmd.trim();
    if trimmed.eq_ignore_ascii_case("clear") {
        if is_docker {
            docker.clear_console_output(node_id);
        } else {
            qemu.clear_serial_output(node_id);
        }
        state.history_idx.insert(node_id, None);
        return;
    }
    if !trimmed.is_empty() {
        let hist = state.histories.entry(node_id).or_default();
        if hist.last().map(|s| s.as_str()) != Some(trimmed) {
            hist.push(trimmed.to_string());
        }
        state.history_idx.insert(node_id, None);
    }
    if is_docker {
        let _ = docker.send_console_command(node_id, node_name, trimmed);
    } else {
        let line = format!("{trimmed}\r");
        let _ = qemu.send_serial_input(node_id, line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::model::Lab;
    use crate::ui::test_support::run_frames;

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn highlight_segments_cover_the_whole_line() {
        assert_eq!(split_highlight("Interface ether1 UP", "ETHER"), vec![(0, 10, false), (10, 15, true), (15, 19, false)]);
        assert_eq!(split_highlight("abc", ""), vec![(0, 3, false)]);
        assert_eq!(split_highlight("", "x"), vec![(0, 0, false)]);
        assert_eq!(split_highlight("aXbx", "x"), vec![(0, 1, false), (1, 2, true), (2, 3, false), (3, 4, true)]);
    }

    #[test]
    fn highlight_is_safe_on_non_ascii_text() {
        let line = "é router é ROUTER";
        let segs = split_highlight(line, "router");
        let hits: Vec<&str> = segs.iter().filter(|s| s.2).map(|s| &line[s.0..s.1]).collect();
        assert_eq!(hits, vec!["router", "ROUTER"]);
        assert_eq!(segs.iter().map(|s| &line[s.0..s.1]).collect::<String>(), line);
    }

    #[test]
    fn search_finds_matching_lines() {
        let l = lines(&["login:", "Password:", "LOGIN failed", "ok"]);
        assert_eq!(match_indices_of(&l, "login"), vec![0, 2]);
        assert!(match_indices_of(&l, "").is_empty());
        assert!(line_matches("anything", ""));
        assert!(!line_matches("abc", "abd"));
    }

    #[test]
    fn activity_signature_moves_when_a_capped_buffer_scrolls() {
        let a = lines(&["1", "2", "3"]);
        let b = lines(&["2", "3", "4"]); // same length, a new line arrived
        assert_eq!(a.len(), b.len());
        assert_ne!(activity_signature(&a), activity_signature(&b));
        assert_eq!(activity_signature(&a), activity_signature(&a.clone()));
    }

    fn console_lab() -> Lab {
        let mut lab = Lab::empty("c".into(), "Console".into(), String::new());
        lab.mode = LabMode::RealQemu;
        lab.add_node("R1".into(), NodeKind::Router, 0., 0., 2, 256, 1);
        lab.add_node("R2".into(), NodeKind::Router, 0., 0., 2, 256, 1);
        let srv = lab.add_node("SRV1".into(), NodeKind::Server, 0., 0., 1, 128, 1);
        lab.node_mut(srv).unwrap().docker_image = Some("labing/server:latest".into());
        lab
    }

    #[test]
    fn console_window_renders_at_any_size_without_panicking() {
        let lab = console_lab();
        let p = ThemePalette::for_mode(crate::domain::model::ThemeMode::Night);
        let qemu = QemuRuntimeManager::new();
        let mut docker = DockerRuntimeManager::new(std::env::temp_dir().join("labing-console-test"));
        for (w, h) in [(640.0, 480.0), (1280.0, 800.0), (2560.0, 1440.0)] {
            for maximized in [false, true] {
                let mut state = RealConsoleDrawerState::default();
                state.open_tab(1);
                state.open_tab(2);
                state.open_tab(3);
                state.maximized = maximized;
                state.filter = "login".into();
                state.paused = true;
                run_frames(w, h, 3, |ctx| {
                    let _ = render_real_console_window(ctx, &p, &lab, &qemu, &mut docker, &mut state);
                });
                assert!(state.open, "console stays open at {w}x{h}");
            }
        }
    }

    #[test]
    fn live_console_ui_renders_find_bar_compare_and_broadcast() {
        let lab = console_lab();
        let p = ThemePalette::for_mode(crate::domain::model::ThemeMode::Day);
        let qemu = QemuRuntimeManager::new();
        let mut docker = DockerRuntimeManager::new(std::env::temp_dir().join("labing-console-test"));
        for (w, h) in [(640.0, 480.0), (1280.0, 800.0), (2560.0, 1440.0)] {
            for maximized in [false, true] {
                let mut state = RealConsoleDrawerState::default();
                state.force_up = true;
                state.open_tab(1);
                state.open_tab(2); // two VMs; the Docker node is left out so no container session is attached
                state.split = true;
                state.broadcast = true;
                state.maximized = maximized;
                state.filter = "login".into();
                state.only_matches = true;
                run_frames(w, h, 3, |ctx| {
                    let acts = render_real_console_window(ctx, &p, &lab, &qemu, &mut docker, &mut state);
                    assert!(acts.is_empty());
                });
                assert!(state.open && state.broadcast, "broadcast stays on while two tabs are up at {w}x{h}");
            }
        }
    }
}
