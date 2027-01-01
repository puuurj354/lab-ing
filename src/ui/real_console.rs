//! Integrated Multi-Tab Console Drawer for Live Real QEMU VMs and Docker Containers.
//!
//! Connects directly to each QEMU VM's live TCP serial session (`QemuRuntimeManager`) and each
//! Docker container's interactive `docker exec -i` shell (`DockerRuntimeManager`) inside a single
//! tabbed floating window, while preserving one-click Pop-Out to the user's native OS terminal.

use crate::domain::model::{Lab, LabMode, Node, NodeKind, NodeState};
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
    pub split: bool,
    pub compare_node_id: Option<u32>,
    pub font_size: f32,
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
            split: false,
            compare_node_id: None,
            font_size: 12.0,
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
    }
}

#[derive(Debug, Clone)]
pub enum RealConsoleAction {
    PopOutTerminal { node_id: u32, ssh: bool },
    PushZtp(u32),
    StartNode(u32),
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
    if state
        .active_node_id
        .is_none_or(|id| !state.tabs.contains(&id))
    {
        state.active_node_id = state.tabs.first().copied();
    }

    let mut is_open = state.open;
    let tab_count = state.tabs.len();
    let title = if tab_count == 0 {
        "Integrated Console — Real QEMU & Docker".to_string()
    } else {
        format!("Integrated Console ({tab_count} tab)")
    };

    egui::Window::new(title)
        .id(egui::Id::new("labing_real_console_tabs_win"))
        .open(&mut is_open)
        .collapsible(false)
        .default_size([740.0, 440.0])
        .min_size([520.0, 300.0])
        .resizable(true)
        .show(ctx, |ui| {
            // ---- Top Tab Bar + "+ Open Node" Picker + Font Size Controls ----
            let mut tab_to_close: Option<u32> = None;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                for &nid in &state.tabs {
                    let Some(node) = lab.node(nid) else {
                        continue;
                    };
                    let active = state.active_node_id == Some(nid);
                    let running = if node.is_docker_node() {
                        docker.is_running(nid)
                    } else {
                        qemu.is_running(nid)
                    };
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
                                let (dr, _) =
                                    ui.allocate_exact_size(Vec2::splat(7.0), egui::Sense::hover());
                                ui.painter().circle_filled(
                                    dr.center(),
                                    3.2,
                                    if running { p.accent } else { p.fg_dim },
                                );
                                let lbl = format!("{} [{}]", node.name, kind_tag);
                                let resp = ui.add(
                                    egui::Button::new(
                                        RichText::new(lbl)
                                            .size(11.5)
                                            .strong()
                                            .color(if active { p.fg } else { p.fg_muted }),
                                    )
                                    .frame(false),
                                );
                                if resp.clicked() {
                                    state.active_node_id = Some(nid);
                                }
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("×").size(12.0).color(p.fg_dim),
                                        )
                                        .frame(false),
                                    )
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
                    RichText::new("+ Open Tab")
                        .size(11.5)
                        .strong()
                        .color(p.readable_accent(p.primary)),
                    |ui| {
                        ui.set_min_width(210.0);
                        let mut any = false;
                        for n in &lab.nodes {
                            let eligible = n.is_docker_node() || QemuRuntimeManager::is_vm_node(n);
                            if !eligible {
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
                                .selectable_label(
                                    state.active_node_id == Some(n.id),
                                    format!("{} ({tag} · {st})", n.name),
                                )
                                .clicked()
                            {
                                state.open_tab(n.id);
                                ui.close_menu();
                            }
                        }
                        if !any {
                            ui.label(
                                RichText::new("No QEMU VMs or Docker containers in this lab.")
                                    .size(11.0)
                                    .color(p.fg_dim),
                            );
                        }
                    },
                );

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .small_button("A+")
                        .on_hover_text("Increase terminal font")
                        .clicked()
                    {
                        state.font_size = (state.font_size + 1.0).min(18.0);
                    }
                    if ui
                        .small_button("A-")
                        .on_hover_text("Decrease terminal font")
                        .clicked()
                    {
                        state.font_size = (state.font_size - 1.0).max(9.5);
                    }
                });
            });

            if let Some(cid) = tab_to_close {
                docker.close_console_session(cid);
                state.close_tab(cid);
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
            let running = if is_docker {
                docker.is_running(active_id)
            } else {
                qemu.is_running(active_id)
            };

            if is_docker && running {
                let _ = docker.ensure_console_session(active_id, &node.name);
            }

            // ---- Active Tab Control Strip ----
            ui.horizontal_wrapped(|ui| {
                if is_docker {
                    soft_badge(ui, p, "DOCKER SHELL", p.info);
                } else {
                    soft_badge(ui, p, "QEMU SERIAL", p.violet);
                }
                let (conn, lines) = if is_docker {
                    docker
                        .console_lines_snapshot(active_id)
                        .unwrap_or((false, Vec::new()))
                } else {
                    qemu.serial_lines_snapshot(active_id)
                        .unwrap_or((false, Vec::new()))
                };
                if !running {
                    status_dot_pill(ui, p, "Stopped", p.fg_dim, false);
                } else if conn {
                    status_dot_pill(ui, p, "Connected", p.accent, true);
                } else {
                    status_dot_pill(ui, p, "Connecting…", p.warn, true);
                }

                if running {
                    if subtle_button(ui, p, "Enter", false)
                        .on_hover_text("Send a bare Enter/CR to wake login prompt")
                        .clicked()
                    {
                        if is_docker {
                            let _ = docker.send_console_bytes(active_id, b"\n");
                        } else {
                            let _ = qemu.send_serial_input(active_id, b"\r");
                        }
                    }
                    if subtle_button(ui, p, "Ctrl+C", false)
                        .on_hover_text("Send interrupt (0x03)")
                        .clicked()
                    {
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
                        out_actions.push(RealConsoleAction::PopOutTerminal {
                            node_id: active_id,
                            ssh: false,
                        });
                    }
                } else if primary_button(
                    ui,
                    p,
                    if is_docker {
                        "Start Container"
                    } else {
                        "Start VM"
                    },
                )
                .clicked()
                {
                    out_actions.push(RealConsoleAction::StartNode(active_id));
                }

                // Quick OS-aware command chips when running
                if running {
                    ui.end_row();
                }

                // Keep `lines` in scope by rendering terminal right below
                ui.add_space(0.0);
                let _ = lines;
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
                        send_command_to_real_node(
                            active_id,
                            &node.name,
                            is_docker,
                            cmd,
                            qemu,
                            docker,
                            state,
                        );
                    }
                }
            });
            ui.add_space(SP_XS);

            let (_, lines) = if is_docker {
                docker
                    .console_lines_snapshot(active_id)
                    .unwrap_or((false, Vec::new()))
            } else {
                qemu.serial_lines_snapshot(active_id)
                    .unwrap_or((false, Vec::new()))
            };

            // ---- Output Filter & Split-Tab Compare Bar ----
            let other_tabs: Vec<u32> = state
                .tabs
                .iter()
                .copied()
                .filter(|id| *id != active_id)
                .collect();
            let other = state
                .compare_node_id
                .filter(|id| other_tabs.contains(id))
                .or_else(|| other_tabs.first().copied());
            state.compare_node_id = other;

            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.filter)
                        .hint_text("Search output…")
                        .desired_width(180.0),
                );
                if !state.filter.is_empty() && ui.small_button("×").on_hover_text("Clear filter").clicked() {
                    state.filter.clear();
                }
                if other.is_some() {
                    ui.checkbox(&mut state.split, "Compare tabs");
                    if state.split && other_tabs.len() > 1 {
                        let cmp_label = other
                            .and_then(|id| lab.node(id))
                            .map(|n| n.name.as_str())
                            .unwrap_or("Offline");
                        egui::ComboBox::from_id_salt("real_cons_compare_pick")
                            .selected_text(cmp_label)
                            .width(110.0)
                            .show_ui(ui, |ui| {
                                for &tid in &other_tabs {
                                    let tname = lab
                                        .node(tid)
                                        .map(|n| n.name.as_str())
                                        .unwrap_or("Offline");
                                    ui.selectable_value(&mut state.compare_node_id, Some(tid), tname);
                                }
                            });
                    }
                }
            });
            let filter = state.filter.to_lowercase();
            let render_viewport = |ui: &mut egui::Ui, id: u32, lines: &[String]| {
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
                                        RichText::new(
                                            "Waiting for console output… press Enter to wake the prompt.",
                                        )
                                        .monospace()
                                        .size(state.font_size)
                                        .color(p.fg_dim),
                                    );
                                } else {
                                    let mut matched = 0usize;
                                    for line in lines.iter().filter(|s| {
                                        filter.is_empty() || s.to_lowercase().contains(&filter)
                                    }) {
                                        matched += 1;
                                        let col = if line.starts_with("[Lab-ing")
                                            || line.starts_with("$ ")
                                        {
                                            p.term_prompt
                                        } else if line.contains("error")
                                            || line.contains("Error")
                                            || line.contains("failed")
                                        {
                                            Color32::from_rgb(0xFB, 0x71, 0x85)
                                        } else {
                                            p.term_fg
                                        };
                                        ui.label(
                                            RichText::new(line)
                                                .monospace()
                                                .size(state.font_size)
                                                .color(col),
                                        );
                                    }
                                    if matched == 0 {
                                        ui.label(
                                            RichText::new(format!(
                                                "No lines match '{}' ({} total lines).",
                                                state.filter,
                                                lines.len()
                                            ))
                                            .monospace()
                                            .size(state.font_size)
                                            .color(p.fg_dim),
                                        );
                                    }
                                }
                            });
                    });
            };
            if let Some(other_id) = state.compare_node_id.filter(|_| state.split) {
                let other_lines = qemu
                    .serial_lines_snapshot(other_id)
                    .or_else(|| docker.console_lines_snapshot(other_id))
                    .unwrap_or_default()
                    .1;
                let other_name = lab
                    .node(other_id)
                    .map(|n| n.name.as_str())
                    .unwrap_or("Offline");
                ui.columns(2, |cols| {
                    cols[0].small(format!("{} · active", node.name));
                    cols[1].small(format!("{other_name} · view only"));
                    render_viewport(&mut cols[0], active_id, &lines);
                    render_viewport(&mut cols[1], other_id, &other_lines);
                });
            } else {
                render_viewport(ui, active_id, &lines);
            }
            ui.add_space(SP_XS);

            // ---- Interactive Command Input with History ----
            ui.horizontal(|ui| {
                let prompt = if is_docker {
                    format!("{}#", node.name)
                } else {
                    format!("{}>", node.name)
                };
                ui.label(
                    RichText::new(prompt)
                        .monospace()
                        .strong()
                        .color(p.readable_accent(p.primary)),
                );
                let input_buf = state.inputs.entry(active_id).or_default();
                let resp = ui.add(
                    egui::TextEdit::singleline(input_buf)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(ui.available_width() - 68.0)
                        .hint_text(
                            "Type command and press Enter (Up/Down for history, empty Enter wakes prompt)…",
                        ),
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
                                    *state.inputs.entry(active_id).or_default() =
                                        hist[i + 1].clone();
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
                    let cmd = state
                        .inputs
                        .get_mut(&active_id)
                        .map(std::mem::take)
                        .unwrap_or_default();
                    send_command_to_real_node(
                        active_id,
                        &node.name,
                        is_docker,
                        &cmd,
                        qemu,
                        docker,
                        state,
                    );
                    resp.request_focus();
                }
            });
        });

    state.open = is_open;
    if node_is_stopped_helper(lab, state.active_node_id) {
        // No-op helper guard kept clean
    }
    out_actions
}

fn node_is_stopped_helper(lab: &Lab, active_id: Option<u32>) -> bool {
    active_id
        .and_then(|id| lab.node(id))
        .is_some_and(|n| n.state == NodeState::Stopped)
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
