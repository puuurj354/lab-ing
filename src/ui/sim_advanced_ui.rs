//! Simulation-mode Network Engineering Studio Windows:
//! 1. Packet Flow Debugger & Firewall ACL Editor (`PacketFlowWindowState`)
//! 2. Network Services Console: DHCP Leases, Internal DNS & BGP Multi-AS (`NetServicesWindowState`)

use crate::domain::model::{
    BgpNeighbor, DnsRecord, FirewallAction, FirewallProto, FirewallRule, Lab, NodeKind,
    PacketFlowReport, PacketProto,
};
use crate::domain::sim::{
    compute_routing_summary, parse_ipv4, release_dhcp_lease, renew_all_dhcp_clients,
    resolve_dns_for_node, run_pc_dhcp, trace_packet_flow, Ipv4Cidr,
};
use crate::ui::theme::{danger_button, primary_button, soft_badge, subtle_button, ThemePalette};
use crate::ui::ui_kit::{caption, notice_banner, section_heading};
use egui::{CornerRadius, Margin, RichText, Stroke};

// =============================================================================
// 1. PACKET FLOW DEBUGGER & FIREWALL ACL WINDOW
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketFlowTab {
    Debugger,
    FirewallAcls,
}

pub struct PacketFlowWindowState {
    pub open: bool,
    pub tab: PacketFlowTab,
    pub src_node_id: Option<u32>,
    pub target_input: String,
    pub proto: PacketProto,
    pub dst_port_input: String,
    pub last_report: Option<PacketFlowReport>,
    // Firewall ACL editor state
    pub acl_node_id: Option<u32>,
    pub new_action: FirewallAction,
    pub new_proto: FirewallProto,
    pub new_src_cidr: String,
    pub new_dst_cidr: String,
    pub new_dst_port: String,
    pub new_comment: String,
    pub acl_error: Option<String>,
}

impl Default for PacketFlowWindowState {
    fn default() -> Self {
        Self {
            open: false,
            tab: PacketFlowTab::Debugger,
            src_node_id: None,
            target_input: String::new(),
            proto: PacketProto::Tcp,
            dst_port_input: "80".to_string(),
            last_report: None,
            acl_node_id: None,
            new_action: FirewallAction::Deny,
            new_proto: FirewallProto::Tcp,
            new_src_cidr: String::new(),
            new_dst_cidr: String::new(),
            new_dst_port: "22".to_string(),
            new_comment: String::new(),
            acl_error: None,
        }
    }
}

impl PacketFlowWindowState {
    pub fn reset_for_lab_switch(&mut self) {
        self.src_node_id = None;
        self.acl_node_id = None;
        self.last_report = None;
        self.acl_error = None;
    }
}

/// Renders the Packet Flow Debugger & Firewall ACL window.
/// Returns `(mutated_lab, highlight_path_links)`.
pub fn render_packet_flow_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    st: &mut PacketFlowWindowState,
    toast: &mut Option<String>,
) -> (bool, Option<Vec<u32>>) {
    if !st.open {
        return (false, None);
    }
    let mut mutated = false;
    let mut highlight_links: Option<Vec<u32>> = None;
    let mut is_open = st.open;

    egui::Window::new("Packet Flow Debugger & Firewall ACL")
        .id(egui::Id::new("packet_flow_debugger_win"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(true)
        .default_size([690.0, 520.0])
        .min_width(540.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                if subtle_button(ui, p, "Debugger", st.tab == PacketFlowTab::Debugger).clicked() {
                    st.tab = PacketFlowTab::Debugger;
                }
                if subtle_button(ui, p, "Firewall ACLs", st.tab == PacketFlowTab::FirewallAcls).clicked() {
                    st.tab = PacketFlowTab::FirewallAcls;
                }
            });
            ui.separator();

            match st.tab {
                PacketFlowTab::Debugger => {
                    highlight_links = render_debugger_tab(ui, p, lab, st);
                }
                PacketFlowTab::FirewallAcls => {
                    if render_firewall_acls_tab(ui, p, lab, st, toast) {
                        mutated = true;
                    }
                }
            }
        });

    if !is_open {
        st.open = false;
    }
    (mutated, highlight_links)
}

fn render_debugger_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &Lab,
    st: &mut PacketFlowWindowState,
) -> Option<Vec<u32>> {
    let mut highlight_links = None;
    let l3_nodes: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| !n.kind.is_l2_transparent() && n.kind != NodeKind::Internet)
        .map(|n| (n.id, format!("{} ({})", n.name, n.kind.label())))
        .collect();

    if st.src_node_id.is_none_or(|id| !l3_nodes.iter().any(|(nid, _)| *nid == id)) {
        st.src_node_id = l3_nodes.first().map(|(id, _)| *id);
    }

    let mut run_trace = false;
    egui::Frame::new()
        .fill(p.bg_elev_2)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            egui::Grid::new("pflow_form").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                ui.label("Source Node:");
                let cur_src_lbl = st
                    .src_node_id
                    .and_then(|id| l3_nodes.iter().find(|(nid, _)| *nid == id))
                    .map(|(_, l)| l.clone())
                    .unwrap_or_else(|| "Select source…".to_string());
                egui::ComboBox::from_id_salt("pflow_src")
                    .selected_text(cur_src_lbl)
                    .width(240.0)
                    .show_ui(ui, |ui| {
                        for (nid, lbl) in &l3_nodes {
                            ui.selectable_value(&mut st.src_node_id, Some(*nid), lbl);
                        }
                    });
                ui.end_row();

                ui.label("Target (IP / DNS / Node):");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut st.target_input)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("e.g. 10.10.20.10 or app.corp.local")
                            .desired_width(230.0),
                    );
                    egui::ComboBox::from_id_salt("pflow_quick_tgt")
                        .selected_text("Pick…")
                        .width(86.0)
                        .show_ui(ui, |ui| {
                            for n in &lab.nodes {
                                if n.kind.is_l2_transparent() {
                                    continue;
                                }
                                if ui.selectable_label(false, &n.name).clicked() {
                                    st.target_input = n.name.clone();
                                }
                            }
                        });
                });
                ui.end_row();

                ui.label("Protocol & Port:");
                ui.horizontal_wrapped(|ui| {
                    for proto in [PacketProto::Icmp, PacketProto::Tcp, PacketProto::Udp] {
                        if subtle_button(ui, p, proto.label(), st.proto == proto).clicked() {
                            st.proto = proto;
                        }
                    }
                    if st.proto != PacketProto::Icmp {
                        ui.label("Port:");
                        ui.add(
                            egui::TextEdit::singleline(&mut st.dst_port_input)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(58.0),
                        );
                        for quick in ["80", "443", "22", "53", "445", "9100"] {
                            if subtle_button(ui, p, quick, st.dst_port_input.trim() == quick).clicked() {
                                st.dst_port_input = quick.to_string();
                            }
                        }
                    }
                });
                ui.end_row();
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if primary_button(ui, p, "Trace Packet Flow").clicked() {
                    run_trace = true;
                }
                if let Some(rep) = &st.last_report {
                    if !rep.path_links.is_empty() && subtle_button(ui, p, "Highlight Path", false).clicked() {
                        highlight_links = Some(rep.path_links.clone());
                    }
                }
            });
        });

    if run_trace {
        if let Some(src_id) = st.src_node_id {
            let port = if st.proto == PacketProto::Icmp {
                None
            } else {
                st.dst_port_input.trim().parse::<u16>().ok()
            };
            let rep = trace_packet_flow(lab, src_id, &st.target_input, st.proto, port);
            if !rep.path_links.is_empty() {
                highlight_links = Some(rep.path_links.clone());
            }
            st.last_report = Some(rep);
        }
    }

    ui.add_space(8.0);
    if let Some(rep) = &st.last_report {
        let banner_col = if rep.delivered && rep.reverse_ok {
            p.accent
        } else if rep.delivered {
            p.warn
        } else {
            p.danger
        };
        notice_banner(
            ui,
            p,
            &format!("{} — {}", rep.verdict_title, rep.verdict_detail),
            banner_col,
        );
        ui.add_space(3.0);
        caption(
            ui,
            p,
            &format!(
                "Flow: {} ({}) -> {} ({})  \u{00b7}  {}{}  \u{00b7}  Total {:.1} ms",
                rep.src_name,
                rep.src_ip,
                rep.raw_target,
                rep.resolved_ip.as_deref().unwrap_or("unresolved"),
                rep.proto.label(),
                rep.dst_port.map(|pt| format!("/{pt}")).unwrap_or_default(),
                rep.total_rtt_ms
            ),
        );
        ui.add_space(6.0);
        egui::ScrollArea::vertical()
            .id_salt("pflow_steps_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for step in &rep.steps {
                    let stage_col = if step.is_drop {
                        p.danger
                    } else {
                        match step.stage.as_str() {
                            "DNS" => p.info,
                            "L2 Switch" => p.violet,
                            "Firewall ACL" => p.warn,
                            "NAT" => p.primary,
                            "Deliver" => p.accent,
                            _ => p.fg_muted,
                        }
                    };
                    egui::Frame::new()
                        .fill(p.bg_elev_2)
                        .stroke(Stroke::new(
                            1.0_f32,
                            if step.is_drop { p.danger } else { p.border },
                        ))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width() - 6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!("#{}", step.hop_index))
                                        .monospace()
                                        .size(11.0)
                                        .color(p.fg_dim),
                                );
                                soft_badge(ui, p, &step.stage, stage_col);
                                ui.label(RichText::new(&step.node_name).strong().color(p.fg));
                                ui.label(RichText::new(&step.detail).size(11.5).color(p.fg_muted));
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(format!("{:.1} ms", step.rtt_ms))
                                            .monospace()
                                            .size(10.5)
                                            .color(p.fg_dim),
                                    );
                                });
                            });
                            if step.route_info.is_some() || step.acl_verdict.is_some() || step.nat_note.is_some() {
                                ui.horizontal_wrapped(|ui| {
                                    if let Some(ri) = &step.route_info {
                                        soft_badge(ui, p, ri, p.primary);
                                    }
                                    if let Some(av) = &step.acl_verdict {
                                        let acol = if av.is_allowed() { p.accent } else { p.danger };
                                        soft_badge(ui, p, &av.summary(), acol);
                                    }
                                    if let Some(nn) = &step.nat_note {
                                        soft_badge(ui, p, nn, p.info);
                                    }
                                });
                            }
                        });
                    ui.add_space(4.0);
                }
            });
    } else {
        caption(ui, p, "Pick a source node, target (IP, DNS name, or device), protocol/port, and click Trace Packet Flow.");
    }
    highlight_links
}

fn render_firewall_acls_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    st: &mut PacketFlowWindowState,
    toast: &mut Option<String>,
) -> bool {
    let mut mutated = false;
    let acl_nodes: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| n.kind.is_l3_router() || matches!(n.kind, NodeKind::Server | NodeKind::Proxmox))
        .map(|n| (n.id, format!("{} ({})", n.name, n.kind.label())))
        .collect();
    if acl_nodes.is_empty() {
        caption(ui, p, "Add a Router, Firewall, or Server to configure Firewall ACL rules.");
        return false;
    }
    if st.acl_node_id.is_none_or(|id| !acl_nodes.iter().any(|(nid, _)| *nid == id)) {
        st.acl_node_id = acl_nodes.first().map(|(id, _)| *id);
    }

    let Some(nid) = st.acl_node_id else {
        return false;
    };
    let cur_node_lbl = acl_nodes
        .iter()
        .find(|(id, _)| *id == nid)
        .map(|(_, l)| l.clone())
        .unwrap_or_default();

    ui.horizontal(|ui| {
        ui.label("Device:");
        egui::ComboBox::from_id_salt("acl_node_sel")
            .selected_text(cur_node_lbl)
            .width(230.0)
            .show_ui(ui, |ui| {
                for (id, lbl) in &acl_nodes {
                    ui.selectable_value(&mut st.acl_node_id, Some(*id), lbl);
                }
            });
        if let Some(n) = lab.node_mut(nid) {
            let mut drop_pol = n.firewall_default_drop;
            if ui.checkbox(&mut drop_pol, "Default Drop (Whitelist mode)").changed() {
                n.firewall_default_drop = drop_pol;
                mutated = true;
            }
        }
    });

    ui.add_space(6.0);
    let mut swap_req: Option<(usize, usize)> = None;
    let mut delete_idx: Option<usize> = None;

    egui::ScrollArea::vertical()
        .id_salt("acl_rules_scroll")
        .max_height(240.0)
        .show(ui, |ui| {
            if let Some(n) = lab.node_mut(nid) {
                let len = n.firewall_rules.len();
                if len == 0 {
                    caption(
                        ui,
                        p,
                        if n.firewall_default_drop {
                            "No rules configured — all forwarded traffic is DROPPED by default policy."
                        } else {
                            "No rules configured — all traffic is implicitly ALLOWED."
                        },
                    );
                } else {
                    egui::Grid::new("acl_rules_grid")
                        .striped(true)
                        .spacing([8.0, 4.0])
                        .show(ui, |ui| {
                            for h in ["EN", "ID", "ACT", "PROTO", "SRC", "DST", "PORT", "COMMENT", ""] {
                                ui.label(RichText::new(h).size(9.5).strong().color(p.fg_dim));
                            }
                            ui.end_row();
                            for (idx, r) in n.firewall_rules.iter_mut().enumerate() {
                                if ui.checkbox(&mut r.enabled, "").changed() {
                                    mutated = true;
                                }
                                ui.label(RichText::new(format!("#{}", r.id)).monospace().size(11.0));
                                let act_col = if r.action == FirewallAction::Allow {
                                    p.accent
                                } else {
                                    p.danger
                                };
                                soft_badge(ui, p, r.action.label(), act_col);
                                ui.label(RichText::new(r.protocol.label()).monospace().size(11.0));
                                ui.label(
                                    RichText::new(r.src_cidr.as_deref().unwrap_or("any"))
                                        .monospace()
                                        .size(11.0),
                                );
                                ui.label(
                                    RichText::new(r.dst_cidr.as_deref().unwrap_or("any"))
                                        .monospace()
                                        .size(11.0),
                                );
                                ui.label(
                                    RichText::new(
                                        r.dst_port.map(|v| v.to_string()).unwrap_or_else(|| "any".into()),
                                    )
                                    .monospace()
                                    .size(11.0),
                                );
                                ui.label(RichText::new(&r.comment).size(11.0).color(p.fg_muted));
                                ui.horizontal(|ui| {
                                    if idx > 0 && ui.small_button("^").clicked() {
                                        swap_req = Some((idx, idx - 1));
                                    }
                                    if idx + 1 < len && ui.small_button("v").clicked() {
                                        swap_req = Some((idx, idx + 1));
                                    }
                                    if ui.small_button("x").clicked() {
                                        delete_idx = Some(idx);
                                    }
                                });
                                ui.end_row();
                            }
                        });
                }
            }
        });

    if let Some((a, b)) = swap_req {
        if let Some(n) = lab.node_mut(nid) {
            n.firewall_rules.swap(a, b);
            mutated = true;
        }
    }
    if let Some(idx) = delete_idx {
        if let Some(n) = lab.node_mut(nid) {
            n.firewall_rules.remove(idx);
            mutated = true;
        }
    }

    section_heading(ui, p, "ADD RULE");
    let mut add_clicked = false;
    egui::Grid::new("acl_add_grid").num_columns(2).spacing([10.0, 5.0]).show(ui, |ui| {
        ui.label("Action / Proto:");
        ui.horizontal(|ui| {
            for a in [FirewallAction::Allow, FirewallAction::Deny] {
                if subtle_button(ui, p, a.label(), st.new_action == a).clicked() {
                    st.new_action = a;
                }
            }
            ui.add_space(6.0);
            for pr in [
                FirewallProto::Any,
                FirewallProto::Icmp,
                FirewallProto::Tcp,
                FirewallProto::Udp,
            ] {
                if subtle_button(ui, p, pr.label(), st.new_proto == pr).clicked() {
                    st.new_proto = pr;
                }
            }
        });
        ui.end_row();

        ui.label("Src / Dst CIDR:");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut st.new_src_cidr)
                    .hint_text("any (e.g. 192.168.10.0/24)")
                    .desired_width(165.0),
            );
            ui.label("->");
            ui.add(
                egui::TextEdit::singleline(&mut st.new_dst_cidr)
                    .hint_text("any (e.g. 10.10.20.0/24)")
                    .desired_width(165.0),
            );
        });
        ui.end_row();

        ui.label("Dst Port / Note:");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut st.new_dst_port)
                    .hint_text("any")
                    .desired_width(72.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut st.new_comment)
                    .hint_text("Comment (e.g. Block SSH)")
                    .desired_width(270.0),
            );
        });
        ui.end_row();
    });
    if let Some(err) = &st.acl_error {
        ui.add_space(4.0);
        notice_banner(ui, p, err, p.danger);
    }
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        if primary_button(ui, p, "+ Add Rule").clicked() {
            add_clicked = true;
        }
        if danger_button(ui, p, "Clear All Rules").clicked() {
            if let Some(n) = lab.node_mut(nid) {
                n.firewall_rules.clear();
                mutated = true;
                *toast = Some("Cleared all firewall rules".to_string());
            }
        }
    });

    if add_clicked {
        let src_ok = st.new_src_cidr.trim().is_empty() || Ipv4Cidr::parse(&st.new_src_cidr).is_some();
        let dst_ok = st.new_dst_cidr.trim().is_empty() || Ipv4Cidr::parse(&st.new_dst_cidr).is_some();
        let port_opt = if st.new_dst_port.trim().is_empty() {
            Ok(None)
        } else {
            st.new_dst_port
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .map(Some)
                .ok_or(())
        };
        if !src_ok || !dst_ok {
            st.acl_error = Some("Invalid CIDR format (use e.g. 10.10.0.0/24 or leave blank for any).".to_string());
        } else if port_opt.is_err() {
            st.acl_error = Some("Invalid port (use 1-65535 or leave blank for any).".to_string());
        } else {
            st.acl_error = None;
            let dst_port = port_opt.unwrap_or(None);
            if let Some(n) = lab.node_mut(nid) {
                let next_id = n.firewall_rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;
                n.firewall_rules.push(FirewallRule {
                    id: next_id,
                    enabled: true,
                    action: st.new_action,
                    protocol: st.new_proto,
                    src_cidr: (!st.new_src_cidr.trim().is_empty()).then(|| st.new_src_cidr.trim().to_string()),
                    dst_cidr: (!st.new_dst_cidr.trim().is_empty()).then(|| st.new_dst_cidr.trim().to_string()),
                    dst_port,
                    comment: st.new_comment.trim().to_string(),
                });
                st.new_comment.clear();
                mutated = true;
                *toast = Some(format!("Added firewall rule #{next_id} on {}", n.name));
            }
        }
    }

    mutated
}

// =============================================================================
// 2. NETWORK SERVICES WINDOW (DHCP LEASES, INTERNAL DNS, BGP MULTI-AS)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetServicesTab {
    Dhcp,
    Dns,
    Bgp,
}

pub struct NetServicesWindowState {
    pub open: bool,
    pub tab: NetServicesTab,
    pub selected_node_id: Option<u32>,
    // DHCP
    pub pool_start: String,
    pub pool_end: String,
    pub pool_dns: String,
    pub pool_lease_sec: u32,
    pub dhcp_log: Vec<String>,
    pub loaded_dhcp_node: Option<u32>,
    // DNS
    pub new_dns_host: String,
    pub new_dns_val: String,
    pub new_dns_type: String,
    pub nslookup_src_id: Option<u32>,
    pub nslookup_query: String,
    pub nslookup_output: Vec<String>,
    // BGP
    pub bgp_as_input: String,
    pub bgp_rid_input: String,
    pub loaded_bgp_node: Option<u32>,
    pub new_bgp_peer_ip: String,
    pub new_bgp_remote_as: String,
    pub new_bgp_lp: String,
    pub new_bgp_med: String,
    pub new_bgp_net: String,
    pub bgp_error: Option<String>,
}

impl Default for NetServicesWindowState {
    fn default() -> Self {
        Self {
            open: false,
            tab: NetServicesTab::Dhcp,
            selected_node_id: None,
            pool_start: String::new(),
            pool_end: String::new(),
            pool_dns: String::new(),
            pool_lease_sec: 3600,
            dhcp_log: Vec::new(),
            loaded_dhcp_node: None,
            new_dns_host: String::new(),
            new_dns_val: String::new(),
            new_dns_type: "A".to_string(),
            nslookup_src_id: None,
            nslookup_query: String::new(),
            nslookup_output: Vec::new(),
            bgp_as_input: String::new(),
            bgp_rid_input: String::new(),
            loaded_bgp_node: None,
            new_bgp_peer_ip: String::new(),
            new_bgp_remote_as: String::new(),
            new_bgp_lp: "100".to_string(),
            new_bgp_med: "0".to_string(),
            new_bgp_net: String::new(),
            bgp_error: None,
        }
    }
}

impl NetServicesWindowState {
    pub fn reset_for_lab_switch(&mut self) {
        self.selected_node_id = None;
        self.loaded_dhcp_node = None;
        self.loaded_bgp_node = None;
        self.nslookup_src_id = None;
        self.dhcp_log.clear();
        self.nslookup_output.clear();
        self.bgp_error = None;
    }
}

/// Renders the DHCP Leases, Internal DNS, and BGP Multi-AS studio window.
/// Returns `true` if `lab` was mutated.
pub fn render_net_services_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    st: &mut NetServicesWindowState,
    toast: &mut Option<String>,
) -> bool {
    if !st.open {
        return false;
    }
    let mut mutated = false;
    let mut is_open = st.open;

    egui::Window::new("Network Services — DHCP / DNS / BGP")
        .id(egui::Id::new("net_services_studio_win"))
        .open(&mut is_open)
        .collapsible(false)
        .resizable(true)
        .default_size([720.0, 540.0])
        .min_width(560.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                if subtle_button(ui, p, "DHCP Leases", st.tab == NetServicesTab::Dhcp).clicked() {
                    st.tab = NetServicesTab::Dhcp;
                }
                if subtle_button(ui, p, "Internal DNS", st.tab == NetServicesTab::Dns).clicked() {
                    st.tab = NetServicesTab::Dns;
                }
                if subtle_button(ui, p, "BGP Multi-AS", st.tab == NetServicesTab::Bgp).clicked() {
                    st.tab = NetServicesTab::Bgp;
                }
            });
            ui.separator();

            egui::ScrollArea::vertical()
                .id_salt("net_srv_body")
                .auto_shrink([false, false])
                .show(ui, |ui| match st.tab {
                    NetServicesTab::Dhcp => {
                        if render_dhcp_tab(ui, p, lab, st, toast) {
                            mutated = true;
                        }
                    }
                    NetServicesTab::Dns => {
                        if render_dns_tab(ui, p, lab, st, toast) {
                            mutated = true;
                        }
                    }
                    NetServicesTab::Bgp => {
                        if render_bgp_tab(ui, p, lab, st, toast) {
                            mutated = true;
                        }
                    }
                });
        });

    if !is_open {
        st.open = false;
    }
    mutated
}

fn render_dhcp_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    st: &mut NetServicesWindowState,
    toast: &mut Option<String>,
) -> bool {
    let mut mutated = false;
    let servers: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| n.kind.is_l3_router() || matches!(n.kind, NodeKind::Server | NodeKind::Proxmox))
        .map(|n| (n.id, format!("{} ({})", n.name, n.kind.label())))
        .collect();
    if servers.is_empty() {
        caption(ui, p, "Add a Router or Server to configure DHCP pools.");
        return false;
    }
    if st.selected_node_id.is_none_or(|id| !servers.iter().any(|(nid, _)| *nid == id)) {
        st.selected_node_id = servers.first().map(|(id, _)| *id);
    }
    let Some(nid) = st.selected_node_id else {
        return false;
    };
    if st.loaded_dhcp_node != Some(nid) {
        if let Some(n) = lab.node(nid) {
            st.pool_start = n.dhcp_pool_start.clone().unwrap_or_default();
            st.pool_end = n.dhcp_pool_end.clone().unwrap_or_default();
            st.pool_dns = n.dhcp_dns_server.clone().unwrap_or_default();
            st.pool_lease_sec = n.dhcp_lease_sec.max(60);
            st.loaded_dhcp_node = Some(nid);
        }
    }

    let cur_lbl = servers
        .iter()
        .find(|(id, _)| *id == nid)
        .map(|(_, l)| l.clone())
        .unwrap_or_default();
    ui.horizontal(|ui| {
        ui.label("DHCP Server:");
        egui::ComboBox::from_id_salt("dhcp_srv_sel")
            .selected_text(cur_lbl)
            .width(230.0)
            .show_ui(ui, |ui| {
                for (id, lbl) in &servers {
                    if ui.selectable_value(&mut st.selected_node_id, Some(*id), lbl).clicked() {
                        st.loaded_dhcp_node = None;
                    }
                }
            });
        if let Some(n) = lab.node_mut(nid) {
            if ui.checkbox(&mut n.dhcp_server, "Enable DHCP Server").changed() {
                mutated = true;
            }
        }
    });

    ui.add_space(6.0);
    egui::Grid::new("dhcp_pool_grid").num_columns(2).spacing([12.0, 5.0]).show(ui, |ui| {
        ui.label("Pool Range:");
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut st.pool_start).hint_text("auto (e.g. 10.10.10.50)").desired_width(150.0));
            ui.label("-");
            ui.add(egui::TextEdit::singleline(&mut st.pool_end).hint_text("auto (e.g. 10.10.10.200)").desired_width(150.0));
        });
        ui.end_row();
        ui.label("DNS Server IP / Lease:");
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut st.pool_dns).hint_text("e.g. 10.10.20.53").desired_width(150.0));
            ui.label("TTL(s):");
            ui.add(egui::DragValue::new(&mut st.pool_lease_sec).range(60..=86400));
        });
        ui.end_row();
    });
    ui.add_space(6.0);
    let mut save_pool = false;
    let mut renew_all = false;
    let mut renew_one: Option<u32> = None;
    ui.horizontal_wrapped(|ui| {
        if primary_button(ui, p, "Save Pool").clicked() {
            save_pool = true;
        }
        if subtle_button(ui, p, "Renew All Unassigned Clients", false).clicked() {
            renew_all = true;
        }
        egui::ComboBox::from_id_salt("dhcp_renew_one")
            .selected_text("Renew Client…")
            .width(130.0)
            .show_ui(ui, |ui| {
                for n in &lab.nodes {
                    if n.kind.is_endpoint() && ui.selectable_label(false, &n.name).clicked() {
                        renew_one = Some(n.id);
                    }
                }
            });
    });

    if save_pool {
        let s_ok = st.pool_start.trim().is_empty() || parse_ipv4(&st.pool_start).is_some();
        let e_ok = st.pool_end.trim().is_empty() || parse_ipv4(&st.pool_end).is_some();
        let d_ok = st.pool_dns.trim().is_empty() || parse_ipv4(&st.pool_dns).is_some();
        if s_ok && e_ok && d_ok {
            if let Some(n) = lab.node_mut(nid) {
                n.dhcp_pool_start = (!st.pool_start.trim().is_empty()).then(|| st.pool_start.trim().to_string());
                n.dhcp_pool_end = (!st.pool_end.trim().is_empty()).then(|| st.pool_end.trim().to_string());
                n.dhcp_dns_server = (!st.pool_dns.trim().is_empty()).then(|| st.pool_dns.trim().to_string());
                n.dhcp_lease_sec = st.pool_lease_sec.max(60);
                mutated = true;
                *toast = Some(format!("Saved DHCP pool on {}", n.name));
            }
        } else {
            *toast = Some("Invalid IPv4 in DHCP pool configuration".to_string());
        }
    }
    if renew_all {
        st.dhcp_log = renew_all_dhcp_clients(lab);
        mutated = true;
    }
    if let Some(cid) = renew_one {
        st.dhcp_log = run_pc_dhcp(lab, cid);
        mutated = true;
    }

    if !st.dhcp_log.is_empty() {
        ui.add_space(6.0);
        egui::Frame::new()
            .fill(p.bg_elev_2)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(7))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                for line in &st.dhcp_log {
                    ui.label(RichText::new(line).monospace().size(11.0).color(p.fg));
                }
            });
    }

    section_heading(ui, p, "ACTIVE LEASES (ALL SERVERS)");
    let mut release_req: Option<(u32, String)> = None;
    let mut total_leases = 0usize;
    egui::Grid::new("dhcp_leases_grid").striped(true).spacing([10.0, 4.0]).show(ui, |ui| {
        for h in ["SERVER", "IP", "MAC", "HOSTNAME", "TTL", ""] {
            ui.label(RichText::new(h).size(9.5).strong().color(p.fg_dim));
        }
        ui.end_row();
        for n in &lab.nodes {
            for lease in &n.dhcp_leases {
                total_leases += 1;
                ui.label(RichText::new(&n.name).strong().size(11.5));
                ui.label(RichText::new(&lease.ip).monospace().size(11.5).color(p.readable_accent(p.primary)));
                ui.label(RichText::new(&lease.mac).monospace().size(11.0).color(p.fg_dim));
                ui.label(RichText::new(&lease.hostname).size(11.5));
                ui.label(RichText::new(format!("{}s", lease.expires_sec)).monospace().size(11.0).color(p.fg_dim));
                if ui.small_button("Release").clicked() {
                    release_req = Some((n.id, lease.mac.clone()));
                }
                ui.end_row();
            }
        }
    });
    if total_leases == 0 {
        caption(ui, p, "No active DHCP leases yet. Click 'Renew All Unassigned Clients' or run 'ip dhcp' in a PC console.");
    }
    if let Some((sid, mac)) = release_req {
        release_dhcp_lease(lab, sid, &mac);
        mutated = true;
        *toast = Some(format!("Released DHCP lease {mac}"));
    }
    mutated
}

fn render_dns_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    st: &mut NetServicesWindowState,
    toast: &mut Option<String>,
) -> bool {
    let mut mutated = false;
    let servers: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| n.kind.is_l3_router() || matches!(n.kind, NodeKind::Server | NodeKind::Proxmox))
        .map(|n| (n.id, format!("{} ({})", n.name, n.kind.label())))
        .collect();
    if servers.is_empty() {
        caption(ui, p, "Add a Router or Server to host internal DNS records.");
        return false;
    }
    if st.selected_node_id.is_none_or(|id| !servers.iter().any(|(nid, _)| *nid == id)) {
        st.selected_node_id = servers.first().map(|(id, _)| *id);
    }
    let Some(nid) = st.selected_node_id else {
        return false;
    };
    let cur_lbl = servers
        .iter()
        .find(|(id, _)| *id == nid)
        .map(|(_, l)| l.clone())
        .unwrap_or_default();

    ui.horizontal(|ui| {
        ui.label("DNS Server:");
        egui::ComboBox::from_id_salt("dns_srv_sel")
            .selected_text(cur_lbl)
            .width(230.0)
            .show_ui(ui, |ui| {
                for (id, lbl) in &servers {
                    ui.selectable_value(&mut st.selected_node_id, Some(*id), lbl);
                }
            });
        if let Some(n) = lab.node_mut(nid) {
            if ui.checkbox(&mut n.dns_enabled, "Enable Internal DNS (UDP/53)").changed() {
                mutated = true;
            }
        }
    });

    section_heading(ui, p, "STATIC DNS RECORDS");
    let mut rm_idx: Option<usize> = None;
    if let Some(n) = lab.node(nid) {
        if n.dns_records.is_empty() {
            caption(ui, p, "No static records yet (running lab nodes also resolve as <name>.local).");
        } else {
            egui::Grid::new("dns_rec_grid").striped(true).spacing([12.0, 4.0]).show(ui, |ui| {
                for h in ["TYPE", "HOSTNAME", "TARGET IP / ALIAS", ""] {
                    ui.label(RichText::new(h).size(9.5).strong().color(p.fg_dim));
                }
                ui.end_row();
                for (idx, r) in n.dns_records.iter().enumerate() {
                    soft_badge(ui, p, &r.record_type, p.info);
                    ui.label(RichText::new(&r.hostname).monospace().size(11.5));
                    ui.label(RichText::new(&r.ip).monospace().size(11.5).color(p.readable_accent(p.primary)));
                    if ui.small_button("Delete").clicked() {
                        rm_idx = Some(idx);
                    }
                    ui.end_row();
                }
            });
        }
    }
    if let Some(idx) = rm_idx {
        if let Some(n) = lab.node_mut(nid) {
            n.dns_records.remove(idx);
            mutated = true;
        }
    }

    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        for rtype in ["A", "CNAME"] {
            if subtle_button(ui, p, rtype, st.new_dns_type == rtype).clicked() {
                st.new_dns_type = rtype.to_string();
            }
        }
        ui.add(egui::TextEdit::singleline(&mut st.new_dns_host).hint_text("app.corp.local").desired_width(155.0));
        ui.label("->");
        ui.add(egui::TextEdit::singleline(&mut st.new_dns_val).hint_text("10.10.20.10 or target").desired_width(155.0));
        if primary_button(ui, p, "+ Add Record").clicked() {
            let h = st.new_dns_host.trim().to_string();
            let v = st.new_dns_val.trim().to_string();
            let valid = !h.is_empty() && !v.is_empty() && (st.new_dns_type == "CNAME" || parse_ipv4(&v).is_some());
            if valid {
                if let Some(n) = lab.node_mut(nid) {
                    n.dns_enabled = true;
                    n.dns_records.push(DnsRecord {
                        hostname: h.clone(),
                        ip: v,
                        record_type: st.new_dns_type.clone(),
                    });
                    st.new_dns_host.clear();
                    st.new_dns_val.clear();
                    mutated = true;
                    *toast = Some(format!("Added DNS record {h}"));
                }
            } else {
                *toast = Some("Enter valid hostname and IPv4 (or target name for CNAME)".to_string());
            }
        }
    });

    section_heading(ui, p, "NSLOOKUP TESTER (HONORS UDP/53 ACL)");
    let all_src: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| !n.kind.is_l2_transparent() && n.kind != NodeKind::Internet)
        .map(|n| (n.id, n.name.clone()))
        .collect();
    if st.nslookup_src_id.is_none_or(|id| !all_src.iter().any(|(nid, _)| *nid == id)) {
        st.nslookup_src_id = all_src.first().map(|(id, _)| *id);
    }
    let mut run_lookup = false;
    ui.horizontal_wrapped(|ui| {
        let src_lbl = st
            .nslookup_src_id
            .and_then(|id| all_src.iter().find(|(nid, _)| *nid == id))
            .map(|(_, l)| l.clone())
            .unwrap_or_else(|| "Source…".into());
        egui::ComboBox::from_id_salt("dns_test_src")
            .selected_text(src_lbl)
            .width(120.0)
            .show_ui(ui, |ui| {
                for (id, lbl) in &all_src {
                    ui.selectable_value(&mut st.nslookup_src_id, Some(*id), lbl);
                }
            });
        ui.add(egui::TextEdit::singleline(&mut st.nslookup_query).hint_text("Hostname to resolve…").desired_width(210.0));
        if primary_button(ui, p, "Resolve").clicked() {
            run_lookup = true;
        }
    });
    if run_lookup {
        if let Some(src_id) = st.nslookup_src_id {
            let summary = compute_routing_summary(lab);
            let res = resolve_dns_for_node(lab, &summary, src_id, &st.nslookup_query);
            let mut out = Vec::new();
            if let (Some(sn), Some(sip)) = (&res.server_name, &res.server_ip) {
                out.push(format!("Server:  {sn} ({sip})"));
            }
            if let Some(err) = res.error {
                out.push(format!("Error:   {err}"));
            } else if let Some(ip) = res.resolved_ip {
                for c in &res.cname_chain {
                    out.push(format!("CNAME:   {c}"));
                }
                out.push(format!("Name:    {}", res.query));
                out.push(format!("Address: {ip}"));
            }
            st.nslookup_output = out;
        }
    }
    if !st.nslookup_output.is_empty() {
        ui.add_space(4.0);
        egui::Frame::new()
            .fill(p.bg_elev_2)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(7))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                for line in &st.nslookup_output {
                    ui.label(RichText::new(line).monospace().size(11.0).color(p.fg));
                }
            });
    }
    mutated
}

fn render_bgp_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    st: &mut NetServicesWindowState,
    toast: &mut Option<String>,
) -> bool {
    let mut mutated = false;
    let routers: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| n.kind.is_l3_router())
        .map(|n| (n.id, format!("{} ({})", n.name, n.kind.label())))
        .collect();
    if routers.is_empty() {
        caption(ui, p, "Add a Router or Firewall to configure BGP Multi-AS peering.");
        return false;
    }
    if st.selected_node_id.is_none_or(|id| !routers.iter().any(|(nid, _)| *nid == id)) {
        st.selected_node_id = routers.first().map(|(id, _)| *id);
    }

    let summary = compute_routing_summary(lab);
    section_heading(ui, p, "BGP SESSIONS SUMMARY");
    if summary.bgp_sessions.is_empty() {
        caption(ui, p, "No BGP neighbors configured yet.");
    } else {
        egui::Grid::new("bgp_sess_grid").striped(true).spacing([10.0, 4.0]).show(ui, |ui| {
            for h in ["LOCAL", "PEER IP", "AS", "TYPE", "STATE", "PFX"] {
                ui.label(RichText::new(h).size(9.5).strong().color(p.fg_dim));
            }
            ui.end_row();
            for s in &summary.bgp_sessions {
                let lname = lab.node(s.local_node).map(|n| n.name.as_str()).unwrap_or("?");
                ui.label(RichText::new(format!("{lname} (AS {})", s.local_as)).strong().size(11.5));
                ui.label(RichText::new(&s.peer_ip).monospace().size(11.0));
                ui.label(RichText::new(format!("AS {}", s.remote_as)).monospace().size(11.0));
                soft_badge(ui, p, if s.is_ebgp { "eBGP" } else { "iBGP" }, if s.is_ebgp { p.violet } else { p.info });
                soft_badge(ui, p, &s.state, if s.established { p.accent } else { p.danger });
                ui.label(RichText::new(s.prefixes_received.to_string()).monospace().size(11.0));
                ui.end_row();
            }
        });
    }

    let Some(nid) = st.selected_node_id else {
        return false;
    };
    if st.loaded_bgp_node != Some(nid) {
        if let Some(n) = lab.node(nid) {
            st.bgp_as_input = n.bgp_as.map(|v| v.to_string()).unwrap_or_default();
            st.bgp_rid_input = n.bgp_router_id.clone().unwrap_or_default();
            st.loaded_bgp_node = Some(nid);
        }
    }

    section_heading(ui, p, "ROUTER BGP CONFIG");
    let cur_lbl = routers
        .iter()
        .find(|(id, _)| *id == nid)
        .map(|(_, l)| l.clone())
        .unwrap_or_default();
    ui.horizontal_wrapped(|ui| {
        egui::ComboBox::from_id_salt("bgp_rtr_sel")
            .selected_text(cur_lbl)
            .width(180.0)
            .show_ui(ui, |ui| {
                for (id, lbl) in &routers {
                    if ui.selectable_value(&mut st.selected_node_id, Some(*id), lbl).clicked() {
                        st.loaded_bgp_node = None;
                    }
                }
            });
        ui.label("ASN:");
        ui.add(egui::TextEdit::singleline(&mut st.bgp_as_input).hint_text("65001").desired_width(68.0));
        ui.label("RID:");
        ui.add(egui::TextEdit::singleline(&mut st.bgp_rid_input).hint_text("auto").desired_width(105.0));
        if primary_button(ui, p, "Apply ASN").clicked() {
            match st.bgp_as_input.trim().parse::<u32>() {
                Ok(asn) if asn > 0 => {
                    if let Some(n) = lab.node_mut(nid) {
                        n.bgp_as = Some(asn);
                        n.bgp_router_id = (!st.bgp_rid_input.trim().is_empty()).then(|| st.bgp_rid_input.trim().to_string());
                        mutated = true;
                        st.bgp_error = None;
                        *toast = Some(format!("Configured BGP AS {asn} on {}", n.name));
                    }
                }
                _ => st.bgp_error = Some("Enter a valid positive AS number (e.g. 65001).".to_string()),
            }
        }
        if subtle_button(ui, p, "Disable BGP", false).clicked() {
            if let Some(n) = lab.node_mut(nid) {
                n.bgp_as = None;
                st.bgp_as_input.clear();
                mutated = true;
            }
        }
    });

    if let Some(err) = &st.bgp_error {
        ui.add_space(4.0);
        notice_banner(ui, p, err, p.danger);
    }

    // Neighbors
    ui.add_space(6.0);
    let mut rm_nbr: Option<usize> = None;
    if let Some(n) = lab.node(nid) {
        for (idx, nb) in n.bgp_neighbors.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Neighbor {}  AS {}  LP={}  MED={}",
                        nb.peer_ip, nb.remote_as, nb.local_pref, nb.med
                    ))
                    .monospace()
                    .size(11.0),
                );
                if ui.small_button("Remove").clicked() {
                    rm_nbr = Some(idx);
                }
            });
        }
    }
    if let Some(idx) = rm_nbr {
        if let Some(n) = lab.node_mut(nid) {
            n.bgp_neighbors.remove(idx);
            mutated = true;
        }
    }
    ui.horizontal_wrapped(|ui| {
        ui.add(egui::TextEdit::singleline(&mut st.new_bgp_peer_ip).hint_text("Peer IP").desired_width(110.0));
        ui.add(egui::TextEdit::singleline(&mut st.new_bgp_remote_as).hint_text("Remote AS").desired_width(80.0));
        ui.add(egui::TextEdit::singleline(&mut st.new_bgp_lp).hint_text("LP 100").desired_width(54.0));
        ui.add(egui::TextEdit::singleline(&mut st.new_bgp_med).hint_text("MED 0").desired_width(54.0));
        if subtle_button(ui, p, "+ Add Neighbor", false).clicked() {
            let ip_ok = parse_ipv4(&st.new_bgp_peer_ip).is_some();
            let ras = st.new_bgp_remote_as.trim().parse::<u32>().ok().filter(|&v| v > 0);
            if ip_ok && ras.is_some() {
                if let Some(n) = lab.node_mut(nid) {
                    n.bgp_neighbors.push(BgpNeighbor {
                        peer_ip: st.new_bgp_peer_ip.trim().to_string(),
                        remote_as: ras.unwrap_or(65000),
                        local_pref: st.new_bgp_lp.trim().parse().unwrap_or(100),
                        med: st.new_bgp_med.trim().parse().unwrap_or(0),
                        description: String::new(),
                        enabled: true,
                    });
                    st.new_bgp_peer_ip.clear();
                    st.new_bgp_remote_as.clear();
                    mutated = true;
                    st.bgp_error = None;
                }
            } else {
                st.bgp_error = Some("Enter valid peer IPv4 and remote AS.".to_string());
            }
        }
    });

    // Advertised Networks
    ui.add_space(6.0);
    let mut rm_net: Option<usize> = None;
    if let Some(n) = lab.node(nid) {
        if !n.bgp_networks.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Networks:").size(11.0).color(p.fg_dim));
                for (idx, net) in n.bgp_networks.iter().enumerate() {
                    if subtle_button(ui, p, &format!("{net} x"), false).clicked() {
                        rm_net = Some(idx);
                    }
                }
            });
        } else {
            caption(ui, p, "Networks: auto-advertising connected/loopback prefixes.");
        }
    }
    if let Some(idx) = rm_net {
        if let Some(n) = lab.node_mut(nid) {
            n.bgp_networks.remove(idx);
            mutated = true;
        }
    }
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(&mut st.new_bgp_net).hint_text("e.g. 172.16.30.0/24").desired_width(160.0));
        if subtle_button(ui, p, "+ Advertise Network", false).clicked() {
            if let Some(c) = Ipv4Cidr::parse(&st.new_bgp_net) {
                let net_s = c.network_string();
                if let Some(n) = lab.node_mut(nid) {
                    if !n.bgp_networks.iter().any(|x| x == &net_s) {
                        n.bgp_networks.push(net_s);
                    }
                    st.new_bgp_net.clear();
                    mutated = true;
                    st.bgp_error = None;
                }
            } else {
                st.bgp_error = Some("Enter valid CIDR network (e.g. 172.16.30.0/24).".to_string());
            }
        }
    });

    section_heading(ui, p, "BGP LOC-RIB TABLE");
    if let Some(entries) = summary.bgp_rib.get(&nid) {
        if entries.is_empty() {
            caption(ui, p, "No prefixes in BGP table.");
        } else {
            egui::Grid::new("bgp_rib_grid").striped(true).spacing([10.0, 4.0]).show(ui, |ui| {
                for h in ["", "PREFIX", "NEXT-HOP", "LP", "MED", "TYPE", "AS-PATH"] {
                    ui.label(RichText::new(h).size(9.5).strong().color(p.fg_dim));
                }
                ui.end_row();
                for e in entries {
                    ui.label(
                        RichText::new(if e.best { "*>" } else { "  " })
                            .monospace()
                            .strong()
                            .color(if e.best { p.readable_accent(p.accent) } else { p.fg_dim }),
                    );
                    ui.label(RichText::new(&e.prefix).monospace().size(11.5));
                    ui.label(RichText::new(&e.next_hop).monospace().size(11.0));
                    ui.label(RichText::new(e.local_pref.to_string()).monospace().size(11.0));
                    ui.label(RichText::new(e.med.to_string()).monospace().size(11.0));
                    let t_lbl = if e.is_local {
                        "local"
                    } else if e.is_ebgp {
                        "eBGP"
                    } else {
                        "iBGP"
                    };
                    ui.label(RichText::new(t_lbl).monospace().size(11.0).color(p.fg_muted));
                    let path_s = if e.is_local {
                        "i".to_string()
                    } else {
                        e.as_path.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ")
                    };
                    ui.label(RichText::new(path_s).monospace().size(11.0));
                    ui.end_row();
                }
            });
        }
    } else {
        caption(ui, p, "Enable BGP on this router to view its Loc-RIB table.");
    }
    mutated
}
