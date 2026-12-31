//! Floating Traffic Generator window (`iperf3` Live Benchmark, BDP diagnostics, Chart & Run History).

use super::state::{format_iperf3_cli, TrafficGenState, TrafficTab};
use super::ui_download::render_file_download_tab;
use crate::domain::model::{Lab, NodeKind};
use crate::domain::physics::throughput::{
    analyze_lab_path_for_service, compute_bdp_bytes, DscpClass, PathTelemetry, TcpCongestion,
    TrafficDirection, TrafficProtocol,
};
use crate::ui::theme::{danger_button, primary_button, soft_badge, subtle_button, ThemePalette};
use crate::ui::ui_kit::{
    action_button, empty_hint, notice_banner, section_card, segmented_tabs, stat_tile,
    status_dot_pill, table_header_row, BtnKind, SP_M, SP_S, SP_XS,
};
use egui::{
    Align2, Color32, CornerRadius, FontId, Margin, Pos2, Rect, RichText, Sense, Shape, Stroke, Vec2,
};

pub fn render_traffic_gen_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    st: &mut TrafficGenState,
    now: f64,
    toast: &mut Option<String>,
) {
    if !st.open {
        return;
    }

    // Collect selectable endpoint/router nodes (exclude passive L2 hubs/splitters)
    let candidates: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| !matches!(n.kind, NodeKind::Hub | NodeKind::Splitter))
        .map(|n| {
            let ip_tag = n
                .first_ip()
                .map(|ip| format!(" ({ip})"))
                .unwrap_or_default();
            (n.id, format!("{}{ip_tag}", n.name))
        })
        .collect();

    // Auto-seed sensible defaults on first open
    if st.src_node_id.is_none() || lab.node(st.src_node_id.unwrap_or(0)).is_none() {
        st.src_node_id = candidates.first().map(|(id, _)| *id);
    }
    if st.dst_node_id.is_none()
        || lab.node(st.dst_node_id.unwrap_or(0)).is_none()
        || st.dst_node_id == st.src_node_id
    {
        st.dst_node_id = candidates
            .iter()
            .rev()
            .find(|(id, _)| Some(*id) != st.src_node_id)
            .map(|(id, _)| *id);
    }

    let mut open = st.open;
    let mut start_clicked = false;
    let mut stop_clicked = false;
    let mut dl_start_clicked = false;
    let mut dl_stop_clicked = false;

    egui::Window::new("Traffic Generator & Download Lab (iperf3)")
        .id(egui::Id::new("labing_traffic_gen_win"))
        .open(&mut open)
        .collapsible(false)
        .default_size([880.0, 620.0])
        .min_size([700.0, 480.0])
        .resizable(true)
        .show(ctx, |ui| {
            // Top bar: Tabs + Status + Start/Stop CTA
            ui.horizontal(|ui| {
                segmented_tabs(
                    ui,
                    p,
                    &mut st.tab,
                    &[
                        (TrafficTab::LiveRun, "iperf3 Benchmark"),
                        (TrafficTab::FileDownload, "File Download Lab"),
                        (
                            TrafficTab::History,
                            &format!("History ({})", st.history.len()),
                        ),
                    ],
                );
                ui.add_space(SP_S);
                if st.tab == TrafficTab::FileDownload {
                    if st.download.active {
                        if st.download.paused {
                            status_dot_pill(ui, p, "Paused", p.warn, false);
                        } else if st.download.current_mbps <= 0.01 {
                            status_dot_pill(ui, p, "Stalled (0 KB/s)", p.danger, true);
                        } else {
                            status_dot_pill(
                                ui,
                                p,
                                &format!(
                                    "Downloading · {:.1} MB/s",
                                    st.download.current_mbps / 8.0
                                ),
                                p.accent,
                                true,
                            );
                        }
                    } else if st.download.completed {
                        status_dot_pill(ui, p, "Completed", p.accent, true);
                    } else {
                        status_dot_pill(ui, p, "Ready", p.fg_dim, false);
                    }
                } else if st.running {
                    let dur_lbl = if st.duration_secs == 0 {
                        format!("Running · {}s", st.elapsed_secs)
                    } else {
                        format!("Running · {}/{}s", st.elapsed_secs, st.duration_secs)
                    };
                    status_dot_pill(ui, p, &dur_lbl, p.accent, true);
                } else {
                    status_dot_pill(ui, p, "Idle", p.fg_dim, false);
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if st.tab == TrafficTab::FileDownload {
                        if st.download.active {
                            if danger_button(ui, p, "Cancel").clicked() {
                                dl_stop_clicked = true;
                            }
                            let pause_lbl = if st.download.paused {
                                "Resume"
                            } else {
                                "Pause"
                            };
                            if subtle_button(ui, p, pause_lbl, st.download.paused).clicked() {
                                st.download.paused = !st.download.paused;
                                st.download.last_tick_s = now;
                            }
                        } else if primary_button(ui, p, "Start Download").clicked() {
                            dl_start_clicked = true;
                        }
                    } else {
                        if st.running {
                            if danger_button(ui, p, "Stop Test").clicked() {
                                stop_clicked = true;
                            }
                        } else if primary_button(ui, p, "Start Benchmark").clicked() {
                            start_clicked = true;
                        }
                        let cli_cmd = format_iperf3_cli(st, lab);
                        if subtle_button(ui, p, "Copy CLI", false)
                            .on_hover_text(&cli_cmd)
                            .clicked()
                        {
                            ctx.copy_text(cli_cmd);
                            *toast = Some("Copied iperf3 CLI command".to_string());
                        }
                    }
                });
            });
            ui.add_space(SP_S);

            if let Some(err) = &st.last_error {
                notice_banner(ui, p, err, p.danger);
                ui.add_space(SP_S);
            }

            egui::ScrollArea::vertical()
                .id_salt("traffic_gen_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_max_width(ui.available_width() - 6.0);
                    match st.tab {
                        TrafficTab::LiveRun => {
                            render_live_benchmark_tab(ui, ctx, p, lab, st, &candidates, toast)
                        }
                        TrafficTab::FileDownload => {
                            render_file_download_tab(ui, p, lab, st, &candidates, toast)
                        }
                        TrafficTab::History => render_history_tab(ui, p, st),
                    }
                });
        });

    if start_clicked {
        match st.start_run(lab, now) {
            Ok(()) => *toast = Some("Started iperf3 throughput benchmark".to_string()),
            Err(e) => st.last_error = Some(e),
        }
    }
    if stop_clicked {
        st.stop_run(lab);
        *toast = Some("Stopped iperf3 benchmark".to_string());
    }
    if dl_start_clicked {
        match st.start_download(lab, now) {
            Ok(()) => {
                *toast = Some(format!(
                    "Downloading {} ({:.0} MB)...",
                    st.download.file_name, st.download.total_size_mb
                ))
            }
            Err(e) => st.last_error = Some(e),
        }
    }
    if dl_stop_clicked {
        st.stop_download(lab);
        *toast = Some("Cancelled file download".to_string());
    }
    if !open {
        st.open = false;
    }
}

fn render_live_benchmark_tab(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &Lab,
    st: &mut TrafficGenState,
    candidates: &[(u32, String)],
    toast: &mut Option<String>,
) {
    // 1. Test Configuration Card
    let cli_preview = format_iperf3_cli(st, lab);
    section_card(
        ui,
        p,
        "TEST CONFIGURATION",
        Some((st.protocol.label(), p.primary)),
        |ui| {
            if candidates.len() < 2 {
                notice_banner(
                    ui,
                    p,
                    "Add at least two devices on the canvas and connect them with cables to benchmark throughput.",
                    p.warn,
                );
                return;
            }

            // Row 1: Client -> Server endpoints + Swap + Protocol + Direction
            ui.horizontal_wrapped(|ui| {
                let src_lbl = st
                    .src_node_id
                    .and_then(|id| {
                        candidates
                            .iter()
                            .find(|(cid, _)| *cid == id)
                            .map(|(_, l)| l.clone())
                    })
                    .unwrap_or_else(|| "Select client".to_string());
                ui.label(RichText::new("Client:").size(12.0).color(p.fg_muted));
                egui::ComboBox::from_id_salt("tg_src_sel")
                    .selected_text(src_lbl)
                    .width(165.0)
                    .show_ui(ui, |ui| {
                        for (cid, lbl) in candidates {
                            ui.selectable_value(&mut st.src_node_id, Some(*cid), lbl);
                        }
                    });

                if subtle_button(ui, p, "<->", false)
                    .on_hover_text("Swap client and server")
                    .clicked()
                {
                    std::mem::swap(&mut st.src_node_id, &mut st.dst_node_id);
                }

                let dst_lbl = st
                    .dst_node_id
                    .and_then(|id| {
                        candidates
                            .iter()
                            .find(|(cid, _)| *cid == id)
                            .map(|(_, l)| l.clone())
                    })
                    .unwrap_or_else(|| "Select server".to_string());
                ui.label(RichText::new("Server:").size(12.0).color(p.fg_muted));
                egui::ComboBox::from_id_salt("tg_dst_sel")
                    .selected_text(dst_lbl)
                    .width(165.0)
                    .show_ui(ui, |ui| {
                        for (cid, lbl) in candidates {
                            ui.selectable_value(&mut st.dst_node_id, Some(*cid), lbl);
                        }
                    });

                segmented_tabs(
                    ui,
                    p,
                    &mut st.protocol,
                    &[(TrafficProtocol::Tcp, "TCP"), (TrafficProtocol::Udp, "UDP")],
                );

                segmented_tabs(
                    ui,
                    p,
                    &mut st.direction,
                    &[
                        (TrafficDirection::Upload, "Upload"),
                        (TrafficDirection::Reverse, "Reverse -R"),
                        (TrafficDirection::Bidir, "Bidir"),
                    ],
                );
            });

            ui.add_space(SP_S);

            // Row 2: Protocol-specific parameters + Duration + DSCP
            ui.horizontal_wrapped(|ui| {
                match st.protocol {
                    TrafficProtocol::Tcp => {
                        ui.label(RichText::new("Streams (-P):").size(12.0).color(p.fg_muted));
                        ui.add(egui::DragValue::new(&mut st.parallel_streams).range(1..=16));

                        ui.label(RichText::new("CC:").size(12.0).color(p.fg_muted));
                        egui::ComboBox::from_id_salt("tg_cc_sel")
                            .selected_text(st.congestion.label())
                            .width(82.0)
                            .show_ui(ui, |ui| {
                                for cc in
                                    [TcpCongestion::Cubic, TcpCongestion::Bbr, TcpCongestion::Reno]
                                {
                                    ui.selectable_value(&mut st.congestion, cc, cc.label());
                                }
                            });

                        ui.label(RichText::new("Window (-w):").size(12.0).color(p.fg_muted));
                        let win_lbl = if st.tcp_window_kb == 0 {
                            "Auto (BDP)".to_string()
                        } else if st.tcp_window_kb >= 1024 {
                            format!("{} MB", st.tcp_window_kb / 1024)
                        } else {
                            format!("{} KB", st.tcp_window_kb)
                        };
                        egui::ComboBox::from_id_salt("tg_win_sel")
                            .selected_text(win_lbl)
                            .width(105.0)
                            .show_ui(ui, |ui| {
                                for (kb, lbl) in [
                                    (0u32, "Auto (BDP)"),
                                    (64, "64 KB"),
                                    (256, "256 KB"),
                                    (1024, "1 MB"),
                                    (4096, "4 MB"),
                                ] {
                                    ui.selectable_value(&mut st.tcp_window_kb, kb, lbl);
                                }
                            });
                    }
                    TrafficProtocol::Udp => {
                        ui.label(RichText::new("Target (-b):").size(12.0).color(p.fg_muted));
                        ui.add(
                            egui::Slider::new(&mut st.udp_target_mbps, 1.0..=1000.0)
                                .logarithmic(true)
                                .suffix(" Mbps"),
                        );
                        ui.label(RichText::new("Size (-l):").size(12.0).color(p.fg_muted));
                        ui.add(
                            egui::DragValue::new(&mut st.udp_datagram_bytes)
                                .range(64..=1472)
                                .suffix(" B"),
                        );
                    }
                }

                ui.label(RichText::new("DSCP:").size(12.0).color(p.fg_muted));
                egui::ComboBox::from_id_salt("tg_dscp_sel")
                    .selected_text(st.dscp.label())
                    .width(96.0)
                    .show_ui(ui, |ui| {
                        for d in [DscpClass::Be, DscpClass::Af21, DscpClass::Af41, DscpClass::Ef] {
                            ui.selectable_value(&mut st.dscp, d, d.label());
                        }
                    });

                ui.label(RichText::new("Duration:").size(12.0).color(p.fg_muted));
                let dur_lbl = if st.duration_secs == 0 {
                    "Continuous".to_string()
                } else {
                    format!("{} s", st.duration_secs)
                };
                egui::ComboBox::from_id_salt("tg_dur_sel")
                    .selected_text(dur_lbl)
                    .width(100.0)
                    .show_ui(ui, |ui| {
                        for (s, lbl) in [
                            (10u32, "10 s"),
                            (15, "15 s"),
                            (30, "30 s"),
                            (60, "60 s"),
                            (0, "Continuous"),
                        ] {
                            ui.selectable_value(&mut st.duration_secs, s, lbl);
                        }
                    });
            });

            ui.add_space(SP_S);

            // Row 3: Quick Engineering Presets + Wireshark / Canvas toggles
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Presets:").size(11.0).strong().color(p.fg_dim));
                if ui.small_button("LAN Max (TCP)").clicked() {
                    st.protocol = TrafficProtocol::Tcp;
                    st.parallel_streams = 1;
                    st.tcp_window_kb = 0;
                    st.congestion = TcpCongestion::Cubic;
                    st.dscp = DscpClass::Be;
                    st.duration_secs = 15;
                }
                if ui.small_button("WAN Multi-Stream (-P 4 BBR)").clicked() {
                    st.protocol = TrafficProtocol::Tcp;
                    st.parallel_streams = 4;
                    st.tcp_window_kb = 1024;
                    st.congestion = TcpCongestion::Bbr;
                    st.dscp = DscpClass::Be;
                    st.duration_secs = 20;
                }
                if ui.small_button("Small Window (64K Bottleneck)").clicked() {
                    st.protocol = TrafficProtocol::Tcp;
                    st.parallel_streams = 1;
                    st.tcp_window_kb = 64;
                    st.congestion = TcpCongestion::Reno;
                    st.duration_secs = 15;
                }
                if ui.small_button("VoIP (UDP 1M EF)").clicked() {
                    st.protocol = TrafficProtocol::Udp;
                    st.udp_target_mbps = 1.0;
                    st.udp_datagram_bytes = 218;
                    st.dscp = DscpClass::Ef;
                    st.duration_secs = 15;
                }
                if ui.small_button("4K Video (UDP 25M AF41)").clicked() {
                    st.protocol = TrafficProtocol::Udp;
                    st.udp_target_mbps = 25.0;
                    st.udp_datagram_bytes = 1472;
                    st.dscp = DscpClass::Af41;
                    st.duration_secs = 15;
                }
                if ui.small_button("Saturate Link (UDP 500M)").clicked() {
                    st.protocol = TrafficProtocol::Udp;
                    st.udp_target_mbps = 500.0;
                    st.udp_datagram_bytes = 1472;
                    st.dscp = DscpClass::Be;
                    st.duration_secs = 15;
                }
            });

            ui.add_space(SP_XS);
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(
                    &mut st.highlight_path_on_canvas,
                    "Highlight active path on canvas",
                );
                ui.checkbox(
                    &mut st.emit_wireshark_frames,
                    "Emit live port-5201 packets to Wireshark",
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(cli_preview)
                            .monospace()
                            .size(11.0)
                            .color(p.readable_accent(p.info)),
                    );
                });
            });
        },
    );

    ui.add_space(SP_M);

    // Live path telemetry preview (even before pressing Start, so engineer sees Bottleneck & BDP immediately!)
    let live_telem = st.latest_telemetry.clone().or_else(|| {
        match (st.src_node_id, st.dst_node_id) {
            (Some(s), Some(d)) if s != d => Some(analyze_lab_path_for_service(
                lab,
                s,
                d,
                st.protocol.to_packet_proto(),
                Some(st.port),
            )),
            _ => None,
        }
    });

    // 2. 4-Column Live KPI Strip
    let latest_sample = st.samples.back();
    let avg_mbps = if st.samples.is_empty() {
        0.0
    } else {
        st.samples.iter().map(|s| s.tx_mbps).sum::<f32>() / st.samples.len() as f32
    };
    let peak_mbps = st
        .samples
        .iter()
        .map(|s| s.tx_mbps)
        .fold(0.0_f32, f32::max);
    let cur_mbps = latest_sample.map(|s| s.tx_mbps).unwrap_or(0.0);
    let cur_rtt = latest_sample
        .map(|s| s.rtt_ms)
        .or_else(|| live_telem.as_ref().map(|t| t.rtt_ms))
        .unwrap_or(0.0);
    let cur_jit = latest_sample
        .map(|s| s.jitter_ms)
        .or_else(|| live_telem.as_ref().map(|t| t.jitter_ms))
        .unwrap_or(0.0);
    let bneck_mbps = live_telem.as_ref().map(|t| t.bottleneck_mbps).unwrap_or(0.0);
    let bneck_sub = live_telem
        .as_ref()
        .map(|t| {
            if t.reachable {
                t.bottleneck_label.clone()
            } else {
                t.reason
                    .clone()
                    .unwrap_or_else(|| "Unreachable".to_string())
            }
        })
        .unwrap_or_else(|| "Pick endpoints".to_string());

    ui.columns(4, |cols| {
        let rate_str = if st.samples.is_empty() {
            "—".to_string()
        } else {
            format!("{cur_mbps:.1} Mbps")
        };
        let rate_sub = if st.samples.is_empty() {
            "Press Start Benchmark".to_string()
        } else {
            format!("Avg {avg_mbps:.1} · Peak {peak_mbps:.1} Mbps")
        };
        stat_tile(
            &mut cols[0],
            p,
            "THROUGHPUT",
            &rate_str,
            Some(&rate_sub),
            if cur_mbps > 0.0 { p.accent } else { p.primary },
        );

        let cap_str = if bneck_mbps > 0.0 {
            format!("{bneck_mbps:.0} Mbps")
        } else {
            "OFFLINE".to_string()
        };
        stat_tile(
            &mut cols[1],
            p,
            "BOTTLENECK CAP",
            &cap_str,
            Some(&bneck_sub),
            if bneck_mbps > 0.0 { p.info } else { p.danger },
        );

        stat_tile(
            &mut cols[2],
            p,
            "LATENCY / JITTER",
            &format!("{cur_rtt:.1} ms"),
            Some(&format!("Jitter ±{cur_jit:.2} ms")),
            if cur_rtt > 100.0 { p.warn } else { p.violet },
        );

        match st.protocol {
            TrafficProtocol::Tcp => {
                let total_retr: u32 = st.samples.iter().map(|s| s.retransmits).sum();
                let cwnd = latest_sample.map(|s| s.cwnd_kb).unwrap_or(0);
                stat_tile(
                    &mut cols[3],
                    p,
                    "TCP RETR / CWND",
                    &format!("{total_retr} retr"),
                    Some(&format!(
                        "CWND {cwnd} KB · Loss {:.1}%",
                        latest_sample.map(|s| s.loss_pct).unwrap_or(0.0)
                    )),
                    if total_retr > 0 { p.warn } else { p.accent },
                );
            }
            TrafficProtocol::Udp => {
                let cur_loss = latest_sample.map(|s| s.loss_pct).unwrap_or(0.0);
                let lost: u32 = st.samples.iter().map(|s| s.lost_datagrams).sum();
                let tot: u32 = st.samples.iter().map(|s| s.total_datagrams).sum();
                stat_tile(
                    &mut cols[3],
                    p,
                    "UDP PACKET LOSS",
                    &format!("{cur_loss:.1}%"),
                    Some(&format!("{lost} / {tot} lost dgrams")),
                    if cur_loss > 1.0 { p.danger } else { p.accent },
                );
            }
        }
    });

    ui.add_space(SP_M);

    // 3. Real-Time Throughput Chart
    section_card(
        ui,
        p,
        "LIVE THROUGHPUT GRAPH (MBPS)",
        live_telem
            .as_ref()
            .filter(|t| t.reachable)
            .map(|t| (t.path_summary.as_str(), p.info)),
        |ui| {
            render_throughput_chart(ui, p, st, bneck_mbps);
        },
    );

    // 4. BDP & Bottleneck Engineering Diagnostics Banner
    if let Some(telem) = &live_telem {
        ui.add_space(SP_S);
        let (diag_msg, diag_col) = build_bdp_diagnostic(st, telem);
        notice_banner(ui, p, &diag_msg, diag_col);
    }

    ui.add_space(SP_M);

    // 5. Authentic iperf3 Console Output
    section_card(ui, p, "IPERF3 INTERVAL LOG", None, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(
                    "Real-time 1-second reporting intervals (compatible with standard iperf3 output).",
                )
                .size(11.5)
                .color(p.fg_dim),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !st.console_lines.is_empty()
                    && subtle_button(ui, p, "Copy Report", false).clicked()
                {
                    ctx.copy_text(st.console_lines.join("\n"));
                    *toast = Some("Copied iperf3 report to clipboard".to_string());
                }
            });
        });
        ui.add_space(SP_XS);
        egui::Frame::new()
            .fill(p.term_bg)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(7))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                egui::ScrollArea::vertical()
                    .id_salt("tg_console_scroll")
                    .max_height(165.0)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        if st.console_lines.is_empty() {
                            ui.label(
                                RichText::new(
                                    "Press 'Start Benchmark' to begin measuring end-to-end throughput.",
                                )
                                .monospace()
                                .size(11.5)
                                .color(p.fg_dim),
                            );
                        } else {
                            for line in &st.console_lines {
                                let col = if line.starts_with("$ ") {
                                    p.term_prompt
                                } else if line.contains("LINK DOWN") {
                                    p.readable_accent(p.danger)
                                } else if line.starts_with("[NOTE]") {
                                    p.readable_accent(p.warn)
                                } else {
                                    p.term_fg
                                };
                                ui.label(RichText::new(line).monospace().size(11.2).color(col));
                            }
                        }
                    });
            });
    });
}

fn build_bdp_diagnostic(st: &TrafficGenState, telem: &PathTelemetry) -> (String, Color32) {
    if !telem.reachable {
        let reason = telem.reason.as_deref().unwrap_or("No valid path");
        return (
            format!("Path Unreachable: {reason}"),
            Color32::from_rgb(0xEF, 0x44, 0x44),
        );
    }
    let bdp_kb = (compute_bdp_bytes(telem.bottleneck_mbps, telem.rtt_ms) / 1024.0).max(1.0);
    match st.protocol {
        TrafficProtocol::Tcp => {
            if st.tcp_window_kb > 0
                && ((st.tcp_window_kb as f64) * (st.parallel_streams as f64)) < bdp_kb
            {
                let win_cap = ((st.tcp_window_kb as f64 * 1024.0 * 8.0)
                    / (telem.rtt_ms.max(0.4) as f64 / 1000.0)
                    / 1_000_000.0)
                    * (st.parallel_streams as f64);
                return (
                    format!(
                        "BDP Advisory: Pipe BDP is {:.0} KB ({:.0} Mbps x {:.1} ms RTT). Your {} KB window x {} stream(s) caps TCP at ~{:.1} Mbps — switch Window to Auto (BDP) or raise -P.",
                        bdp_kb,
                        telem.bottleneck_mbps,
                        telem.rtt_ms,
                        st.tcp_window_kb,
                        st.parallel_streams,
                        win_cap
                    ),
                    Color32::from_rgb(0xF5, 0x9E, 0x0B),
                );
            }
            if telem.loss_pct > 0.05 {
                return (
                    format!(
                        "Loss Throttling: {:.1}% path loss reduces {} TCP throughput (BDP {:.0} KB). Try switching Congestion Control to BBR or raising -P parallel streams.",
                        telem.loss_pct,
                        st.congestion.label(),
                        bdp_kb
                    ),
                    Color32::from_rgb(0xF5, 0x9E, 0x0B),
                );
            }
            (
                format!(
                    "Healthy Path: Bottleneck {} · BDP {:.0} KB · Optimal TCP Window >= {:.0} KB. Try injecting delay/loss in Link Quality or Chaos Tester mid-run!",
                    telem.bottleneck_label,
                    bdp_kb,
                    (bdp_kb * 1.5).max(64.0)
                ),
                Color32::from_rgb(0x10, 0xB9, 0x81),
            )
        }
        TrafficProtocol::Udp => {
            if st.udp_target_mbps > telem.bottleneck_mbps {
                let excess_pct = ((st.udp_target_mbps - telem.bottleneck_mbps)
                    / st.udp_target_mbps)
                    * 100.0;
                return (
                    format!(
                        "Queue Overflow Warning: UDP target ({:.0} Mbps) exceeds bottleneck ({:.0} Mbps on {}) -> ~{:.1}% datagram drops expected.",
                        st.udp_target_mbps,
                        telem.bottleneck_mbps,
                        telem.bottleneck_label,
                        excess_pct
                    ),
                    Color32::from_rgb(0xF5, 0x9E, 0x0B),
                );
            }
            (
                format!(
                    "UDP Within Capacity: Target {:.1} Mbps fits inside {} ({:.1} ms RTT, ±{:.2} ms jitter).",
                    st.udp_target_mbps, telem.bottleneck_label, telem.rtt_ms, telem.jitter_ms
                ),
                Color32::from_rgb(0x0E, 0xA5, 0xE9),
            )
        }
    }
}

fn render_throughput_chart(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    st: &TrafficGenState,
    bottleneck_mbps: f32,
) {
    let chart_h = 160.0;
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width().max(300.0), chart_h), Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, CornerRadius::same(8), Color32::from_rgb(0x09, 0x10, 0x1D));
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, p.border_strong),
        egui::StrokeKind::Inside,
    );

    let pad_l = 52.0;
    let pad_r = 14.0;
    let pad_t = 16.0;
    let pad_b = 22.0;
    let inner = Rect::from_min_max(
        Pos2::new(rect.min.x + pad_l, rect.min.y + pad_t),
        Pos2::new(rect.max.x - pad_r, rect.max.y - pad_b),
    );

    let peak_obs = st
        .samples
        .iter()
        .map(|s| s.tx_mbps.max(s.rx_mbps).max(s.bottleneck_mbps))
        .fold(bottleneck_mbps, f32::max);
    let y_max = (peak_obs * 1.15).max(10.0);

    // Horizontal Y-axis grid lines
    let grid_col = Color32::from_rgba_unmultiplied(148, 163, 184, 34);
    for i in 0..=4 {
        let frac = i as f32 / 4.0;
        let y = inner.min.y + inner.height() * frac;
        painter.line_segment(
            [Pos2::new(inner.min.x, y), Pos2::new(inner.max.x, y)],
            Stroke::new(0.8_f32, grid_col),
        );
        let val = y_max * (1.0 - frac);
        painter.text(
            Pos2::new(inner.min.x - 5.0, y),
            Align2::RIGHT_CENTER,
            format!("{val:.0}M"),
            FontId::monospace(9.5),
            Color32::from_rgb(0x94, 0xA3, 0xB8),
        );
    }

    // Bottleneck ceiling reference line
    if bottleneck_mbps > 0.0 && bottleneck_mbps <= y_max {
        let by = inner.max.y - (bottleneck_mbps / y_max) * inner.height();
        let cap_col = Color32::from_rgb(0x38, 0xBD, 0xF8);
        let mut x = inner.min.x;
        while x < inner.max.x {
            let x2 = (x + 6.0).min(inner.max.x);
            painter.line_segment(
                [Pos2::new(x, by), Pos2::new(x2, by)],
                Stroke::new(1.1_f32, cap_col),
            );
            x += 10.0;
        }
        painter.text(
            Pos2::new(inner.max.x - 4.0, by - 7.0),
            Align2::RIGHT_CENTER,
            format!("Cap {bottleneck_mbps:.0} Mbps"),
            FontId::monospace(9.0),
            cap_col,
        );
    }

    if st.samples.is_empty() {
        painter.text(
            inner.center(),
            Align2::CENTER_CENTER,
            "Waiting for benchmark data...",
            FontId::proportional(12.0),
            Color32::from_rgb(0x64, 0x74, 0x8B),
        );
        return;
    }

    let count = st.samples.len();
    let x_span = (count.max(10) - 1).max(1) as f32;
    let to_pt = |idx: usize, mbps: f32| -> Pos2 {
        let x = inner.min.x + ((idx as f32) / x_span) * inner.width();
        let y = inner.max.y - (mbps.clamp(0.0, y_max) / y_max) * inner.height();
        Pos2::new(x, y)
    };

    let tx_col = Color32::from_rgb(0x34, 0xD3, 0x99);
    let rx_col = Color32::from_rgb(0xA7, 0x8B, 0xFA);

    let mut tx_pts = Vec::with_capacity(count);
    let mut rx_pts = Vec::with_capacity(count);
    for (i, s) in st.samples.iter().enumerate() {
        let pt = to_pt(i, s.tx_mbps);
        tx_pts.push(pt);
        if st.direction == TrafficDirection::Bidir {
            rx_pts.push(to_pt(i, s.rx_mbps));
        }
        // Subtle vertical fill bar under each sample point
        painter.line_segment(
            [Pos2::new(pt.x, inner.max.y), pt],
            Stroke::new(
                (inner.width() / x_span * 0.42).clamp(1.5, 10.0),
                Color32::from_rgba_unmultiplied(52, 211, 153, 28),
            ),
        );
        if !s.reachable {
            painter.circle_filled(
                Pos2::new(pt.x, inner.max.y - 4.0),
                3.8,
                Color32::from_rgb(0xF8, 0x71, 0x71),
            );
        } else if s.path_changed {
            painter.line_segment(
                [Pos2::new(pt.x, inner.min.y), Pos2::new(pt.x, inner.max.y)],
                Stroke::new(1.2_f32, Color32::from_rgb(0xFB, 0xBF, 0x24)),
            );
        }
    }

    if tx_pts.len() >= 2 {
        painter.add(Shape::line(tx_pts.clone(), Stroke::new(2.2_f32, tx_col)));
    }
    if let Some(&last) = tx_pts.last() {
        painter.circle_filled(last, 3.8, tx_col);
    }
    if rx_pts.len() >= 2 {
        painter.add(Shape::line(rx_pts, Stroke::new(1.8_f32, rx_col)));
    }

    // X-axis time labels
    let first_s = st.samples.front().map(|s| s.sec_idx).unwrap_or(1);
    let last_s = st.samples.back().map(|s| s.sec_idx).unwrap_or(1);
    painter.text(
        Pos2::new(inner.min.x, inner.max.y + 11.0),
        Align2::LEFT_CENTER,
        format!("{first_s}s"),
        FontId::monospace(9.5),
        Color32::from_rgb(0x94, 0xA3, 0xB8),
    );
    painter.text(
        Pos2::new(inner.max.x, inner.max.y + 11.0),
        Align2::RIGHT_CENTER,
        format!("{last_s}s"),
        FontId::monospace(9.5),
        Color32::from_rgb(0x94, 0xA3, 0xB8),
    );
}

fn render_history_tab(ui: &mut egui::Ui, p: &ThemePalette, st: &mut TrafficGenState) {
    let mut clear_history = false;
    section_card(ui, p, "BENCHMARK RUN HISTORY", None, |ui| {
        if st.history.is_empty() {
            empty_hint(
                ui,
                p,
                "No completed benchmarks yet",
                "Run a TCP or UDP throughput test and let it finish (or press Stop) to compare runs side-by-side here.",
            );
            return;
        }
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(
                    "Compare before/after runs when tuning Link Quality, TCP Window, Congestion Control, or Chaos failovers.",
                )
                .size(11.5)
                .color(p.fg_dim),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if action_button(ui, p, "Clear History", BtnKind::Ghost, false).clicked() {
                    clear_history = true;
                }
            });
        });
        ui.add_space(SP_S);

        egui::Grid::new("tg_history_tbl")
            .striped(true)
            .spacing([14.0, 7.0])
            .show(ui, |ui| {
                table_header_row(
                    ui,
                    p,
                    &[
                        "Run",
                        "Endpoints",
                        "Proto",
                        "Avg / Peak",
                        "Transfer",
                        "RTT / Jitter",
                        "Retr / Loss",
                        "Failovers",
                    ],
                );
                for r in &st.history {
                    ui.label(
                        RichText::new(format!("#{}", r.run_id))
                            .monospace()
                            .color(p.fg_dim),
                    );
                    ui.label(
                        RichText::new(format!("{} -> {}", r.src_name, r.dst_name))
                            .strong()
                            .size(11.5),
                    )
                    .on_hover_text(format!(
                        "Direction: {} · Min: {:.1} Mbps\nPath: {}\nBottleneck: {}",
                        r.direction.label(),
                        r.min_mbps,
                        r.path_summary,
                        r.bottleneck_label
                    ));
                    let p_lbl = match r.protocol {
                        TrafficProtocol::Tcp => {
                            format!("TCP -P{} {}", r.streams, r.congestion.label())
                        }
                        TrafficProtocol::Udp => "UDP".to_string(),
                    };
                    soft_badge(
                        ui,
                        p,
                        &p_lbl,
                        if r.protocol == TrafficProtocol::Tcp {
                            p.primary
                        } else {
                            p.violet
                        },
                    );
                    ui.label(
                        RichText::new(format!("{:.1} / {:.1} Mbps", r.avg_mbps, r.peak_mbps))
                            .monospace()
                            .strong()
                            .color(p.readable_accent(p.accent)),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{:.1} MB ({}s)",
                            r.total_transfer_mb, r.duration_secs
                        ))
                        .monospace()
                        .size(11.5),
                    );
                    ui.label(
                        RichText::new(format!("{:.1}ms / ±{:.2}ms", r.avg_rtt_ms, r.avg_jitter_ms))
                            .monospace()
                            .size(11.5),
                    );
                    let loss_txt = match r.protocol {
                        TrafficProtocol::Tcp => {
                            format!("{} retr ({:.1}%)", r.total_retransmits, r.avg_loss_pct)
                        }
                        TrafficProtocol::Udp => format!("{:.1}% loss", r.avg_loss_pct),
                    };
                    ui.label(RichText::new(loss_txt).monospace().size(11.5).color(
                        if r.avg_loss_pct > 0.5 || r.total_retransmits > 0 {
                            p.readable_accent(p.warn)
                        } else {
                            p.fg_muted
                        },
                    ));
                    ui.label(RichText::new(r.failover_events.to_string()).monospace());
                    ui.end_row();
                }
            });
    });
    if clear_history {
        st.history.clear();
    }
}
