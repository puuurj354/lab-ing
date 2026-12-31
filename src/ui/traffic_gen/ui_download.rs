//! Zero-disk Virtual File Download Experiment tab and live speed curve plot.

use super::state::{DownloadSimState, TrafficGenState};
use crate::domain::model::{Lab, PacketProto};
use crate::domain::physics::throughput::analyze_lab_path_for_service;
use crate::ui::theme::{subtle_button, ThemePalette};
use crate::ui::ui_kit::{copy_chip, notice_banner, section_card, stat_tile, SP_M, SP_S, SP_XS};
use egui::{Align2, Color32, CornerRadius, FontId, Pos2, Rect, RichText, Sense, Shape, Stroke, Vec2};

pub(super) fn render_file_download_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &Lab,
    st: &mut TrafficGenState,
    candidates: &[(u32, String)],
    toast: &mut Option<String>,
) {
    // Live path telemetry (recalculated continuously so dragging a device updates RF/speed preview even while idle!)
    let live_telem = if st.download.active {
        st.download.latest_telemetry.clone()
    } else {
        match (st.dst_node_id, st.src_node_id) {
            (Some(srv), Some(cli)) if srv != cli => Some(analyze_lab_path_for_service(
                lab,
                cli,
                srv,
                PacketProto::Tcp,
                Some(80),
            )),
            _ => None,
        }
    };

    // 1. Download Target & Virtual File Setup
    section_card(
        ui,
        p,
        "VIRTUAL FILE DOWNLOAD EXPERIMENT (ZERO-DISK)",
        Some(("TCP / HTTP", p.primary)),
        |ui| {
            if candidates.len() < 2 {
                notice_banner(
                    ui,
                    p,
                    "Add at least two devices (e.g. Server/NAS + Wi-Fi AP + PC) and connect them to experiment with live downloads.",
                    p.warn,
                );
                return;
            }

            ui.horizontal_wrapped(|ui| {
                let srv_lbl = st
                    .dst_node_id
                    .and_then(|id| {
                        candidates
                            .iter()
                            .find(|(cid, _)| *cid == id)
                            .map(|(_, l)| l.clone())
                    })
                    .unwrap_or_else(|| "Select file server".to_string());
                ui.label(RichText::new("File Server:").size(12.0).color(p.fg_muted));
                egui::ComboBox::from_id_salt("dl_srv_sel")
                    .selected_text(srv_lbl)
                    .width(175.0)
                    .show_ui(ui, |ui| {
                        for (cid, lbl) in candidates {
                            ui.selectable_value(&mut st.dst_node_id, Some(*cid), lbl);
                        }
                    });

                if subtle_button(ui, p, "<->", false)
                    .on_hover_text("Swap server and client")
                    .clicked()
                {
                    std::mem::swap(&mut st.src_node_id, &mut st.dst_node_id);
                }

                let cli_lbl = st
                    .src_node_id
                    .and_then(|id| {
                        candidates
                            .iter()
                            .find(|(cid, _)| *cid == id)
                            .map(|(_, l)| l.clone())
                    })
                    .unwrap_or_else(|| "Select client".to_string());
                ui.label(RichText::new("Client:").size(12.0).color(p.fg_muted));
                egui::ComboBox::from_id_salt("dl_cli_sel")
                    .selected_text(cli_lbl)
                    .width(175.0)
                    .show_ui(ui, |ui| {
                        for (cid, lbl) in candidates {
                            ui.selectable_value(&mut st.src_node_id, Some(*cid), lbl);
                        }
                    });
            });

            ui.add_space(SP_S);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Virtual File:").size(12.0).color(p.fg_muted));
                ui.add(
                    egui::TextEdit::singleline(&mut st.download.file_name).desired_width(210.0),
                );
                ui.label(RichText::new("Size:").size(12.0).color(p.fg_muted));
                ui.add(
                    egui::DragValue::new(&mut st.download.total_size_mb)
                        .range(10.0..=10000.0)
                        .speed(10.0)
                        .suffix(" MB"),
                );

                for (fname, sz) in [
                    ("Patch-50MB.tar.gz", 50.0_f32),
                    ("Ubuntu-24.04-Desktop.iso", 500.0),
                    ("4K-Raw-Footage.mkv", 1024.0),
                    ("NAS-Backup-4GB.bin", 4096.0),
                ] {
                    if ui.small_button(format!("{sz:.0} MB")).clicked() {
                        st.download.file_name = fname.to_string();
                        st.download.total_size_mb = sz;
                    }
                }
            });

            ui.add_space(SP_XS);
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(
                    &mut st.highlight_path_on_canvas,
                    "Highlight download path on canvas",
                );
                ui.checkbox(
                    &mut st.emit_wireshark_frames,
                    "Emit live HTTP TCP:80 packets to Wireshark",
                );
            });
        },
    );

    ui.add_space(SP_M);

    // 2. Progress Bar + Live Speed & RF Signal Telemetry
    let frac = (st.download.downloaded_mb / st.download.total_size_mb.max(1.0)).clamp(0.0, 1.0);
    let cur_mbps = if st.download.active {
        st.download.current_mbps
    } else {
        live_telem
            .as_ref()
            .map(|t| t.bottleneck_mbps)
            .unwrap_or(0.0)
    };
    let cur_mbytes_s = cur_mbps / 8.0;
    let remaining_mb = (st.download.total_size_mb - st.download.downloaded_mb).max(0.0);
    let eta_str = if st.download.completed {
        "Done".to_string()
    } else if !st.download.active {
        if cur_mbytes_s > 0.01 {
            format!("~{:.0}s est", st.download.total_size_mb / cur_mbytes_s)
        } else {
            "Unreachable".to_string()
        }
    } else if cur_mbytes_s <= 0.005 {
        "STALLED".to_string()
    } else {
        let secs = (remaining_mb / cur_mbytes_s).ceil() as u32;
        if secs >= 60 {
            format!("{}m {:02}s", secs / 60, secs % 60)
        } else {
            format!("{secs}s")
        }
    };

    let bar_col = if st.download.completed {
        p.accent
    } else if st.download.active && cur_mbps <= 0.01 {
        p.danger
    } else if cur_mbps < 15.0 {
        p.warn
    } else {
        p.primary
    };

    section_card(
        ui,
        p,
        &format!("DOWNLOAD PROGRESS — {}", st.download.file_name),
        live_telem
            .as_ref()
            .and_then(|t| t.rf_summary.as_deref())
            .map(|s| {
                let c = live_telem
                    .as_ref()
                    .and_then(|t| t.rf_dbm)
                    .map(|dbm| {
                        if dbm >= -67.0 {
                            p.accent
                        } else if dbm >= -82.0 {
                            p.warn
                        } else {
                            p.danger
                        }
                    })
                    .unwrap_or(p.info);
                (s, c)
            }),
        |ui| {
            // Custom crisp progress bar with embedded percentage & transferred MB
            let bar_h = 26.0;
            let (bar_rect, _) = ui.allocate_exact_size(
                Vec2::new(ui.available_width().max(260.0), bar_h),
                Sense::hover(),
            );
            let painter = ui.painter_at(bar_rect);
            painter.rect_filled(bar_rect, CornerRadius::same(7), p.bg_elev_2);
            if frac > 0.0 {
                let fill_w = (bar_rect.width() * frac).max(6.0);
                let fill_rect =
                    Rect::from_min_size(bar_rect.min, Vec2::new(fill_w, bar_rect.height()));
                painter.rect_filled(fill_rect, CornerRadius::same(7), bar_col);
            }
            painter.rect_stroke(
                bar_rect,
                CornerRadius::same(7),
                Stroke::new(1.0_f32, p.border_strong),
                egui::StrokeKind::Inside,
            );
            let bar_txt = format!(
                "{:.1} / {:.0} MB  ({:.1}%)",
                st.download.downloaded_mb,
                st.download.total_size_mb,
                frac * 100.0
            );
            painter.text(
                bar_rect.center(),
                Align2::CENTER_CENTER,
                bar_txt,
                FontId::monospace(12.0),
                if frac > 0.48 { Color32::WHITE } else { p.fg },
            );

            ui.add_space(SP_M);

            let avg_mbs = if st.download.elapsed_s > 0.2 {
                st.download.downloaded_mb / st.download.elapsed_s
            } else {
                0.0
            };
            let rf_or_cap = live_telem
                .as_ref()
                .map(|t| {
                    if let Some(rf) = &t.rf_summary {
                        rf.clone()
                    } else if t.reachable {
                        t.bottleneck_label.clone()
                    } else {
                        t.reason
                            .clone()
                            .unwrap_or_else(|| "Unreachable".to_string())
                    }
                })
                .unwrap_or_else(|| "Select endpoints".to_string());

            ui.columns(4, |cols| {
                stat_tile(
                    &mut cols[0],
                    p,
                    "DOWNLOAD SPEED",
                    &format!("{cur_mbytes_s:.2} MB/s"),
                    Some(&format!("{cur_mbps:.1} Mbps · Avg {avg_mbs:.2} MB/s")),
                    if cur_mbps > 0.1 { p.accent } else { p.danger },
                );
                stat_tile(
                    &mut cols[1],
                    p,
                    "ESTIMATED TIME (ETA)",
                    &eta_str,
                    Some(&format!(
                        "Elapsed {:.1}s · Stalled {:.1}s",
                        st.download.elapsed_s, st.download.stalled_s
                    )),
                    if eta_str == "STALLED" {
                        p.danger
                    } else {
                        p.primary
                    },
                );
                stat_tile(
                    &mut cols[2],
                    p,
                    "LINK / WI-FI SIGNAL",
                    &live_telem
                        .as_ref()
                        .and_then(|t| t.rf_dbm.map(|d| format!("{d:.0} dBm")))
                        .unwrap_or_else(|| {
                            live_telem
                                .as_ref()
                                .map(|t| format!("{:.0} Mbps", t.bottleneck_mbps))
                                .unwrap_or_else(|| "—".to_string())
                        }),
                    Some(&rf_or_cap),
                    live_telem
                        .as_ref()
                        .map(|t| if t.reachable { p.info } else { p.danger })
                        .unwrap_or(p.fg_dim),
                );
                stat_tile(
                    &mut cols[3],
                    p,
                    "LOSS / RETRANSMITS",
                    &format!("{} retr", st.download.retransmits),
                    Some(&format!(
                        "Loss {:.1}% · RTT {:.1} ms",
                        live_telem.as_ref().map(|t| t.loss_pct).unwrap_or(0.0),
                        live_telem.as_ref().map(|t| t.rtt_ms).unwrap_or(0.0)
                    )),
                    if st.download.retransmits > 0 {
                        p.warn
                    } else {
                        p.violet
                    },
                );
            });
        },
    );

    ui.add_space(SP_M);

    // 3. Live Download Speed Curve (MB/s)
    section_card(ui, p, "LIVE DOWNLOAD SPEED CURVE (MB/S)", None, |ui| {
        render_download_speed_chart(ui, p, &st.download);
    });

    ui.add_space(SP_S);
    notice_banner(
        ui,
        p,
        "Experiment Tip: While downloading, drag the Client further away from the Wi-Fi AP on the canvas, draw a Concrete/Metal wall in Tools -> RF Radio World, or add Delay/Loss in Link Quality — watch the speed curve plunge & recover live!",
        p.info,
    );

    ui.add_space(SP_M);

    // 4. Real Network Terminal Command (Docker / Real QEMU genuine TCP stream over L2Fabric!)
    let srv_ip = st
        .dst_node_id
        .and_then(|id| lab.node(id))
        .and_then(|n| n.first_ip())
        .map(|s| s.split('/').next().unwrap_or(&s).to_string())
        .unwrap_or_else(|| "<server-ip>".to_string());
    let mb_int = st.download.total_size_mb.round().clamp(1.0, 4096.0) as u32;
    let curl_cmd = format!(
        "curl --progress-bar http://{srv_ip}/test-download?mb={mb_int} -o /dev/null"
    );
    section_card(
        ui,
        p,
        "REAL NETWORK TEST (DOCKER / REAL QEMU TERMINAL)",
        Some(("Real TCP + Zero Disk", p.violet)),
        |ui| {
            ui.label(
                RichText::new(
                    "Run this command inside a real Docker PC (labing/pc) or QEMU VM terminal targeting a Docker Server/NAS (labing/server or labing/nas). Moving devices or drawing RF walls shapes the real L2Fabric TCP stream via token-bucket rate limiting!",
                )
                .size(11.5)
                .color(p.fg_muted),
            );
            ui.add_space(SP_XS);
            if copy_chip(ui, p, &curl_cmd, p.accent) {
                *toast = Some("Copied zero-disk curl download command".to_string());
            }
        },
    );
}

fn render_download_speed_chart(ui: &mut egui::Ui, p: &ThemePalette, dl: &DownloadSimState) {
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width().max(300.0), 125.0), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(8), Color32::from_rgb(0x09, 0x10, 0x1D));
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, p.border_strong),
        egui::StrokeKind::Inside,
    );

    let inner = Rect::from_min_max(
        Pos2::new(rect.min.x + 52.0, rect.min.y + 12.0),
        Pos2::new(rect.max.x - 14.0, rect.max.y - 20.0),
    );
    let max_mbs = dl
        .speed_history
        .iter()
        .map(|(_, spd, _)| *spd)
        .fold(dl.peak_mbps / 8.0, f32::max)
        .max(2.0)
        * 1.15;

    let grid_col = Color32::from_rgba_unmultiplied(148, 163, 184, 34);
    for i in 0..=3 {
        let frac = i as f32 / 3.0;
        let y = inner.min.y + inner.height() * frac;
        painter.line_segment(
            [Pos2::new(inner.min.x, y), Pos2::new(inner.max.x, y)],
            Stroke::new(0.8_f32, grid_col),
        );
        let val = max_mbs * (1.0 - frac);
        painter.text(
            Pos2::new(inner.min.x - 5.0, y),
            Align2::RIGHT_CENTER,
            format!("{val:.1}M/s"),
            FontId::monospace(9.0),
            Color32::from_rgb(0x94, 0xA3, 0xB8),
        );
    }

    if dl.speed_history.is_empty() {
        painter.text(
            inner.center(),
            Align2::CENTER_CENTER,
            "Press 'Start Download' to watch live download speed (MB/s)",
            FontId::proportional(11.5),
            Color32::from_rgb(0x64, 0x74, 0x8B),
        );
        return;
    }

    let n = dl.speed_history.len();
    let x_span = (n.max(12) - 1).max(1) as f32;
    let line_col = Color32::from_rgb(0x38, 0xBD, 0xF8);
    let mut pts = Vec::with_capacity(n);
    for (i, &(_, spd, stalled)) in dl.speed_history.iter().enumerate() {
        let x = inner.min.x + (i as f32 / x_span) * inner.width();
        let y = inner.max.y - (spd.clamp(0.0, max_mbs) / max_mbs) * inner.height();
        let pt = Pos2::new(x, y);
        pts.push(pt);
        painter.line_segment(
            [Pos2::new(x, inner.max.y), pt],
            Stroke::new(
                (inner.width() / x_span * 0.45).clamp(1.5, 8.0),
                Color32::from_rgba_unmultiplied(56, 189, 248, 30),
            ),
        );
        if stalled {
            painter.circle_filled(
                Pos2::new(x, inner.max.y - 3.5),
                3.4,
                Color32::from_rgb(0xF8, 0x71, 0x71),
            );
        }
    }
    if pts.len() >= 2 {
        painter.add(Shape::line(pts.clone(), Stroke::new(2.1_f32, line_col)));
    }
    if let Some(&last) = pts.last() {
        painter.circle_filled(last, 3.6, line_col);
    }
}
