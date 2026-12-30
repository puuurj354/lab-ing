//! Built-in Traffic Generator & Throughput Benchmark (ala `iperf3`).
//!
//! Computes realistic path-aware TCP (BDP window, parallel streams, Mathis/CUBIC/BBR loss physics)
//! and UDP (target bitrate, queue overflow loss, jitter) benchmarks across both Simulation and
//! Real VM / Docker topologies. Updates live canvas `link.traffic_kbps` (lighting up Traffic
//! Heatmap & animated pulses), reacts immediately to live Link Quality changes and Network Chaos
//! link cuts/failovers, and optionally emits authentic Ethernet+IPv4+TCP/UDP port-5201 frames
//! into `L2Fabric` so active Wireshark & Packet Capture sessions decode them in real time.

use crate::domain::model::*;
use crate::infra::office_engine::internet_checksum;
use crate::infra::pcap_capture::parse_mac_bytes;
use crate::ui::pro_tools::{compute_pon_paths_for_lab, effective_link_physics};
use crate::infra::qemu_engine::{emit_synthetic_fabric_frames, FabricShared};
use crate::domain::sim::{parse_ipv4, trace_packet_flow, Ipv4Cidr};
use crate::ui::theme::{danger_button, primary_button, soft_badge, subtle_button, ThemePalette};
use crate::ui::ui_kit::{
    action_button, copy_chip, empty_hint, notice_banner, section_card, segmented_tabs, stat_tile,
    status_dot_pill, table_header_row, BtnKind, SP_M, SP_S, SP_XS,
};
use egui::{Align2, Color32, CornerRadius, FontId, Margin, Pos2, Rect, RichText, Sense, Shape, Stroke, Vec2};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const IPERF_DEFAULT_PORT: u16 = 5201;
const MAX_HISTORY_RUNS: usize = 20;
const MAX_CHART_SAMPLES: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficProtocol {
    Tcp,
    Udp,
}

impl TrafficProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    pub fn to_packet_proto(self) -> PacketProto {
        match self {
            Self::Tcp => PacketProto::Tcp,
            Self::Udp => PacketProto::Udp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDirection {
    Upload,
    Reverse,
    Bidir,
}

impl TrafficDirection {
    pub fn label(self) -> &'static str {
        match self {
            Self::Upload => "Client -> Server",
            Self::Reverse => "Reverse (-R)",
            Self::Bidir => "Bidirectional",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpCongestion {
    Cubic,
    Bbr,
    Reno,
}

impl TcpCongestion {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cubic => "CUBIC",
            Self::Bbr => "BBR",
            Self::Reno => "Reno",
        }
    }

    pub fn cli_flag(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
            Self::Reno => "reno",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DscpClass {
    Be,
    Af21,
    Af41,
    Ef,
}

impl DscpClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::Be => "BE (0)",
            Self::Af21 => "AF21 (18)",
            Self::Af41 => "AF41 (34)",
            Self::Ef => "EF (46)",
        }
    }

    pub fn tos_byte(self) -> u8 {
        match self {
            Self::Be => 0x00,
            Self::Af21 => 18 << 2,
            Self::Af41 => 34 << 2,
            Self::Ef => 46 << 2,
        }
    }

    pub fn cli_val(self) -> Option<&'static str> {
        match self {
            Self::Be => None,
            Self::Af21 => Some("af21"),
            Self::Af41 => Some("af41"),
            Self::Ef => Some("ef"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficTab {
    LiveRun,
    FileDownload,
    History,
}

/// Interactive zero-disk File Download Experiment state (reacts live to Wi-Fi distance, walls & impairments).
#[derive(Debug, Clone)]
pub struct DownloadSimState {
    pub file_name: String,
    pub total_size_mb: f32,
    pub active: bool,
    pub paused: bool,
    pub completed: bool,
    pub downloaded_mb: f32,
    pub current_mbps: f32,
    pub peak_mbps: f32,
    pub elapsed_s: f32,
    pub stalled_s: f32,
    pub retransmits: u32,
    pub last_tick_s: f64,
    pub last_chart_s: f64,
    pub active_links: Vec<u32>,
    /// `(elapsed_s, speed_mbytes_per_sec, stalled)`
    pub speed_history: VecDeque<(f32, f32, bool)>,
    pub latest_telemetry: Option<PathTelemetry>,
}

impl Default for DownloadSimState {
    fn default() -> Self {
        Self {
            file_name: "Ubuntu-24.04-Desktop.iso".to_string(),
            total_size_mb: 500.0,
            active: false,
            paused: false,
            completed: false,
            downloaded_mb: 0.0,
            current_mbps: 0.0,
            peak_mbps: 0.0,
            elapsed_s: 0.0,
            stalled_s: 0.0,
            retransmits: 0,
            last_tick_s: 0.0,
            last_chart_s: 0.0,
            active_links: Vec::new(),
            speed_history: VecDeque::new(),
            latest_telemetry: None,
        }
    }
}

/// Real-time end-to-end physical/logical characteristics along the currently active path.
#[derive(Debug, Clone)]
pub struct PathTelemetry {
    pub reachable: bool,
    pub path_links: Vec<u32>,
    pub path_summary: String,
    pub bottleneck_mbps: f32,
    pub bottleneck_label: String,
    pub rtt_ms: f32,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    pub rf_summary: Option<String>,
    pub rf_dbm: Option<f32>,
    pub reason: Option<String>,
}

/// One 1-second reporting interval (matching `iperf3` output rows).
#[derive(Debug, Clone)]
pub struct TrafficIntervalSample {
    pub sec_idx: u32,
    pub tx_mbps: f32,
    pub rx_mbps: f32,
    pub transfer_mb: f32,
    pub bottleneck_mbps: f32,
    pub rtt_ms: f32,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    pub retransmits: u32,
    pub cwnd_kb: u32,
    pub lost_datagrams: u32,
    pub total_datagrams: u32,
    pub reachable: bool,
    pub path_changed: bool,
}

/// Completed benchmark run record for the Run History comparison tab.
#[derive(Debug, Clone)]
pub struct TrafficRunSummary {
    pub run_id: u32,
    pub src_name: String,
    pub dst_name: String,
    pub protocol: TrafficProtocol,
    pub direction: TrafficDirection,
    pub streams: u8,
    pub congestion: TcpCongestion,
    pub duration_secs: u32,
    pub avg_mbps: f32,
    pub peak_mbps: f32,
    pub min_mbps: f32,
    pub total_transfer_mb: f32,
    pub avg_rtt_ms: f32,
    pub avg_jitter_ms: f32,
    pub total_retransmits: u32,
    pub avg_loss_pct: f32,
    pub bottleneck_label: String,
    pub path_summary: String,
    pub failover_events: u32,
}

pub struct TrafficGenState {
    pub open: bool,
    pub tab: TrafficTab,
    pub src_node_id: Option<u32>,
    pub dst_node_id: Option<u32>,

    // Test configuration
    pub protocol: TrafficProtocol,
    pub direction: TrafficDirection,
    pub port: u16,
    pub parallel_streams: u8,
    pub congestion: TcpCongestion,
    /// `0` means Auto (BDP-tuned), otherwise explicit TCP window in KB.
    pub tcp_window_kb: u32,
    pub mss_bytes: u16,
    pub udp_target_mbps: f32,
    pub udp_datagram_bytes: u16,
    pub dscp: DscpClass,
    /// `0` means continuous until manually stopped.
    pub duration_secs: u32,
    pub highlight_path_on_canvas: bool,
    pub emit_wireshark_frames: bool,

    // Live execution state
    pub running: bool,
    pub start_time_s: f64,
    pub last_sample_s: f64,
    pub last_packet_s: f64,
    pub elapsed_secs: u32,
    pub active_path_links: Vec<u32>,
    pub last_path_summary: String,
    pub latest_telemetry: Option<PathTelemetry>,
    pub samples: VecDeque<TrafficIntervalSample>,
    pub console_lines: Vec<String>,
    pub pkt_seq: u32,
    pub next_run_id: u32,
    pub history: Vec<TrafficRunSummary>,
    pub download: DownloadSimState,
    pub last_error: Option<String>,
}

impl Default for TrafficGenState {
    fn default() -> Self {
        Self {
            open: false,
            tab: TrafficTab::LiveRun,
            src_node_id: None,
            dst_node_id: None,
            protocol: TrafficProtocol::Tcp,
            direction: TrafficDirection::Upload,
            port: IPERF_DEFAULT_PORT,
            parallel_streams: 1,
            congestion: TcpCongestion::Cubic,
            tcp_window_kb: 0, // Auto BDP
            mss_bytes: 1460,
            udp_target_mbps: 50.0,
            udp_datagram_bytes: 1472,
            dscp: DscpClass::Be,
            duration_secs: 15,
            highlight_path_on_canvas: true,
            emit_wireshark_frames: true,
            running: false,
            start_time_s: 0.0,
            last_sample_s: 0.0,
            last_packet_s: 0.0,
            elapsed_secs: 0,
            active_path_links: Vec::new(),
            last_path_summary: String::new(),
            latest_telemetry: None,
            samples: VecDeque::new(),
            console_lines: Vec::new(),
            pkt_seq: 1,
            next_run_id: 1,
            history: Vec::new(),
            download: DownloadSimState::default(),
            last_error: None,
        }
    }
}

impl TrafficGenState {
    /// Returns true whenever either `iperf3` or the File Download Simulator is actively running.
    pub fn is_busy(&self) -> bool {
        self.running || (self.download.active && !self.download.paused)
    }

    /// Stops any active test cleanly and clears live canvas traffic indicators.
    pub fn reset_for_lab_switch(&mut self) {
        self.running = false;
        self.src_node_id = None;
        self.dst_node_id = None;
        self.active_path_links.clear();
        self.last_path_summary.clear();
        self.latest_telemetry = None;
        self.samples.clear();
        self.console_lines.clear();
        self.download = DownloadSimState::default();
        self.last_error = None;
    }

    /// Starts (or restarts) a zero-disk visual File Download Experiment between `dst_node_id` (Server)
    /// and `src_node_id` (Client).
    pub fn start_download(&mut self, lab: &Lab, now: f64) -> Result<(), String> {
        let Some(client_id) = self.src_node_id else {
            return Err("Select a client device first.".to_string());
        };
        let Some(server_id) = self.dst_node_id else {
            return Err("Select a file server device first.".to_string());
        };
        if client_id == server_id {
            return Err("Client and Server devices must be different.".to_string());
        }
        if lab.node(client_id).is_none() || lab.node(server_id).is_none() {
            return Err("Selected client or server device no longer exists.".to_string());
        }
        self.download.active = true;
        self.download.paused = false;
        self.download.completed = false;
        self.download.downloaded_mb = 0.0;
        self.download.current_mbps = 0.0;
        self.download.peak_mbps = 0.0;
        self.download.elapsed_s = 0.0;
        self.download.stalled_s = 0.0;
        self.download.retransmits = 0;
        self.download.last_tick_s = now;
        self.download.last_chart_s = now - 0.5;
        self.download.speed_history.clear();
        self.download.latest_telemetry = Some(analyze_lab_path_for_service(
            lab,
            client_id,
            server_id,
            PacketProto::Tcp,
            Some(80),
        ));
        self.last_error = None;
        Ok(())
    }

    /// Cancels an active File Download Experiment and clears canvas link traffic.
    pub fn stop_download(&mut self, lab: &mut Lab) {
        for &lid in &self.download.active_links {
            if let Some(l) = lab.link_mut(lid) {
                l.traffic_kbps = 0.0;
            }
        }
        self.download.active = false;
        self.download.paused = false;
        self.download.current_mbps = 0.0;
        self.download.active_links.clear();
    }

    /// Smoothly advances the File Download Simulator (at ~8-10 Hz) so dragging a device away
    /// from a Wi-Fi AP or placing an RF wall immediately slows or stalls the progress bar!
    pub fn tick_download(
        &mut self,
        lab: &mut Lab,
        now: f64,
        fabric: &Arc<Mutex<FabricShared>>,
        fabric_started_at: Instant,
    ) -> Option<Vec<u32>> {
        if !self.download.active || self.download.paused {
            return None;
        }
        let (Some(client_id), Some(server_id)) = (self.src_node_id, self.dst_node_id) else {
            self.stop_download(lab);
            return None;
        };

        let dt = (now - self.download.last_tick_s).clamp(0.0, 0.5) as f32;
        if dt < 0.08 {
            return Some(self.download.active_links.clone());
        }
        self.download.last_tick_s = now;

        // Clear prior path load before recalculating live RF/routing path
        for &lid in &self.download.active_links {
            if let Some(l) = lab.link_mut(lid) {
                l.traffic_kbps = 0.0;
            }
        }

        let telem = analyze_lab_path_for_service(lab, client_id, server_id, PacketProto::Tcp, Some(80));
        let sample = compute_interval_metrics(self, &telem, (self.download.elapsed_s as u32).max(1) + 2, false);
        self.download.elapsed_s += dt;

        let mbps = if sample.reachable { sample.tx_mbps } else { 0.0 };
        let mbytes_per_sec = mbps / 8.0;
        self.download.current_mbps = mbps;
        self.download.peak_mbps = self.download.peak_mbps.max(mbps);
        self.download.active_links = telem.path_links.clone();

        if mbps > 0.01 {
            self.download.downloaded_mb = (self.download.downloaded_mb + mbytes_per_sec * dt)
                .min(self.download.total_size_mb);
            self.download.retransmits = self
                .download
                .retransmits
                .saturating_add(((sample.retransmits as f32) * dt).round() as u32);
            for &lid in &self.download.active_links {
                if let Some(l) = lab.link_mut(lid) {
                    l.traffic_kbps = mbps * 1000.0;
                }
            }
            if self.emit_wireshark_frames && now - self.last_packet_s >= 0.16 {
                self.last_packet_s = now;
                if let (Some(srv), Some(cli)) = (lab.node(server_id), lab.node(client_id)) {
                    let frame = build_iperf_ethernet_frame(
                        srv,
                        cli,
                        TrafficProtocol::Tcp,
                        80,
                        self.dscp,
                        self.pkt_seq,
                        false,
                    );
                    self.pkt_seq = self.pkt_seq.wrapping_add(1);
                    emit_synthetic_fabric_frames(fabric, fabric_started_at, &self.download.active_links, &frame);
                }
            }
        } else {
            self.download.stalled_s += dt;
        }

        if now - self.download.last_chart_s >= 0.45 {
            self.download.last_chart_s = now;
            self.download
                .speed_history
                .push_back((self.download.elapsed_s, mbytes_per_sec, mbps <= 0.01));
            while self.download.speed_history.len() > MAX_CHART_SAMPLES {
                self.download.speed_history.pop_front();
            }
        }

        self.download.latest_telemetry = Some(telem);
        let highlight = self.download.active_links.clone();

        if self.download.downloaded_mb >= self.download.total_size_mb - 1e-4 {
            self.download.downloaded_mb = self.download.total_size_mb;
            self.download.completed = true;
            self.stop_download(lab);
        }

        Some(highlight)
    }

    /// Starts a new `iperf3` benchmark run after validating endpoints.
    pub fn start_run(&mut self, lab: &Lab, now: f64) -> Result<(), String> {
        let Some(src_id) = self.src_node_id else {
            return Err("Select a source client device first.".to_string());
        };
        let Some(dst_id) = self.dst_node_id else {
            return Err("Select a target server device first.".to_string());
        };
        if src_id == dst_id {
            return Err("Source and target devices must be different.".to_string());
        }
        let src = lab
            .node(src_id)
            .ok_or_else(|| "Selected source device no longer exists.".to_string())?;
        let dst = lab
            .node(dst_id)
            .ok_or_else(|| "Selected target device no longer exists.".to_string())?;

        self.running = true;
        self.tab = TrafficTab::LiveRun;
        self.start_time_s = now;
        self.last_sample_s = now - 1.0; // Emit initial 1s interval right away on first tick
        self.last_packet_s = now - 0.5;
        self.elapsed_secs = 0;
        self.samples.clear();
        self.active_path_links.clear();
        self.last_path_summary.clear();
        self.last_error = None;

        let src_ip = src.first_ip().unwrap_or_else(|| "10.0.0.1".to_string());
        let dst_ip = dst.first_ip().unwrap_or_else(|| "10.0.0.2".to_string());
        let proto_hdr = match self.protocol {
            TrafficProtocol::Tcp => format!(
                "[ ID] Interval           Transfer     Bitrate         Retr  Cwnd ({})",
                self.congestion.label()
            ),
            TrafficProtocol::Udp => {
                "[ ID] Interval           Transfer     Bitrate         Jitter    Lost/Total Datagrams".to_string()
            }
        };
        self.console_lines = vec![
            format!("$ {}", format_iperf3_cli(self, lab)),
            format!(
                "Connecting to host {} ({dst_ip}), port {} ({}, {} stream(s))",
                dst.name, self.port, self.protocol.label(), self.parallel_streams
            ),
            format!(
                "[  5] local {src_ip} port 49152 connected to {dst_ip} port {}",
                self.port
            ),
            proto_hdr,
        ];
        Ok(())
    }

    /// Stops an active run, appends the authentic `iperf3` summary footer, records Run History,
    /// and clears `traffic_kbps` on the previously traversed links.
    pub fn stop_run(&mut self, lab: &mut Lab) {
        if !self.running {
            return;
        }
        self.running = false;
        for &lid in &self.active_path_links {
            if let Some(l) = lab.link_mut(lid) {
                l.traffic_kbps = 0.0;
            }
        }
        if let Some(summary) = self.build_summary(lab) {
            self.console_lines.extend(format_iperf3_summary_lines(&summary));
            self.history.insert(0, summary);
            if self.history.len() > MAX_HISTORY_RUNS {
                self.history.truncate(MAX_HISTORY_RUNS);
            }
        }
        self.active_path_links.clear();
    }

    /// Advances the active benchmark every frame: emits 1-second interval metrics,
    /// updates `link.traffic_kbps` along the active path, and injects live `iperf3` port-5201
    /// Ethernet frames into `L2Fabric` so Wireshark & Packet Capture stay alive.
    pub fn tick(
        &mut self,
        lab: &mut Lab,
        now: f64,
        fabric: &Arc<Mutex<FabricShared>>,
        fabric_started_at: Instant,
    ) -> Option<Vec<u32>> {
        if !self.running {
            return None;
        }
        let (Some(src_id), Some(dst_id)) = (self.src_node_id, self.dst_node_id) else {
            self.stop_run(lab);
            return None;
        };

        // Emit synthetic Ethernet+IPv4+TCP/UDP port-5201 frames at ~6 Hz for Wireshark / Packet Capture
        if self.emit_wireshark_frames && now - self.last_packet_s >= 0.16 && !self.active_path_links.is_empty() {
            self.last_packet_s = now;
            if let (Some(src), Some(dst)) = (lab.node(src_id), lab.node(dst_id)) {
                let frame = build_iperf_ethernet_frame(
                    src,
                    dst,
                    self.protocol,
                    self.port,
                    self.dscp,
                    self.pkt_seq,
                    self.direction == TrafficDirection::Reverse,
                );
                self.pkt_seq = self.pkt_seq.wrapping_add(1);
                emit_synthetic_fabric_frames(fabric, fabric_started_at, &self.active_path_links, &frame);
            }
        }

        // Advance 1-second iperf3 reporting interval
        if now - self.last_sample_s < 1.0 {
            return Some(self.active_path_links.clone());
        }
        self.last_sample_s = now;
        self.elapsed_secs = self.elapsed_secs.saturating_add(1);

        // Zero previous path traffic before applying the fresh path
        for &lid in &self.active_path_links {
            if let Some(l) = lab.link_mut(lid) {
                l.traffic_kbps = 0.0;
            }
        }

        let telem = analyze_lab_path_for_service(
            lab,
            src_id,
            dst_id,
            self.protocol.to_packet_proto(),
            Some(self.port),
        );
        let path_changed = !self.last_path_summary.is_empty()
            && telem.reachable
            && telem.path_summary != self.last_path_summary;
        if telem.reachable {
            self.last_path_summary = telem.path_summary.clone();
        }

        let sample = compute_interval_metrics(self, &telem, self.elapsed_secs, path_changed);

        // Drive live canvas traffic_kbps along active traversed cables
        let total_kbps = (sample.tx_mbps + sample.rx_mbps) * 1000.0;
        self.active_path_links = telem.path_links.clone();
        if sample.reachable {
            for &lid in &self.active_path_links {
                if let Some(l) = lab.link_mut(lid) {
                    l.traffic_kbps = total_kbps;
                }
            }
        }

        if path_changed {
            self.console_lines.push(format!(
                "[NOTE] Path rerouted mid-test -> {}",
                telem.path_summary
            ));
        }
        self.console_lines
            .push(format_iperf3_interval_line(&sample, self.protocol, self.parallel_streams));
        if self.console_lines.len() > 260 {
            self.console_lines.drain(0..60);
        }

        self.samples.push_back(sample);
        while self.samples.len() > MAX_CHART_SAMPLES {
            self.samples.pop_front();
        }
        self.latest_telemetry = Some(telem);

        let highlight = self.active_path_links.clone();

        // Auto-stop when configured finite duration finishes
        if self.duration_secs > 0 && self.elapsed_secs >= self.duration_secs {
            self.stop_run(lab);
        }

        Some(highlight)
    }

    fn build_summary(&mut self, lab: &Lab) -> Option<TrafficRunSummary> {
        if self.samples.is_empty() {
            return None;
        }
        let n = self.samples.len() as f32;
        let mut sum_mbps = 0.0_f32;
        let mut peak_mbps = 0.0_f32;
        let mut min_mbps = f32::MAX;
        let mut total_transfer = 0.0_f32;
        let mut sum_rtt = 0.0_f32;
        let mut sum_jit = 0.0_f32;
        let mut total_retr = 0u32;
        let mut sum_loss = 0.0_f32;
        let mut failovers = 0u32;

        for s in &self.samples {
            let rate = if self.direction == TrafficDirection::Bidir {
                s.tx_mbps + s.rx_mbps
            } else {
                s.tx_mbps
            };
            sum_mbps += rate;
            peak_mbps = peak_mbps.max(rate);
            min_mbps = min_mbps.min(rate);
            total_transfer += s.transfer_mb;
            sum_rtt += s.rtt_ms;
            sum_jit += s.jitter_ms;
            total_retr = total_retr.saturating_add(s.retransmits);
            sum_loss += s.loss_pct;
            if s.path_changed {
                failovers += 1;
            }
        }
        if min_mbps == f32::MAX {
            min_mbps = 0.0;
        }

        let src_name = self
            .src_node_id
            .and_then(|id| lab.node(id))
            .map(|n| n.name.clone())
            .unwrap_or_else(|| "Client".to_string());
        let dst_name = self
            .dst_node_id
            .and_then(|id| lab.node(id))
            .map(|n| n.name.clone())
            .unwrap_or_else(|| "Server".to_string());
        let bottleneck_label = self
            .latest_telemetry
            .as_ref()
            .map(|t| t.bottleneck_label.clone())
            .unwrap_or_else(|| "—".to_string());
        let path_summary = self
            .latest_telemetry
            .as_ref()
            .map(|t| t.path_summary.clone())
            .unwrap_or_else(|| "—".to_string());

        let run_id = self.next_run_id;
        self.next_run_id = self.next_run_id.saturating_add(1);

        Some(TrafficRunSummary {
            run_id,
            src_name,
            dst_name,
            protocol: self.protocol,
            direction: self.direction,
            streams: self.parallel_streams,
            congestion: self.congestion,
            duration_secs: self.samples.len() as u32,
            avg_mbps: sum_mbps / n,
            peak_mbps,
            min_mbps,
            total_transfer_mb: total_transfer,
            avg_rtt_ms: sum_rtt / n,
            avg_jitter_ms: sum_jit / n,
            total_retransmits: total_retr,
            avg_loss_pct: sum_loss / n,
            bottleneck_label,
            path_summary,
            failover_events: failovers,
        })
    }
}

// =============================================================================
// 1. PURE PATH TELEMETRY & THROUGHPUT PHYSICS ENGINE
// =============================================================================

/// Computes Bandwidth-Delay Product in bytes: `BDP = (Mbps * 1e6 / 8) * (RTT_ms / 1000)`.
pub fn compute_bdp_bytes(bottleneck_mbps: f32, rtt_ms: f32) -> f64 {
    let bps = (bottleneck_mbps.max(0.0) as f64) * 1_000_000.0;
    let rtt_s = (rtt_ms.max(0.1) as f64) / 1000.0;
    (bps * rtt_s) / 8.0
}

/// Picks the best direct IP target on `dst` relative to `src` (preferring a shared subnet,
/// falling back to `dst.first_ip()` or `8.8.8.8` for `NodeKind::Internet`) so direct traffic
/// tests are not spuriously blocked by unrelated internal DNS lookups.
fn resolve_direct_target_str(src: &Node, dst: &Node) -> String {
    if dst.kind == NodeKind::Internet {
        return "8.8.8.8".to_string();
    }
    for s_if in &src.interfaces {
        if !s_if.enabled {
            continue;
        }
        if let Some(sc) = s_if.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
            for d_if in &dst.interfaces {
                if !d_if.enabled {
                    continue;
                }
                if let Some(dc) = d_if.ip_cidr.as_deref().and_then(Ipv4Cidr::parse) {
                    if sc.same_subnet(&dc) {
                        return dc.ip_string();
                    }
                }
            }
        }
    }
    dst.first_ip().unwrap_or_else(|| dst.name.clone())
}

/// Resolves the live end-to-end forwarding path from `src_id` to `dst_id` using default iperf3
/// TCP/5201 service semantics, aggregating bottleneck bandwidth, RTT, jitter, packet loss,
/// Firewall ACLs, Wi-Fi RF physics, and FTTH GPON optical/provisioning gates.
pub fn analyze_lab_path(lab: &Lab, src_id: u32, dst_id: u32) -> PathTelemetry {
    analyze_lab_path_for_service(lab, src_id, dst_id, PacketProto::Tcp, Some(IPERF_DEFAULT_PORT))
}

/// Resolves the live end-to-end forwarding path from `src_id` to `dst_id` for a specific L4
/// protocol and destination port, honoring Firewall ACLs in Simulation Mode and FTTH GPON
/// optical/OLT provisioning gates in both Simulation and Real QEMU/Docker modes.
pub fn analyze_lab_path_for_service(
    lab: &Lab,
    src_id: u32,
    dst_id: u32,
    proto: PacketProto,
    dst_port: Option<u16>,
) -> PathTelemetry {
    let (Some(src), Some(dst)) = (lab.node(src_id), lab.node(dst_id)) else {
        return unreachable_telemetry("Source or destination device missing");
    };
    if !lab.running {
        return unreachable_telemetry("Lab is stopped — click 'Start Lab' first");
    }
    if src.state != NodeState::Running || dst.state != NodeState::Running {
        return unreachable_telemetry("One or both endpoints are powered off");
    }

    let (path_links, path_summary, base_rtt_ms) = if lab.mode == LabMode::Simulation {
        let target_str = resolve_direct_target_str(src, dst);
        let report = trace_packet_flow(lab, src_id, &target_str, proto, dst_port);
        if !report.delivered || !report.reverse_ok {
            return unreachable_telemetry(&format!(
                "{} — {}",
                report.verdict_title, report.verdict_detail
            ));
        }
        let mut hops = vec![src.name.clone()];
        for step in &report.steps {
            if step.stage == "DNS" || step.stage == "Firewall ACL" {
                continue;
            }
            if hops.last().map(|s| s.as_str()) != Some(step.node_name.as_str()) {
                hops.push(step.node_name.clone());
            }
        }
        if hops.last().map(|s| s.as_str()) != Some(dst.name.as_str()) {
            hops.push(dst.name.clone());
        }
        (report.path_links, hops.join(" -> "), report.total_rtt_ms.max(0.4))
    } else {
        // Real QEMU / Docker mode: shortest operational UP-link BFS across the lab fabric
        let Some((links, names)) = bfs_operational_path(lab, src_id, dst_id) else {
            return unreachable_telemetry("No UP physical path between endpoints");
        };
        let mut rtt = 0.6_f32;
        for &lid in &links {
            if let Some(l) = lab.link(lid) {
                rtt += 0.5 + (l.impairment.delay_ms as f32 * 2.0);
            }
        }
        (links, names.join(" -> "), rtt)
    };

    if path_links.is_empty() {
        return unreachable_telemetry("Endpoints are not connected by any cable");
    }

    let mut bottleneck_mbps = f32::MAX;
    let mut bottleneck_label = String::new();
    let mut total_jitter = 0.15_f32;
    let mut extra_rf_rtt_ms = 0.0_f32;
    let mut survival_prob = 1.0_f64;
    let mut worst_rf_dbm: Option<f32> = None;
    let mut rf_summary: Option<String> = None;
    let mut traversed_nodes: HashSet<u32> = HashSet::from([src_id, dst_id]);

    for &lid in &path_links {
        let Some(link) = lab.link(lid) else {
            continue;
        };
        traversed_nodes.insert(link.a_node);
        traversed_nodes.insert(link.b_node);
        if !link.up || link.impairment.loss_pct >= 99.9 {
            return unreachable_telemetry("Active link is down or suffering 100% loss");
        }
        let eff = effective_link_physics(lab, link);
        if let Some(rf) = &eff.rf_budget {
            let is_worse = worst_rf_dbm.map(|d| rf.dbm < d).unwrap_or(true);
            if is_worse {
                worst_rf_dbm = Some(rf.dbm);
                let wall_note = if rf.walls_crossed == 0 {
                    "LOS".to_string()
                } else {
                    format!("{} wall(s)", rf.walls_crossed)
                };
                rf_summary = Some(if rf.in_range {
                    format!(
                        "Wi-Fi {:.0} dBm · {} · {:.1}m ({wall_note})",
                        rf.dbm,
                        rf.mcs_label.as_deref().unwrap_or("Weak"),
                        rf.distance_m
                    )
                } else {
                    format!(
                        "Wi-Fi OUT OF RANGE ({:.0} dBm · {:.1}m · {wall_note})",
                        rf.dbm, rf.distance_m
                    )
                });
            }
        }
        if eff.bandwidth_mbps <= 0.05 || eff.loss_pct >= 99.9 {
            let mut out = unreachable_telemetry(
                rf_summary
                    .as_deref()
                    .unwrap_or("Wireless signal out of range — move client closer to Wi-Fi AP"),
            );
            out.rf_summary = rf_summary;
            out.rf_dbm = worst_rf_dbm;
            return out;
        }

        // Add any wireless air-interface extra delay above manual impairment delay
        if eff.delay_ms > link.impairment.delay_ms {
            extra_rf_rtt_ms += ((eff.delay_ms - link.impairment.delay_ms) as f32) * 2.0;
        }
        let cap = eff.bandwidth_mbps;
        if cap < bottleneck_mbps {
            bottleneck_mbps = cap;
            let a_n = lab.node(link.a_node).map(|n| n.name.as_str()).unwrap_or("?");
            let b_n = lab.node(link.b_node).map(|n| n.name.as_str()).unwrap_or("?");
            let medium = if eff.is_wireless { "Wi-Fi" } else { "Link" };
            bottleneck_label = format!(
                "{medium} {a_n}:{} <-> {b_n}:{} ({cap:.1} Mbps)",
                link.a_port, link.b_port
            );
        }
        total_jitter += eff.jitter_ms + 0.08;
        let loss_frac = (eff.loss_pct / 100.0).clamp(0.0, 1.0) as f64;
        survival_prob *= 1.0 - loss_frac;
    }

    // Enforce FTTH GPON optical budget, OLT ONU authorization, and subscriber line-profile rate cap
    let traversed_onus: Vec<u32> = traversed_nodes
        .iter()
        .copied()
        .filter(|&nid| lab.node(nid).is_some_and(|n| n.kind == NodeKind::Onu))
        .collect();
    if !traversed_onus.is_empty() {
        let pon_paths = compute_pon_paths_for_lab(lab, 1490);
        for onu_id in traversed_onus {
            let onu_name = lab
                .node(onu_id)
                .map(|n| n.name.clone())
                .unwrap_or_else(|| format!("ONU#{onu_id}"));
            let Some(pon) = pon_paths.iter().find(|p| p.onu_id == onu_id) else {
                return unreachable_telemetry(&format!(
                    "FTTH GPON blocked at {onu_name}: No OLT optical path detected"
                ));
            };
            if !pon.data_plane_up {
                return unreachable_telemetry(&format!(
                    "FTTH GPON blocked at {}: {}",
                    pon.onu_name, pon.state_label
                ));
            }
            let pon_cap = pon.rate_limit_mbps.max(1) as f32;
            if pon_cap < bottleneck_mbps {
                bottleneck_mbps = pon_cap;
                bottleneck_label = format!(
                    "GPON {} ({} · {} Mbps)",
                    pon.onu_name, pon.line_profile, pon.rate_limit_mbps
                );
            }
        }
    }

    if bottleneck_mbps == f32::MAX {
        bottleneck_mbps = 1000.0;
        bottleneck_label = "1000 Mbps".to_string();
    }

    let compound_loss_pct = ((1.0 - survival_prob) * 100.0).clamp(0.0, 100.0) as f32;

    PathTelemetry {
        reachable: true,
        path_links,
        path_summary,
        bottleneck_mbps,
        bottleneck_label,
        rtt_ms: base_rtt_ms + extra_rf_rtt_ms,
        jitter_ms: total_jitter,
        loss_pct: compound_loss_pct,
        rf_summary,
        rf_dbm: worst_rf_dbm,
        reason: None,
    }
}

fn unreachable_telemetry(reason: &str) -> PathTelemetry {
    PathTelemetry {
        reachable: false,
        path_links: Vec::new(),
        path_summary: "UNREACHABLE".to_string(),
        bottleneck_mbps: 0.0,
        bottleneck_label: "—".to_string(),
        rtt_ms: 0.0,
        jitter_ms: 0.0,
        loss_pct: 100.0,
        rf_summary: None,
        rf_dbm: None,
        reason: Some(reason.to_string()),
    }
}

fn bfs_operational_path(lab: &Lab, src_id: u32, dst_id: u32) -> Option<(Vec<u32>, Vec<String>)> {
    let mut visited: HashSet<u32> = HashSet::new();
    let mut parent: HashMap<u32, (u32, u32)> = HashMap::new();
    let mut queue = VecDeque::new();
    visited.insert(src_id);
    queue.push_back(src_id);

    let mut found = false;
    while let Some(cur) = queue.pop_front() {
        if cur == dst_id {
            found = true;
            break;
        }
        for l in &lab.links {
            if !l.up || l.impairment.loss_pct >= 99.5 {
                continue;
            }
            let next = if l.a_node == cur {
                Some(l.b_node)
            } else if l.b_node == cur {
                Some(l.a_node)
            } else {
                None
            };
            if let Some(nxt) = next {
                let nxt_ok = lab
                    .node(nxt)
                    .map(|n| n.state == NodeState::Running || n.kind.is_l2_transparent())
                    .unwrap_or(false);
                if nxt_ok && visited.insert(nxt) {
                    parent.insert(nxt, (cur, l.id));
                    queue.push_back(nxt);
                }
            }
        }
    }
    if !found {
        return None;
    }

    let mut links = Vec::new();
    let mut names = Vec::new();
    let mut cur = dst_id;
    while cur != src_id {
        if let Some(n) = lab.node(cur) {
            names.push(n.name.clone());
        }
        let &(prev, lid) = parent.get(&cur)?;
        links.push(lid);
        cur = prev;
    }
    if let Some(src) = lab.node(src_id) {
        names.push(src.name.clone());
    }
    links.reverse();
    names.reverse();
    Some((links, names))
}

/// Deterministic, realistic per-second TCP/UDP throughput sample using BDP, Mathis/CUBIC/BBR
/// congestion control, slow-start ramp, and UDP queue-overflow physics.
pub fn compute_interval_metrics(
    cfg: &TrafficGenState,
    telem: &PathTelemetry,
    sec_idx: u32,
    path_changed: bool,
) -> TrafficIntervalSample {
    if !telem.reachable || telem.bottleneck_mbps <= 0.0 {
        return TrafficIntervalSample {
            sec_idx,
            tx_mbps: 0.0,
            rx_mbps: 0.0,
            transfer_mb: 0.0,
            bottleneck_mbps: 0.0,
            rtt_ms: 0.0,
            jitter_ms: 0.0,
            loss_pct: 100.0,
            retransmits: 0,
            cwnd_kb: 0,
            lost_datagrams: 0,
            total_datagrams: 0,
            reachable: false,
            path_changed,
        };
    }

    // Subtle deterministic ripple (+/- ~2.2%) so live graphs feel realistic & reproducible in tests
    let wave = ((sec_idx as f32 * 1.73).sin() * 0.016) + ((sec_idx as f32 * 3.11).cos() * 0.008);
    let rtt_s = (telem.rtt_ms.max(0.4) as f64) / 1000.0;
    let streams = cfg.parallel_streams.clamp(1, 16) as f64;
    let bottleneck = telem.bottleneck_mbps as f64;
    // TCP/IP + Ethernet framing efficiency (~94.9% at 1460 MSS)
    let framing_eff = (cfg.mss_bytes as f64) / ((cfg.mss_bytes as f64) + 66.0);
    let max_goodput = bottleneck * framing_eff;

    match cfg.protocol {
        TrafficProtocol::Tcp => {
            // 1. Slow-start ramp on first second (or right after a failover path change)
            let ramp = if sec_idx == 1 || path_changed {
                0.76
            } else if sec_idx == 2 {
                0.94
            } else {
                1.0
            };

            // 2. TCP Window cap (Auto = 2x BDP clamped to [256 KB, 8 MB], or explicit -w)
            let bdp_bytes = compute_bdp_bytes(telem.bottleneck_mbps, telem.rtt_ms);
            let win_bytes = if cfg.tcp_window_kb == 0 {
                (bdp_bytes * 2.2).clamp(256.0 * 1024.0, 8.0 * 1024.0 * 1024.0)
            } else {
                (cfg.tcp_window_kb as f64) * 1024.0
            };
            let window_cap_mbps = ((win_bytes * 8.0) / rtt_s / 1_000_000.0) * streams;

            // 3. Packet-loss congestion throttling (Mathis / CUBIC / BBR)
            let p_loss = (telem.loss_pct as f64) / 100.0;
            let loss_cap_mbps = if p_loss <= 1e-6 {
                max_goodput
            } else {
                let mss_bits = (cfg.mss_bytes as f64) * 8.0;
                let mathis_single = (mss_bits * 1.22) / (rtt_s * p_loss.sqrt()) / 1_000_000.0;
                match cfg.congestion {
                    TcpCongestion::Reno => mathis_single * streams,
                    TcpCongestion::Cubic => mathis_single * 1.45 * streams,
                    TcpCongestion::Bbr => {
                        // BBR paces at BDP and tolerates light random loss up to ~2% far better than loss-based CC
                        let bbr_factor = if p_loss < 0.02 {
                            1.0 - (p_loss * 6.0)
                        } else {
                            (1.0 - (p_loss * 12.0)).max(0.08)
                        };
                        (max_goodput * bbr_factor).max(mathis_single * 1.6 * streams)
                    }
                }
            };

            let base_mbps = max_goodput.min(window_cap_mbps).min(loss_cap_mbps) * ramp;
            let tx_mbps = (base_mbps * (1.0 + wave as f64)).clamp(0.05, max_goodput) as f32;
            let rx_mbps = if cfg.direction == TrafficDirection::Bidir {
                // Full-duplex links sustain symmetric reverse flow minus slight ACK contention
                (tx_mbps * 0.96).max(0.05)
            } else {
                0.0
            };

            let pkts_per_sec = ((tx_mbps as f64 * 1_000_000.0) / ((cfg.mss_bytes as f64) * 8.0)).max(1.0);
            let retransmits = if p_loss > 0.0 {
                (pkts_per_sec * p_loss).round() as u32
            } else if tx_mbps >= (max_goodput as f32) * 0.95 && sec_idx % 4 == 0 {
                1 // Occasional saturation probe drop
            } else {
                0
            };

            let eff_cwnd_bytes = ((tx_mbps as f64 * 1_000_000.0 / 8.0) * rtt_s / streams)
                .clamp((cfg.mss_bytes as f64) * 10.0, win_bytes);
            let cwnd_kb = (eff_cwnd_bytes / 1024.0).round() as u32;
            let transfer_mb = (tx_mbps + rx_mbps) / 8.0;

            TrafficIntervalSample {
                sec_idx,
                tx_mbps,
                rx_mbps,
                transfer_mb,
                bottleneck_mbps: telem.bottleneck_mbps,
                rtt_ms: (telem.rtt_ms + (telem.jitter_ms * wave.abs())).max(0.2),
                jitter_ms: telem.jitter_ms,
                loss_pct: telem.loss_pct,
                retransmits,
                cwnd_kb,
                lost_datagrams: 0,
                total_datagrams: pkts_per_sec.round() as u32,
                reachable: true,
                path_changed,
            }
        }
        TrafficProtocol::Udp => {
            let target = (cfg.udp_target_mbps.max(0.5)) as f64;
            let dgram_bytes = cfg.udp_datagram_bytes.clamp(64, 1472) as f64;
            let total_dgrams = ((target * 1_000_000.0) / (dgram_bytes * 8.0)).round().max(1.0) as u32;

            // If UDP sending rate exceeds physical bottleneck, queue overflow drops the excess!
            let overflow_loss = if target > bottleneck {
                ((target - bottleneck) / target).clamp(0.0, 0.99)
            } else {
                0.0
            };
            let link_loss = (telem.loss_pct as f64 / 100.0).clamp(0.0, 1.0);
            let total_loss_frac = 1.0 - ((1.0 - overflow_loss) * (1.0 - link_loss));
            let delivered_mbps = (target * (1.0 - total_loss_frac) * (1.0 + (wave as f64) * 0.4))
                .clamp(0.0, bottleneck) as f32;
            let rx_mbps = if cfg.direction == TrafficDirection::Bidir {
                delivered_mbps
            } else {
                0.0
            };
            let lost_dgrams = ((total_dgrams as f64) * total_loss_frac).round() as u32;
            let congestion_jitter = if target > bottleneck * 0.85 {
                ((target / bottleneck).min(4.0) as f32) * 1.4
            } else {
                0.0
            };

            TrafficIntervalSample {
                sec_idx,
                tx_mbps: delivered_mbps,
                rx_mbps,
                transfer_mb: (delivered_mbps + rx_mbps) / 8.0,
                bottleneck_mbps: telem.bottleneck_mbps,
                rtt_ms: telem.rtt_ms + congestion_jitter,
                jitter_ms: telem.jitter_ms + congestion_jitter,
                loss_pct: (total_loss_frac * 100.0) as f32,
                retransmits: 0,
                cwnd_kb: 0,
                lost_datagrams: lost_dgrams,
                total_datagrams: total_dgrams,
                reachable: true,
                path_changed,
            }
        }
    }
}

/// Generates an authentic `iperf3` CLI command string matching the current UI configuration.
pub fn format_iperf3_cli(cfg: &TrafficGenState, lab: &Lab) -> String {
    let dst_ip = cfg
        .dst_node_id
        .and_then(|id| lab.node(id))
        .and_then(|n| n.first_ip().or_else(|| Some(n.name.clone())))
        .unwrap_or_else(|| "<server-ip>".to_string());

    let mut parts = vec![format!("iperf3 -c {dst_ip}")];
    if cfg.port != IPERF_DEFAULT_PORT {
        parts.push(format!("-p {}", cfg.port));
    }
    match cfg.protocol {
        TrafficProtocol::Tcp => {
            if cfg.parallel_streams > 1 {
                parts.push(format!("-P {}", cfg.parallel_streams));
            }
            if cfg.tcp_window_kb > 0 {
                parts.push(format!("-w {}K", cfg.tcp_window_kb));
            }
            if cfg.congestion != TcpCongestion::Cubic {
                parts.push(format!("-C {}", cfg.congestion.cli_flag()));
            }
        }
        TrafficProtocol::Udp => {
            parts.push("-u".to_string());
            parts.push(format!("-b {:.0}M", cfg.udp_target_mbps));
            if cfg.udp_datagram_bytes != 1472 {
                parts.push(format!("-l {}", cfg.udp_datagram_bytes));
            }
        }
    }
    match cfg.direction {
        TrafficDirection::Upload => {}
        TrafficDirection::Reverse => parts.push("-R".to_string()),
        TrafficDirection::Bidir => parts.push("--bidir".to_string()),
    }
    if let Some(dscp_str) = cfg.dscp.cli_val() {
        parts.push(format!("--dscp {dscp_str}"));
    }
    if cfg.duration_secs == 0 {
        parts.push("-t 0".to_string());
    } else {
        parts.push(format!("-t {}", cfg.duration_secs));
    }
    parts.join(" ")
}

fn format_iperf3_interval_line(s: &TrafficIntervalSample, proto: TrafficProtocol, streams: u8) -> String {
    let id_tag = if streams > 1 { "SUM" } else { "  5" };
    let t0 = s.sec_idx.saturating_sub(1);
    let t1 = s.sec_idx;
    if !s.reachable {
        return format!("[{id_tag}]  {t0:2}.00-{t1:2}.00 sec    0.00 MBytes    0.00 Mbits/sec  [LINK DOWN / UNREACHABLE]");
    }
    match proto {
        TrafficProtocol::Tcp => format!(
            "[{id_tag}]  {t0:2}.00-{t1:2}.00 sec  {:6.2} MBytes  {:6.1} Mbits/sec  {:4}   {:5} KBytes",
            s.transfer_mb, s.tx_mbps, s.retransmits, s.cwnd_kb
        ),
        TrafficProtocol::Udp => format!(
            "[{id_tag}]  {t0:2}.00-{t1:2}.00 sec  {:6.2} MBytes  {:6.1} Mbits/sec  {:5.2} ms  {}/{} ({:.1}%)",
            s.transfer_mb, s.tx_mbps, s.jitter_ms, s.lost_datagrams, s.total_datagrams, s.loss_pct
        ),
    }
}

fn format_iperf3_summary_lines(sum: &TrafficRunSummary) -> Vec<String> {
    let mut lines = vec!["- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -".to_string()];
    match sum.protocol {
        TrafficProtocol::Tcp => {
            lines.push(format!(
                "[SUM]   0.00-{:2}.00 sec  {:6.2} MBytes  {:6.1} Mbits/sec  {:4}             sender",
                sum.duration_secs, sum.total_transfer_mb, sum.avg_mbps, sum.total_retransmits
            ));
            lines.push(format!(
                "[SUM]   0.00-{:2}.00 sec  {:6.2} MBytes  {:6.1} Mbits/sec                    receiver",
                sum.duration_secs,
                sum.total_transfer_mb * 0.995,
                sum.avg_mbps * 0.995
            ));
        }
        TrafficProtocol::Udp => {
            lines.push(format!(
                "[SUM]   0.00-{:2}.00 sec  {:6.2} MBytes  {:6.1} Mbits/sec  {:5.2} ms  loss {:.1}%  receiver",
                sum.duration_secs, sum.total_transfer_mb, sum.avg_mbps, sum.avg_jitter_ms, sum.avg_loss_pct
            ));
        }
    }
    lines.push("iperf Done.".to_string());
    lines
}

/// Constructs an RFC-valid Ethernet + IPv4 + TCP/UDP (port 5201) frame with DSCP marking
/// so live Wireshark and in-app Packet Capture decode real `iperf3` packets cleanly.
pub fn build_iperf_ethernet_frame(
    src: &Node,
    dst: &Node,
    proto: TrafficProtocol,
    dst_port: u16,
    dscp: DscpClass,
    seq: u32,
    reverse: bool,
) -> Vec<u8> {
    let (a, b) = if reverse { (dst, src) } else { (src, dst) };
    let src_mac = a
        .interfaces
        .first()
        .map(|i| parse_mac_bytes(&i.mac))
        .unwrap_or([0x02, 0x4C, 0xAB, 0x00, 0x01, 0x01]);
    let dst_mac = b
        .interfaces
        .first()
        .map(|i| parse_mac_bytes(&i.mac))
        .unwrap_or([0x02, 0x4C, 0xAB, 0x00, 0x02, 0x01]);
    let src_ip = a
        .first_ip()
        .and_then(|s| Ipv4Cidr::parse(&s).map(|c| c.ip).or_else(|| parse_ipv4(&s)))
        .unwrap_or(0x0A00_0001)
        .to_be_bytes();
    let dst_ip = b
        .first_ip()
        .and_then(|s| Ipv4Cidr::parse(&s).map(|c| c.ip).or_else(|| parse_ipv4(&s)))
        .unwrap_or(0x0A00_0002)
        .to_be_bytes();

    let payload_str = format!("LABING-IPERF3-{}-SEQ={seq:06}", proto.label());
    let payload = payload_str.as_bytes();
    let src_port: u16 = 49152u16.wrapping_add((seq & 0x00FF) as u16);

    let (ip_proto, l4): (u8, Vec<u8>) = match proto {
        TrafficProtocol::Tcp => {
            let mut tcp = Vec::with_capacity(20 + payload.len());
            tcp.extend_from_slice(&src_port.to_be_bytes());
            tcp.extend_from_slice(&dst_port.to_be_bytes());
            tcp.extend_from_slice(&seq.wrapping_mul(1460).to_be_bytes()); // Seq Num
            tcp.extend_from_slice(&1u32.to_be_bytes()); // Ack Num
            tcp.push(0x50); // Data offset = 5 (20 bytes)
            tcp.push(0x18); // PSH + ACK
            tcp.extend_from_slice(&65535u16.to_be_bytes()); // Window
            tcp.extend_from_slice(&[0x00, 0x00]); // Checksum placeholder
            tcp.extend_from_slice(&[0x00, 0x00]); // Urgent ptr
            tcp.extend_from_slice(payload);
            (6, tcp)
        }
        TrafficProtocol::Udp => {
            let ulen = (8 + payload.len()) as u16;
            let mut udp = Vec::with_capacity(ulen as usize);
            udp.extend_from_slice(&src_port.to_be_bytes());
            udp.extend_from_slice(&dst_port.to_be_bytes());
            udp.extend_from_slice(&ulen.to_be_bytes());
            udp.extend_from_slice(&[0x00, 0x00]); // Optional UDP checksum
            udp.extend_from_slice(payload);
            (17, udp)
        }
    };

    let ip_total_len = (20 + l4.len()) as u16;
    let mut ip_hdr = [0u8; 20];
    ip_hdr[0] = 0x45; // IPv4, IHL=5
    ip_hdr[1] = dscp.tos_byte();
    ip_hdr[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
    ip_hdr[4..6].copy_from_slice(&((seq as u16).wrapping_add(0x4000)).to_be_bytes());
    ip_hdr[6..8].copy_from_slice(&[0x40, 0x00]); // DF
    ip_hdr[8] = 64; // TTL
    ip_hdr[9] = ip_proto;
    ip_hdr[12..16].copy_from_slice(&src_ip);
    ip_hdr[16..20].copy_from_slice(&dst_ip);
    let csum = internet_checksum(&ip_hdr);
    ip_hdr[10..12].copy_from_slice(&csum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + 20 + l4.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip_hdr);
    frame.extend_from_slice(&l4);
    frame
}

// =============================================================================
// 2. UI RENDERER (iperf3 Benchmark Window)
// =============================================================================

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
                        (TrafficTab::History, &format!("History ({})", st.history.len())),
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
                                &format!("Downloading · {:.1} MB/s", st.download.current_mbps / 8.0),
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
                            let pause_lbl = if st.download.paused { "Resume" } else { "Pause" };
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
                        TrafficTab::LiveRun => render_live_benchmark_tab(ui, ctx, p, lab, st, &candidates, toast),
                        TrafficTab::FileDownload => render_file_download_tab(ui, p, lab, st, &candidates, toast),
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
            Ok(()) => *toast = Some(format!("Downloading {} ({:.0} MB)...", st.download.file_name, st.download.total_size_mb)),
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
    section_card(ui, p, "TEST CONFIGURATION", Some((st.protocol.label(), p.primary)), |ui| {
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
                .and_then(|id| candidates.iter().find(|(cid, _)| *cid == id).map(|(_, l)| l.clone()))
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

            if subtle_button(ui, p, "<->", false).on_hover_text("Swap client and server").clicked() {
                std::mem::swap(&mut st.src_node_id, &mut st.dst_node_id);
            }

            let dst_lbl = st
                .dst_node_id
                .and_then(|id| candidates.iter().find(|(cid, _)| *cid == id).map(|(_, l)| l.clone()))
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
                            for cc in [TcpCongestion::Cubic, TcpCongestion::Bbr, TcpCongestion::Reno] {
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
                    ui.add(egui::DragValue::new(&mut st.udp_datagram_bytes).range(64..=1472).suffix(" B"));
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
                    for (s, lbl) in [(10u32, "10 s"), (15, "15 s"), (30, "30 s"), (60, "60 s"), (0, "Continuous")] {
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
            ui.checkbox(&mut st.highlight_path_on_canvas, "Highlight active path on canvas");
            ui.checkbox(&mut st.emit_wireshark_frames, "Emit live port-5201 packets to Wireshark");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(cli_preview)
                        .monospace()
                        .size(11.0)
                        .color(p.readable_accent(p.info)),
                );
            });
        });
    });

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
    let peak_mbps = st.samples.iter().map(|s| s.tx_mbps).fold(0.0_f32, f32::max);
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
                t.reason.clone().unwrap_or_else(|| "Unreachable".to_string())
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
                    Some(&format!("CWND {cwnd} KB · Loss {:.1}%", latest_sample.map(|s| s.loss_pct).unwrap_or(0.0))),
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
                RichText::new("Real-time 1-second reporting intervals (compatible with standard iperf3 output).")
                    .size(11.5)
                    .color(p.fg_dim),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !st.console_lines.is_empty() && subtle_button(ui, p, "Copy Report", false).clicked() {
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
                                RichText::new("Press 'Start Benchmark' to begin measuring end-to-end throughput.")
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
        return (format!("Path Unreachable: {reason}"), Color32::from_rgb(0xEF, 0x44, 0x44));
    }
    let bdp_kb = (compute_bdp_bytes(telem.bottleneck_mbps, telem.rtt_ms) / 1024.0).max(1.0);
    match st.protocol {
        TrafficProtocol::Tcp => {
            if st.tcp_window_kb > 0 && ((st.tcp_window_kb as f64) * (st.parallel_streams as f64)) < bdp_kb {
                let win_cap = ((st.tcp_window_kb as f64 * 1024.0 * 8.0) / (telem.rtt_ms.max(0.4) as f64 / 1000.0)
                    / 1_000_000.0)
                    * (st.parallel_streams as f64);
                return (
                    format!(
                        "BDP Advisory: Pipe BDP is {:.0} KB ({:.0} Mbps x {:.1} ms RTT). Your {} KB window x {} stream(s) caps TCP at ~{:.1} Mbps — switch Window to Auto (BDP) or raise -P.",
                        bdp_kb, telem.bottleneck_mbps, telem.rtt_ms, st.tcp_window_kb, st.parallel_streams, win_cap
                    ),
                    Color32::from_rgb(0xF5, 0x9E, 0x0B),
                );
            }
            if telem.loss_pct > 0.05 {
                return (
                    format!(
                        "Loss Throttling: {:.1}% path loss reduces {} TCP throughput (BDP {:.0} KB). Try switching Congestion Control to BBR or raising -P parallel streams.",
                        telem.loss_pct, st.congestion.label(), bdp_kb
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
                let excess_pct = ((st.udp_target_mbps - telem.bottleneck_mbps) / st.udp_target_mbps) * 100.0;
                return (
                    format!(
                        "Queue Overflow Warning: UDP target ({:.0} Mbps) exceeds bottleneck ({:.0} Mbps on {}) -> ~{:.1}% datagram drops expected.",
                        st.udp_target_mbps, telem.bottleneck_mbps, telem.bottleneck_label, excess_pct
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
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width().max(300.0), chart_h), Sense::hover());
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
        painter.line_segment([Pos2::new(inner.min.x, y), Pos2::new(inner.max.x, y)], Stroke::new(0.8_f32, grid_col));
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
            painter.line_segment([Pos2::new(x, by), Pos2::new(x2, by)], Stroke::new(1.1_f32, cap_col));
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
            painter.circle_filled(Pos2::new(pt.x, inner.max.y - 4.0), 3.8, Color32::from_rgb(0xF8, 0x71, 0x71));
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

fn render_file_download_tab(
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
                    .and_then(|id| candidates.iter().find(|(cid, _)| *cid == id).map(|(_, l)| l.clone()))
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

                if subtle_button(ui, p, "<->", false).on_hover_text("Swap server and client").clicked() {
                    std::mem::swap(&mut st.src_node_id, &mut st.dst_node_id);
                }

                let cli_lbl = st
                    .src_node_id
                    .and_then(|id| candidates.iter().find(|(cid, _)| *cid == id).map(|(_, l)| l.clone()))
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
                    egui::TextEdit::singleline(&mut st.download.file_name)
                        .desired_width(210.0),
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
                ui.checkbox(&mut st.highlight_path_on_canvas, "Highlight download path on canvas");
                ui.checkbox(&mut st.emit_wireshark_frames, "Emit live HTTP TCP:80 packets to Wireshark");
            });
        },
    );

    ui.add_space(SP_M);

    // 2. Progress Bar + Live Speed & RF Signal Telemetry
    let frac = (st.download.downloaded_mb / st.download.total_size_mb.max(1.0)).clamp(0.0, 1.0);
    let cur_mbps = if st.download.active {
        st.download.current_mbps
    } else {
        live_telem.as_ref().map(|t| t.bottleneck_mbps).unwrap_or(0.0)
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
            let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width().max(260.0), bar_h), Sense::hover());
            let painter = ui.painter_at(bar_rect);
            painter.rect_filled(bar_rect, CornerRadius::same(7), p.bg_elev_2);
            if frac > 0.0 {
                let fill_w = (bar_rect.width() * frac).max(6.0);
                let fill_rect = Rect::from_min_size(bar_rect.min, Vec2::new(fill_w, bar_rect.height()));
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
                        t.reason.clone().unwrap_or_else(|| "Unreachable".to_string())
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
                    Some(&format!("Elapsed {:.1}s · Stalled {:.1}s", st.download.elapsed_s, st.download.stalled_s)),
                    if eta_str == "STALLED" { p.danger } else { p.primary },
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
                    if st.download.retransmits > 0 { p.warn } else { p.violet },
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
    let curl_cmd = format!("curl --progress-bar http://{srv_ip}/test-download?mb={mb_int} -o /dev/null");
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
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width().max(300.0), 125.0), Sense::hover());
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
        painter.line_segment([Pos2::new(inner.min.x, y), Pos2::new(inner.max.x, y)], Stroke::new(0.8_f32, grid_col));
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
            painter.circle_filled(Pos2::new(x, inner.max.y - 3.5), 3.4, Color32::from_rgb(0xF8, 0x71, 0x71));
        }
    }
    if pts.len() >= 2 {
        painter.add(Shape::line(pts.clone(), Stroke::new(2.1_f32, line_col)));
    }
    if let Some(&last) = pts.last() {
        painter.circle_filled(last, 3.6, line_col);
    }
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
                RichText::new("Compare before/after runs when tuning Link Quality, TCP Window, Congestion Control, or Chaos failovers.")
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
                    &["Run", "Endpoints", "Proto", "Avg / Peak", "Transfer", "RTT / Jitter", "Retr / Loss", "Failovers"],
                );
                for r in &st.history {
                    ui.label(RichText::new(format!("#{}", r.run_id)).monospace().color(p.fg_dim));
                    ui.label(RichText::new(format!("{} -> {}", r.src_name, r.dst_name)).strong().size(11.5))
                        .on_hover_text(format!(
                            "Direction: {} · Min: {:.1} Mbps\nPath: {}\nBottleneck: {}",
                            r.direction.label(),
                            r.min_mbps,
                            r.path_summary,
                            r.bottleneck_label
                        ));
                    let p_lbl = match r.protocol {
                        TrafficProtocol::Tcp => format!("TCP -P{} {}", r.streams, r.congestion.label()),
                        TrafficProtocol::Udp => "UDP".to_string(),
                    };
                    soft_badge(
                        ui,
                        p,
                        &p_lbl,
                        if r.protocol == TrafficProtocol::Tcp { p.primary } else { p.violet },
                    );
                    ui.label(
                        RichText::new(format!("{:.1} / {:.1} Mbps", r.avg_mbps, r.peak_mbps))
                            .monospace()
                            .strong()
                            .color(p.readable_accent(p.accent)),
                    );
                    ui.label(RichText::new(format!("{:.1} MB ({}s)", r.total_transfer_mb, r.duration_secs)).monospace().size(11.5));
                    ui.label(
                        RichText::new(format!("{:.1}ms / ±{:.2}ms", r.avg_rtt_ms, r.avg_jitter_ms))
                            .monospace()
                            .size(11.5),
                    );
                    let loss_txt = match r.protocol {
                        TrafficProtocol::Tcp => format!("{} retr ({:.1}%)", r.total_retransmits, r.avg_loss_pct),
                        TrafficProtocol::Udp => format!("{:.1}% loss", r.avg_loss_pct),
                    };
                    ui.label(RichText::new(loss_txt).monospace().size(11.5).color(if r.avg_loss_pct > 0.5 || r.total_retransmits > 0 {
                        p.readable_accent(p.warn)
                    } else {
                        p.fg_muted
                    }));
                    ui.label(RichText::new(r.failover_events.to_string()).monospace());
                    ui.end_row();
                }
            });
    });
    if clear_history {
        st.history.clear();
    }
}

// =============================================================================
// 3. UNIT TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn build_two_hop_lab() -> (Lab, u32, u32, u32) {
        let mut lab = Lab::empty("tg-test".into(), "Traffic Gen Test".into(), String::new());
        lab.mode = LabMode::Simulation;
        let pc1 = lab.add_node("PC1".into(), NodeKind::Pc, 0.0, 0.0, 1, 128, 1);
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 200.0, 0.0, 2, 256, 1);
        let pc2 = lab.add_node("PC2".into(), NodeKind::Pc, 400.0, 0.0, 1, 128, 1);

        if let Some(n) = lab.node_mut(pc1) {
            n.interfaces[0].ip_cidr = Some("10.1.0.10/24".into());
            n.default_gateway = Some("10.1.0.1".into());
        }
        if let Some(n) = lab.node_mut(r1) {
            n.interfaces[0].ip_cidr = Some("10.1.0.1/24".into());
            n.interfaces[1].ip_cidr = Some("10.2.0.1/24".into());
        }
        if let Some(n) = lab.node_mut(pc2) {
            n.interfaces[0].ip_cidr = Some("10.2.0.10/24".into());
            n.default_gateway = Some("10.2.0.1".into());
        }
        let l1 = lab.add_link(pc1, "eth1".into(), r1, "ether1".into()).unwrap();
        let l2 = lab.add_link(r1, "ether2".into(), pc2, "eth1".into()).unwrap();
        if let Some(link) = lab.link_mut(l1) {
            link.impairment.bandwidth_mbps = 1000;
        }
        if let Some(link) = lab.link_mut(l2) {
            link.impairment.bandwidth_mbps = 100;
            link.impairment.delay_ms = 20;
        }
        lab.start_all();
        (lab, pc1, pc2, l2)
    }

    #[test]
    fn tcp_throughput_respects_bottleneck_window_and_loss_physics() {
        let (mut lab, pc1, pc2, l2) = build_two_hop_lab();
        let telem = analyze_lab_path(&lab, pc1, pc2);
        assert!(telem.reachable);
        assert!((telem.bottleneck_mbps - 100.0).abs() < 0.01);
        assert!(telem.rtt_ms >= 40.0);

        // Auto BDP window saturates near the 100 Mbps bottleneck goodput (~94 Mbps)
        let mut cfg = TrafficGenState {
            protocol: TrafficProtocol::Tcp,
            tcp_window_kb: 0,
            ..Default::default()
        };
        let s_auto = compute_interval_metrics(&cfg, &telem, 3, false);
        assert!(s_auto.tx_mbps > 85.0 && s_auto.tx_mbps <= 96.0);

        // Tight 64 KB window over ~40ms RTT must cap throughput around ~12-13 Mbps!
        cfg.tcp_window_kb = 64;
        let s_win = compute_interval_metrics(&cfg, &telem, 3, false);
        assert!(s_win.tx_mbps < 20.0, "64KB window over 40ms RTT should bottleneck TCP, got {}", s_win.tx_mbps);

        // Inject 3% packet loss -> Reno drops sharply while BBR holds higher throughput
        lab.link_mut(l2).unwrap().impairment.loss_pct = 3.0;
        let telem_loss = analyze_lab_path(&lab, pc1, pc2);
        cfg.tcp_window_kb = 0;
        cfg.congestion = TcpCongestion::Reno;
        let s_reno = compute_interval_metrics(&cfg, &telem_loss, 3, false);
        cfg.congestion = TcpCongestion::Bbr;
        let s_bbr = compute_interval_metrics(&cfg, &telem_loss, 3, false);
        assert!(s_reno.retransmits > 0);
        assert!(s_bbr.tx_mbps > s_reno.tx_mbps, "BBR ({}) should outperform Reno ({}) at 3% loss", s_bbr.tx_mbps, s_reno.tx_mbps);
    }

    #[test]
    fn udp_throughput_computes_queue_overflow_loss_when_exceeding_bottleneck() {
        let (lab, pc1, pc2, _) = build_two_hop_lab();
        let telem = analyze_lab_path(&lab, pc1, pc2);
        let cfg = TrafficGenState {
            protocol: TrafficProtocol::Udp,
            udp_target_mbps: 200.0, // 2x the 100 Mbps bottleneck!
            udp_datagram_bytes: 1472,
            ..Default::default()
        };
        let sample = compute_interval_metrics(&cfg, &telem, 2, false);
        assert!(sample.tx_mbps <= 100.1);
        assert!(sample.loss_pct >= 45.0 && sample.loss_pct <= 55.0);
        assert!(sample.lost_datagrams > 0);
    }

    #[test]
    fn traffic_gen_reacts_to_live_link_cut_and_records_history() {
        let (mut lab, pc1, pc2, l2) = build_two_hop_lab();
        let fabric = Arc::new(Mutex::new(FabricShared::default()));
        let started = Instant::now();

        let mut tg = TrafficGenState {
            src_node_id: Some(pc1),
            dst_node_id: Some(pc2),
            duration_secs: 5,
            ..Default::default()
        };
        tg.start_run(&lab, 10.0).expect("start run");
        tg.tick(&mut lab, 10.0, &fabric, started);
        assert_eq!(tg.samples.len(), 1);
        assert!(tg.samples[0].reachable);
        assert!(lab.link(l2).unwrap().traffic_kbps > 1000.0);

        // Cut link l2 mid-test -> next interval drops cleanly to 0 Mbps
        lab.link_mut(l2).unwrap().up = false;
        tg.tick(&mut lab, 11.1, &fabric, started);
        assert_eq!(tg.samples.len(), 2);
        assert!(!tg.samples[1].reachable);
        assert_eq!(tg.samples[1].tx_mbps, 0.0);

        tg.stop_run(&mut lab);
        assert!(!tg.running);
        assert_eq!(tg.history.len(), 1);
        assert_eq!(lab.link(l2).unwrap().traffic_kbps, 0.0);
    }

    #[test]
    fn iperf_ethernet_frame_has_valid_ipv4_checksum_dscp_and_port_5201() {
        let (lab, pc1, pc2, _) = build_two_hop_lab();
        let src = lab.node(pc1).unwrap();
        let dst = lab.node(pc2).unwrap();
        let frame = build_iperf_ethernet_frame(src, dst, TrafficProtocol::Tcp, 5201, DscpClass::Ef, 7, false);
        assert!(frame.len() > 54);
        assert_eq!(&frame[12..14], &[0x08, 0x00]); // IPv4 EtherType
        assert_eq!(frame[15], 46 << 2); // DSCP EF (46)
        assert_eq!(frame[23], 6); // TCP protocol
        assert_eq!(internet_checksum(&frame[14..34]), 0); // Valid IPv4 header checksum
        let dst_port = u16::from_be_bytes([frame[36], frame[37]]);
        assert_eq!(dst_port, 5201);
    }

    #[test]
    fn wifi_distance_and_concrete_wall_throttle_file_download_live() {
        let mut lab = Lab::empty("rf-dl-test".into(), "RF Download Test".into(), String::new());
        lab.mode = LabMode::Simulation;
        lab.rf_cfg.enabled = true;
        lab.rf_cfg.scale_m_per_100px = 5.0; // 100px = 5m

        let srv = lab.add_node("SRV1".into(), NodeKind::Server, 0.0, 0.0, 1, 256, 1);
        let ap = lab.add_node("AP1".into(), NodeKind::WifiAp, 100.0, 0.0, 2, 128, 1);
        let pc = lab.add_node("PC1".into(), NodeKind::Pc, 160.0, 0.0, 1, 128, 1);

        if let Some(n) = lab.node_mut(srv) {
            n.interfaces[0].ip_cidr = Some("10.5.0.10/24".into());
            n.default_gateway = Some("10.5.0.1".into());
        }
        if let Some(n) = lab.node_mut(ap) {
            n.interfaces[0].ip_cidr = Some("10.5.0.1/24".into());
            n.interfaces[1].ip_cidr = Some("10.6.0.1/24".into());
            n.rf.radio_enabled = true;
            n.rf.band = RfBand::Band5;
            n.rf.tx_power_dbm = 20.0;
        }
        if let Some(n) = lab.node_mut(pc) {
            n.interfaces[0].ip_cidr = Some("10.6.0.20/24".into());
            n.default_gateway = Some("10.6.0.1".into());
            n.rf.radio_enabled = true;
            n.rf.band = RfBand::Band5;
        }
        let _l1 = lab.add_link(srv, "eth1".into(), ap, "ether1".into()).unwrap();
        let _l2 = lab.add_link(ap, "ether2".into(), pc, "eth1".into()).unwrap();
        lab.start_all();

        let fabric = Arc::new(Mutex::new(FabricShared::default()));
        let started = Instant::now();
        let mut tg = TrafficGenState {
            src_node_id: Some(pc),
            dst_node_id: Some(srv),
            ..Default::default()
        };
        tg.download.total_size_mb = 500.0;
        tg.start_download(&lab, 1.0).expect("start download");

        // Close range (3m, LOS): fast download speed
        tg.tick_download(&mut lab, 1.25, &fabric, started);
        let fast_mbps = tg.download.current_mbps;
        assert!(fast_mbps > 60.0, "Close LOS Wi-Fi should be fast, got {fast_mbps} Mbps");

        // Drag PC far away (55m) AND add two Concrete walls -> speed drops drastically!
        if let Some(n) = lab.node_mut(pc) {
            n.x = 1200.0;
        }
        lab.rf_cfg.walls.push(RfWall {
            id: 1,
            x1: 500.0,
            y1: -100.0,
            x2: 500.0,
            y2: 100.0,
            material: RfWallMaterial::Concrete,
            floor: 0,
        });
        lab.rf_cfg.walls.push(RfWall {
            id: 2,
            x1: 700.0,
            y1: -100.0,
            x2: 700.0,
            y2: 100.0,
            material: RfWallMaterial::Concrete,
            floor: 0,
        });
        tg.tick_download(&mut lab, 1.5, &fabric, started);
        let far_mbps = tg.download.current_mbps;
        assert!(far_mbps < fast_mbps * 0.25, "Far walled Wi-Fi ({far_mbps}) should plunge vs close ({fast_mbps})");
    }

    #[test]
    fn traffic_gen_and_download_respect_firewall_acls_by_protocol_and_port() {
        let (mut lab, pc1, pc2, _) = build_two_hop_lab();
        let r1 = lab.node_by_name("R1").unwrap().id;

        // Default-drop firewall allowing ONLY TCP/80 (HTTP) — ICMP and iperf3 TCP/5201 are blocked!
        if let Some(fw) = lab.node_mut(r1) {
            fw.firewall_default_drop = true;
            fw.firewall_rules = vec![FirewallRule {
                id: 1,
                enabled: true,
                action: FirewallAction::Allow,
                protocol: FirewallProto::Tcp,
                src_cidr: None,
                dst_cidr: None,
                dst_port: Some(80),
                comment: "Allow HTTP only".into(),
            }];
        }

        let iperf_blocked = analyze_lab_path_for_service(&lab, pc1, pc2, PacketProto::Tcp, Some(5201));
        assert!(!iperf_blocked.reachable, "TCP/5201 should be blocked by default-drop firewall");
        assert!(
            iperf_blocked.reason.as_deref().unwrap_or("").contains("Blocked"),
            "unexpected drop reason: {:?}",
            iperf_blocked.reason
        );

        let http_allowed = analyze_lab_path_for_service(&lab, pc1, pc2, PacketProto::Tcp, Some(80));
        assert!(
            http_allowed.reachable,
            "TCP/80 should pass stateful firewall even when ICMP is blocked: {:?}",
            http_allowed.reason
        );

        // Now explicitly deny TCP/80 and allow UDP/5201
        if let Some(fw) = lab.node_mut(r1) {
            fw.firewall_default_drop = false;
            fw.firewall_rules = vec![FirewallRule {
                id: 1,
                enabled: true,
                action: FirewallAction::Deny,
                protocol: FirewallProto::Tcp,
                src_cidr: None,
                dst_cidr: None,
                dst_port: Some(80),
                comment: "Block HTTP download".into(),
            }];
        }
        let http_blocked = analyze_lab_path_for_service(&lab, pc1, pc2, PacketProto::Tcp, Some(80));
        assert!(!http_blocked.reachable, "TCP/80 download must be blocked by DENY rule");
        let udp_ok = analyze_lab_path_for_service(&lab, pc1, pc2, PacketProto::Udp, Some(5201));
        assert!(udp_ok.reachable, "UDP/5201 should remain allowed");
    }

    #[test]
    fn traffic_gen_real_qemu_mode_enforces_ftth_gpon_gate_and_rate_limit() {
        let mut lab = Lab::empty("gpon-tg".into(), "GPON Traffic".into(), String::new());
        lab.mode = LabMode::RealQemu;
        let bng = lab.add_node("BNG".into(), NodeKind::Router, 0.0, 0.0, 2, 256, 1);
        let olt = lab.add_node("OLT1".into(), NodeKind::Olt, 120.0, 0.0, 4, 256, 1);
        let spl = lab.add_node("SPL1".into(), NodeKind::Splitter, 240.0, 0.0, 4, 0, 1);
        let onu = lab.add_node("ONU1".into(), NodeKind::Onu, 360.0, 0.0, 2, 64, 1);
        let pc = lab.add_node("PC1".into(), NodeKind::Pc, 480.0, 0.0, 1, 64, 1);

        let onu_sn = lab.node(onu).unwrap().pon.serial_number.clone();
        if let Some(o) = lab.node_mut(olt) {
            o.pon.enforce_provisioning = true;
            o.pon.tx_power_dbm = 3.0;
        }
        lab.add_link(bng, "ether1".into(), olt, "pon1".into());
        lab.add_link(olt, "pon2".into(), spl, "opt1".into());
        lab.add_link(spl, "opt2".into(), onu, "lan1".into());
        lab.add_link(onu, "lan2".into(), pc, "eth1".into());
        lab.start_all();

        // Unauthorized ONU must block traffic even in RealQemu mode
        let unauth = analyze_lab_path(&lab, pc, bng);
        assert!(!unauth.reachable, "Unregistered ONU must block GPON traffic");
        assert!(
            unauth.reason.as_deref().unwrap_or("").contains("FTTH GPON blocked"),
            "expected GPON block reason, got {:?}",
            unauth.reason
        );

        // Authorize ONU with a 50 Mbps subscriber line profile -> path opens & caps at 50 Mbps
        if let Some(o) = lab.node_mut(olt) {
            o.pon.provisioned_onus.push(PonOnuProvision {
                ont_id: 1,
                serial_number: onu_sn,
                description: "Home-50M".into(),
                service_vlan: Some(100),
                vlan_tagged_lan: false,
                line_profile: "50M-HOME".into(),
                rate_limit_mbps: 50,
                enabled: true,
            });
        }
        let ok = analyze_lab_path(&lab, pc, bng);
        assert!(ok.reachable, "Authorized ONU should pass traffic: {:?}", ok.reason);
        assert!((ok.bottleneck_mbps - 50.0).abs() < 0.01);
        assert!(ok.bottleneck_label.contains("50M-HOME"));
    }
}
