//! Benchmark & File Download runtime state, tick loop, and `iperf3` CLI/report formatting.

use super::frames::build_iperf_ethernet_frame;
use crate::domain::model::{Lab, PacketProto};
use crate::domain::physics::throughput::{
    analyze_lab_path_for_service, compute_throughput_sample, DscpClass, PathTelemetry,
    TcpCongestion, TrafficDirection, TrafficIntervalSample, TrafficProtocol, TrafficSimParams,
    IPERF_DEFAULT_PORT,
};
use crate::infra::qemu_engine::{emit_synthetic_fabric_frames, FabricShared};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub(super) const MAX_HISTORY_RUNS: usize = 20;
pub(super) const MAX_CHART_SAMPLES: usize = 120;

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
    /// Projects pure transport physics parameters from UI state.
    pub fn sim_params(&self) -> TrafficSimParams {
        TrafficSimParams {
            protocol: self.protocol,
            direction: self.direction,
            parallel_streams: self.parallel_streams,
            congestion: self.congestion,
            tcp_window_kb: self.tcp_window_kb,
            mss_bytes: self.mss_bytes,
            udp_target_mbps: self.udp_target_mbps,
            udp_datagram_bytes: self.udp_datagram_bytes,
        }
    }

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

        let telem =
            analyze_lab_path_for_service(lab, client_id, server_id, PacketProto::Tcp, Some(80));
        let sample = compute_interval_metrics(
            self,
            &telem,
            (self.download.elapsed_s as u32).max(1) + 2,
            false,
        );
        self.download.elapsed_s += dt;

        let mbps = if sample.reachable { sample.tx_mbps } else { 0.0 };
        let mbytes_per_sec = mbps / 8.0;
        self.download.current_mbps = mbps;
        self.download.peak_mbps = self.download.peak_mbps.max(mbps);
        self.download.active_links = telem.path_links.clone();

        if mbps > 0.01 {
            self.download.downloaded_mb =
                (self.download.downloaded_mb + mbytes_per_sec * dt).min(self.download.total_size_mb);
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
                    emit_synthetic_fabric_frames(
                        fabric,
                        fabric_started_at,
                        &self.download.active_links,
                        &frame,
                    );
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
                "[ ID] Interval           Transfer     Bitrate         Jitter    Lost/Total Datagrams"
                    .to_string()
            }
        };
        self.console_lines = vec![
            format!("$ {}", format_iperf3_cli(self, lab)),
            format!(
                "Connecting to host {} ({dst_ip}), port {} ({}, {} stream(s))",
                dst.name,
                self.port,
                self.protocol.label(),
                self.parallel_streams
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
            self.console_lines
                .extend(format_iperf3_summary_lines(&summary));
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
        if self.emit_wireshark_frames
            && now - self.last_packet_s >= 0.16
            && !self.active_path_links.is_empty()
        {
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
                emit_synthetic_fabric_frames(
                    fabric,
                    fabric_started_at,
                    &self.active_path_links,
                    &frame,
                );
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
        self.console_lines.push(format_iperf3_interval_line(
            &sample,
            self.protocol,
            self.parallel_streams,
        ));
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

/// Ergonomic UI wrapper delegating per-second throughput calculation to headless `domain::physics`.
pub fn compute_interval_metrics(
    cfg: &TrafficGenState,
    telem: &PathTelemetry,
    sec_idx: u32,
    path_changed: bool,
) -> TrafficIntervalSample {
    compute_throughput_sample(&cfg.sim_params(), telem, sec_idx, path_changed)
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

fn format_iperf3_interval_line(
    s: &TrafficIntervalSample,
    proto: TrafficProtocol,
    streams: u8,
) -> String {
    let id_tag = if streams > 1 { "SUM" } else { "  5" };
    let t0 = s.sec_idx.saturating_sub(1);
    let t1 = s.sec_idx;
    if !s.reachable {
        return format!(
            "[{id_tag}]  {t0:2}.00-{t1:2}.00 sec    0.00 MBytes    0.00 Mbits/sec  [LINK DOWN / UNREACHABLE]"
        );
    }
    match proto {
        TrafficProtocol::Tcp => format!(
            "[{id_tag}]  {t0:2}.00-{t1:2}.00 sec  {:6.2} MBytes  {:6.1} Mbits/sec  {:4}   {:5} KBytes",
            s.transfer_mb, s.tx_mbps, s.retransmits, s.cwnd_kb
        ),
        TrafficProtocol::Udp => format!(
            "[{id_tag}]  {t0:2}.00-{t1:2}.00 sec  {:6.2} MBytes  {:6.1} Mbits/sec  {:5.2} ms  {}/{} ({:.1}%)",
            s.transfer_mb,
            s.tx_mbps,
            s.jitter_ms,
            s.lost_datagrams,
            s.total_datagrams,
            s.loss_pct
        ),
    }
}

fn format_iperf3_summary_lines(sum: &TrafficRunSummary) -> Vec<String> {
    let mut lines =
        vec!["- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -".to_string()];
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
                sum.duration_secs,
                sum.total_transfer_mb,
                sum.avg_mbps,
                sum.avg_jitter_ms,
                sum.avg_loss_pct
            ));
        }
    }
    lines.push("iperf Done.".to_string());
    lines
}
