//! Deep in-process Office IT Device Engine.
//!
//! Runs real Layer 2 / Layer 3 / Layer 4 network protocols (ARP, IPv4, ICMP Echo,
//! DHCP client RFC 2131, lightweight stateful TCP for JetDirect 9100 / HTTP 80 /
//! RTSP 554 / Attendance 4370, and UDP 5060 SIP) directly over Lab-ing's UDP
//! Ethernet switching fabric so office devices communicate genuinely with real
//! QEMU VMs (MikroTik RouterOS, Cisco IOSv, OpenWrt, Ubuntu, Kali) and with each
//! other — while also supporting interactive simulation mode seamlessly.

use crate::domain::model::{
    AttendanceEmployee, AttendanceRecord, Lab, NasDrive, NasFile, Node, NodeKind,
    PersistedOfficeData, PrintJob,
};
use crate::infra::qemu_engine::{
    fabric_udp_port, spawn_fabric_port_relay, vm_udp_port, FabricShared,
};
use crate::domain::sim::{format_ipv4, parse_ipv4, Ipv4Cidr};
use std::collections::{HashMap, VecDeque};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TCP_MSS: usize = 1400;

/// Formats current wall-clock UTC time as `HH:MM:SS`.
pub fn wall_clock_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let tod = secs % 86_400;
    format!("{:02}:{:02}:{:02}", tod / 3600, (tod % 3600) / 60, tod % 60)
}

/// Formats current wall-clock UTC date & time as `YYYY-MM-DD HH:MM:SS` (Howard Hinnant's civil algorithm).
pub fn wall_clock_date_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!(
        "{year:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityTone {
    Info,
    Success,
    Warn,
    Danger,
}

/// Lightweight live activity indicator rendered directly on canvas cards.
#[derive(Debug, Clone)]
pub struct OfficeCanvasActivity {
    pub label: String,
    pub tone: ActivityTone,
    pub pulsing: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoipCallState {
    Idle,
    Dialing { peer_ext: String, peer_ip: String },
    Ringing { from_ext: String, from_ip: String },
    Connected { peer_ext: String, peer_ip: String, on_hold: bool, muted: bool },
}

#[derive(Debug, Clone)]
pub struct OfficeDeviceState {
    pub node_id: u32,
    pub kind: NodeKind,
    pub name: String,
    pub mac: [u8; 6],
    pub dhcp_enabled: bool,
    pub ip: Option<[u8; 4]>,
    pub prefix_len: u8,
    pub gateway: Option<[u8; 4]>,
    pub dhcp_server_ip: Option<[u8; 4]>,
    pub dhcp_status: String,
    pub running: bool,

    // Live Ethernet metrics
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub arp_cache: HashMap<[u8; 4], [u8; 6]>,
    pub last_ping_result: String,
    pub logs: VecDeque<String>,

    // Printer state
    pub toner_pct: u8,
    pub paper_sheets: u16,
    pub paper_jam: bool,
    pub print_jobs: Vec<PrintJob>,
    pub next_job_id: u32,
    pub last_printed_preview: String,

    // NAS state
    pub nas_drives: Vec<NasDrive>,
    pub nas_files: Vec<NasFile>,
    pub raid_rebuilding: bool,
    pub active_folder: String,

    // CCTV / IP Camera state
    pub cctv_recording: bool,
    pub cctv_night_vision: bool,
    pub cctv_motion_detect: bool,
    pub cctv_motion_alerts: u32,
    pub cctv_pan: f32,
    pub cctv_tilt: f32,
    pub cctv_zoom: f32,
    pub cctv_resolution: String,
    pub cctv_fps: u8,
    pub cctv_auto_nas: bool,
    pub cctv_target_nas_id: Option<u32>,

    // Live canvas activity pulse (e.g. "PRINTING", "SYNC", "MOTION")
    pub activity_pulse: Option<(String, ActivityTone, Instant)>,

    // IP Phone (VoIP) state
    pub voip_extension: String,
    pub voip_sip_server: String,
    pub voip_registered: bool,
    pub voip_dial_buffer: String,
    pub voip_call_state: VoipCallState,
    pub voip_call_started_secs: f64,
    pub voip_call_started_at: Option<Instant>,
    pub voip_call_history: Vec<String>,

    // Biometric Attendance / Access Control state
    pub door_unlocked_until_secs: f64,
    pub door_unlocked_until_at: Option<Instant>,
    pub employees: Vec<AttendanceEmployee>,
    pub attendance_records: Vec<AttendanceRecord>,
    pub hr_server_url: String,
    pub last_hr_sync: String,

    // Change tracking to avoid redundant deep clones on every tick
    pub dirty: bool,
}

impl OfficeDeviceState {
    pub fn from_node(node: &Node) -> Self {
        let mac = node
            .interfaces
            .first()
            .and_then(|i| parse_mac(&i.mac))
            .unwrap_or([0x02, 0x4C, 0xAB, 0x00, (node.id & 0xFF) as u8, 0x01]);

        let (ip, prefix_len) = node
            .interfaces
            .first()
            .and_then(|i| i.ip_cidr.as_deref())
            .and_then(Ipv4Cidr::parse)
            .map(|c| (Some(c.ip.to_be_bytes()), c.prefix))
            .unwrap_or((None, 24));

        let gateway = node
            .default_gateway
            .as_deref()
            .and_then(parse_ipv4)
            .map(|v| v.to_be_bytes());

        let ext_num = 100 + (node.id % 899);

        let mut st = Self {
            node_id: node.id,
            kind: node.kind,
            name: node.name.clone(),
            mac,
            dhcp_enabled: ip.is_none(),
            ip,
            prefix_len,
            gateway,
            dhcp_server_ip: None,
            dhcp_status: if ip.is_some() {
                "Static IP".to_string()
            } else {
                "Waiting for DHCP / IP".to_string()
            },
            running: false,
            rx_frames: 0,
            tx_frames: 0,
            arp_cache: HashMap::new(),
            last_ping_result: String::new(),
            logs: VecDeque::with_capacity(120),

            toner_pct: 86,
            paper_sheets: 240,
            paper_jam: false,
            print_jobs: vec![PrintJob {
                id: 1,
                title: "Printer Self-Test Page".to_string(),
                source: "Local Panel".to_string(),
                pages: 1,
                content: format!(
                    "=== LAB-ING NETWORK PRINTER ===\nDevice: {}\nMAC: {}\nJetDirect RAW Port: TCP 9100\nWeb Admin Port: TCP 80\nStatus: Ready",
                    node.name,
                    format_mac_bytes(&mac)
                ),
                status: "Completed".to_string(),
            }],
            next_job_id: 2,
            last_printed_preview: format!(
                "=== LAB-ING NETWORK PRINTER ===\nDevice: {}\nReady to accept TCP 9100 raw print jobs.",
                node.name
            ),

            nas_drives: vec![
                NasDrive { bay: 1, model: "WD Red Plus 4TB".to_string(), capacity_gb: 4000, temp_c: 34, healthy: true },
                NasDrive { bay: 2, model: "WD Red Plus 4TB".to_string(), capacity_gb: 4000, temp_c: 35, healthy: true },
                NasDrive { bay: 3, model: "WD Red Plus 4TB".to_string(), capacity_gb: 4000, temp_c: 33, healthy: true },
            ],
            nas_files: vec![
                NasFile {
                    folder: "/office-docs".to_string(),
                    name: "SOP-Jaringan-Kantor.txt".to_string(),
                    size_kb: 18,
                    content: "SOP Jaringan Kantor:\n- VLAN 10: Staff & Printer\n- VLAN 20: VoIP Phone\n- VLAN 30: CCTV & NVR\n- VLAN 40: Server & NAS".to_string(),
                    uploaded_by: "admin".to_string(),
                },
                NasFile {
                    folder: "/office-docs".to_string(),
                    name: "Inventaris-IT.csv".to_string(),
                    size_kb: 6,
                    content: "Asset,Device,Location\nIT-01,Router Core,Server Rack\nIT-02,Printer MFP,Finance\nIT-03,NAS RAID5,Server Rack".to_string(),
                    uploaded_by: "admin".to_string(),
                },
                NasFile {
                    folder: "/backups".to_string(),
                    name: "router-config-daily.rsc".to_string(),
                    size_kb: 42,
                    content: "# Daily Router Backup\n/ip address print\n/ip dhcp-server export".to_string(),
                    uploaded_by: "auto-backup".to_string(),
                },
                NasFile {
                    folder: "/cctv-recordings".to_string(),
                    name: "lobby-cam-segment-01.h265".to_string(),
                    size_kb: 2450,
                    content: "[Binary H.265 video stream archive — 1080p @ 25fps]".to_string(),
                    uploaded_by: "CAM1".to_string(),
                },
            ],
            raid_rebuilding: false,
            active_folder: "/office-docs".to_string(),

            cctv_recording: true,
            cctv_night_vision: false,
            cctv_motion_detect: true,
            cctv_motion_alerts: 0,
            cctv_pan: 0.0,
            cctv_tilt: 0.0,
            cctv_zoom: 1.0,
            cctv_resolution: "1920x1080 (1080p)".to_string(),
            cctv_fps: 25,
            cctv_auto_nas: true,
            cctv_target_nas_id: None,
            activity_pulse: None,

            voip_extension: format!("{ext_num}"),
            voip_sip_server: "192.168.10.1".to_string(),
            voip_registered: true,
            voip_dial_buffer: String::new(),
            voip_call_state: VoipCallState::Idle,
            voip_call_started_secs: 0.0,
            voip_call_started_at: None,
            voip_call_history: Vec::new(),

            door_unlocked_until_secs: 0.0,
            door_unlocked_until_at: None,
            employees: vec![
                AttendanceEmployee { emp_id: "EMP-001".into(), name: "Budi Santoso".into(), dept: "IT Infra".into(), rfid_tag: "A4:91:0B:11".into() },
                AttendanceEmployee { emp_id: "EMP-002".into(), name: "Siti Rahma".into(), dept: "Finance".into(), rfid_tag: "B7:22:C4:08".into() },
                AttendanceEmployee { emp_id: "EMP-003".into(), name: "Andi Pratama".into(), dept: "Operations".into(), rfid_tag: "C1:5E:88:3F".into() },
            ],
            attendance_records: vec![AttendanceRecord {
                seq: 1,
                time_label: "08:02:14".to_string(),
                emp_id: "EMP-001".to_string(),
                emp_name: "Budi Santoso".to_string(),
                method: "Fingerprint".to_string(),
                direction: "Check-In".to_string(),
            }],
            hr_server_url: "http://192.168.10.10/api/attendance".to_string(),
            last_hr_sync: "Not synced yet".to_string(),
            dirty: false,
        };

        if let Some(saved) = &node.office_data {
            st.dhcp_enabled = saved.dhcp_enabled;
            st.toner_pct = saved.toner_pct;
            st.paper_sheets = saved.paper_sheets;
            st.paper_jam = saved.paper_jam;
            st.print_jobs = saved.print_jobs.clone();
            st.next_job_id = saved.next_job_id.max(1);
            st.last_printed_preview = saved.last_printed_preview.clone();
            st.nas_drives = saved.nas_drives.clone();
            st.nas_files = saved.nas_files.clone();
            st.active_folder = saved.active_folder.clone();
            st.cctv_recording = saved.cctv_recording;
            st.cctv_night_vision = saved.cctv_night_vision;
            st.cctv_motion_detect = saved.cctv_motion_detect;
            st.cctv_motion_alerts = saved.cctv_motion_alerts;
            st.cctv_pan = saved.cctv_pan;
            st.cctv_tilt = saved.cctv_tilt;
            st.cctv_zoom = saved.cctv_zoom;
            st.cctv_resolution = saved.cctv_resolution.clone();
            st.cctv_fps = saved.cctv_fps;
            st.cctv_auto_nas = saved.cctv_auto_nas;
            st.cctv_target_nas_id = saved.cctv_target_nas_id;
            st.voip_extension = saved.voip_extension.clone();
            st.voip_sip_server = saved.voip_sip_server.clone();
            st.voip_call_history = saved.voip_call_history.clone();
            st.employees = saved.employees.clone();
            st.attendance_records = saved.attendance_records.clone();
            st.hr_server_url = saved.hr_server_url.clone();
            st.last_hr_sync = saved.last_hr_sync.clone();
        }

        st.push_log(format!(
            "Initialized {} (MAC {})",
            node.kind.label(),
            format_mac_bytes(&mac)
        ));
        st
    }

    pub fn to_persisted(&self) -> PersistedOfficeData {
        PersistedOfficeData {
            dhcp_enabled: self.dhcp_enabled,
            toner_pct: self.toner_pct,
            paper_sheets: self.paper_sheets,
            paper_jam: self.paper_jam,
            print_jobs: self.print_jobs.clone(),
            next_job_id: self.next_job_id,
            last_printed_preview: self.last_printed_preview.clone(),
            nas_drives: self.nas_drives.clone(),
            nas_files: self.nas_files.clone(),
            active_folder: self.active_folder.clone(),
            cctv_recording: self.cctv_recording,
            cctv_night_vision: self.cctv_night_vision,
            cctv_motion_detect: self.cctv_motion_detect,
            cctv_motion_alerts: self.cctv_motion_alerts,
            cctv_pan: self.cctv_pan,
            cctv_tilt: self.cctv_tilt,
            cctv_zoom: self.cctv_zoom,
            cctv_resolution: self.cctv_resolution.clone(),
            cctv_fps: self.cctv_fps,
            cctv_auto_nas: self.cctv_auto_nas,
            cctv_target_nas_id: self.cctv_target_nas_id,
            voip_extension: self.voip_extension.clone(),
            voip_sip_server: self.voip_sip_server.clone(),
            voip_call_history: self.voip_call_history.clone(),
            employees: self.employees.clone(),
            attendance_records: self.attendance_records.clone(),
            hr_server_url: self.hr_server_url.clone(),
            last_hr_sync: self.last_hr_sync.clone(),
        }
    }

    pub fn is_door_unlocked(&self, now_secs: f64) -> bool {
        now_secs < self.door_unlocked_until_secs
            || self
                .door_unlocked_until_at
                .map(|until| Instant::now() < until)
                .unwrap_or(false)
    }

    pub fn door_unlock_remaining_secs(&self, now_secs: f64) -> f64 {
        let ui_rem = (self.door_unlocked_until_secs - now_secs).max(0.0);
        let wall_rem = self
            .door_unlocked_until_at
            .map(|until| until.saturating_duration_since(Instant::now()).as_secs_f64())
            .unwrap_or(0.0);
        ui_rem.max(wall_rem)
    }

    pub fn call_duration_secs(&self, now_secs: f64) -> u64 {
        if let Some(started) = self.voip_call_started_at {
            started.elapsed().as_secs()
        } else {
            (now_secs - self.voip_call_started_secs).max(0.0) as u64
        }
    }

    pub fn pulse_activity(&mut self, label: impl Into<String>, tone: ActivityTone) {
        self.activity_pulse = Some((label.into(), tone, Instant::now()));
    }

    pub fn current_canvas_activity(&self, now_secs: f64) -> Option<OfficeCanvasActivity> {
        if !self.running {
            return None;
        }
        // Short-lived active pulse (last 4.5s) takes highest priority
        if let Some((lbl, tone, at)) = &self.activity_pulse {
            if at.elapsed() < Duration::from_millis(4500) {
                return Some(OfficeCanvasActivity {
                    label: lbl.clone(),
                    tone: *tone,
                    pulsing: true,
                });
            }
        }
        match self.kind {
            NodeKind::Printer => {
                if self.paper_jam {
                    Some(OfficeCanvasActivity {
                        label: "JAM".to_string(),
                        tone: ActivityTone::Danger,
                        pulsing: true,
                    })
                } else if self.paper_sheets == 0 {
                    Some(OfficeCanvasActivity {
                        label: "NO PAPER".to_string(),
                        tone: ActivityTone::Warn,
                        pulsing: false,
                    })
                } else {
                    None
                }
            }
            NodeKind::Nas => {
                if self.nas_drives.iter().any(|d| !d.healthy) {
                    Some(OfficeCanvasActivity {
                        label: "RAID WARN".to_string(),
                        tone: ActivityTone::Warn,
                        pulsing: true,
                    })
                } else {
                    None
                }
            }
            NodeKind::IpCamera => {
                if self.cctv_recording {
                    Some(OfficeCanvasActivity {
                        label: "REC".to_string(),
                        tone: ActivityTone::Danger,
                        pulsing: true,
                    })
                } else {
                    None
                }
            }
            NodeKind::IpPhone => match &self.voip_call_state {
                VoipCallState::Ringing { .. } => Some(OfficeCanvasActivity {
                    label: "RINGING".to_string(),
                    tone: ActivityTone::Warn,
                    pulsing: true,
                }),
                VoipCallState::Dialing { .. } => Some(OfficeCanvasActivity {
                    label: "DIALING".to_string(),
                    tone: ActivityTone::Info,
                    pulsing: true,
                }),
                VoipCallState::Connected { .. } => Some(OfficeCanvasActivity {
                    label: "IN CALL".to_string(),
                    tone: ActivityTone::Success,
                    pulsing: true,
                }),
                VoipCallState::Idle => None,
            },
            NodeKind::Fingerprint => {
                if self.is_door_unlocked(now_secs) {
                    Some(OfficeCanvasActivity {
                        label: "UNLOCKED".to_string(),
                        tone: ActivityTone::Success,
                        pulsing: true,
                    })
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn ip_string(&self) -> Option<String> {
        self.ip.map(|b| format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]))
    }

    pub fn cidr_string(&self) -> Option<String> {
        self.ip_string().map(|s| format!("{s}/{}", self.prefix_len))
    }

    pub fn gateway_string(&self) -> Option<String> {
        self.gateway
            .map(|b| format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]))
    }

    pub fn push_log(&mut self, msg: String) {
        self.logs.push_back(msg);
        while self.logs.len() > 140 {
            self.logs.pop_front();
        }
    }

    pub fn queue_print_job(&mut self, title: String, source: String, content: String) {
        let lines = content.lines().count().max(1);
        let pages = ((lines / 40) + 1) as u32;
        let id = self.next_job_id;
        self.next_job_id += 1;

        let needed_sheets = pages.min(u16::MAX as u32) as u16;
        let status = if self.paper_jam {
            self.push_log(format!("Print job #{id} '{title}' PAUSED — Paper Jam!"));
            "Paused (Paper Jam)".to_string()
        } else if self.paper_sheets < needed_sheets {
            self.push_log(format!(
                "Print job #{id} '{title}' PAUSED — Need {needed_sheets} sheet(s), only {} left!",
                self.paper_sheets
            ));
            "Paused (Low Paper)".to_string()
        } else if self.toner_pct == 0 {
            self.push_log(format!("Print job #{id} '{title}' PAUSED — Toner Empty!"));
            "Paused (No Toner)".to_string()
        } else {
            self.paper_sheets = self.paper_sheets.saturating_sub(needed_sheets);
            self.toner_pct = self.toner_pct.saturating_sub((pages as u8).max(1));
            self.last_printed_preview = content.clone();
            self.pulse_activity("PRINTING", ActivityTone::Info);
            self.push_log(format!(
                "Printed job #{id} '{title}' from {source} ({pages} pg) — toner {}%, paper {}",
                self.toner_pct, self.paper_sheets
            ));
            "Completed".to_string()
        };

        self.print_jobs.insert(
            0,
            PrintJob {
                id,
                title,
                source,
                pages,
                content,
                status,
            },
        );
        if self.print_jobs.len() > 30 {
            self.print_jobs.truncate(30);
        }
        self.dirty = true;
    }

    pub fn process_paused_print_jobs(&mut self) {
        if self.paper_jam || self.paper_sheets == 0 || self.toner_pct == 0 {
            return;
        }
        let mut resumed = 0usize;
        for job in self.print_jobs.iter_mut().rev() {
            let needed = job.pages.min(u16::MAX as u32) as u16;
            if job.status.starts_with("Paused") && self.paper_sheets >= needed && self.toner_pct > 0 {
                self.paper_sheets = self.paper_sheets.saturating_sub(needed);
                self.toner_pct = self.toner_pct.saturating_sub((job.pages as u8).max(1));
                self.last_printed_preview = job.content.clone();
                job.status = "Completed".to_string();
                resumed += 1;
            }
        }
        if resumed > 0 {
            self.dirty = true;
            self.push_log(format!("Resumed and printed {resumed} queued print job(s)"));
        }
    }

    pub fn record_attendance(&mut self, emp_idx: usize, method: &str, now_secs: f64) {
        let Some(emp) = self.employees.get(emp_idx).cloned() else {
            return;
        };
        let seq = self.attendance_records.len() as u32 + 1;
        let prev_in = self
            .attendance_records
            .iter()
            .find(|r| r.emp_id == emp.emp_id)
            .map(|r| r.direction == "Check-In")
            .unwrap_or(false);
        let direction = if prev_in { "Check-Out" } else { "Check-In" };
        let time_label = wall_clock_hms();

        self.attendance_records.insert(
            0,
            AttendanceRecord {
                seq,
                time_label: time_label.clone(),
                emp_id: emp.emp_id.clone(),
                emp_name: emp.name.clone(),
                method: method.to_string(),
                direction: direction.to_string(),
            },
        );
        self.door_unlocked_until_secs = now_secs + 5.0;
        self.door_unlocked_until_at = Some(Instant::now() + Duration::from_secs(5));
        self.dirty = true;
        self.push_log(format!(
            "{method} verified: {} ({}) — {direction} at {time_label} · Door relay unlocked (5s)",
            emp.name, emp.emp_id
        ));
    }

    pub fn build_http_response(&mut self, path: &str, method: &str, body: &str, peer_ip: &str) -> String {
        match self.kind {
            NodeKind::Printer => {
                let ip = self.ip_string().unwrap_or_else(|| "unassigned".into());
                let json = format!(
                    "{{\"device\":\"{}\",\"type\":\"Network Printer\",\"ip\":\"{}\",\"toner_pct\":{},\"paper_sheets\":{},\"paper_jam\":{},\"jobs\":{}}}\n",
                    json_escape(&self.name),
                    json_escape(&ip),
                    self.toner_pct,
                    self.paper_sheets,
                    self.paper_jam,
                    self.print_jobs.len()
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    json.len(),
                    json
                )
            }
            NodeKind::Nas => {
                if method == "POST" && path.starts_with("/upload/") {
                    let fname = path.trim_start_matches("/upload/").trim();
                    let fname = if fname.is_empty() { "uploaded.txt" } else { fname };
                    let content = body.to_string();
                    let size_kb = ((content.len() / 1024) as u32).max(1);
                    self.nas_files.retain(|f| !(f.folder == self.active_folder && f.name == fname));
                    self.nas_files.insert(
                        0,
                        NasFile {
                            folder: self.active_folder.clone(),
                            name: fname.to_string(),
                            size_kb,
                            content,
                            uploaded_by: peer_ip.to_string(),
                        },
                    );
                    self.dirty = true;
                    self.pulse_activity("SYNC", ActivityTone::Success);
                    self.push_log(format!(
                        "HTTP Upload from {peer_ip}: saved {}/{} ({size_kb} KB)",
                        self.active_folder, fname
                    ));
                    let saved_path = format!("{}/{}", self.active_folder, fname);
                    let resp = format!("{{\"ok\":true,\"saved\":\"{}\"}}\n", json_escape(&saved_path));
                    return format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp.len(),
                        resp
                    );
                }
                if path.starts_with("/file/") {
                    let req_path = path.trim_start_matches("/file/").trim_start_matches('/');
                    let found = if let Some((dir_part, name_part)) = req_path.rsplit_once('/') {
                        let target_folder = format!("/{dir_part}");
                        self.nas_files
                            .iter()
                            .find(|f| f.folder == target_folder && f.name == name_part)
                    } else {
                        self.nas_files
                            .iter()
                            .find(|f| f.folder == self.active_folder && f.name == req_path)
                            .or_else(|| self.nas_files.iter().find(|f| f.name == req_path))
                    };
                    if let Some(f) = found {
                        return format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            f.content.len(),
                            f.content
                        );
                    }
                    let nf = "404 File Not Found\n";
                    return format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        nf.len(),
                        nf
                    );
                }
                let list: Vec<String> = self
                    .nas_files
                    .iter()
                    .map(|f| format!("{}/{} ({} KB)", f.folder, f.name, f.size_kb))
                    .collect();
                let payload = format!(
                    "Lab-ing NAS Storage ({})\nRAID-5 Healthy | Files ({}):\n- {}\n\nTip: POST /upload/<filename> to store files.\n",
                    self.name,
                    list.len(),
                    list.join("\n- ")
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                )
            }
            NodeKind::IpCamera => {
                let ip = self.ip_string().unwrap_or_else(|| "unassigned".into());
                let json = format!(
                    "{{\"device\":\"{}\",\"type\":\"CCTV IP Camera\",\"ip\":\"{}\",\"rtsp\":\"rtsp://{}:554/stream1\",\"resolution\":\"{}\",\"fps\":{},\"recording\":{},\"night_vision\":{},\"pan\":{:.0},\"tilt\":{:.0},\"motion_alerts\":{}}}\n",
                    json_escape(&self.name),
                    json_escape(&ip),
                    json_escape(&ip),
                    json_escape(&self.cctv_resolution),
                    self.cctv_fps,
                    self.cctv_recording,
                    self.cctv_night_vision,
                    self.cctv_pan,
                    self.cctv_tilt,
                    self.cctv_motion_alerts
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    json.len(),
                    json
                )
            }
            NodeKind::IpPhone => {
                let json = format!(
                    "{{\"device\":\"{}\",\"type\":\"VoIP IP Phone\",\"extension\":\"{}\",\"sip_server\":\"{}\",\"registered\":{}}}\n",
                    json_escape(&self.name),
                    json_escape(&self.voip_extension),
                    json_escape(&self.voip_sip_server),
                    self.voip_registered
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    json.len(),
                    json
                )
            }
            NodeKind::Fingerprint => {
                if method == "POST" && path.contains("unlock") {
                    self.door_unlocked_until_at = Some(Instant::now() + Duration::from_secs(5));
                    self.pulse_activity("UNLOCKED", ActivityTone::Success);
                    self.dirty = true;
                    self.push_log(format!("Remote Door Unlock triggered via HTTP from {peer_ip} (5s)"));
                    let resp = "{\"ok\":true,\"door\":\"unlocked\"}\n";
                    return format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp.len(),
                        resp
                    );
                }
                let recs: Vec<String> = self
                    .attendance_records
                    .iter()
                    .take(10)
                    .map(|r| {
                        format!(
                            "{{\"time\":\"{}\",\"id\":\"{}\",\"name\":\"{}\",\"dir\":\"{}\",\"method\":\"{}\"}}",
                            json_escape(&r.time_label),
                            json_escape(&r.emp_id),
                            json_escape(&r.emp_name),
                            json_escape(&r.direction),
                            json_escape(&r.method)
                        )
                    })
                    .collect();
                let json = format!(
                    "{{\"device\":\"{}\",\"employees\":{},\"records\":[{}]}}\n",
                    json_escape(&self.name),
                    self.employees.len(),
                    recs.join(",")
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    json.len(),
                    json
                )
            }
            _ => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".to_string(),
        }
    }
}

/// Commands pushed from the UI into a running live Office NIC worker thread.
#[derive(Debug, Clone)]
#[allow(clippy::enum_variant_names)]
pub enum NicCommand {
    SendDhcpDiscover,
    SendPing([u8; 4]),
    SendSipPacket { dst_ip: [u8; 4], payload: String },
}

struct RunningOfficeNic {
    stop: Arc<AtomicBool>,
    tx_cmds: Arc<Mutex<VecDeque<NicCommand>>>,
    worker_handles: Vec<JoinHandle<()>>,
}

#[derive(Default)]
pub struct OfficeDeviceManager {
    pub states: HashMap<u32, Arc<Mutex<OfficeDeviceState>>>,
    running_nics: HashMap<u32, RunningOfficeNic>,
}

impl OfficeDeviceManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ensure_state(&mut self, node: &Node) -> Arc<Mutex<OfficeDeviceState>> {
        if let Some(existing) = self.states.get(&node.id) {
            if let Ok(mut st) = existing.lock() {
                st.name = node.name.clone();
                if let Some(ip_cidr) = node.interfaces.first().and_then(|i| i.ip_cidr.as_deref()) {
                    if let Some(c) = Ipv4Cidr::parse(ip_cidr) {
                        st.ip = Some(c.ip.to_be_bytes());
                        st.prefix_len = c.prefix;
                    }
                }
                if let Some(gw) = node.default_gateway.as_deref().and_then(parse_ipv4) {
                    st.gateway = Some(gw.to_be_bytes());
                }
            }
            return Arc::clone(existing);
        }
        let arc = Arc::new(Mutex::new(OfficeDeviceState::from_node(node)));
        self.states.insert(node.id, Arc::clone(&arc));
        arc
    }

    pub fn get_state(&self, node_id: u32) -> Option<Arc<Mutex<OfficeDeviceState>>> {
        self.states.get(&node_id).map(Arc::clone)
    }

    pub fn remove_device(&mut self, node_id: u32) {
        self.stop_device(node_id);
        self.states.remove(&node_id);
    }

    pub fn is_running(&self, node_id: u32) -> bool {
        self.running_nics.contains_key(&node_id)
    }

    pub fn running_node_ids(&self) -> Vec<u32> {
        self.running_nics.keys().copied().collect()
    }

    /// Starts the real L2/L3/L4 Ethernet NIC worker attached to Lab-ing's QEMU UDP fabric!
    pub fn start_device(
        &mut self,
        node: &Node,
        fabric: Arc<Mutex<FabricShared>>,
        started_at: Instant,
    ) -> Result<String, String> {
        let state_arc = self.ensure_state(node);
        if self.running_nics.contains_key(&node.id) {
            return Ok(format!("{} is already online", node.name));
        }

        // Bind sockets and fabric relays for ALL active NIC ports (supports dual-NIC NAS & IP Phone!)
        let data_ports = node.interfaces.len().clamp(1, 2);
        let mut nic_sockets: Vec<(UdpSocket, u16)> = Vec::with_capacity(data_ports);
        let mut bound_summary = Vec::new();
        for p_idx in 0..data_ports {
            let nic_port = vm_udp_port(node.id, p_idx);
            let fab_port = fabric_udp_port(node.id, p_idx);
            let sock = UdpSocket::bind(("127.0.0.1", nic_port))
                .map_err(|e| format!("Failed to bind virtual NIC port {nic_port}: {e}"))?;
            let _ = sock.set_nonblocking(true);
            bound_summary.push(format!("{nic_port}↔{fab_port}"));
            nic_sockets.push((sock, fab_port));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let tx_cmds: Arc<Mutex<VecDeque<NicCommand>>> = Arc::new(Mutex::new(VecDeque::new()));
        let mut worker_handles = Vec::with_capacity(data_ports + 1);

        for p_idx in 0..data_ports {
            if let Some(h) = spawn_fabric_port_relay(
                node.id,
                p_idx,
                Arc::clone(&fabric),
                Arc::clone(&stop),
                started_at,
            ) {
                worker_handles.push(h);
            }
        }

        {
            if let Ok(mut st) = state_arc.lock() {
                st.running = true;
                st.push_log(format!(
                    "Virtual Ethernet NIC online (ports {})",
                    bound_summary.join(", ")
                ));
                if st.dhcp_enabled && st.ip.is_none() {
                    if let Ok(mut q) = tx_cmds.lock() {
                        q.push_back(NicCommand::SendDhcpDiscover);
                    }
                }
            }
        }

        let stop_c = Arc::clone(&stop);
        let state_c = Arc::clone(&state_arc);
        let cmds_c = Arc::clone(&tx_cmds);

        let nic_handle = thread::spawn(move || {
            run_virtual_nic_loop(nic_sockets, state_c, cmds_c, stop_c);
        });
        worker_handles.push(nic_handle);

        self.running_nics.insert(
            node.id,
            RunningOfficeNic {
                stop,
                tx_cmds,
                worker_handles,
            },
        );

        Ok(format!(
            "Started {} (live virtual Ethernet NIC attached to QEMU fabric)",
            node.name
        ))
    }

    pub fn stop_device(&mut self, node_id: u32) {
        if let Some(nic) = self.running_nics.remove(&node_id) {
            nic.stop.store(true, Ordering::Relaxed);
            for h in nic.worker_handles {
                let _ = h.join();
            }
        }
        if let Some(st_arc) = self.states.get(&node_id) {
            if let Ok(mut st) = st_arc.lock() {
                st.running = false;
                st.push_log("Device powered off".to_string());
            }
        }
    }

    pub fn stop_all(&mut self) {
        let ids: Vec<u32> = self.running_nics.keys().copied().collect();
        for id in ids {
            self.stop_device(id);
        }
    }

    pub fn send_nic_command(&self, node_id: u32, cmd: NicCommand) -> bool {
        if let Some(nic) = self.running_nics.get(&node_id) {
            if let Ok(mut q) = nic.tx_cmds.lock() {
                q.push_back(cmd);
                return true;
            }
        }
        false
    }

    /// Syncs IP, gateway, and full persisted office device state back into the Lab's Node models.
    /// Returns `true` if any persisted field changed (so the workspace auto-saves cleanly).
    pub fn sync_states_to_lab(&self, lab: &mut Lab) -> bool {
        let mut changed = false;
        for (nid, st_arc) in &self.states {
            let Ok(mut st) = st_arc.lock() else { continue };
            if let Some(node) = lab.node_mut(*nid) {
                let desired_cidr = st.cidr_string();
                if let Some(first) = node.interfaces.first_mut() {
                    if first.ip_cidr != desired_cidr {
                        first.ip_cidr = desired_cidr;
                        changed = true;
                    }
                }
                let desired_gw = st.gateway_string();
                if node.default_gateway != desired_gw {
                    node.default_gateway = desired_gw;
                    changed = true;
                }
                if node.is_builtin_office() && (st.dirty || node.office_data.is_none()) {
                    let persisted = st.to_persisted();
                    if node.office_data.as_ref() != Some(&persisted) {
                        node.office_data = Some(persisted);
                        changed = true;
                    }
                    st.dirty = false;
                }
            }
        }
        changed
    }

    pub fn canvas_activity_snapshot(&self, lab: &Lab, now_secs: f64) -> HashMap<u32, OfficeCanvasActivity> {
        let mut out = HashMap::new();
        for n in &lab.nodes {
            if !n.is_builtin_office() || n.state != crate::domain::model::NodeState::Running {
                continue;
            }
            if let Some(st_arc) = self.states.get(&n.id) {
                if let Ok(mut st) = st_arc.lock() {
                    st.running = true;
                    if let Some(act) = st.current_canvas_activity(now_secs) {
                        out.insert(n.id, act);
                    }
                }
            } else if n.kind == NodeKind::IpCamera {
                let rec = n.office_data.as_ref().map(|d| d.cctv_recording).unwrap_or(true);
                if rec {
                    out.insert(
                        n.id,
                        OfficeCanvasActivity {
                            label: "REC".to_string(),
                            tone: ActivityTone::Danger,
                            pulsing: true,
                        },
                    );
                }
            }
        }
        out
    }

    pub fn clear_states(&mut self) {
        self.stop_all();
        self.states.clear();
    }
}

impl Drop for OfficeDeviceManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// Lightweight tracked TCP connection for JetDirect (9100), HTTP (80), RTSP (554), Attendance (4370).
#[derive(Debug, Clone)]
pub(crate) struct TcpConn {
    peer_ip: [u8; 4],
    peer_mac: [u8; 6],
    peer_port: u16,
    local_port: u16,
    my_seq: u32,
    peer_seq: u32,
    rx_buf: Vec<u8>,
    last_activity: Instant,
}

enum PendingArpPacket {
    IcmpPing {
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        seq: u16,
    },
    Sip {
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        payload: Vec<u8>,
    },
}

fn parse_http_content_length(headers: &str) -> Option<usize> {
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                return v.trim().parse::<usize>().ok();
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn build_segmented_tcp_response(
    my_mac: [u8; 6],
    peer_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    start_seq: u32,
    peer_seq: u32,
    ip_id_counter: &mut u16,
    payload: &[u8],
) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    if payload.is_empty() {
        *ip_id_counter = ip_id_counter.wrapping_add(1);
        frames.push(build_tcp_ipv4_frame(
            my_mac,
            peer_mac,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            start_seq,
            peer_seq,
            0x19, // PSH+ACK+FIN
            *ip_id_counter,
            &[],
        ));
        return frames;
    }

    let chunks: Vec<&[u8]> = payload.chunks(TCP_MSS).collect();
    let mut seq = start_seq;
    for (i, chunk) in chunks.iter().enumerate() {
        let is_last = i + 1 == chunks.len();
        let flags = if is_last { 0x19 } else { 0x18 }; // PSH+ACK(+FIN on final chunk)
        *ip_id_counter = ip_id_counter.wrapping_add(1);
        frames.push(build_tcp_ipv4_frame(
            my_mac,
            peer_mac,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            seq,
            peer_seq,
            flags,
            *ip_id_counter,
            chunk,
        ));
        seq = seq.wrapping_add(chunk.len() as u32);
    }
    frames
}

fn run_virtual_nic_loop(
    nic_sockets: Vec<(UdpSocket, u16)>,
    state_arc: Arc<Mutex<OfficeDeviceState>>,
    cmds_arc: Arc<Mutex<VecDeque<NicCommand>>>,
    stop: Arc<AtomicBool>,
) {
    let mut buf = [0u8; 4096];
    let mut dhcp_xid: u32 = 0x4C41_4201;
    let mut dhcp_retries: u8 = 0;
    let mut next_dhcp_retry: Option<Instant> = None;
    let mut ping_seq: u16 = 1;
    let mut pending_pings: HashMap<u16, ([u8; 4], Instant)> = HashMap::new();
    let mut pending_arp: Vec<(Instant, [u8; 4], PendingArpPacket)> = Vec::new();
    let mut tcp_conns: HashMap<([u8; 4], u16, u16), TcpConn> = HashMap::new();
    let mut ip_id_counter: u16 = 100;

    let send_on_port = |port_idx: usize, frame: &[u8], st_arc: &Arc<Mutex<OfficeDeviceState>>| {
        if let Some((sock, fab_port)) = nic_sockets.get(port_idx) {
            if sock.send_to(frame, ("127.0.0.1", *fab_port)).is_ok() {
                if let Ok(mut st) = st_arc.lock() {
                    st.tx_frames += 1;
                }
            }
        }
    };

    let broadcast_all_ports = |frame: &[u8], st_arc: &Arc<Mutex<OfficeDeviceState>>| {
        for (idx, (sock, fab_port)) in nic_sockets.iter().enumerate() {
            if sock.send_to(frame, ("127.0.0.1", *fab_port)).is_ok() && idx == 0 {
                if let Ok(mut st) = st_arc.lock() {
                    st.tx_frames += 1;
                }
            }
        }
    };

    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();

        // 0. Automatic DHCP retry with exponential backoff (2s, 4s, 8s) while awaiting lease
        if let Some(due) = next_dhcp_retry {
            if now >= due {
                let needs_dhcp = state_arc
                    .lock()
                    .map(|s| s.dhcp_enabled && s.ip.is_none())
                    .unwrap_or(false);
                if needs_dhcp && dhcp_retries < 3 {
                    dhcp_retries += 1;
                    dhcp_xid = dhcp_xid.wrapping_add(1);
                    let mac = state_arc.lock().map(|s| s.mac).unwrap_or([0; 6]);
                    let frame = build_dhcp_packet(mac, dhcp_xid, 1, None, None);
                    broadcast_all_ports(&frame, &state_arc);
                    let delay_s = 2u64 << (dhcp_retries - 1);
                    next_dhcp_retry = Some(now + Duration::from_secs(delay_s));
                    if let Ok(mut st) = state_arc.lock() {
                        st.dhcp_status = format!("DHCP retry #{dhcp_retries}/3…");
                        st.push_log(format!("DHCP: Retrying DISCOVER #{dhcp_retries} (xid 0x{dhcp_xid:08x})"));
                    }
                } else {
                    next_dhcp_retry = None;
                }
            }
        }

        // 1. Drain outbound UI commands (DHCP, Ping, SIP)
        let cmds: Vec<NicCommand> = cmds_arc
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default();

        for cmd in cmds {
            match cmd {
                NicCommand::SendDhcpDiscover => {
                    dhcp_xid = dhcp_xid.wrapping_add(1);
                    dhcp_retries = 0;
                    next_dhcp_retry = Some(now + Duration::from_secs(2));
                    let mac = state_arc.lock().map(|s| s.mac).unwrap_or([0; 6]);
                    let frame = build_dhcp_packet(mac, dhcp_xid, 1, None, None);
                    broadcast_all_ports(&frame, &state_arc);
                    if let Ok(mut st) = state_arc.lock() {
                        st.dhcp_status = "DHCP Discover sent…".to_string();
                        st.push_log(format!("DHCP: Sent DISCOVER (xid 0x{dhcp_xid:08x})"));
                    }
                }
                NicCommand::SendPing(dst_ip) => {
                    let (my_ip, my_mac, gw, prefix, cached_mac) = {
                        let Ok(st) = state_arc.lock() else { continue };
                        let nh = next_hop_ip(st.ip, st.prefix_len, st.gateway, dst_ip);
                        let cm = nh.and_then(|n| st.arp_cache.get(&n).copied());
                        (st.ip, st.mac, st.gateway, st.prefix_len, cm)
                    };
                    let Some(src_ip) = my_ip else {
                        if let Ok(mut st) = state_arc.lock() {
                            st.last_ping_result = "No IP configured — assign Static IP or request DHCP first.".to_string();
                        }
                        continue;
                    };
                    let target_nh = next_hop_ip(Some(src_ip), prefix, gw, dst_ip).unwrap_or(dst_ip);
                    ping_seq = ping_seq.wrapping_add(1);
                    pending_pings.insert(ping_seq, (dst_ip, now));
                    if let Some(dst_mac) = cached_mac {
                        ip_id_counter = ip_id_counter.wrapping_add(1);
                        let frame = build_icmp_echo(my_mac, dst_mac, src_ip, dst_ip, 8, 0x4C42, ping_seq, ip_id_counter, b"labing-office-ping");
                        broadcast_all_ports(&frame, &state_arc);
                    } else {
                        // Resolve ARP first and queue the ICMP Echo until ARP reply arrives
                        let arp = build_arp_request(my_mac, src_ip, target_nh);
                        broadcast_all_ports(&arp, &state_arc);
                        pending_arp.push((
                            now,
                            target_nh,
                            PendingArpPacket::IcmpPing {
                                src_ip,
                                dst_ip,
                                seq: ping_seq,
                            },
                        ));
                        if let Ok(mut st) = state_arc.lock() {
                            st.push_log(format!(
                                "ARP: Who has {}? Tell {}",
                                fmt_ip4(target_nh),
                                fmt_ip4(src_ip)
                            ));
                        }
                    }
                    if let Ok(mut st) = state_arc.lock() {
                        st.last_ping_result = format!("Pinging {} (seq={ping_seq})…", fmt_ip4(dst_ip));
                    }
                }
                NicCommand::SendSipPacket { dst_ip, payload } => {
                    let (my_ip, my_mac, gw, prefix, cached_mac) = {
                        let Ok(st) = state_arc.lock() else { continue };
                        let nh = next_hop_ip(st.ip, st.prefix_len, st.gateway, dst_ip);
                        let cm = nh.and_then(|n| st.arp_cache.get(&n).copied());
                        (st.ip, st.mac, st.gateway, st.prefix_len, cm)
                    };
                    let Some(src_ip) = my_ip else { continue };
                    let target_nh = next_hop_ip(Some(src_ip), prefix, gw, dst_ip).unwrap_or(dst_ip);
                    if let Some(dst_mac) = cached_mac {
                        ip_id_counter = ip_id_counter.wrapping_add(1);
                        let frame = build_udp_ipv4_frame(my_mac, dst_mac, src_ip, dst_ip, 5060, 5060, ip_id_counter, payload.as_bytes());
                        broadcast_all_ports(&frame, &state_arc);
                    } else {
                        let arp = build_arp_request(my_mac, src_ip, target_nh);
                        broadcast_all_ports(&arp, &state_arc);
                        pending_arp.push((
                            now,
                            target_nh,
                            PendingArpPacket::Sip {
                                src_ip,
                                dst_ip,
                                payload: payload.into_bytes(),
                            },
                        ));
                    }
                }
            }
        }

        // 2. Flush any ARP-queued packets whose next-hop MAC is now resolved; expire stale ones (> 1.5s)
        if !pending_arp.is_empty() {
            let (my_mac, arp_snap) = state_arc
                .lock()
                .map(|s| (s.mac, s.arp_cache.clone()))
                .unwrap_or_else(|_| ([0; 6], HashMap::new()));
            let mut remaining = Vec::new();
            for (queued_at, nh, pkt) in pending_arp.drain(..) {
                if let Some(&dst_mac) = arp_snap.get(&nh) {
                    ip_id_counter = ip_id_counter.wrapping_add(1);
                    let frame = match pkt {
                        PendingArpPacket::IcmpPing { src_ip, dst_ip, seq } => build_icmp_echo(
                            my_mac,
                            dst_mac,
                            src_ip,
                            dst_ip,
                            8,
                            0x4C42,
                            seq,
                            ip_id_counter,
                            b"labing-office-ping",
                        ),
                        PendingArpPacket::Sip { src_ip, dst_ip, payload } => build_udp_ipv4_frame(
                            my_mac,
                            dst_mac,
                            src_ip,
                            dst_ip,
                            5060,
                            5060,
                            ip_id_counter,
                            &payload,
                        ),
                    };
                    broadcast_all_ports(&frame, &state_arc);
                } else if now.duration_since(queued_at) < Duration::from_millis(1500) {
                    remaining.push((queued_at, nh, pkt));
                }
            }
            pending_arp = remaining;
        }

        // 3. Expire timed-out pings & idle TCP connections (flush JetDirect print jobs on idle!)
        pending_pings.retain(|seq, (dip, sent)| {
            if now.duration_since(*sent) > Duration::from_secs(3) {
                if let Ok(mut st) = state_arc.lock() {
                    if st.last_ping_result.contains(&format!("seq={seq}")) {
                        st.last_ping_result = format!("Request timed out for {} (no ARP/ICMP reply)", fmt_ip4(*dip));
                    }
                }
                false
            } else {
                true
            }
        });
        let stale_keys: Vec<_> = tcp_conns
            .iter()
            .filter(|(_, c)| {
                let limit = if c.local_port == 9100 && !c.rx_buf.is_empty() {
                    Duration::from_secs(4)
                } else {
                    Duration::from_secs(15)
                };
                now.duration_since(c.last_activity) > limit
            })
            .map(|(k, _)| *k)
            .collect();
        for k in stale_keys {
            if let Some(conn) = tcp_conns.remove(&k) {
                if conn.local_port == 9100 && !conn.rx_buf.is_empty() {
                    let text = String::from_utf8_lossy(&conn.rx_buf).trim().to_string();
                    if !text.is_empty() {
                        if let Ok(mut st) = state_arc.lock() {
                            if st.kind == NodeKind::Printer {
                                let peer_ip_str = fmt_ip4(conn.peer_ip);
                                st.queue_print_job(
                                    format!("RAW TCP Job ({peer_ip_str})"),
                                    format!("{peer_ip_str}:9100"),
                                    text,
                                );
                            }
                        }
                    }
                }
            }
        }

        // 4. Poll ALL bound NIC ports for incoming Ethernet frames
        let mut received_any = false;
        for (port_idx, (sock, _)) in nic_sockets.iter().enumerate() {
            while let Ok((len, _)) = sock.recv_from(&mut buf) {
                received_any = true;
                if len < 14 {
                    continue;
                }
                let frame = &buf[..len];
                let replies = process_incoming_ethernet_frame(
                    frame,
                    &state_arc,
                    &mut dhcp_xid,
                    &mut pending_pings,
                    &mut tcp_conns,
                    &mut ip_id_counter,
                );
                for rep in replies {
                    send_on_port(port_idx, &rep, &state_arc);
                }
            }
        }

        if !received_any {
            thread::sleep(Duration::from_millis(12));
        }
    }
}

/// Pure, unit-testable Ethernet frame processor for an Office IT device.
/// Handles ARP, IPv4, ICMP Echo Request/Reply, DHCP OFFER/ACK, UDP SIP 5060,
/// and stateful TCP services (9100 JetDirect, 80/631/8080 HTTP, 554 RTSP, 4370 Attendance).
pub(crate) fn process_incoming_ethernet_frame(
    frame: &[u8],
    state_arc: &Arc<Mutex<OfficeDeviceState>>,
    dhcp_xid: &mut u32,
    pending_pings: &mut HashMap<u16, ([u8; 4], Instant)>,
    tcp_conns: &mut HashMap<([u8; 4], u16, u16), TcpConn>,
    ip_id_counter: &mut u16,
) -> Vec<Vec<u8>> {
    let mut out_frames = Vec::new();
    if frame.len() < 14 {
        return out_frames;
    }

    let dst_mac: [u8; 6] = frame[0..6].try_into().unwrap_or([0; 6]);
    let src_mac: [u8; 6] = frame[6..12].try_into().unwrap_or([0; 6]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);

    let (my_mac, my_ip, kind) = {
        let Ok(mut st) = state_arc.lock() else {
            return out_frames;
        };
        if src_mac == st.mac {
            return out_frames; // Ignore own echoed frames
        }
        let is_for_me = dst_mac == st.mac || dst_mac == [0xFF; 6];
        if !is_for_me {
            return out_frames;
        }
        st.rx_frames += 1;
        (st.mac, st.ip, st.kind)
    };

    match ethertype {
        // ARP (0x0806)
        0x0806 if frame.len() >= 42 => {
            let op = u16::from_be_bytes([frame[20], frame[21]]);
            let spa: [u8; 4] = frame[28..32].try_into().unwrap_or([0; 4]);
            let tpa: [u8; 4] = frame[38..42].try_into().unwrap_or([0; 4]);

            if let Ok(mut st) = state_arc.lock() {
                st.arp_cache.insert(spa, src_mac);
            }

            if op == 1 && my_ip == Some(tpa) {
                let reply = build_arp_reply(my_mac, tpa, src_mac, spa);
                out_frames.push(reply);
                if let Ok(mut st) = state_arc.lock() {
                    st.push_log(format!(
                        "ARP: Replied {} is at {} (to {})",
                        fmt_ip4(tpa),
                        format_mac_bytes(&my_mac),
                        fmt_ip4(spa)
                    ));
                }
            }
        }

        // IPv4 (0x0800)
        0x0800 if frame.len() >= 34 => {
            let ihl = ((frame[14] & 0x0F) as usize) * 4;
            if ihl < 20 || frame.len() < 14 + ihl {
                return out_frames;
            }
            let total_len = u16::from_be_bytes([frame[16], frame[17]]) as usize;
            let ip_end = (14 + total_len).min(frame.len());
            let proto = frame[23];
            let sip: [u8; 4] = frame[26..30].try_into().unwrap_or([0; 4]);
            let dip: [u8; 4] = frame[30..34].try_into().unwrap_or([0; 4]);
            let l4 = &frame[14 + ihl..ip_end];

            if let Ok(mut st) = state_arc.lock() {
                if sip != [0, 0, 0, 0] {
                    st.arp_cache.insert(sip, src_mac);
                }
            }

            // ICMP (1)
            if proto == 1 && l4.len() >= 8 {
                let icmp_type = l4[0];
                let icmp_id = u16::from_be_bytes([l4[4], l4[5]]);
                let icmp_seq = u16::from_be_bytes([l4[6], l4[7]]);
                if icmp_type == 8 && my_ip == Some(dip) {
                    *ip_id_counter = ip_id_counter.wrapping_add(1);
                    let reply = build_icmp_echo(
                        my_mac,
                        src_mac,
                        dip,
                        sip,
                        0,
                        icmp_id,
                        icmp_seq,
                        *ip_id_counter,
                        &l4[8..],
                    );
                    out_frames.push(reply);
                    if let Ok(mut st) = state_arc.lock() {
                        st.push_log(format!("ICMP: Echo reply to {} (seq={icmp_seq})", fmt_ip4(sip)));
                    }
                } else if icmp_type == 0 && my_ip == Some(dip) {
                    if let Some((expected_ip, sent)) = pending_pings.remove(&icmp_seq) {
                        let rtt = sent.elapsed().as_secs_f32() * 1000.0;
                        if let Ok(mut st) = state_arc.lock() {
                            let msg = format!(
                                "Reply from {}: seq={icmp_seq} time={rtt:.1} ms",
                                fmt_ip4(expected_ip)
                            );
                            st.last_ping_result = msg.clone();
                            st.push_log(msg);
                        }
                    }
                }
            }

            // UDP (17): DHCP client (67 -> 68) & SIP VoIP (5060)
            if proto == 17 && l4.len() >= 8 {
                let sport = u16::from_be_bytes([l4[0], l4[1]]);
                let dport = u16::from_be_bytes([l4[2], l4[3]]);
                let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
                let payload_end = udp_len.min(l4.len());
                if payload_end >= 8 {
                    let payload = &l4[8..payload_end];

                    // DHCP Reply (server 67 -> client 68)
                    if sport == 67 && dport == 68 && payload.len() >= 244 && payload[0] == 2 {
                        let xid = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                        if xid == *dhcp_xid {
                            let yiaddr: [u8; 4] = payload[16..20].try_into().unwrap_or([0; 4]);
                            let opts = parse_dhcp_options(&payload[240..]);
                            match opts.msg_type {
                                Some(2) => {
                                    // DHCP OFFER -> send DHCP REQUEST
                                    let srv = opts.server_id.unwrap_or(sip);
                                    let req = build_dhcp_packet(my_mac, xid, 3, Some(yiaddr), Some(srv));
                                    out_frames.push(req);
                                    if let Ok(mut st) = state_arc.lock() {
                                        st.dhcp_status = format!("DHCP Offer {} — requesting…", fmt_ip4(yiaddr));
                                        st.push_log(format!(
                                            "DHCP: Received OFFER {} from {}",
                                            fmt_ip4(yiaddr),
                                            fmt_ip4(srv)
                                        ));
                                    }
                                }
                                Some(5) => {
                                    // DHCP ACK -> assign IP, prefix, gateway!
                                    let prefix = opts.subnet_mask.map(mask_to_prefix).unwrap_or(24);
                                    let gw = opts.router.or(Some(sip));
                                    let srv = opts.server_id.unwrap_or(sip);
                                    if let Ok(mut st) = state_arc.lock() {
                                        st.ip = Some(yiaddr);
                                        st.prefix_len = prefix;
                                        st.gateway = gw;
                                        st.dhcp_server_ip = Some(srv);
                                        st.dhcp_status = format!("DHCP Lease: {}/{prefix}", fmt_ip4(yiaddr));
                                        st.dirty = true;
                                        st.push_log(format!(
                                            "DHCP: Bound {}/{prefix} gw {} (server {})",
                                            fmt_ip4(yiaddr),
                                            gw.map(fmt_ip4).unwrap_or_else(|| "none".into()),
                                            fmt_ip4(srv)
                                        ));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }

                    // SIP VoIP (UDP 5060)
                    if dport == 5060 && kind == NodeKind::IpPhone && (my_ip == Some(dip) || dip == [255, 255, 255, 255]) {
                        let text = String::from_utf8_lossy(payload);
                        if let Ok(mut st) = state_arc.lock() {
                            if text.starts_with("INVITE") {
                                let from_ext = extract_sip_header(&text, "X-From-Ext:").unwrap_or_else(|| fmt_ip4(sip));
                                st.voip_call_state = VoipCallState::Ringing {
                                    from_ext: from_ext.clone(),
                                    from_ip: fmt_ip4(sip),
                                };
                                st.push_log(format!("SIP: Incoming call from Ext {from_ext} ({})", fmt_ip4(sip)));
                                if let Some(lip) = st.ip {
                                    *ip_id_counter = ip_id_counter.wrapping_add(1);
                                    let ring = format!("SIP/2.0 180 Ringing\r\nX-From-Ext: {}\r\n\r\n", st.voip_extension);
                                    out_frames.push(build_udp_ipv4_frame(my_mac, src_mac, lip, sip, 5060, sport, *ip_id_counter, ring.as_bytes()));
                                }
                            } else if text.starts_with("SIP/2.0 200 OK") {
                                let peer_ext = extract_sip_header(&text, "X-From-Ext:").unwrap_or_else(|| fmt_ip4(sip));
                                st.voip_call_state = VoipCallState::Connected {
                                    peer_ext: peer_ext.clone(),
                                    peer_ip: fmt_ip4(sip),
                                    on_hold: false,
                                    muted: false,
                                };
                                st.voip_call_started_at = Some(Instant::now());
                                st.voip_call_history.push(format!("Called Ext {peer_ext}"));
                                st.dirty = true;
                                st.push_log(format!("SIP: Call connected with Ext {peer_ext}"));
                            } else if text.starts_with("BYE") {
                                st.voip_call_state = VoipCallState::Idle;
                                st.voip_call_started_at = None;
                                st.push_log(format!("SIP: Remote party ({}) hung up", fmt_ip4(sip)));
                            }
                        }
                    }
                }
            }

            // TCP (6): JetDirect 9100, HTTP 80, RTSP 554, Attendance 4370
            if proto == 6 && l4.len() >= 20 && my_ip == Some(dip) {
                let sport = u16::from_be_bytes([l4[0], l4[1]]);
                let dport = u16::from_be_bytes([l4[2], l4[3]]);
                let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                let data_off = ((l4[12] >> 4) as usize) * 4;
                let flags = l4[13];
                let syn = (flags & 0x02) != 0;
                let fin = (flags & 0x01) != 0;
                let rst = (flags & 0x04) != 0;
                let payload = if data_off <= l4.len() { &l4[data_off..] } else { &[] };

                let supported_port = match kind {
                    NodeKind::Printer => matches!(dport, 80 | 631 | 9100),
                    NodeKind::Nas => matches!(dport, 80 | 445 | 8080),
                    NodeKind::IpCamera => matches!(dport, 80 | 554 | 8000),
                    NodeKind::IpPhone => dport == 80,
                    NodeKind::Fingerprint => matches!(dport, 80 | 4370),
                    _ => false,
                };

                if !supported_port {
                    return out_frames;
                }

                let key = (sip, sport, dport);
                if rst {
                    tcp_conns.remove(&key);
                    return out_frames;
                }

                if syn {
                    let initial_seq = 0x1000_0001u32
                        .wrapping_add(((*ip_id_counter as u32) & 0xFF) << 16)
                        .wrapping_add((sport as u32) << 4);
                    let conn = TcpConn {
                        peer_ip: sip,
                        peer_mac: src_mac,
                        peer_port: sport,
                        local_port: dport,
                        my_seq: initial_seq,
                        peer_seq: seq.wrapping_add(1),
                        rx_buf: Vec::new(),
                        last_activity: Instant::now(),
                    };
                    *ip_id_counter = ip_id_counter.wrapping_add(1);
                    let syn_ack = build_tcp_ipv4_frame(
                        my_mac,
                        src_mac,
                        dip,
                        sip,
                        dport,
                        sport,
                        conn.my_seq,
                        conn.peer_seq,
                        0x12, // SYN+ACK
                        *ip_id_counter,
                        &[],
                    );
                    let mut conn_after = conn;
                    conn_after.my_seq = conn_after.my_seq.wrapping_add(1);
                    tcp_conns.insert(key, conn_after);
                    out_frames.push(syn_ack);
                    return out_frames;
                }

                if let Some(conn) = tcp_conns.get_mut(&key) {
                    conn.last_activity = Instant::now();
                    if !payload.is_empty() {
                        // Sequence-aware reassembly: discard already-received duplicate/retransmitted prefix
                        let behind = conn.peer_seq.wrapping_sub(seq) as usize;
                        if seq == conn.peer_seq {
                            conn.rx_buf.extend_from_slice(payload);
                            conn.peer_seq = conn.peer_seq.wrapping_add(payload.len() as u32);
                        } else if behind < payload.len() {
                            let fresh = &payload[behind..];
                            conn.rx_buf.extend_from_slice(fresh);
                            conn.peer_seq = conn.peer_seq.wrapping_add(fresh.len() as u32);
                        }
                        // ACK current expected sequence number
                        *ip_id_counter = ip_id_counter.wrapping_add(1);
                        out_frames.push(build_tcp_ipv4_frame(
                            my_mac,
                            conn.peer_mac,
                            dip,
                            conn.peer_ip,
                            conn.local_port,
                            conn.peer_port,
                            conn.my_seq,
                            conn.peer_seq,
                            0x10, // ACK
                            *ip_id_counter,
                            &[],
                        ));

                        // RTSP (554) response when header terminator arrives
                        if dport == 554 {
                            let req = String::from_utf8_lossy(&conn.rx_buf);
                            if req.contains("\r\n\r\n") || req.contains("\n\n") {
                                let resp = format!(
                                    "RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\nContent-Type: application/sdp\r\n\r\nv=0\r\ns=Lab-ing CCTV Stream ({})\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H265/90000\r\n",
                                    fmt_ip4(dip)
                                );
                                out_frames.extend(build_segmented_tcp_response(
                                    my_mac,
                                    conn.peer_mac,
                                    dip,
                                    conn.peer_ip,
                                    conn.local_port,
                                    conn.peer_port,
                                    conn.my_seq,
                                    conn.peer_seq,
                                    ip_id_counter,
                                    resp.as_bytes(),
                                ));
                                if let Ok(mut st) = state_arc.lock() {
                                    st.push_log(format!("RTSP: Served stream info to {}", fmt_ip4(sip)));
                                }
                                tcp_conns.remove(&key);
                                return out_frames;
                            }
                        } else if matches!(dport, 80 | 631 | 8080 | 4370) {
                            let req = String::from_utf8_lossy(&conn.rx_buf).to_string();
                            if let Some(hdr_end) = req.find("\r\n\r\n").or_else(|| req.find("\n\n")) {
                                let body_start = if req[hdr_end..].starts_with("\r\n\r\n") {
                                    hdr_end + 4
                                } else {
                                    hdr_end + 2
                                };
                                let headers = &req[..hdr_end];
                                let body = &req[body_start..];
                                let expected_len = parse_http_content_length(headers).unwrap_or(0);
                                // Wait for full Content-Length body across multiple TCP segments unless FIN arrived
                                if body.len() >= expected_len || fin {
                                    let first_line = headers.lines().next().unwrap_or("GET / HTTP/1.1");
                                    let mut parts = first_line.split_whitespace();
                                    let method = parts.next().unwrap_or("GET");
                                    let path = parts.next().unwrap_or("/");
                                    let body_slice = if expected_len > 0 && body.len() > expected_len {
                                        &body[..expected_len]
                                    } else {
                                        body
                                    };
                                    let resp = if let Ok(mut st) = state_arc.lock() {
                                        st.build_http_response(path, method, body_slice, &fmt_ip4(sip))
                                    } else {
                                        "HTTP/1.1 500 Error\r\n\r\n".to_string()
                                    };
                                    out_frames.extend(build_segmented_tcp_response(
                                        my_mac,
                                        conn.peer_mac,
                                        dip,
                                        conn.peer_ip,
                                        conn.local_port,
                                        conn.peer_port,
                                        conn.my_seq,
                                        conn.peer_seq,
                                        ip_id_counter,
                                        resp.as_bytes(),
                                    ));
                                    tcp_conns.remove(&key);
                                    return out_frames;
                                }
                            }
                        }
                    }

                    if fin {
                        conn.peer_seq = conn.peer_seq.wrapping_add(1);
                        let captured = std::mem::take(&mut conn.rx_buf);
                        let peer_ip_str = fmt_ip4(conn.peer_ip);
                        let local_p = conn.local_port;
                        let peer_mac = conn.peer_mac;
                        let peer_ip = conn.peer_ip;
                        let peer_port = conn.peer_port;
                        let my_seq = conn.my_seq;
                        let peer_seq = conn.peer_seq;
                        tcp_conns.remove(&key);

                        // If an HTTP request was still waiting for more bytes when client sent FIN, respond now
                        if matches!(local_p, 80 | 631 | 8080 | 4370) && !captured.is_empty() {
                            let req = String::from_utf8_lossy(&captured).to_string();
                            if let Some(hdr_end) = req.find("\r\n\r\n").or_else(|| req.find("\n\n")) {
                                let body_start = if req[hdr_end..].starts_with("\r\n\r\n") {
                                    hdr_end + 4
                                } else {
                                    hdr_end + 2
                                };
                                let first_line = req[..hdr_end].lines().next().unwrap_or("GET / HTTP/1.1");
                                let mut parts = first_line.split_whitespace();
                                let method = parts.next().unwrap_or("GET");
                                let path = parts.next().unwrap_or("/");
                                let body = &req[body_start..];
                                let resp = if let Ok(mut st) = state_arc.lock() {
                                    st.build_http_response(path, method, body, &peer_ip_str)
                                } else {
                                    "HTTP/1.1 500 Error\r\n\r\n".to_string()
                                };
                                out_frames.extend(build_segmented_tcp_response(
                                    my_mac,
                                    peer_mac,
                                    dip,
                                    peer_ip,
                                    local_p,
                                    peer_port,
                                    my_seq,
                                    peer_seq,
                                    ip_id_counter,
                                    resp.as_bytes(),
                                ));
                                return out_frames;
                            }
                        }

                        *ip_id_counter = ip_id_counter.wrapping_add(1);
                        out_frames.push(build_tcp_ipv4_frame(
                            my_mac,
                            peer_mac,
                            dip,
                            peer_ip,
                            local_p,
                            peer_port,
                            my_seq,
                            peer_seq,
                            0x11, // FIN+ACK
                            *ip_id_counter,
                            &[],
                        ));

                        // JetDirect RAW Print Job on TCP 9100!
                        if local_p == 9100 && kind == NodeKind::Printer && !captured.is_empty() {
                            let text = String::from_utf8_lossy(&captured).trim().to_string();
                            if !text.is_empty() {
                                if let Ok(mut st) = state_arc.lock() {
                                    st.queue_print_job(
                                        format!("RAW TCP Job ({})", peer_ip_str),
                                        format!("{peer_ip_str}:9100"),
                                        text,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        _ => {}
    }

    out_frames
}

// =============================================================================
// Low-level Ethernet / ARP / IPv4 / ICMP / UDP / DHCP / TCP Packet Builders
// =============================================================================

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

pub fn format_mac_bytes(m: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

fn fmt_ip4(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

fn next_hop_ip(my_ip: Option<[u8; 4]>, prefix: u8, gw: Option<[u8; 4]>, dst: [u8; 4]) -> Option<[u8; 4]> {
    let src = my_ip?;
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix.min(32))
    };
    let s_u = u32::from_be_bytes(src);
    let d_u = u32::from_be_bytes(dst);
    if (s_u & mask) == (d_u & mask) {
        Some(dst)
    } else {
        gw.or(Some(dst))
    }
}

fn mask_to_prefix(mask: [u8; 4]) -> u8 {
    u32::from_be_bytes(mask).leading_ones() as u8
}

pub(crate) fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn l4_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&src_ip);
    pseudo.extend_from_slice(&dst_ip);
    pseudo.push(0);
    pseudo.push(proto);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    internet_checksum(&pseudo)
}

pub fn build_arp_request(src_mac: [u8; 6], src_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
    let mut f = Vec::with_capacity(42);
    f.extend_from_slice(&[0xFF; 6]);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&0x0806u16.to_be_bytes());
    f.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
    f.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    f.push(6);
    f.push(4);
    f.extend_from_slice(&1u16.to_be_bytes()); // Request
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&src_ip);
    f.extend_from_slice(&[0u8; 6]);
    f.extend_from_slice(&target_ip);
    f
}

pub fn build_arp_reply(src_mac: [u8; 6], src_ip: [u8; 4], dst_mac: [u8; 6], dst_ip: [u8; 4]) -> Vec<u8> {
    let mut f = Vec::with_capacity(42);
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&0x0806u16.to_be_bytes());
    f.extend_from_slice(&1u16.to_be_bytes());
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.push(6);
    f.push(4);
    f.extend_from_slice(&2u16.to_be_bytes()); // Reply
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&src_ip);
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&dst_ip);
    f
}

fn wrap_ipv4_eth(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    proto: u8,
    ip_id: u16,
    l4_payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + l4_payload.len()) as u16;
    let mut ip_hdr = [0u8; 20];
    ip_hdr[0] = 0x45;
    ip_hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip_hdr[4..6].copy_from_slice(&ip_id.to_be_bytes());
    ip_hdr[6] = 0x40; // DF
    ip_hdr[8] = 64; // TTL
    ip_hdr[9] = proto;
    ip_hdr[12..16].copy_from_slice(&src_ip);
    ip_hdr[16..20].copy_from_slice(&dst_ip);
    let csum = internet_checksum(&ip_hdr);
    ip_hdr[10..12].copy_from_slice(&csum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + 20 + l4_payload.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip_hdr);
    frame.extend_from_slice(l4_payload);
    frame
}

#[allow(clippy::too_many_arguments)]
pub fn build_icmp_echo(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    icmp_type: u8,
    id: u16,
    seq: u16,
    ip_id: u16,
    data: &[u8],
) -> Vec<u8> {
    let mut icmp = Vec::with_capacity(8 + data.len());
    icmp.push(icmp_type);
    icmp.push(0);
    icmp.extend_from_slice(&[0, 0]); // checksum placeholder
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(data);
    let csum = internet_checksum(&icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    wrap_ipv4_eth(src_mac, dst_mac, src_ip, dst_ip, 1, ip_id, &icmp)
}

#[allow(clippy::too_many_arguments)]
pub fn build_udp_ipv4_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    ip_id: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ulen = (8 + payload.len()) as u16;
    let mut udp = Vec::with_capacity(ulen as usize);
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&ulen.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let csum = l4_checksum(src_ip, dst_ip, 17, &udp);
    let csum = if csum == 0 { 0xFFFF } else { csum };
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    wrap_ipv4_eth(src_mac, dst_mac, src_ip, dst_ip, 17, ip_id, &udp)
}

#[allow(clippy::too_many_arguments)]
pub fn build_tcp_ipv4_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    ip_id: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20 + payload.len());
    tcp.extend_from_slice(&sport.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(0x50); // header len 20 bytes
    tcp.push(flags);
    tcp.extend_from_slice(&64240u16.to_be_bytes()); // window
    tcp.extend_from_slice(&[0, 0]); // checksum placeholder
    tcp.extend_from_slice(&[0, 0]); // urgent
    tcp.extend_from_slice(payload);
    let csum = l4_checksum(src_ip, dst_ip, 6, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    wrap_ipv4_eth(src_mac, dst_mac, src_ip, dst_ip, 6, ip_id, &tcp)
}

fn build_dhcp_packet(
    mac: [u8; 6],
    xid: u32,
    msg_type: u8,
    req_ip: Option<[u8; 4]>,
    server_id: Option<[u8; 4]>,
) -> Vec<u8> {
    let mut bootp = vec![0u8; 240];
    bootp[0] = 1; // BOOTREQUEST
    bootp[1] = 1; // Ethernet
    bootp[2] = 6; // MAC len
    bootp[4..8].copy_from_slice(&xid.to_be_bytes());
    bootp[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // Broadcast flag
    bootp[28..34].copy_from_slice(&mac);
    // Magic cookie 99.130.83.99
    bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);

    // Option 53: DHCP Message Type
    bootp.extend_from_slice(&[53, 1, msg_type]);
    if let Some(ip) = req_ip {
        bootp.extend_from_slice(&[50, 4]);
        bootp.extend_from_slice(&ip);
    }
    if let Some(srv) = server_id {
        bootp.extend_from_slice(&[54, 4]);
        bootp.extend_from_slice(&srv);
    }
    // Option 55: Parameter Request List (subnet, router, DNS)
    bootp.extend_from_slice(&[55, 3, 1, 3, 6]);
    bootp.push(255); // End

    while bootp.len() < 300 {
        bootp.push(0);
    }

    build_udp_ipv4_frame(
        mac,
        [0xFF; 6],
        [0, 0, 0, 0],
        [255, 255, 255, 255],
        68,
        67,
        0xD4C0,
        &bootp,
    )
}

#[derive(Default)]
struct DhcpParsedOptions {
    msg_type: Option<u8>,
    subnet_mask: Option<[u8; 4]>,
    router: Option<[u8; 4]>,
    server_id: Option<[u8; 4]>,
}

fn parse_dhcp_options(opts: &[u8]) -> DhcpParsedOptions {
    let mut out = DhcpParsedOptions::default();
    let mut i = 0;
    while i < opts.len() {
        let code = opts[i];
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= opts.len() {
            break;
        }
        let len = opts[i + 1] as usize;
        if i + 2 + len > opts.len() {
            break;
        }
        let val = &opts[i + 2..i + 2 + len];
        match code {
            53 if len >= 1 => out.msg_type = Some(val[0]),
            1 if len >= 4 => out.subnet_mask = Some([val[0], val[1], val[2], val[3]]),
            3 if len >= 4 => out.router = Some([val[0], val[1], val[2], val[3]]),
            54 if len >= 4 => out.server_id = Some([val[0], val[1], val[2], val[3]]),
            _ => {}
        }
        i += 2 + len;
    }
    out
}

fn extract_sip_header(text: &str, prefix: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            return Some(rest.trim().to_string());
        }
    }
    None
}

pub fn format_ipv4_opt(ip: Option<[u8; 4]>) -> String {
    ip.map(|b| format_ipv4(u32::from_be_bytes(b)))
        .unwrap_or_else(|| "Unassigned".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn office_printer_replies_to_arp_icmp_and_receives_tcp_9100_print_job() {
        let mut node = Node::new(5, "PRN1".into(), NodeKind::Printer, 0.0, 0.0, 1);
        node.set_ip("eth1", "192.168.10.50/24");
        let st = Arc::new(Mutex::new(OfficeDeviceState::from_node(&node)));

        let client_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01];
        let client_ip = [192, 168, 10, 10];
        let printer_ip = [192, 168, 10, 50];
        let printer_mac = st.lock().unwrap().mac;

        let mut xid = 1u32;
        let mut pings = HashMap::new();
        let mut conns = HashMap::new();
        let mut ip_id = 1u16;

        // 1. ARP Request -> ARP Reply
        let arp_req = build_arp_request(client_mac, client_ip, printer_ip);
        let arp_reps = process_incoming_ethernet_frame(&arp_req, &st, &mut xid, &mut pings, &mut conns, &mut ip_id);
        assert_eq!(arp_reps.len(), 1);
        assert_eq!(u16::from_be_bytes([arp_reps[0][12], arp_reps[0][13]]), 0x0806);
        assert_eq!(u16::from_be_bytes([arp_reps[0][20], arp_reps[0][21]]), 2); // ARP Reply

        // 2. ICMP Echo Request -> ICMP Echo Reply
        let ping_req = build_icmp_echo(client_mac, printer_mac, client_ip, printer_ip, 8, 123, 1, 10, b"hello");
        let ping_reps = process_incoming_ethernet_frame(&ping_req, &st, &mut xid, &mut pings, &mut conns, &mut ip_id);
        assert_eq!(ping_reps.len(), 1);
        assert_eq!(ping_reps[0][34], 0); // ICMP Echo Reply type 0

        // 3. TCP 9100 JetDirect Print Job (SYN -> PSH+ACK -> FIN)
        let syn = build_tcp_ipv4_frame(client_mac, printer_mac, client_ip, printer_ip, 51234, 9100, 1000, 0, 0x02, 11, &[]);
        let r1 = process_incoming_ethernet_frame(&syn, &st, &mut xid, &mut pings, &mut conns, &mut ip_id);
        assert_eq!(r1.len(), 1);

        let data = build_tcp_ipv4_frame(client_mac, printer_mac, client_ip, printer_ip, 51234, 9100, 1001, 0x1000_0002, 0x18, 12, b"Invoice #2026 - Paid");
        let _ = process_incoming_ethernet_frame(&data, &st, &mut xid, &mut pings, &mut conns, &mut ip_id);

        let fin = build_tcp_ipv4_frame(client_mac, printer_mac, client_ip, printer_ip, 51234, 9100, 1021, 0x1000_0002, 0x11, 13, &[]);
        let _ = process_incoming_ethernet_frame(&fin, &st, &mut xid, &mut pings, &mut conns, &mut ip_id);

        let guard = st.lock().unwrap();
        assert_eq!(guard.print_jobs.len(), 2); // Self-test + new TCP 9100 job
        assert!(guard.print_jobs[0].content.contains("Invoice #2026"));
        assert_eq!(guard.print_jobs[0].status, "Completed");
    }

    #[test]
    fn office_nas_accepts_http_file_upload_over_ethernet() {
        let mut node = Node::new(6, "NAS1".into(), NodeKind::Nas, 0.0, 0.0, 2);
        node.set_ip("eth1", "192.168.10.60/24");
        let st = Arc::new(Mutex::new(OfficeDeviceState::from_node(&node)));

        let client_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x02];
        let client_ip = [192, 168, 10, 10];
        let nas_ip = [192, 168, 10, 60];
        let nas_mac = st.lock().unwrap().mac;

        let mut xid = 1u32;
        let mut pings = HashMap::new();
        let mut conns = HashMap::new();
        let mut ip_id = 1u16;

        let syn = build_tcp_ipv4_frame(client_mac, nas_mac, client_ip, nas_ip, 54000, 80, 500, 0, 0x02, 20, &[]);
        let _ = process_incoming_ethernet_frame(&syn, &st, &mut xid, &mut pings, &mut conns, &mut ip_id);

        let http_post = b"POST /upload/laporan.txt HTTP/1.1\r\nHost: 192.168.10.60\r\n\r\nLaporan Keuangan Q4";
        let psh = build_tcp_ipv4_frame(client_mac, nas_mac, client_ip, nas_ip, 54000, 80, 501, 0x1000_0002, 0x18, 21, http_post);
        let reps = process_incoming_ethernet_frame(&psh, &st, &mut xid, &mut pings, &mut conns, &mut ip_id);
        assert!(reps.len() >= 2); // ACK + HTTP 200 OK

        let guard = st.lock().unwrap();
        assert!(guard.nas_files.iter().any(|f| f.name == "laporan.txt" && f.content.contains("Keuangan Q4")));

        // Verify full YAML persistence round-trip preserves NAS files & office data
        let persisted = guard.to_persisted();
        drop(guard);
        let yaml = serde_yaml::to_string(&persisted).expect("serialize office data");
        let restored: PersistedOfficeData = serde_yaml::from_str(&yaml).expect("deserialize office data");
        node.office_data = Some(restored);
        let rehydrated = OfficeDeviceState::from_node(&node);
        assert!(rehydrated.nas_files.iter().any(|f| f.name == "laporan.txt"));
    }

    #[test]
    fn http_post_waits_for_multi_packet_content_length_and_escapes_json() {
        let mut node = Node::new(7, "NAS-\"Core\"".into(), NodeKind::Nas, 0.0, 0.0, 2);
        node.set_ip("eth1", "192.168.10.61/24");
        let st = Arc::new(Mutex::new(OfficeDeviceState::from_node(&node)));

        let client_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x03];
        let client_ip = [192, 168, 10, 10];
        let nas_ip = [192, 168, 10, 61];
        let nas_mac = st.lock().unwrap().mac;

        let mut xid = 1u32;
        let mut pings = HashMap::new();
        let mut conns = HashMap::new();
        let mut ip_id = 1u16;

        let syn = build_tcp_ipv4_frame(client_mac, nas_mac, client_ip, nas_ip, 55000, 80, 100, 0, 0x02, 1, &[]);
        let _ = process_incoming_ethernet_frame(&syn, &st, &mut xid, &mut pings, &mut conns, &mut ip_id);

        // Segment 1: headers only with Content-Length: 24 -> must ACK only and NOT prematurely save/close
        let hdrs = b"POST /upload/multi.txt HTTP/1.1\r\nHost: nas\r\nContent-Length: 24\r\n\r\n";
        let seg1 = build_tcp_ipv4_frame(client_mac, nas_mac, client_ip, nas_ip, 55000, 80, 101, 0, 0x18, 2, hdrs);
        let reps1 = process_incoming_ethernet_frame(&seg1, &st, &mut xid, &mut pings, &mut conns, &mut ip_id);
        assert_eq!(reps1.len(), 1, "should only ACK headers before body arrives");
        assert!(conns.contains_key(&(client_ip, 55000, 80)));

        // Segment 2: retransmission of seg1 (should be ignored cleanly)
        let dup = build_tcp_ipv4_frame(client_mac, nas_mac, client_ip, nas_ip, 55000, 80, 101, 0, 0x18, 3, hdrs);
        let _ = process_incoming_ethernet_frame(&dup, &st, &mut xid, &mut pings, &mut conns, &mut ip_id);

        // Segment 3: actual 24-byte body
        let body = b"Multi-packet NAS payload";
        let seg2 = build_tcp_ipv4_frame(
            client_mac,
            nas_mac,
            client_ip,
            nas_ip,
            55000,
            80,
            101 + hdrs.len() as u32,
            0,
            0x18,
            4,
            body,
        );
        let reps2 = process_incoming_ethernet_frame(&seg2, &st, &mut xid, &mut pings, &mut conns, &mut ip_id);
        assert!(reps2.len() >= 2, "should ACK + respond with 200 OK once body is complete");

        let guard = st.lock().unwrap();
        let saved = guard.nas_files.iter().find(|f| f.name == "multi.txt").expect("file saved");
        assert_eq!(saved.content, "Multi-packet NAS payload");

        // Verify JSON escaping works properly
        drop(guard);
        let mut fp_node = Node::new(8, "ABS \"Lobby\"".into(), NodeKind::Fingerprint, 0.0, 0.0, 1);
        fp_node.set_ip("eth1", "192.168.10.70/24");
        let mut fp_st = OfficeDeviceState::from_node(&fp_node);
        let unlock_resp = fp_st.build_http_response("/unlock", "POST", "", "192.168.10.10");
        assert!(unlock_resp.contains("\"unlocked\""));
        assert!(fp_st.is_door_unlocked(0.0));
        let status_resp = fp_st.build_http_response("/", "GET", "", "192.168.10.10");
        assert!(status_resp.contains("ABS \\\"Lobby\\\""));
    }
}
