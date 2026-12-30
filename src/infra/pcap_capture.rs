//! Live Wireshark Streaming & Standard PCAP Capture Engine (GNS3-style).
//!
//! Supports:
//! - Live streaming of raw Ethernet frames (`LINKTYPE_ETHERNET`, DLT 1) from any Cable directly
//!   into native `wireshark -k -i -` via a non-blocking bounded channel (never stalls the L2 fabric).
//! - Live WiFi AP capture in genuine IEEE 802.11 Radiotap monitor mode
//!   (`LINKTYPE_IEEE802_11_RADIOTAP`, DLT 127), emitting real SSID Beacon frames alongside
//!   802.11 Data-encapsulated traffic from all links attached to the WiFi AP.
//! - Automatic `.pcap` recording & one-click export (`~/.local/share/lab-ing/captures/`).

use crate::domain::model::{Lab, Node, NodeKind};
use crate::infra::qemu_engine::{find_binary, sanitize_path_component, FabricShared};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc::{self, RecvTimeoutError, SyncSender},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_IEEE802_11_RADIOTAP: u32 = 127;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptureTarget {
    /// Captures raw Ethernet frames traversing a specific cable link.
    Cable(u32),
    /// Captures all traffic on a WiFi AP (wrapped in 802.11 Radiotap + live SSID Beacons).
    WifiAp(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureEncapsulation {
    Ethernet,
    WifiRadiotap,
}

impl CaptureEncapsulation {
    pub fn linktype(self) -> u32 {
        match self {
            Self::Ethernet => LINKTYPE_ETHERNET,
            Self::WifiRadiotap => LINKTYPE_IEEE802_11_RADIOTAP,
        }
    }
}

/// Non-blocking sink registered inside `FabricShared` so the L2 relay threads can tee raw frames
/// into active Wireshark sessions without ever blocking or allocating on slow readers.
#[derive(Clone)]
pub struct FabricCaptureSink {
    pub link_ids: Arc<HashSet<u32>>,
    pub encapsulation: CaptureEncapsulation,
    pub ap_bssid: [u8; 6],
    pub ap_channel: u8,
    pub ap_rssi_dbm: i8,
    pub tx: SyncSender<RawCapturedPacket>,
    pub dropped: Arc<AtomicU64>,
}

#[derive(Debug, Clone)]
pub struct RawCapturedPacket {
    pub ts_sec: u32,
    pub ts_usec: u32,
    pub data: Vec<u8>,
}

impl RawCapturedPacket {
    pub fn now(data: Vec<u8>) -> Self {
        let (ts_sec, ts_usec) = wall_clock_pcap_ts();
        Self { ts_sec, ts_usec, data }
    }
}

pub fn wall_clock_pcap_ts() -> (u32, u32) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (dur.as_secs() as u32, dur.subsec_micros())
}

// =============================================================================
// 1. Standard PCAP Binary Encoding (Little-Endian, Microsecond Precision)
// =============================================================================

/// Encodes the 24-byte libpcap global file header.
pub fn encode_pcap_global_header(linktype: u32) -> [u8; 24] {
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&0xA1B2C3D4u32.to_le_bytes()); // magic (LE microsec)
    hdr[4..6].copy_from_slice(&2u16.to_le_bytes()); // version major
    hdr[6..8].copy_from_slice(&4u16.to_le_bytes()); // version minor
    hdr[8..12].copy_from_slice(&0i32.to_le_bytes()); // thiszone
    hdr[12..16].copy_from_slice(&0u32.to_le_bytes()); // sigfigs
    hdr[16..20].copy_from_slice(&65535u32.to_le_bytes()); // snaplen
    hdr[20..24].copy_from_slice(&linktype.to_le_bytes()); // network linktype
    hdr
}

/// Encodes a 16-byte libpcap per-packet record header.
pub fn encode_pcap_packet_header(ts_sec: u32, ts_usec: u32, orig_len: u32, incl_len: u32) -> [u8; 16] {
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&ts_sec.to_le_bytes());
    hdr[4..8].copy_from_slice(&ts_usec.to_le_bytes());
    hdr[8..12].copy_from_slice(&incl_len.to_le_bytes());
    hdr[12..16].copy_from_slice(&orig_len.to_le_bytes());
    hdr
}

/// Writes a complete `.pcap` file from a slice of captured packets.
pub fn write_pcap_file(path: &Path, linktype: u32, packets: &[RawCapturedPacket]) -> Result<usize, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating capture directory: {e}"))?;
    }
    let file = File::create(path).map_err(|e| format!("Failed creating pcap file: {e}"))?;
    let mut w = BufWriter::new(file);
    w.write_all(&encode_pcap_global_header(linktype))
        .map_err(|e| format!("Failed writing pcap header: {e}"))?;
    for pkt in packets {
        let incl = pkt.data.len().min(65535);
        let rec = encode_pcap_packet_header(pkt.ts_sec, pkt.ts_usec, pkt.data.len() as u32, incl as u32);
        w.write_all(&rec).map_err(|e| format!("Failed writing packet header: {e}"))?;
        w.write_all(&pkt.data[..incl])
            .map_err(|e| format!("Failed writing packet payload: {e}"))?;
    }
    w.flush().map_err(|e| format!("Failed flushing pcap file: {e}"))?;
    Ok(packets.len())
}

// =============================================================================
// 2. IEEE 802.11 Radiotap Encoding (for Live WiFi AP Monitor Capture)
// =============================================================================

/// Maps a WiFi channel number (2.4 GHz 1..14 or 5 GHz 36..165) to `(freq_mhz, radiotap_flags)`.
pub fn wifi_channel_to_freq_flags(channel: u8) -> (u16, u16) {
    match channel {
        1..=13 => (2407 + (channel as u16) * 5, 0x00A0), // 2 GHz + CCK/Dynamic
        14 => (2484, 0x00A0),
        36..=165 => (5000 + (channel as u16) * 5, 0x0140), // 5 GHz + OFDM
        _ => (2437, 0x00A0),                              // default Ch 6
    }
}

/// Builds a compliant 13-byte Radiotap header containing Channel + dBm Antenna Signal.
pub fn build_radiotap_header(channel: u8, rssi_dbm: i8) -> [u8; 13] {
    let (freq, flags) = wifi_channel_to_freq_flags(channel);
    let mut rt = [0u8; 13];
    rt[0] = 0; // it_version
    rt[1] = 0; // it_pad
    rt[2..4].copy_from_slice(&13u16.to_le_bytes()); // it_len
    // it_present: bit 3 (Channel) | bit 5 (dBm Antenna Signal) = 0x0000_0028
    rt[4..8].copy_from_slice(&0x0000_0028u32.to_le_bytes());
    rt[8..10].copy_from_slice(&freq.to_le_bytes());
    rt[10..12].copy_from_slice(&flags.to_le_bytes());
    rt[12] = rssi_dbm as u8;
    rt
}

/// Builds a valid Radiotap + IEEE 802.11 Beacon frame advertising the WiFi AP's real SSID & channel.
pub fn build_wifi_beacon_radiotap_frame(
    bssid: [u8; 6],
    ssid: &str,
    channel: u8,
    rssi_dbm: i8,
    seq_num: u16,
) -> Vec<u8> {
    let ssid_bytes = ssid.as_bytes();
    let ssid_len = ssid_bytes.len().min(32);
    let rt = build_radiotap_header(channel, rssi_dbm);

    let mut out = Vec::with_capacity(rt.len() + 64 + ssid_len);
    out.extend_from_slice(&rt);

    // 802.11 MAC Header (24 bytes): Beacon (Type=0, Subtype=8 -> FC 0x80 0x00)
    out.extend_from_slice(&[0x80, 0x00, 0x00, 0x00]); // FC + Duration
    out.extend_from_slice(&[0xFF; 6]); // Addr1: Broadcast DA
    out.extend_from_slice(&bssid); // Addr2: SA
    out.extend_from_slice(&bssid); // Addr3: BSSID
    out.extend_from_slice(&((seq_num & 0x0FFF) << 4).to_le_bytes()); // Seq Ctrl

    // Beacon Fixed Parameters (12 bytes)
    let ts_usec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0);
    out.extend_from_slice(&ts_usec.to_le_bytes()); // Timestamp
    out.extend_from_slice(&100u16.to_le_bytes()); // Beacon interval (100 TU)
    out.extend_from_slice(&0x0411u16.to_le_bytes()); // Capability: ESS + Privacy + Short Slot

    // Tag 0: SSID
    out.push(0);
    out.push(ssid_len as u8);
    out.extend_from_slice(&ssid_bytes[..ssid_len]);

    // Tag 1: Supported Rates (1, 2, 5.5, 11 Mbps basic)
    out.extend_from_slice(&[1, 4, 0x82, 0x84, 0x8B, 0x96]);

    // Tag 3: DS Parameter Set (Current Channel)
    out.extend_from_slice(&[3, 1, channel.max(1)]);

    out
}

/// Encapsulates a raw Ethernet frame (`dst(6) + src(6) + ethertype(2) + payload`) into a valid
/// Radiotap + IEEE 802.11 Data + LLC/SNAP frame so Wireshark decodes both the 802.11 wireless layer
/// and the inner ARP/IPv4/TCP/UDP/HTTP protocols cleanly!
pub fn wrap_ethernet_as_wifi_radiotap(
    eth_frame: &[u8],
    bssid: [u8; 6],
    channel: u8,
    rssi_dbm: i8,
    seq_num: u16,
) -> Option<Vec<u8>> {
    if eth_frame.len() < 14 {
        return None;
    }
    let dst = &eth_frame[0..6];
    let src = &eth_frame[6..12];
    let ethertype = &eth_frame[12..14];
    let payload = &eth_frame[14..];
    let rt = build_radiotap_header(channel, rssi_dbm);

    let mut out = Vec::with_capacity(rt.len() + 24 + 8 + payload.len());
    out.extend_from_slice(&rt);

    // 802.11 Data Header (24 bytes): Type=2 (Data), FromDS=1 (0x08 0x02)
    out.extend_from_slice(&[0x08, 0x02, 0x00, 0x00]);
    out.extend_from_slice(dst); // Addr1: DA
    out.extend_from_slice(&bssid); // Addr2: BSSID
    out.extend_from_slice(src); // Addr3: SA
    out.extend_from_slice(&((seq_num & 0x0FFF) << 4).to_le_bytes());

    // LLC/SNAP Header (8 bytes)
    out.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, ethertype[0], ethertype[1]]);
    out.extend_from_slice(payload);
    Some(out)
}

/// Parses a colon-separated MAC string (`"02:4c:ab:00:01:01"`) into `[u8; 6]`.
pub fn parse_mac_bytes(mac: &str) -> [u8; 6] {
    let mut out = [0x02, 0x4C, 0xAB, 0x00, 0x00, 0x01];
    let parts: Vec<u8> = mac
        .split(':')
        .filter_map(|p| u8::from_str_radix(p.trim(), 16).ok())
        .collect();
    if parts.len() == 6 {
        out.copy_from_slice(&parts);
    }
    out
}

/// Synthesizes a valid minimal Ethernet ARP/ICMP frame for Simulation-mode Wireshark demos.
pub fn build_sim_ethernet_probe(src_mac: [u8; 6], dst_mac: [u8; 6], src_ip: [u8; 4], dst_ip: [u8; 4], seq: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(60);
    pkt.extend_from_slice(&dst_mac);
    pkt.extend_from_slice(&src_mac);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4

    // IPv4 header (20 bytes) + ICMP Echo Request (26 bytes) = 46 bytes
    let ip_start = pkt.len();
    let total_len: u16 = 20 + 26;
    pkt.extend_from_slice(&[
        0x45,
        0x00,
        (total_len >> 8) as u8,
        (total_len & 0xFF) as u8,
        (seq >> 8) as u8,
        (seq & 0xFF) as u8,
        0x40,
        0x00,
        64,
        1, // ICMP
        0,
        0, // checksum placeholder
    ]);
    pkt.extend_from_slice(&src_ip);
    pkt.extend_from_slice(&dst_ip);
    let ip_ck = internet_checksum(&pkt[ip_start..ip_start + 20]);
    pkt[ip_start + 10..ip_start + 12].copy_from_slice(&ip_ck.to_be_bytes());

    let icmp_start = pkt.len();
    pkt.extend_from_slice(&[
        8, // Echo Request
        0,
        0,
        0, // checksum placeholder
        0x4C,
        0x42, // ID "LB"
        (seq >> 8) as u8,
        (seq & 0xFF) as u8,
    ]);
    pkt.extend_from_slice(b"lab-ing-sim-probe!");
    let icmp_ck = internet_checksum(&pkt[icmp_start..]);
    pkt[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_ck.to_be_bytes());
    pkt
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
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

// =============================================================================
// 3. Live Wireshark Session Manager
// =============================================================================

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct ActiveWiresharkInfo {
    pub target: CaptureTarget,
    pub title: String,
    pub pcap_path: PathBuf,
    pub encapsulation: CaptureEncapsulation,
    pub packet_count: u64,
}

struct LiveWiresharkSession {
    title: String,
    pcap_path: PathBuf,
    encapsulation: CaptureEncapsulation,
    stop_flag: Arc<AtomicBool>,
    alive_flag: Arc<AtomicBool>,
    packet_count: Arc<AtomicU64>,
    writer_handle: Option<JoinHandle<()>>,
    child: Child,
}

pub struct WiresharkManager {
    pub wireshark_bin: Option<PathBuf>,
    pub captures_dir: PathBuf,
    sessions: HashMap<CaptureTarget, LiveWiresharkSession>,
}

impl WiresharkManager {
    pub fn new(data_dir: PathBuf) -> Self {
        let wireshark_bin = find_binary("wireshark", &["/usr/bin/wireshark", "/usr/local/bin/wireshark"]);
        let captures_dir = data_dir.join("captures");
        let _ = fs::create_dir_all(&captures_dir);
        Self {
            wireshark_bin,
            captures_dir,
            sessions: HashMap::new(),
        }
    }

    pub fn is_capturing(&self, target: CaptureTarget) -> bool {
        self.sessions.contains_key(&target)
    }

    pub fn active_targets(&self) -> HashSet<CaptureTarget> {
        self.sessions.keys().copied().collect()
    }

    #[allow(dead_code)]
    pub fn active_infos(&self) -> Vec<ActiveWiresharkInfo> {
        self.sessions
            .iter()
            .map(|(&target, s)| ActiveWiresharkInfo {
                target,
                title: s.title.clone(),
                pcap_path: s.pcap_path.clone(),
                encapsulation: s.encapsulation,
                packet_count: s.packet_count.load(Ordering::Relaxed),
            })
            .collect()
    }

    /// Launches a live Wireshark capture on a Cable link (Ethernet DLT 1).
    pub fn start_cable_capture(
        &mut self,
        lab: &Lab,
        link_id: u32,
        fabric: Arc<Mutex<FabricShared>>,
        is_simulation: bool,
    ) -> Result<String, String> {
        let target = CaptureTarget::Cable(link_id);
        if self.sessions.contains_key(&target) {
            return Ok("Wireshark capture is already running on this cable".to_string());
        }
        let link = lab
            .link(link_id)
            .ok_or_else(|| format!("Cable #{link_id} not found."))?;
        let a_name = lab.node(link.a_node).map(|n| n.name.as_str()).unwrap_or("?");
        let b_name = lab.node(link.b_node).map(|n| n.name.as_str()).unwrap_or("?");
        let title = format!("Lab-ing Cable — {}:{} <-> {}:{}", a_name, link.a_port, b_name, link.b_port);
        let file_stem = format!(
            "cable-{}-{}-{}",
            sanitize_path_component(&lab.id),
            sanitize_path_component(a_name),
            sanitize_path_component(b_name)
        );

        let mut links_set = HashSet::new();
        links_set.insert(link_id);

        let sim_meta = if is_simulation {
            let a_node = lab.node(link.a_node);
            let b_node = lab.node(link.b_node);
            let a_mac = a_node
                .and_then(|n| n.interface(&link.a_port))
                .map(|i| parse_mac_bytes(&i.mac))
                .unwrap_or([0x02, 0x4C, 0xAB, 0, 0, 1]);
            let b_mac = b_node
                .and_then(|n| n.interface(&link.b_port))
                .map(|i| parse_mac_bytes(&i.mac))
                .unwrap_or([0x02, 0x4C, 0xAB, 0, 0, 2]);
            let a_ip = a_node
                .and_then(|n| n.interface(&link.a_port))
                .and_then(|i| i.ip_cidr.as_deref())
                .and_then(crate::domain::sim::Ipv4Cidr::parse)
                .map(|c| c.ip.to_be_bytes())
                .unwrap_or([10, 0, 0, 1]);
            let b_ip = b_node
                .and_then(|n| n.interface(&link.b_port))
                .and_then(|i| i.ip_cidr.as_deref())
                .and_then(crate::domain::sim::Ipv4Cidr::parse)
                .map(|c| c.ip.to_be_bytes())
                .unwrap_or([10, 0, 0, 2]);
            Some(SimProbeMeta {
                a_mac,
                b_mac,
                a_ip,
                b_ip,
            })
        } else {
            None
        };

        self.spawn_wireshark_session(
            target,
            title,
            file_stem,
            CaptureEncapsulation::Ethernet,
            links_set,
            None,
            sim_meta,
            fabric,
        )
    }

    /// Launches a live Wireshark capture on a WiFi AP (IEEE 802.11 Radiotap DLT 127 OR Ethernet DLT 1).
    pub fn start_wifi_capture(
        &mut self,
        lab: &Lab,
        node: &Node,
        encapsulation: CaptureEncapsulation,
        fabric: Arc<Mutex<FabricShared>>,
        is_simulation: bool,
    ) -> Result<String, String> {
        if node.kind != NodeKind::WifiAp {
            return Err(format!("{} is not a WiFi Access Point.", node.name));
        }
        let target = CaptureTarget::WifiAp(node.id);
        if self.sessions.contains_key(&target) {
            return Ok(format!("Wireshark WiFi capture is already running on {}", node.name));
        }

        let ssid = node
            .wifi_ssid
            .clone()
            .unwrap_or_else(|| format!("LabWiFi-{}", node.name));
        let channel = node.wifi_channel.max(1);
        let bssid = node
            .interfaces
            .first()
            .map(|i| parse_mac_bytes(&i.mac))
            .unwrap_or([0x02, 0x4C, 0xAB, 0xAA, 0x00, (node.id & 0xFF) as u8]);
        // Realistic RSSI near AP derived from tx_power_dbm
        let rssi_dbm = (-62.0 + node.rf.tx_power_dbm.clamp(0.0, 30.0) * 0.7).round().clamp(-90.0, -25.0) as i8;

        // Capture every cable attached to this WiFi AP!
        let links_set: HashSet<u32> = lab
            .links
            .iter()
            .filter(|l| l.a_node == node.id || l.b_node == node.id)
            .map(|l| l.id)
            .collect();

        let mode_lbl = match encapsulation {
            CaptureEncapsulation::WifiRadiotap => "802.11 Radiotap",
            CaptureEncapsulation::Ethernet => "Ethernet",
        };
        let title = format!("Lab-ing WiFi ({mode_lbl}) — {} [SSID: {} Ch {}]", node.name, ssid, channel);
        let file_stem = format!(
            "wifi-{}-{}",
            sanitize_path_component(&lab.id),
            sanitize_path_component(&node.name)
        );

        let wifi_meta = WifiCaptureMeta {
            bssid,
            ssid,
            channel,
            rssi_dbm,
        };
        let sim_meta = if is_simulation {
            Some(SimProbeMeta {
                a_mac: bssid,
                b_mac: [0x02, 0x4C, 0xAB, 0xCC, 0x00, 0x10],
                a_ip: [192, 168, 50, 1],
                b_ip: [192, 168, 50, 100],
            })
        } else {
            None
        };

        self.spawn_wireshark_session(
            target,
            title,
            file_stem,
            encapsulation,
            links_set,
            Some(wifi_meta),
            sim_meta,
            fabric,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_wireshark_session(
        &mut self,
        target: CaptureTarget,
        title: String,
        file_stem: String,
        encapsulation: CaptureEncapsulation,
        links_set: HashSet<u32>,
        wifi_meta: Option<WifiCaptureMeta>,
        sim_meta: Option<SimProbeMeta>,
        fabric: Arc<Mutex<FabricShared>>,
    ) -> Result<String, String> {
        let ws_bin = self
            .wireshark_bin
            .clone()
            .ok_or_else(|| "Wireshark was not found on this machine (install 'wireshark').".to_string())?;

        fs::create_dir_all(&self.captures_dir)
            .map_err(|e| format!("Failed creating captures directory: {e}"))?;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let pcap_path = self.captures_dir.join(format!("{file_stem}-{ts}.pcap"));

        // Spawn native Wireshark reading live PCAP stream directly from stdin (`-k -i -`)
        let mut child = Command::new(&ws_bin)
            .args([
                "-k",
                "-i",
                "-",
                "-o",
                &format!("gui.window_title:{title}"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed launching Wireshark: {e}"))?;

        let mut ws_stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Failed attaching stdin pipe to Wireshark".to_string())?;

        let linktype = encapsulation.linktype();
        let global_hdr = encode_pcap_global_header(linktype);
        ws_stdin
            .write_all(&global_hdr)
            .and_then(|_| ws_stdin.flush())
            .map_err(|e| format!("Failed sending PCAP header to Wireshark: {e}"))?;

        // Open simultaneous `.pcap` file recorder so every live session is also saved cleanly
        let mut pcap_file = File::create(&pcap_path)
            .ok()
            .map(BufWriter::new);
        if let Some(f) = pcap_file.as_mut() {
            let _ = f.write_all(&global_hdr);
            let _ = f.flush();
        }

        let (tx, rx) = mpsc::sync_channel::<RawCapturedPacket>(2048);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let alive_flag = Arc::new(AtomicBool::new(true));
        let packet_count = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));

        // Register sink in VirtualFabric so real QEMU & Docker frames stream live!
        let (bssid, chan, rssi) = wifi_meta
            .as_ref()
            .map(|w| (w.bssid, w.channel, w.rssi_dbm))
            .unwrap_or(([0x02, 0x4C, 0xAB, 0, 0, 1], 6, -45));
        if let Ok(mut shared) = fabric.lock() {
            shared.live_captures.insert(
                target,
                FabricCaptureSink {
                    link_ids: Arc::new(links_set),
                    encapsulation,
                    ap_bssid: bssid,
                    ap_channel: chan,
                    ap_rssi_dbm: rssi,
                    tx,
                    dropped,
                },
            );
        }

        let stop_c = Arc::clone(&stop_flag);
        let alive_c = Arc::clone(&alive_flag);
        let count_c = Arc::clone(&packet_count);
        let writer_handle = thread::spawn(move || {
            let mut beacon_seq: u16 = 1;
            let mut sim_seq: u16 = 1;
            let mut last_beacon = std::time::Instant::now() - Duration::from_secs(1);
            let mut last_sim = std::time::Instant::now();

            let mut emit = |pkt: &RawCapturedPacket| -> bool {
                let incl = pkt.data.len().min(65535);
                let rec = encode_pcap_packet_header(pkt.ts_sec, pkt.ts_usec, pkt.data.len() as u32, incl as u32);
                if ws_stdin.write_all(&rec).is_err()
                    || ws_stdin.write_all(&pkt.data[..incl]).is_err()
                    || ws_stdin.flush().is_err()
                {
                    return false;
                }
                if let Some(f) = pcap_file.as_mut() {
                    let _ = f.write_all(&rec);
                    let _ = f.write_all(&pkt.data[..incl]);
                    let _ = f.flush();
                }
                count_c.fetch_add(1, Ordering::Relaxed);
                true
            };

            while !stop_c.load(Ordering::Relaxed) {
                // In 802.11 Radiotap WiFi mode, emit genuine SSID Beacon frames every 500ms
                if encapsulation == CaptureEncapsulation::WifiRadiotap {
                    if let Some(w) = &wifi_meta {
                        if last_beacon.elapsed() >= Duration::from_millis(500) {
                            last_beacon = std::time::Instant::now();
                            let beacon = build_wifi_beacon_radiotap_frame(
                                w.bssid,
                                &w.ssid,
                                w.channel,
                                w.rssi_dbm,
                                beacon_seq,
                            );
                            beacon_seq = beacon_seq.wrapping_add(1);
                            if !emit(&RawCapturedPacket::now(beacon)) {
                                break;
                            }
                        }
                    }
                }

                // In Simulation mode, stream periodic synthetic ICMP/Ethernet probes so Wireshark shows live frames
                if let Some(sm) = &sim_meta {
                    if last_sim.elapsed() >= Duration::from_millis(1200) {
                        last_sim = std::time::Instant::now();
                        let eth = build_sim_ethernet_probe(sm.a_mac, sm.b_mac, sm.a_ip, sm.b_ip, sim_seq);
                        sim_seq = sim_seq.wrapping_add(1);
                        let raw = if encapsulation == CaptureEncapsulation::WifiRadiotap {
                            wrap_ethernet_as_wifi_radiotap(&eth, bssid, chan, rssi, beacon_seq)
                                .unwrap_or(eth)
                        } else {
                            eth
                        };
                        if !emit(&RawCapturedPacket::now(raw)) {
                            break;
                        }
                    }
                }

                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(pkt) => {
                        if !emit(&pkt) {
                            break;
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            alive_c.store(false, Ordering::Relaxed);
        });

        self.sessions.insert(
            target,
            LiveWiresharkSession {
                title: title.clone(),
                pcap_path: pcap_path.clone(),
                encapsulation,
                stop_flag,
                alive_flag,
                packet_count,
                writer_handle: Some(writer_handle),
                child,
            },
        );

        Ok(format!(
            "Opened live Wireshark capture: {title} (recording to {})",
            pcap_path.file_name().and_then(|s| s.to_str()).unwrap_or("capture.pcap")
        ))
    }

    pub fn stop_capture(&mut self, target: CaptureTarget, fabric: &Arc<Mutex<FabricShared>>) -> String {
        if let Ok(mut shared) = fabric.lock() {
            shared.live_captures.remove(&target);
        }
        let Some(mut sess) = self.sessions.remove(&target) else {
            return "No active Wireshark capture on this target".to_string();
        };
        sess.stop_flag.store(true, Ordering::Relaxed);
        let _ = sess.child.kill();
        let _ = sess.child.wait();
        if let Some(h) = sess.writer_handle.take() {
            let _ = h.join();
        }
        let count = sess.packet_count.load(Ordering::Relaxed);
        format!(
            "Stopped Wireshark capture ({count} pkt saved to {})",
            sess.pcap_path.file_name().and_then(|s| s.to_str()).unwrap_or("capture.pcap")
        )
    }

    pub fn stop_all(&mut self, fabric: &Arc<Mutex<FabricShared>>) {
        let targets: Vec<CaptureTarget> = self.sessions.keys().copied().collect();
        for t in targets {
            self.stop_capture(t, fabric);
        }
    }

    /// Reaps any Wireshark windows the user closed manually so canvas badges clear automatically.
    pub fn poll(&mut self, fabric: &Arc<Mutex<FabricShared>>) {
        let mut closed = Vec::new();
        for (&target, sess) in &mut self.sessions {
            let exited = matches!(sess.child.try_wait(), Ok(Some(_)))
                || !sess.alive_flag.load(Ordering::Relaxed);
            if exited {
                closed.push(target);
            }
        }
        for target in closed {
            if let Ok(mut shared) = fabric.lock() {
                shared.live_captures.remove(&target);
            }
            if let Some(mut sess) = self.sessions.remove(&target) {
                sess.stop_flag.store(true, Ordering::Relaxed);
                let _ = sess.child.wait();
                if let Some(h) = sess.writer_handle.take() {
                    let _ = h.join();
                }
            }
        }
    }

    /// Refreshes link memberships for active WiFi AP captures whenever cables are added/deleted.
    pub fn sync_wifi_links(&self, lab: &Lab, fabric: &Arc<Mutex<FabricShared>>) {
        let Ok(mut shared) = fabric.lock() else {
            return;
        };
        for (&target, sink) in shared.live_captures.iter_mut() {
            if let CaptureTarget::WifiAp(nid) = target {
                let updated: HashSet<u32> = lab
                    .links
                    .iter()
                    .filter(|l| l.a_node == nid || l.b_node == nid)
                    .map(|l| l.id)
                    .collect();
                sink.link_ids = Arc::new(updated);
            }
        }
    }

    /// Exports buffered raw packets from the in-app Packet Capture window to a `.pcap` file.
    pub fn export_pcap_snapshot(
        &self,
        lab_id: &str,
        link_id: u32,
        packets: &[RawCapturedPacket],
    ) -> Result<PathBuf, String> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let path = self.captures_dir.join(format!(
            "export-{}-link{}-{ts}.pcap",
            sanitize_path_component(lab_id),
            link_id
        ));
        write_pcap_file(&path, LINKTYPE_ETHERNET, packets)?;
        Ok(path)
    }
}

struct WifiCaptureMeta {
    bssid: [u8; 6],
    ssid: String,
    channel: u8,
    rssi_dbm: i8,
}

struct SimProbeMeta {
    a_mac: [u8; 6],
    b_mac: [u8; 6],
    a_ip: [u8; 4],
    b_ip: [u8; 4],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcap_headers_and_file_write_are_valid_libpcap() {
        let gh = encode_pcap_global_header(LINKTYPE_ETHERNET);
        assert_eq!(&gh[0..4], &0xA1B2C3D4u32.to_le_bytes());
        assert_eq!(u16::from_le_bytes([gh[4], gh[5]]), 2);
        assert_eq!(u16::from_le_bytes([gh[6], gh[7]]), 4);
        assert_eq!(u32::from_le_bytes([gh[20], gh[21], gh[22], gh[23]]), LINKTYPE_ETHERNET);

        let pkt = RawCapturedPacket {
            ts_sec: 1700000000,
            ts_usec: 123456,
            data: build_sim_ethernet_probe(
                [0x02, 0x4C, 0xAB, 0, 0, 1],
                [0x02, 0x4C, 0xAB, 0, 0, 2],
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                1,
            ),
        };
        let tmp = std::env::temp_dir().join(format!("labing-test-pcap-{}.pcap", std::process::id()));
        let count = write_pcap_file(&tmp, LINKTYPE_ETHERNET, std::slice::from_ref(&pkt)).expect("write pcap");
        assert_eq!(count, 1);
        let bytes = fs::read(&tmp).expect("read pcap");
        assert_eq!(bytes.len(), 24 + 16 + pkt.data.len());
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn wifi_radiotap_beacon_and_data_encapsulation_are_well_formed() {
        let bssid = parse_mac_bytes("02:4c:ab:10:20:30");
        assert_eq!(bssid, [0x02, 0x4C, 0xAB, 0x10, 0x20, 0x30]);

        let beacon = build_wifi_beacon_radiotap_frame(bssid, "LabWiFi-Office", 6, -44, 7);
        // Radiotap length = 13, Channel 6 = 2437 MHz
        assert_eq!(u16::from_le_bytes([beacon[2], beacon[3]]), 13);
        assert_eq!(u16::from_le_bytes([beacon[8], beacon[9]]), 2437);
        // 802.11 Beacon Frame Control at byte 13..15
        assert_eq!(&beacon[13..15], &[0x80, 0x00]);
        // SSID payload present inside beacon
        assert!(beacon.windows(14).any(|w| w == b"LabWiFi-Office"));

        // Wrap Ethernet IPv4 frame into 802.11 Data + LLC/SNAP
        let eth = build_sim_ethernet_probe(bssid, [0x02, 0x4C, 0xAB, 0, 0, 9], [192, 168, 1, 1], [192, 168, 1, 2], 1);
        let wifi_data = wrap_ethernet_as_wifi_radiotap(&eth, bssid, 36, -50, 9).expect("wrap data");
        assert_eq!(u16::from_le_bytes([wifi_data[8], wifi_data[9]]), 5180); // 5 GHz Ch 36
        assert_eq!(&wifi_data[13..15], &[0x08, 0x02]); // 802.11 Data FromDS
        // LLC/SNAP IPv4 header at byte 13 + 24 = 37
        assert_eq!(&wifi_data[37..45], &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]);
        // Original IPv4 payload preserved
        assert_eq!(&wifi_data[45..], &eth[14..]);
    }
}
