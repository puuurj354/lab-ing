
//! 1. Wi-Fi & RF Radio World (Path-loss model, Walls, Coverage Heatmap, Antenna/Power, Walk Mode)
//! 2. FTTH / GPON Optical Lab (Optical Power Budget, Splitter/ONU Settings, Fiber Props, OTDR + VFL)
//! 3. Pentest & Nmap Security Scanner (Categorized Ready Scans, Target Chips, Live/Sim Port Audit)

use crate::ui::canvas::{NODE_H, NODE_W};
use crate::domain::model::*;
use crate::domain::sim::{
    evaluate_firewall_acl, format_ipv4, parse_ipv4, simulate_ping, simulate_traceroute,
    trace_packet_flow, Ipv4Cidr,
};
use crate::ui::theme::{danger_button, primary_button, soft_badge, subtle_button, ThemePalette};
use crate::ui::ui_kit::{notice_banner, section_card, status_dot_pill};
use egui::{Align2, Color32, CornerRadius, FontId, Margin, Pos2, Rect, RichText, Sense, Shape, Stroke, Vec2};
use std::collections::{HashSet, VecDeque};

// =============================================================================
// 1. Wi-Fi & RF RADIO WORLD ENGINE (Matching SILAB's rf.js / walk.js model)
// =============================================================================

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct RfLinkBudget {
    pub dbm: f32,
    pub distance_m: f32,
    pub path_loss_db: f32,
    pub wall_loss_db: f32,
    pub walls_crossed: usize,
    pub tx_gain_db: f32,
    pub rx_gain_db: f32,
    pub snr_db: f32,
    pub mcs_mbps: f32,
    pub mcs_label: Option<String>,
    pub in_range: bool,
}

/// Effective real-time physical characteristics of a single topology link,
/// combining manual `link.impairment` with live Wi-Fi RF distance & wall physics.
#[derive(Debug, Clone)]
pub struct EffectiveLinkPhysics {
    pub bandwidth_mbps: f32,
    pub delay_ms: u32,
    pub jitter_ms: f32,
    pub loss_pct: f32,
    pub is_wireless: bool,
    pub rf_budget: Option<RfLinkBudget>,
}

const MCS_TABLE: &[(f32, u8, f32)] = &[
    (5.0, 0, 8.6),
    (8.0, 1, 17.2),
    (11.0, 2, 25.8),
    (14.0, 3, 34.4),
    (18.0, 4, 51.6),
    (21.0, 5, 68.8),
    (23.0, 6, 77.4),
    (25.0, 7, 86.0),
    (28.0, 8, 103.2),
    (31.0, 9, 114.7),
    (34.0, 10, 129.0),
    (37.0, 11, 143.4),
];

pub fn rf_wall_color(mat: RfWallMaterial) -> Color32 {
    match mat {
        RfWallMaterial::Drywall => Color32::from_rgb(0x94, 0xA3, 0xB8),
        RfWallMaterial::Glass => Color32::from_rgb(0x38, 0xBD, 0xF8),
        RfWallMaterial::Wood => Color32::from_rgb(0xB4, 0x53, 0x09),
        RfWallMaterial::Brick => Color32::from_rgb(0xDC, 0x26, 0x26),
        RfWallMaterial::Concrete => Color32::from_rgb(0x6B, 0x72, 0x80),
        RfWallMaterial::Metal => Color32::from_rgb(0xE2, 0xE8, 0xF0),
        RfWallMaterial::Foliage => Color32::from_rgb(0x16, 0xA3, 0x4A),
    }
}

/// Returns the intersection parameter `t` in `[0.0, 1.0]` along segment `a -> b` when it crosses
/// segment `c -> d`, or `None` if parallel/non-intersecting.
fn segment_intersection_t(a: Pos2, b: Pos2, c: Pos2, d: Pos2) -> Option<f32> {
    let r = b - a;
    let s = d - c;
    let denom = r.x * s.y - r.y * s.x;
    if denom.abs() < 1e-6 {
        return None;
    }
    let ca = c - a;
    let t = (ca.x * s.y - ca.y * s.x) / denom;
    let u = (ca.x * r.y - ca.y * r.x) / denom;
    if (0.0..=1.0).contains(&t) && (0.0..=1.0).contains(&u) {
        Some(t)
    } else {
        None
    }
}

/// Returns whether an RF wall on `w.floor` intersects a 3D radio ray between
/// `(tx_pos, tx_floor)` and `(rx_pos, rx_floor)`.
/// Walls on floors outside `[min(tx_floor, rx_floor), max(tx_floor, rx_floor)]` never attenuate.
fn wall_blocks_ray(w: &RfWall, tx_pos: Pos2, tx_floor: u8, rx_pos: Pos2, rx_floor: u8) -> bool {
    let lo = tx_floor.min(rx_floor);
    let hi = tx_floor.max(rx_floor);
    if w.floor < lo || w.floor > hi {
        return false;
    }
    let Some(t) = segment_intersection_t(tx_pos, rx_pos, Pos2::new(w.x1, w.y1), Pos2::new(w.x2, w.y2)) else {
        return false;
    };
    if lo == hi {
        return true;
    }
    let spans = (hi - lo + 1) as f32;
    let step = if tx_floor < rx_floor {
        w.floor - lo
    } else {
        hi - w.floor
    } as f32;
    let u_lo = step / spans;
    let u_hi = (step + 1.0) / spans;
    t >= u_lo && t <= u_hi
}

/// Recomputes SNR, range status, and highest sustainable 802.11 MCS rate on a link budget.
fn refresh_budget_mcs(budget: &mut RfLinkBudget, band: RfBand) {
    budget.snr_db = budget.dbm - band.noise_floor_dbm();
    budget.in_range = budget.dbm >= -92.0 && budget.snr_db >= 5.0;
    budget.mcs_mbps = 0.0;
    budget.mcs_label = None;
    if budget.in_range {
        for &(min_snr, idx, mbps) in MCS_TABLE {
            if budget.snr_db >= min_snr {
                budget.mcs_mbps = mbps;
                budget.mcs_label = Some(format!("MCS {idx} · {mbps:.1} Mbps"));
            }
        }
    }
}

/// Applies 3D vertical distance and reinforced-concrete floor slab attenuation when `tx_floor != rx_floor`.
fn apply_inter_floor_attenuation(
    rf_cfg: &RfLabConfig,
    band: RfBand,
    tx_floor: u8,
    rx_floor: u8,
    budget: &mut RfLinkBudget,
) {
    let floor_diff = (tx_floor as i16 - rx_floor as i16).unsigned_abs();
    if floor_diff == 0 {
        return;
    }
    let vert_m = (floor_diff as f32) * 3.5;
    let dist_3d = (budget.distance_m * budget.distance_m + vert_m * vert_m).sqrt();
    let slab_db_per_floor = match band {
        RfBand::Band24 => 14.0_f32,
        RfBand::Band5 => 18.0_f32,
        RfBand::Band6 => 22.0_f32,
    };
    let slab_loss = (floor_diff as f32) * slab_db_per_floor;
    let extra_dist_loss =
        (10.0 * rf_cfg.path_loss_exp * (dist_3d.max(1.0) / budget.distance_m.max(1.0)).log10()).max(0.0);
    budget.distance_m = dist_3d;
    budget.wall_loss_db += slab_loss;
    budget.walls_crossed += floor_diff as usize;
    budget.dbm = (budget.dbm - slab_loss - extra_dist_loss).clamp(-115.0, -20.0);
    refresh_budget_mcs(budget, band);
}

fn bearing_deg(a: Pos2, b: Pos2) -> f32 {
    ((b.y - a.y).atan2(b.x - a.x).to_degrees() + 360.0) % 360.0
}

fn antenna_gain_toward(rf: &RfNodeConfig, bearing: f32) -> f32 {
    if rf.antenna == RfAntennaType::Omni || rf.beamwidth_deg >= 360.0 {
        return rf.gain_dbi;
    }
    let off = (((bearing - rf.azimuth_deg + 540.0) % 360.0) - 180.0).abs();
    let fb = rf.antenna.front_to_back_db();
    let pen = (12.0 * (off / rf.beamwidth_deg.max(1.0)).powi(2)).min(fb);
    rf.gain_dbi - pen
}

/// Computes full 3D RF link budget between `(tx_pos, tx_floor)` and `(rx_pos, rx_floor)`,
/// counting only RF obstacle walls intersecting the ray on traversed floors plus inter-floor slab loss.
pub fn compute_rf_signal_between_floors(
    rf_cfg: &RfLabConfig,
    tx_pos: Pos2,
    tx_rf: &RfNodeConfig,
    tx_floor: u8,
    rx_pos: Pos2,
    rx_rf: Option<&RfNodeConfig>,
    rx_floor: u8,
) -> RfLinkBudget {
    let band = tx_rf.band;
    let dx = rx_pos.x - tx_pos.x;
    let dy = rx_pos.y - tx_pos.y;
    let dist_px = (dx * dx + dy * dy).sqrt();
    let dist_m = (dist_px * rf_cfg.scale_m_per_100px / 100.0).max(0.5);

    let pl = 20.0 * band.freq_mhz().log10() - 27.55 + 10.0 * rf_cfg.path_loss_exp * dist_m.max(1.0).log10();

    let mut wall_loss = 0.0_f32;
    let mut walls_crossed = 0usize;
    for w in &rf_cfg.walls {
        if wall_blocks_ray(w, tx_pos, tx_floor, rx_pos, rx_floor) {
            wall_loss += w.material.loss_db(band);
            walls_crossed += 1;
        }
    }

    let brg_tx = bearing_deg(tx_pos, rx_pos);
    let tx_gain = antenna_gain_toward(tx_rf, brg_tx);
    let rx_gain = if let Some(r) = rx_rf {
        antenna_gain_toward(r, bearing_deg(rx_pos, tx_pos))
    } else {
        2.0 // standard laptop/phone internal antenna
    };

    let system_loss = 2.0_f32;
    let dbm = (tx_rf.tx_power_dbm + tx_gain + rx_gain - pl - wall_loss - system_loss).clamp(-115.0, -20.0);
    let mut budget = RfLinkBudget {
        dbm,
        distance_m: dist_m,
        path_loss_db: pl,
        wall_loss_db: wall_loss,
        walls_crossed,
        tx_gain_db: tx_gain,
        rx_gain_db: rx_gain,
        snr_db: 0.0,
        mcs_mbps: 0.0,
        mcs_label: None,
        in_range: false,
    };
    refresh_budget_mcs(&mut budget, band);
    apply_inter_floor_attenuation(rf_cfg, band, tx_floor, rx_floor, &mut budget);
    budget
}

/// Computes the live effective bandwidth, delay, jitter, and packet loss of `link`,
/// factoring in real canvas distance & RF obstacle walls whenever a wireless AP/radio is involved.
pub fn effective_link_physics(lab: &Lab, link: &Link) -> EffectiveLinkPhysics {
    let manual_bw = link.impairment.bandwidth_mbps.max(1) as f32;
    let manual_delay = link.impairment.delay_ms;
    let manual_jitter = link.impairment.jitter_ms as f32;
    let manual_loss = link.impairment.loss_pct.clamp(0.0, 100.0);

    let (Some(na), Some(nb)) = (lab.node(link.a_node), lab.node(link.b_node)) else {
        return EffectiveLinkPhysics {
            bandwidth_mbps: manual_bw,
            delay_ms: manual_delay,
            jitter_ms: manual_jitter,
            loss_pct: manual_loss,
            is_wireless: false,
            rf_budget: None,
        };
    };

    // Treat links touching a Wi-Fi AP (except wired uplinks to routers/switches/firewalls/hubs)
    // or links between two explicitly radio-enabled endpoints as live RF wireless hops!
    let is_wired_uplink = |other: NodeKind| {
        matches!(
            other,
            NodeKind::Router | NodeKind::Switch | NodeKind::Firewall | NodeKind::Hub | NodeKind::Internet
        )
    };
    let wireless_pair: Option<(&Node, &Node)> = if na.kind == NodeKind::WifiAp && !is_wired_uplink(nb.kind) {
        Some((na, nb))
    } else if nb.kind == NodeKind::WifiAp && !is_wired_uplink(na.kind) {
        Some((nb, na))
    } else if na.rf.radio_enabled && nb.rf.radio_enabled {
        Some((na, nb))
    } else {
        None
    };

    let Some((tx, rx)) = wireless_pair else {
        return EffectiveLinkPhysics {
            bandwidth_mbps: manual_bw,
            delay_ms: manual_delay,
            jitter_ms: manual_jitter,
            loss_pct: manual_loss,
            is_wireless: false,
            rf_budget: None,
        };
    };

    let tx_pos = Pos2::new(tx.x + NODE_W * 0.5, tx.y + NODE_H * 0.5);
    let rx_pos = Pos2::new(rx.x + NODE_W * 0.5, rx.y + NODE_H * 0.5);
    let rx_rf = if rx.rf.radio_enabled { Some(&rx.rf) } else { None };
    let budget = compute_rf_signal_between_floors(
        &lab.rf_cfg,
        tx_pos,
        &tx.rf,
        tx.floor,
        rx_pos,
        rx_rf,
        rx.floor,
    );

    if !budget.in_range || budget.mcs_mbps <= 0.0 {
        return EffectiveLinkPhysics {
            bandwidth_mbps: 0.0,
            delay_ms: manual_delay.saturating_add(500),
            jitter_ms: manual_jitter + 80.0,
            loss_pct: 100.0,
            is_wireless: true,
            rf_budget: Some(budget),
        };
    }

    // Realistic 802.11 PHY-to-MAC efficiency (~68% of raw MCS PHY rate) + SNR-dependent air jitter/loss
    let wifi_mac_mbps = (budget.mcs_mbps * 0.72).max(1.0);
    let eff_bw = manual_bw.min(wifi_mac_mbps);

    let (rf_delay_ms, rf_jitter_ms, rf_loss_pct): (u32, f32, f32) = if budget.snr_db >= 26.0 {
        (1, 0.4, 0.0)
    } else if budget.snr_db >= 18.0 {
        (4, 1.8, 0.4)
    } else if budget.snr_db >= 12.0 {
        (14, 5.5, 2.2)
    } else if budget.snr_db >= 8.0 {
        (32, 12.0, 6.5)
    } else {
        (65, 25.0, 15.0)
    };

    let combined_loss =
        100.0 * (1.0 - (1.0 - manual_loss / 100.0) * (1.0 - rf_loss_pct / 100.0));

    EffectiveLinkPhysics {
        bandwidth_mbps: eff_bw,
        delay_ms: manual_delay.saturating_add(rf_delay_ms),
        jitter_ms: manual_jitter + rf_jitter_ms,
        loss_pct: combined_loss.clamp(0.0, 100.0),
        is_wireless: true,
        rf_budget: Some(budget),
    }
}

pub fn rf_signal_color(dbm: f32) -> Color32 {
    if dbm >= -58.0 {
        Color32::from_rgba_unmultiplied(0x22, 0xC5, 0x5E, 92) // Excellent green
    } else if dbm >= -67.0 {
        Color32::from_rgba_unmultiplied(0x84, 0xCC, 0x16, 78) // Good lime
    } else if dbm >= -76.0 {
        Color32::from_rgba_unmultiplied(0xEA, 0xB3, 0x08, 66) // Fair yellow
    } else if dbm >= -85.0 {
        Color32::from_rgba_unmultiplied(0xF9, 0x73, 0x16, 54) // Weak orange
    } else if dbm >= -92.0 {
        Color32::from_rgba_unmultiplied(0xEF, 0x44, 0x44, 40) // Edge red
    } else {
        Color32::TRANSPARENT
    }
}

pub fn rf_tone_solid(dbm: f32, p: &ThemePalette) -> Color32 {
    if dbm >= -67.0 {
        p.accent
    } else if dbm >= -80.0 {
        p.warn
    } else {
        p.danger
    }
}

// =============================================================================
// 2. FTTH / GPON OPTICAL ENGINE & OTDR TRACE GENERATOR
// =============================================================================

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct PonOpticalPath {
    pub olt_id: u32,
    pub olt_name: String,
    pub onu_id: u32,
    pub onu_name: String,
    pub onu_sn: String,
    pub total_km: f32,
    pub downstream_loss_db: f32,
    pub upstream_loss_db: f32,
    pub otdr_loss_db: f32,
    pub otdr_wavelength_nm: u16,
    pub olt_tx_dbm: f32,
    pub onu_rx_dbm: Option<f32>,
    pub olt_rx_dbm: Option<f32>,
    pub cut_at_km: Option<f32>,
    pub optical_ok: bool,
    pub authorized: bool,
    pub data_plane_up: bool,
    pub ont_id: Option<u16>,
    pub service_vlan: Option<u16>,
    pub vlan_tagged_lan: bool,
    pub line_profile: String,
    pub rate_limit_mbps: u32,
    pub onu_pon_port_idx: Option<usize>,
    pub state_label: String,
    pub events: Vec<OtdrEvent>,
}

#[derive(Debug, Clone)]
pub struct OtdrEvent {
    pub distance_km: f32,
    pub label: String,
    pub loss_db: f32,
    pub reflection_db: f32,
    pub is_fault: bool,
}

fn fiber_slope_db_per_km(wavelength_nm: u16) -> f32 {
    match wavelength_nm {
        1310 => 0.35,
        1490 => 0.25,
        1550 => 0.22,
        1625 => 0.25,
        _ => 0.28,
    }
}

/// Traverses the fiber graph from an OLT (or toward a specific ONU) and computes exact optical budget & OTDR events.
/// Operational ONU Rx is always evaluated at 1490 nm (downstream) and OLT Rx at 1310 nm (upstream),
/// while OTDR events and `otdr_loss_db` reflect the selected `wavelength_nm`.
pub fn compute_pon_paths_for_lab(lab: &Lab, wavelength_nm: u16) -> Vec<PonOpticalPath> {
    let mut results = Vec::new();
    let olts: Vec<&Node> = lab.nodes.iter().filter(|n| n.kind == NodeKind::Olt).collect();

    for olt in olts {
        // BFS from OLT strictly through fiber devices (Splitters -> ONUs)
        type PonBfsState = (u32, Vec<u32>, f32, f32, f32, f32, Option<f32>, Vec<OtdrEvent>);
        let mut queue: VecDeque<PonBfsState> = VecDeque::new();
        queue.push_back((
            olt.id,
            vec![olt.id],
            0.0,
            0.0,
            0.0,
            0.0,
            None,
            vec![OtdrEvent {
                distance_km: 0.0,
                label: format!("{} PON Port (Launch)", olt.name),
                loss_db: 0.3,
                reflection_db: 4.0,
                is_fault: false,
            }],
        ));

        while let Some((cur, visited, dist_km, down_loss, up_loss, otdr_loss, cut_km, events)) = queue.pop_front() {
            for link in &lab.links {
                let (next_id, next_in_port) = if link.a_node == cur {
                    (link.b_node, link.b_port.as_str())
                } else if link.b_node == cur {
                    (link.a_node, link.a_port.as_str())
                } else {
                    continue;
                };
                if visited.contains(&next_id) {
                    continue;
                }
                let Some(next_node) = lab.node(next_id) else { continue };
                // Only traverse optical PON elements (Splitter / ONU); skip non-fiber uplink routers
                if !matches!(next_node.kind, NodeKind::Splitter | NodeKind::Onu) {
                    continue;
                }

                let mut next_vis = visited.clone();
                next_vis.push(next_id);
                let mut next_events = events.clone();

                let seg_km = link.fiber_cfg.length_km.max(0.05);
                // GPON downstream is always 1490 nm; upstream is always 1310 nm; OTDR uses selected wavelength
                let seg_down = link.fiber_cfg.total_loss_db(1490);
                let seg_up = link.fiber_cfg.total_loss_db(1310);
                let seg_otdr = link.fiber_cfg.total_loss_db(wavelength_nm);

                if link.fiber_cfg.connectors > 0 {
                    let conn_loss = link.fiber_cfg.connectors as f32 * 0.30;
                    next_events.push(OtdrEvent {
                        distance_km: dist_km + seg_km * 0.08,
                        label: format!("Connectors x{} (-{conn_loss:.2} dB)", link.fiber_cfg.connectors),
                        loss_db: conn_loss,
                        reflection_db: 1.4,
                        is_fault: false,
                    });
                }
                if link.fiber_cfg.splices > 0 {
                    let sp_loss = link.fiber_cfg.splices as f32 * 0.05;
                    next_events.push(OtdrEvent {
                        distance_km: dist_km + seg_km * 0.35,
                        label: format!("Fusion Splices x{} (-{sp_loss:.2} dB)", link.fiber_cfg.splices),
                        loss_db: sp_loss,
                        reflection_db: 0.0,
                        is_fault: false,
                    });
                }
                if link.fiber_cfg.dirty_connector {
                    next_events.push(OtdrEvent {
                        distance_km: dist_km + seg_km * 0.15,
                        label: "Dirty Connector (+1.8 dB)".to_string(),
                        loss_db: 1.8,
                        reflection_db: 6.5,
                        is_fault: true,
                    });
                }
                if link.fiber_cfg.tight_bends > 0 {
                    let bend_unit = if link.fiber_cfg.bend_insensitive_g657 {
                        0.15
                    } else if wavelength_nm >= 1550 {
                        2.4
                    } else {
                        0.5
                    };
                    let bl = link.fiber_cfg.tight_bends as f32 * bend_unit;
                    next_events.push(OtdrEvent {
                        distance_km: dist_km + seg_km * 0.55,
                        label: format!("Macro-bend x{} ({bl:.1} dB @ {wavelength_nm}nm)", link.fiber_cfg.tight_bends),
                        loss_db: bl,
                        reflection_db: 0.0,
                        is_fault: bl > 1.0,
                    });
                }

                let mut next_cut = cut_km;
                if !link.up && next_cut.is_none() {
                    let break_pos = dist_km + seg_km * 0.62;
                    next_cut = Some(break_pos);
                    next_events.push(OtdrEvent {
                        distance_km: break_pos,
                        label: format!("FIBER BREAK @ {:.0} m (LOS)", break_pos * 1000.0),
                        loss_db: 40.0,
                        reflection_db: 9.0,
                        is_fault: true,
                    });
                }

                let new_dist = dist_km + seg_km;
                let mut new_down = down_loss + seg_down;
                let mut new_up = up_loss + seg_up;
                let mut new_otdr = otdr_loss + seg_otdr;

                if next_node.kind == NodeKind::Splitter {
                    let spl_loss = next_node.pon.splitter_loss_db();
                    new_down += spl_loss;
                    new_up += spl_loss;
                    new_otdr += spl_loss;
                    next_events.push(OtdrEvent {
                        distance_km: new_dist,
                        label: format!("{} Splitter {} (-{spl_loss:.1} dB)", next_node.name, next_node.pon.splitter_ratio),
                        loss_db: spl_loss,
                        reflection_db: 1.2,
                        is_fault: false,
                    });
                    queue.push_back((next_id, next_vis, new_dist, new_down, new_up, new_otdr, next_cut, next_events));
                } else if next_node.kind == NodeKind::Onu {
                    next_events.push(OtdrEvent {
                        distance_km: new_dist,
                        label: format!("{} ONU End", next_node.name),
                        loss_db: 0.4,
                        reflection_db: 5.0,
                        is_fault: false,
                    });
                    let olt_tx = olt.pon.tx_power_dbm;
                    let onu_tx = next_node.pon.tx_power_dbm;
                    let prov = olt.pon.find_provision_by_sn(&next_node.pon.serial_number);
                    let authorized = if olt.pon.enforce_provisioning {
                        prov.is_some_and(|pr| pr.enabled)
                    } else {
                        prov.map(|pr| pr.enabled).unwrap_or(true)
                    };
                    let service_vlan = prov.and_then(|pr| pr.service_vlan).or(next_node.pon.lan_vlan);
                    let vlan_tagged_lan = prov.map(|pr| pr.vlan_tagged_lan).unwrap_or(false);
                    let line_profile = prov
                        .map(|pr| pr.line_profile.clone())
                        .unwrap_or_else(|| "default-1G".to_string());
                    let rate_limit_mbps = prov.map(|pr| pr.rate_limit_mbps.max(1)).unwrap_or(1000);
                    let ont_id = prov.map(|pr| pr.ont_id);
                    let onu_pon_port_idx = next_node
                        .interfaces
                        .iter()
                        .position(|i| i.name == next_in_port);

                    let (onu_rx, olt_rx, optical_ok, state_label) = if next_cut.is_some() {
                        (None, None, false, "LOS (Fiber Cut)".to_string())
                    } else if !next_node.pon.power_adapter_on {
                        (None, None, false, "Dying Gasp (Power Off)".to_string())
                    } else if olt.state != NodeState::Running || next_node.state != NodeState::Running {
                        (None, None, false, "Offline (Stopped)".to_string())
                    } else {
                        let orx = olt_tx - new_down;
                        let lrx = onu_tx - new_up;
                        if orx < -28.0 {
                            (Some(orx), Some(lrx), false, "LOS (Too Weak < -28 dBm)".to_string())
                        } else if orx > -7.0 {
                            (Some(orx), Some(lrx), false, "Overload (> -7 dBm)".to_string())
                        } else if !authorized {
                            let reason = if prov.is_some() {
                                "Online (Suspended on OLT)"
                            } else {
                                "Online (Unregistered — Auth Required)"
                            };
                            (Some(orx), Some(lrx), true, reason.to_string())
                        } else if orx < -25.0 {
                            (Some(orx), Some(lrx), true, "Marginal Signal".to_string())
                        } else {
                            (Some(orx), Some(lrx), true, "Online (Working)".to_string())
                        }
                    };
                    let data_plane_up = optical_ok && authorized;

                    results.push(PonOpticalPath {
                        olt_id: olt.id,
                        olt_name: olt.name.clone(),
                        onu_id: next_node.id,
                        onu_name: next_node.name.clone(),
                        onu_sn: next_node.pon.serial_number.clone(),
                        total_km: new_dist,
                        downstream_loss_db: new_down,
                        upstream_loss_db: new_up,
                        otdr_loss_db: new_otdr,
                        otdr_wavelength_nm: wavelength_nm,
                        olt_tx_dbm: olt_tx,
                        onu_rx_dbm: onu_rx,
                        olt_rx_dbm: olt_rx,
                        cut_at_km: next_cut,
                        optical_ok,
                        authorized,
                        data_plane_up,
                        ont_id,
                        service_vlan,
                        vlan_tagged_lan,
                        line_profile,
                        rate_limit_mbps,
                        onu_pon_port_idx,
                        state_label,
                        events: next_events,
                    });
                }
            }
        }
    }

    results
}

// =============================================================================
// 3. PENTEST & NMAP SECURITY SCANNER (Matching SILAB's nmap.html)
// =============================================================================

#[derive(Debug, Clone)]
pub struct NmapPreset {
    pub group: &'static str,
    pub label: &'static str,
    pub explain: &'static str,
    pub options: &'static str,
}

pub const NMAP_PRESETS: &[NmapPreset] = &[
    // Find hosts
    NmapPreset { group: "Find hosts", label: "Ping sweep", explain: "Discover alive hosts on a subnet without scanning ports.", options: "-sn" },
    NmapPreset { group: "Find hosts", label: "Traceroute", explain: "Find hosts and map L3 router hops along the path.", options: "-sn --traceroute" },
    NmapPreset { group: "Find hosts", label: "No-ping scan", explain: "Skip host discovery and scan ports even if ICMP is blocked.", options: "-Pn" },
    // Ports
    NmapPreset { group: "Ports", label: "Quick scan", explain: "Fast scan of the most common enterprise & office service ports.", options: "-F" },
    NmapPreset { group: "Ports", label: "Top 100 ports", explain: "Scan the top 100 TCP ports across target devices.", options: "--top-ports 100" },
    NmapPreset { group: "Ports", label: "UDP services", explain: "Probe common UDP services (DNS 53, DHCP 67, SNMP 161, SIP 5060).", options: "-sU" },
    // Services and systems
    NmapPreset { group: "Services & systems", label: "Service versions", explain: "Probe open ports to identify software banners and versions.", options: "-sV" },
    NmapPreset { group: "Services & systems", label: "MikroTik & Office audit", explain: "Check WinBox, SSH, Web, Printer 9100, SMB 445, RTSP 554, SIP 5060.", options: "-p 21,22,23,80,443,445,554,5060,4370,8291,9100 -sV" },
    NmapPreset { group: "Services & systems", label: "OS detection", explain: "Fingerprint operating systems and firmware families.", options: "-O -sV" },
    NmapPreset { group: "Services & systems", label: "Aggressive audit", explain: "Full OS detection, version banners, and security risk hints.", options: "-A" },
    // Firewalls
    NmapPreset { group: "Firewalls", label: "ACK firewall probe", explain: "Map stateful firewall filtering rules on routers/firewalls.", options: "-sA" },
];

#[derive(Debug, Clone)]
pub struct NmapHostSummary {
    pub label: String,
    pub open_ports: Vec<String>,
}

pub struct NmapProState {
    pub open: bool,
    pub source_node_id: Option<u32>,
    pub selected_options: String,
    pub target_input: String,
    pub command_line: String,
    pub explain_text: String,
    pub output_lines: Vec<String>,
    pub host_summaries: Vec<NmapHostSummary>,
}

impl Default for NmapProState {
    fn default() -> Self {
        Self {
            open: false,
            source_node_id: None,
            selected_options: "-p 21,22,23,80,443,445,554,5060,4370,8291,9100 -sV".to_string(),
            target_input: String::new(),
            command_line: "nmap -F ".to_string(),
            explain_text: "Pick a Ready Scan preset on the left and a Target chip above, then click Run.".to_string(),
            output_lines: Vec::new(),
            host_summaries: Vec::new(),
        }
    }
}

/// Returns realistic open ports & banners for any device in the lab!
fn device_exposed_services(node: &Node) -> Vec<(u16, &'static str, &'static str, &'static str)> {
    match node.kind {
        NodeKind::Router => vec![
            (22, "tcp", "ssh", "MikroTik RouterOS SSH 7.x"),
            (80, "tcp", "http", "MikroTik WebFig httpd"),
            (8291, "tcp", "winbox", "MikroTik WinBox management"),
            (8728, "tcp", "api", "RouterOS API"),
        ],
        NodeKind::Firewall => vec![
            (22, "tcp", "ssh", "OpenSSH 9.6 (Firewall Admin)"),
            (443, "tcp", "https", "OPNsense / pfSense WebGUI"),
        ],
        NodeKind::WifiAp => vec![
            (22, "tcp", "ssh", "Dropbear SSH (OpenWrt)"),
            (80, "tcp", "http", "LuCI Wireless Web Admin"),
        ],
        NodeKind::Server => vec![
            (22, "tcp", "ssh", "OpenSSH 9.6p1 Ubuntu 24.04"),
            (80, "tcp", "http", "nginx 1.24.0"),
            (443, "tcp", "https", "nginx TLS 1.3"),
        ],
        NodeKind::Proxmox => vec![
            (22, "tcp", "ssh", "OpenSSH 9.6p1 Debian (PVE)"),
            (111, "tcp", "rpcbind", "RPC Portmapper (NFS/Cluster)"),
            (3128, "tcp", "spiceproxy", "Proxmox SPICE Console Proxy"),
            (8006, "tcp", "proxmox-ve", "Proxmox VE 8.3 HTTPS Web UI"),
        ],
        NodeKind::Pc => vec![
            (22, "tcp", "ssh", "OpenSSH Workstation"),
        ],
        NodeKind::Printer => vec![
            (80, "tcp", "http", "JetDirect Printer Web Admin"),
            (631, "tcp", "ipp", "CUPS / IPP Print Service"),
            (9100, "tcp", "jetdirect", "HP JetDirect RAW Print Socket"),
        ],
        NodeKind::Nas => vec![
            (80, "tcp", "http", "LabNAS Web & Upload API"),
            (445, "tcp", "microsoft-ds", "Samba 4.19 SMBv3 Shares"),
            (2049, "tcp", "nfs", "NFSv4 Office File Share"),
        ],
        NodeKind::IpCamera => vec![
            (80, "tcp", "http", "ONVIF IP Camera Web UI"),
            (554, "tcp", "rtsp", "H.265 Live Video Stream (rtsp)"),
            (8000, "tcp", "onvif", "Camera Control & Motion API"),
        ],
        NodeKind::IpPhone => vec![
            (80, "tcp", "http", "VoIP Desk Phone Web Config"),
            (5060, "udp", "sip", "SIP VoIP Signaling"),
        ],
        NodeKind::Fingerprint => vec![
            (80, "tcp", "http", "Biometric Attendance Web Portal"),
            (4370, "tcp", "adms", "ZKTeco / BioTime Push Sync"),
        ],
        NodeKind::Olt => vec![
            (22, "tcp", "ssh", "GPON OLT CLI"),
            (23, "tcp", "telnet", "GPON OLT Telnet (Warning: plaintext)"),
            (80, "tcp", "http", "OLT Web NMS"),
        ],
        NodeKind::Onu => vec![
            (80, "tcp", "http", "ONU Subscriber Web UI"),
        ],
        _ => Vec::new(),
    }
}

fn parse_nmap_port_spec(spec: &str) -> HashSet<u16> {
    let mut ports = HashSet::new();
    for item in spec.split(',') {
        let part = item.trim().trim_start_matches("T:").trim_start_matches("U:");
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                let lo = start.min(end);
                let hi = start.max(end).min(lo.saturating_add(4096));
                for p in lo..=hi {
                    ports.insert(p);
                }
            }
        } else if let Ok(p) = part.parse::<u16>() {
            ports.insert(p);
        }
    }
    ports
}

pub fn run_lab_nmap_scan(
    lab: &Lab,
    source_node_id: Option<u32>,
    command: &str,
) -> (Vec<String>, Vec<NmapHostSummary>) {
    let mut out = vec![
        format!("$ {command}"),
        "Starting Lab-ing Nmap 7.95 Security Audit".to_string(),
    ];
    let mut summaries = Vec::new();

    let tokens: Vec<&str> = command.split_whitespace().collect();
    let mut is_ping_only = false;
    let mut is_ack = false;
    let mut show_versions = false;
    let mut show_os = false;
    let mut udp_only = false;
    let mut no_ping = false;
    let mut fast_mode = false;
    let mut do_traceroute = false;
    let mut aggressive = false;
    let mut explicit_ports: Option<HashSet<u16>> = None;
    let mut top_ports: Option<usize> = None;
    let mut positional: Vec<&str> = Vec::new();

    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if i == 0 && tok.eq_ignore_ascii_case("nmap") {
            i += 1;
            continue;
        }
        match tok {
            "-sn" => is_ping_only = true,
            "-sA" => is_ack = true,
            "-sV" => show_versions = true,
            "-O" => {
                show_os = true;
                show_versions = true;
            }
            "-A" => {
                aggressive = true;
                show_os = true;
                show_versions = true;
            }
            "-sU" => udp_only = true,
            "-Pn" => no_ping = true,
            "-F" => fast_mode = true,
            "--traceroute" => do_traceroute = true,
            "-p" => {
                if let Some(&spec) = tokens.get(i + 1) {
                    explicit_ports = Some(parse_nmap_port_spec(spec));
                    i += 2;
                    continue;
                }
            }
            "--top-ports" => {
                if let Some(&n_str) = tokens.get(i + 1) {
                    top_ports = n_str.parse::<usize>().ok();
                    i += 2;
                    continue;
                }
            }
            other if other.starts_with("-p") && other.len() > 2 => {
                explicit_ports = Some(parse_nmap_port_spec(&other[2..]));
            }
            other if other.starts_with('-') => {}
            target => positional.push(target),
        }
        i += 1;
    }

    let target_tok = positional.last().copied().unwrap_or("");
    if target_tok.is_empty() {
        out.push("Error: Specify a target IP, device name, or subnet (e.g. 192.168.10.0/24).".to_string());
        return (out, summaries);
    }

    // Collect matching target nodes (either by CIDR subnet, exact IP, or node name)
    let cidr_filter = Ipv4Cidr::parse(target_tok);
    let ip_filter = parse_ipv4(target_tok);
    let mut targets: Vec<(&Node, String)> = Vec::new();

    for n in &lab.nodes {
        if let Some(ip_str) = n.first_ip() {
            let matched = if let Some(c) = cidr_filter {
                parse_ipv4(&ip_str).map(|ip| c.contains(ip)).unwrap_or(false)
            } else if let Some(exact) = ip_filter {
                parse_ipv4(&ip_str) == Some(exact)
            } else {
                n.name.eq_ignore_ascii_case(target_tok)
            };
            if matched {
                targets.push((n, ip_str));
            }
        } else if n.name.eq_ignore_ascii_case(target_tok) {
            targets.push((n, "unassigned".to_string()));
        }
    }

    if targets.is_empty() {
        out.push(format!("Note: No lab device matched '{target_tok}'. Assign IPv4 addresses or click a Target chip above."));
        return (out, summaries);
    }

    const FAST_COMMON_PORTS: &[u16] = &[21, 22, 23, 53, 80, 443, 445, 554, 631, 4370, 5060, 8006, 8291, 9100];

    let mut hosts_up = 0usize;
    for (node, ip_str) in targets {
        if node.state != NodeState::Running {
            out.push(format!("Nmap scan report for {} ({ip_str}) [host down — powered off]", node.name));
            continue;
        }
        // Check L3 reachability if in Simulation mode and a source scanner node was picked (unless -Pn)
        if !no_ping && lab.mode == LabMode::Simulation {
            if let Some(src_id) = source_node_id {
                if src_id != node.id && ip_str != "unassigned" {
                    let ping = simulate_ping(lab, src_id, &ip_str, 1);
                    if !ping.success {
                        out.push(format!("Nmap scan report for {} ({ip_str}) [unreachable from scanner]", node.name));
                        continue;
                    }
                }
            }
        }

        hosts_up += 1;
        out.push(String::new());
        out.push(format!("Nmap scan report for {} ({ip_str})", node.name));
        out.push(if no_ping {
            "Host is assumed up (-Pn).".to_string()
        } else {
            "Host is up (0.0018s latency).".to_string()
        });

        let mut host_ports = Vec::new();
        if !is_ping_only {
            let mut services = device_exposed_services(node);
            if let Some(limit) = top_ports {
                services.truncate(limit);
            }
            out.push("PORT      STATE     SERVICE       VERSION".to_string());
            let mut any_port = false;
            let dst_ip_u32 = parse_ipv4(&ip_str).unwrap_or(0);
            for (port, proto, svc, banner) in services {
                if let Some(ref wanted) = explicit_ports {
                    if !wanted.contains(&port) {
                        continue;
                    }
                } else if fast_mode && !FAST_COMMON_PORTS.contains(&port) {
                    continue;
                }
                if udp_only && proto != "udp" {
                    continue;
                }
                if !udp_only && proto == "udp" {
                    let explicitly_asked = explicit_ports.as_ref().map(|s| s.contains(&port)).unwrap_or(false);
                    if !explicitly_asked {
                        continue;
                    }
                }
                let pproto = if proto == "udp" { PacketProto::Udp } else { PacketProto::Tcp };
                let acl_blocked = if lab.mode == LabMode::Simulation && ip_str != "unassigned" {
                    if let Some(src_id) = source_node_id {
                        if src_id != node.id {
                            !trace_packet_flow(lab, src_id, &ip_str, pproto, Some(port)).delivered
                        } else {
                            !evaluate_firewall_acl(node, dst_ip_u32, dst_ip_u32, pproto, Some(port)).is_allowed()
                        }
                    } else {
                        !evaluate_firewall_acl(node, 0, dst_ip_u32, pproto, Some(port)).is_allowed()
                    }
                } else {
                    false
                };

                let state = if acl_blocked {
                    "filtered"
                } else if is_ack {
                    if node.kind == NodeKind::Firewall { "filtered" } else { "unfiltered" }
                } else {
                    "open"
                };
                any_port = true;
                let ver_col = if show_versions { banner } else { "" };
                out.push(format!("{:<9} {:<9} {:<13} {}", format!("{port}/{proto}"), state, svc, ver_col));
                if state == "open" {
                    host_ports.push(format!("{port}/{proto} {svc}"));
                }
            }
            if !any_port {
                out.push("All scanned ports on this host are closed or filtered.".to_string());
            }
            if show_os {
                out.push(format!(
                    "OS details: {} ({})",
                    node.kind.label(),
                    if node.os_version.is_empty() { "Embedded" } else { &node.os_version }
                ));
            }
            if aggressive {
                if node.kind == NodeKind::Olt {
                    out.push("|_security-hint: Telnet (23/tcp) is exposed in plaintext — disable telnet & use SSH!".to_string());
                } else if node.kind == NodeKind::Printer {
                    out.push("|_security-hint: JetDirect 9100/tcp open without auth — isolate printer in dedicated VLAN.".to_string());
                } else if node.kind == NodeKind::IpCamera {
                    out.push("|_security-hint: RTSP 554/tcp open — restrict CCTV VLAN access to NVR/NAS only.".to_string());
                }
            }
        }

        if do_traceroute && lab.mode == LabMode::Simulation {
            if let Some(src_id) = source_node_id {
                if src_id != node.id && ip_str != "unassigned" {
                    let tr = simulate_traceroute(lab, src_id, &ip_str);
                    out.push("TRACEROUTE:".to_string());
                    for (idx, h) in tr.hops.iter().enumerate() {
                        out.push(format!("  {}  {:.1} ms  {} ({})", idx + 1, h.rtt_ms, h.node_name, h.ip));
                    }
                }
            }
        }

        summaries.push(NmapHostSummary {
            label: format!("{} ({ip_str})", node.name),
            open_ports: host_ports,
        });
    }

    out.push(String::new());
    out.push(format!("Nmap done: {hosts_up} host(s) up."));
    (out, summaries)
}

// =============================================================================
// 4. UNIFIED PRO TOOLS UI STATE & TABBED WINDOWS
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfPanelTab {
    World,
    Antenna,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PonPanelTab {
    Status,
    Provisioning,
    Settings,
    Otdr,
}

pub struct ProToolsUiState {
    // Unified RF Radio World & Antenna window
    pub rf_window_open: bool,
    pub rf_tab: RfPanelTab,
    pub rf_selected_node_id: Option<u32>,
    pub rf_wall_tool_active: bool,
    pub rf_wall_material: RfWallMaterial,
    pub rf_wall_start_world: Option<Pos2>,

    // Unified FTTH / GPON Optical Lab window
    pub pon_window_open: bool,
    pub pon_tab: PonPanelTab,
    pub pon_selected_node_id: Option<u32>,
    pub pon_prov_olt_id: Option<u32>,
    pub pon_prov_vlan_input: String,
    pub pon_prov_rate_mbps: u32,
    pub pon_prov_tagged_lan: bool,
    pub pon_otdr_onu_id: Option<u32>,
    pub pon_otdr_wavelength: u16,
    pub pon_otdr_pulse_ns: u16,
    pub fiber_modal_link_id: Option<u32>,

    // Nmap Pentest Scanner
    pub nmap: NmapProState,
}

impl Default for ProToolsUiState {
    fn default() -> Self {
        Self {
            rf_window_open: false,
            rf_tab: RfPanelTab::World,
            rf_selected_node_id: None,
            rf_wall_tool_active: false,
            rf_wall_material: RfWallMaterial::Brick,
            rf_wall_start_world: None,
            pon_window_open: false,
            pon_tab: PonPanelTab::Status,
            pon_selected_node_id: None,
            pon_prov_olt_id: None,
            pon_prov_vlan_input: "100".to_string(),
            pon_prov_rate_mbps: 100,
            pon_prov_tagged_lan: false,
            pon_otdr_onu_id: None,
            pon_otdr_wavelength: 1650,
            pon_otdr_pulse_ns: 100,
            fiber_modal_link_id: None,
            nmap: NmapProState::default(),
        }
    }
}

impl ProToolsUiState {
    pub fn open_rf_world(&mut self) {
        self.rf_window_open = true;
        self.rf_tab = RfPanelTab::World;
    }

    pub fn open_rf_antenna(&mut self, node_id: u32) {
        self.rf_window_open = true;
        self.rf_tab = RfPanelTab::Antenna;
        self.rf_selected_node_id = Some(node_id);
    }

    pub fn open_pon_status(&mut self, node_id: u32) {
        self.pon_window_open = true;
        self.pon_tab = PonPanelTab::Status;
        self.pon_selected_node_id = Some(node_id);
    }

    pub fn open_pon_settings(&mut self, node_id: u32) {
        self.pon_window_open = true;
        self.pon_tab = PonPanelTab::Settings;
        self.pon_selected_node_id = Some(node_id);
    }

    pub fn open_pon_otdr(&mut self, onu_id: Option<u32>) {
        self.pon_window_open = true;
        self.pon_tab = PonPanelTab::Otdr;
        if onu_id.is_some() {
            self.pon_otdr_onu_id = onu_id;
        }
    }

    pub fn reset_for_lab_switch(&mut self) {
        self.rf_window_open = false;
        self.rf_selected_node_id = None;
        self.rf_wall_tool_active = false;
        self.rf_wall_start_world = None;
        self.pon_window_open = false;
        self.pon_selected_node_id = None;
        self.pon_prov_olt_id = None;
        self.pon_otdr_onu_id = None;
        self.fiber_modal_link_id = None;
        self.nmap.open = false;
        self.nmap.source_node_id = None;
        self.nmap.output_lines.clear();
        self.nmap.host_summaries.clear();
    }
}

fn pro_segmented_tabs<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    current: &mut T,
    accent: Color32,
    items: &[(T, &str)],
) {
    egui::Frame::new()
        .fill(p.bg_elev_2)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for &(val, label) in items {
                    let active = *current == val;
                    let (fill, stroke, text_col) = if active {
                        (accent, Stroke::new(1.0_f32, accent), Color32::WHITE)
                    } else {
                        (Color32::TRANSPARENT, Stroke::NONE, p.fg_muted)
                    };
                    let btn = egui::Button::new(RichText::new(label).size(12.0).strong().color(text_col))
                        .fill(fill)
                        .stroke(stroke)
                        .corner_radius(CornerRadius::same(6));
                    if ui.add(btn).clicked() {
                        *current = val;
                    }
                }
            });
        });
}

/// Renders all open Pro Lab floating windows (Unified RF World, Unified FTTH Optical Lab, Fiber Link Props, Nmap).
pub fn render_pro_tool_windows(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    pro: &mut ProToolsUiState,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    render_rf_window(ctx, p, lab, pro, workspace_dirty, toast);
    render_pon_lab_window(ctx, p, lab, pro, workspace_dirty, toast);
    render_fiber_link_modal(ctx, p, lab, pro, workspace_dirty, toast);
    render_nmap_window(ctx, p, lab, &mut pro.nmap);
}

fn render_rf_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    pro: &mut ProToolsUiState,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    if !pro.rf_window_open {
        return;
    }
    let mut open = pro.rf_window_open;
    let radio_nodes: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::WifiAp || n.rf.radio_enabled)
        .map(|n| (n.id, n.name.clone()))
        .collect();
    let all_wireless_candidates: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| !n.kind.is_fiber_device() && n.kind != NodeKind::Internet)
        .map(|n| (n.id, n.name.clone()))
        .collect();

    egui::Window::new("RF Radio World — Wi-Fi & Antenna")
        .id(egui::Id::new("pro_rf_world_win"))
        .open(&mut open)
        .collapsible(false)
        .default_size([460.0, 440.0])
        .min_size([400.0, 340.0])
        .resizable(true)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                soft_badge(ui, p, "WI-FI RF MODEL", p.primary);
                status_dot_pill(
                    ui,
                    p,
                    if lab.rf_cfg.enabled { "Active" } else { "Standby" },
                    if lab.rf_cfg.enabled { p.accent } else { p.fg_dim },
                    lab.rf_cfg.enabled,
                );
                ui.label(
                    RichText::new("Live 3D path-loss & wall shaping (affects Real VM bandwidth)")
                        .size(11.0)
                        .color(p.fg_muted),
                );
            });
            ui.add_space(6.0);
            pro_segmented_tabs(
                ui,
                p,
                &mut pro.rf_tab,
                p.primary,
                &[
                    (RfPanelTab::World, "Coverage & Walls"),
                    (RfPanelTab::Antenna, "Antenna & TX Power"),
                ],
            );
            ui.add_space(8.0);

            egui::ScrollArea::vertical()
                .id_salt("pro_rf_scroll")
                .show(ui, |ui| match pro.rf_tab {
                    RfPanelTab::World => {
                        section_card(ui, p, "PROPAGATION & HEATMAP", None, |ui| {
                            if ui.checkbox(&mut lab.rf_cfg.enabled, "Enable RF Radio World (live dBm & MCS on drag)").changed() {
                                *workspace_dirty = true;
                            }
                            if ui.checkbox(&mut lab.rf_cfg.show_heatmap, "Show live Wi-Fi Coverage Heatmap on canvas").changed() {
                                if lab.rf_cfg.show_heatmap {
                                    lab.rf_cfg.enabled = true;
                                }
                                *workspace_dirty = true;
                            }
                            ui.add_space(4.0);
                            egui::Grid::new("rf_cfg_grid").spacing([12.0, 6.0]).show(ui, |ui| {
                                ui.label("Heatmap AP:");
                                let cur_ap = lab
                                    .rf_cfg
                                    .heatmap_node_id
                                    .and_then(|id| radio_nodes.iter().find(|(nid, _)| *nid == id).map(|(_, s)| s.clone()))
                                    .unwrap_or_else(|| "All Wireless APs".to_string());
                                egui::ComboBox::from_id_salt("rf_heat_ap")
                                    .selected_text(cur_ap)
                                    .width(210.0)
                                    .show_ui(ui, |ui| {
                                        if ui.selectable_value(&mut lab.rf_cfg.heatmap_node_id, None, "All Wireless APs").changed() {
                                            *workspace_dirty = true;
                                        }
                                        for (nid, nm) in &radio_nodes {
                                            if ui.selectable_value(&mut lab.rf_cfg.heatmap_node_id, Some(*nid), nm).changed() {
                                                *workspace_dirty = true;
                                            }
                                        }
                                    });
                                ui.end_row();

                                ui.label("Environment:");
                                let env_lbl = if lab.rf_cfg.path_loss_exp <= 2.2 {
                                    "Free Space (n=2.0)"
                                } else if lab.rf_cfg.path_loss_exp <= 2.8 {
                                    "Open Office (n=2.7)"
                                } else if lab.rf_cfg.path_loss_exp <= 3.2 {
                                    "Standard Office (n=3.0)"
                                } else {
                                    "Dense Walls (n=3.5)"
                                };
                                egui::ComboBox::from_id_salt("rf_env_sel")
                                    .selected_text(env_lbl)
                                    .width(210.0)
                                    .show_ui(ui, |ui| {
                                        for (val, lbl) in [
                                            (2.0_f32, "Free Space (n=2.0)"),
                                            (2.7_f32, "Open Office (n=2.7)"),
                                            (3.0_f32, "Standard Office (n=3.0)"),
                                            (3.5_f32, "Dense Walls (n=3.5)"),
                                        ] {
                                            if ui.selectable_value(&mut lab.rf_cfg.path_loss_exp, val, lbl).changed() {
                                                *workspace_dirty = true;
                                            }
                                        }
                                    });
                                ui.end_row();

                                ui.label("Canvas Scale:");
                                if ui
                                    .add(egui::Slider::new(&mut lab.rf_cfg.scale_m_per_100px, 0.5..=10.0).suffix(" m / 100px"))
                                    .changed()
                                {
                                    *workspace_dirty = true;
                                }
                                ui.end_row();
                            });
                        });

                        ui.add_space(8.0);
                        section_card(ui, p, "RF OBSTACLE WALLS", None, |ui| {
                            let active_band = lab
                                .rf_cfg
                                .heatmap_node_id
                                .and_then(|id| lab.node(id))
                                .map(|n| n.rf.band)
                                .unwrap_or(lab.rf_cfg.band);
                            ui.horizontal(|ui| {
                                ui.label("Material:");
                                egui::ComboBox::from_id_salt("rf_wall_mat")
                                    .selected_text(format!(
                                        "{} (-{:.0} dB @ {})",
                                        pro.rf_wall_material.label(),
                                        pro.rf_wall_material.loss_db(active_band),
                                        active_band.label()
                                    ))
                                    .width(220.0)
                                    .show_ui(ui, |ui| {
                                        for &m in RfWallMaterial::ALL {
                                            ui.selectable_value(
                                                &mut pro.rf_wall_material,
                                                m,
                                                format!("{} (-{:.0} dB @ {})", m.label(), m.loss_db(active_band), active_band.label()),
                                            );
                                        }
                                    });
                            });
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                if subtle_button(
                                    ui,
                                    p,
                                    if pro.rf_wall_tool_active { "Drawing Wall… (Click 2 pts)" } else { "+ Draw RF Wall" },
                                    pro.rf_wall_tool_active,
                                )
                                .clicked()
                                {
                                    pro.rf_wall_tool_active = !pro.rf_wall_tool_active;
                                    pro.rf_wall_start_world = None;
                                    if pro.rf_wall_tool_active {
                                        lab.rf_cfg.enabled = true;
                                        *toast = Some("Click start & end points on the canvas to place an RF wall (Esc cancels)".to_string());
                                    }
                                }
                                if !lab.rf_cfg.walls.is_empty()
                                    && danger_button(ui, p, &format!("Clear Walls ({})", lab.rf_cfg.walls.len())).clicked()
                                {
                                    lab.rf_cfg.walls.clear();
                                    *workspace_dirty = true;
                                }
                            });
                        });
                    }
                    RfPanelTab::Antenna => {
                        if pro.rf_selected_node_id.is_none()
                            || pro.rf_selected_node_id.and_then(|id| lab.node(id)).is_none()
                        {
                            pro.rf_selected_node_id = radio_nodes
                                .first()
                                .or_else(|| all_wireless_candidates.first())
                                .map(|(id, _)| *id);
                        }
                        let Some(nid) = pro.rf_selected_node_id else {
                            notice_banner(ui, p, "Add a Wi-Fi AP or device to the topology to configure antenna & TX power.", p.info);
                            return;
                        };
                        let sel_name = lab
                            .node(nid)
                            .map(|n| n.name.clone())
                            .unwrap_or_else(|| "Select device".to_string());

                        ui.horizontal(|ui| {
                            ui.label("Device:");
                            egui::ComboBox::from_id_salt("rf_ant_node_sel")
                                .selected_text(sel_name)
                                .width(220.0)
                                .show_ui(ui, |ui| {
                                    for (id, nm) in &all_wireless_candidates {
                                        ui.selectable_value(&mut pro.rf_selected_node_id, Some(*id), nm);
                                    }
                                });
                        });
                        ui.add_space(6.0);

                        section_card(ui, p, "RADIO & ANTENNA PARAMETERS", None, |ui| {
                            if let Some(n) = lab.node_mut(nid) {
                                egui::Grid::new("rf_ant_grid").spacing([12.0, 7.0]).show(ui, |ui| {
                                    ui.label("Wireless Radio:");
                                    if ui.checkbox(&mut n.rf.radio_enabled, "Enable Wi-Fi radio on this device").changed() {
                                        *workspace_dirty = true;
                                    }
                                    ui.end_row();

                                    ui.label("Frequency Band:");
                                    egui::ComboBox::from_id_salt(("rf_band", nid))
                                        .selected_text(n.rf.band.label())
                                        .show_ui(ui, |ui| {
                                            for b in [RfBand::Band24, RfBand::Band5, RfBand::Band6] {
                                                if ui.selectable_value(&mut n.rf.band, b, b.label()).changed() {
                                                    *workspace_dirty = true;
                                                }
                                            }
                                        });
                                    ui.end_row();

                                    ui.label("Antenna Pattern:");
                                    egui::ComboBox::from_id_salt(("rf_ant_type", nid))
                                        .selected_text(n.rf.antenna.label())
                                        .show_ui(ui, |ui| {
                                            for &at in RfAntennaType::ALL {
                                                if ui.selectable_value(&mut n.rf.antenna, at, at.label()).clicked() {
                                                    n.rf.gain_dbi = at.default_gain_dbi();
                                                    n.rf.beamwidth_deg = at.default_beamwidth();
                                                    *workspace_dirty = true;
                                                }
                                            }
                                        });
                                    ui.end_row();

                                    ui.label("TX Power (dBm):");
                                    if ui.add(egui::Slider::new(&mut n.rf.tx_power_dbm, 5.0..=30.0).suffix(" dBm")).changed() {
                                        *workspace_dirty = true;
                                    }
                                    ui.end_row();

                                    ui.label("Antenna Gain:");
                                    if ui.add(egui::Slider::new(&mut n.rf.gain_dbi, 0.0..=28.0).suffix(" dBi")).changed() {
                                        *workspace_dirty = true;
                                    }
                                    ui.end_row();

                                    if n.rf.antenna != RfAntennaType::Omni {
                                        ui.label("Aim Azimuth:");
                                        if ui.add(egui::Slider::new(&mut n.rf.azimuth_deg, 0.0..=359.0).suffix("°")).changed() {
                                            *workspace_dirty = true;
                                        }
                                        ui.end_row();
                                    }
                                });
                            }
                        });

                        ui.add_space(8.0);
                        section_card(ui, p, "LIVE LINK BUDGET TO PEER RADIOS", None, |ui| {
                            if let Some(me) = lab.node(nid) {
                                let my_pos = Pos2::new(me.x + NODE_W * 0.5, me.y + NODE_H * 0.5);
                                let peers: Vec<&Node> = lab
                                    .nodes
                                    .iter()
                                    .filter(|o| o.id != nid && (o.rf.radio_enabled || o.kind == NodeKind::WifiAp))
                                    .collect();
                                if peers.is_empty() {
                                    ui.label(RichText::new("No other wireless devices in this lab yet.").size(11.5).color(p.fg_dim));
                                } else {
                                    egui::Grid::new("rf_budget_grid").striped(true).spacing([10.0, 4.0]).show(ui, |ui| {
                                        for h in ["Peer", "Dist", "Walls", "Rx Signal", "Est. Rate"] {
                                            ui.label(RichText::new(h).size(10.5).strong().color(p.fg_dim));
                                        }
                                        ui.end_row();
                                        for other in peers {
                                            let op = Pos2::new(other.x + NODE_W * 0.5, other.y + NODE_H * 0.5);
                                            let b = compute_rf_signal_between_floors(
                                                &lab.rf_cfg,
                                                my_pos,
                                                &me.rf,
                                                me.floor,
                                                op,
                                                Some(&other.rf),
                                                other.floor,
                                            );
                                            ui.label(&other.name);
                                            ui.label(format!("{:.1} m", b.distance_m));
                                            ui.label(format!("{} (-{:.0} dB)", b.walls_crossed, b.wall_loss_db));
                                            let col = if b.in_range { rf_tone_solid(b.dbm, p) } else { p.fg_dim };
                                            ui.label(RichText::new(format!("{:.0} dBm", b.dbm)).monospace().strong().color(col))
                                                .on_hover_text(format!(
                                                    "Path Loss: {:.1} dB · Tx/Rx Gain: {:.1}/{:.1} dBi · SNR: {:.1} dB",
                                                    b.path_loss_db, b.tx_gain_db, b.rx_gain_db, b.snr_db
                                                ));
                                            ui.label(b.mcs_label.unwrap_or_else(|| "Out of range".to_string()));
                                            ui.end_row();
                                        }
                                    });
                                }
                            }
                        });
                    }
                });
        });
    pro.rf_window_open = open;
}

fn render_pon_lab_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    pro: &mut ProToolsUiState,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    if !pro.pon_window_open {
        return;
    }
    let mut open = pro.pon_window_open;
    let pon_accent = Color32::from_rgb(0xEA, 0xB3, 0x08);
    let fiber_nodes: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| n.kind.is_fiber_device())
        .map(|n| (n.id, format!("{} ({})", n.name, n.kind.label())))
        .collect();

    if pro.pon_selected_node_id.is_none()
        || pro.pon_selected_node_id.and_then(|id| lab.node(id)).is_none()
    {
        pro.pon_selected_node_id = fiber_nodes.first().map(|(id, _)| *id);
    }

    egui::Window::new("FTTH / GPON Optical Lab")
        .id(egui::Id::new("pro_pon_lab_win"))
        .open(&mut open)
        .collapsible(false)
        .default_size([640.0, 480.0])
        .min_size([520.0, 360.0])
        .resizable(true)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                soft_badge(ui, p, "FTTH / GPON", pon_accent);
                if let Some(nid) = pro.pon_selected_node_id {
                    if let Some(n) = lab.node(nid) {
                        ui.label(
                            RichText::new(format!("{} · SN {}", n.name, n.pon.serial_number))
                                .monospace()
                                .size(11.5)
                                .color(p.fg_muted),
                        );
                    }
                }
            });
            ui.add_space(6.0);
            pro_segmented_tabs(
                ui,
                p,
                &mut pro.pon_tab,
                pon_accent,
                &[
                    (PonPanelTab::Status, "Optical Status"),
                    (PonPanelTab::Provisioning, "ONU & VLAN Provisioning"),
                    (PonPanelTab::Settings, "Device Config"),
                    (PonPanelTab::Otdr, "OTDR & VFL"),
                ],
            );
            ui.add_space(8.0);

            egui::ScrollArea::vertical()
                .id_salt("pro_pon_scroll")
                .show(ui, |ui| match pro.pon_tab {
                    PonPanelTab::Status => render_pon_status_tab(ui, p, lab, pro),
                    PonPanelTab::Provisioning => {
                        render_pon_provisioning_tab(ui, p, lab, pro, workspace_dirty, toast)
                    }
                    PonPanelTab::Settings => render_pon_settings_tab(ui, p, lab, pro, &fiber_nodes, workspace_dirty, toast),
                    PonPanelTab::Otdr => render_pon_otdr_tab(ui, p, lab, pro),
                });
        });
    pro.pon_window_open = open;
}

fn render_pon_status_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &Lab,
    pro: &mut ProToolsUiState,
) {
    let paths = compute_pon_paths_for_lab(lab, 1490);
    if let Some(nid) = pro.pon_selected_node_id {
        if let Some(node) = lab.node(nid) {
            if node.kind == NodeKind::Splitter {
                ui.label(
                    RichText::new(format!(
                        "Passive Optical Splitter {} · Insertion Loss: -{:.1} dB",
                        node.pon.splitter_ratio,
                        node.pon.splitter_loss_db()
                    ))
                    .size(12.5)
                    .strong(),
                );
                ui.add_space(6.0);
            }
        }
    }

    if paths.is_empty() {
        notice_banner(
            ui,
            p,
            "No OLT -> ONU optical path connected yet. Cable FTTH OLT -> Splitter -> FTTH ONU using Connect.",
            p.warn,
        );
        return;
    }

    section_card(ui, p, "ACTIVE GPON OPTICAL PATHS", None, |ui| {
        let mut jump_otdr: Option<u32> = None;
        egui::Grid::new("pon_status_tbl").striped(true).spacing([10.0, 6.0]).show(ui, |ui| {
            for h in ["OLT -> ONU", "State", "VLAN / Rate", "ONU Rx", "Loss", "Dist", "OTDR"] {
                ui.label(RichText::new(h).size(10.5).strong().color(p.fg_dim));
            }
            ui.end_row();
            for pt in &paths {
                ui.label(format!("{} -> {}", pt.olt_name, pt.onu_name));
                let st_col = if pt.data_plane_up && pt.state_label.starts_with("Online") {
                    p.accent
                } else if pt.state_label.starts_with("Marginal") || !pt.authorized {
                    p.warn
                } else {
                    p.danger
                };
                status_dot_pill(ui, p, &pt.state_label, st_col, pt.data_plane_up);
                let vlan_txt = match pt.service_vlan {
                    Some(v) => format!("VLAN {v} · {}M", pt.rate_limit_mbps),
                    None => format!("Untagged · {}M", pt.rate_limit_mbps),
                };
                ui.label(RichText::new(vlan_txt).monospace().size(11.0).color(p.readable_accent(p.info)));
                ui.label(
                    RichText::new(pt.onu_rx_dbm.map(|v| format!("{v:.1} dBm")).unwrap_or_else(|| "LOS".into()))
                        .monospace()
                        .color(st_col),
                );
                ui.label(RichText::new(format!("-{:.1} dB", pt.downstream_loss_db)).monospace());
                ui.label(format!("{:.0} m", pt.total_km * 1000.0));
                if subtle_button(ui, p, "Trace", false).clicked() {
                    jump_otdr = Some(pt.onu_id);
                }
                ui.end_row();
            }
        });
        if let Some(onu_id) = jump_otdr {
            pro.pon_otdr_onu_id = Some(onu_id);
            pro.pon_tab = PonPanelTab::Otdr;
        }
    });
}

fn render_pon_provisioning_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    pro: &mut ProToolsUiState,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    let olts: Vec<(u32, String)> = lab
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Olt)
        .map(|n| (n.id, n.name.clone()))
        .collect();
    if olts.is_empty() {
        notice_banner(ui, p, "Add an FTTH OLT to the topology to provision ONUs and Service VLANs.", p.info);
        return;
    }
    if pro.pon_prov_olt_id.is_none()
        || !olts.iter().any(|(id, _)| Some(*id) == pro.pon_prov_olt_id)
    {
        pro.pon_prov_olt_id = pro
            .pon_selected_node_id
            .filter(|id| olts.iter().any(|(oid, _)| oid == id))
            .or_else(|| Some(olts[0].0));
    }
    let Some(olt_id) = pro.pon_prov_olt_id else {
        return;
    };
    let olt_name = olts
        .iter()
        .find(|(id, _)| *id == olt_id)
        .map(|(_, s)| s.clone())
        .unwrap_or_else(|| "OLT".to_string());

    // OLT Header Controls: Vendor + Strict OMCI Authorization
    section_card(ui, p, "OLT GPON CONTROLLER & DATA-PLANE POLICY", None, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("OLT:");
            egui::ComboBox::from_id_salt("pon_prov_olt_sel")
                .selected_text(&olt_name)
                .width(120.0)
                .show_ui(ui, |ui| {
                    for (id, nm) in &olts {
                        ui.selectable_value(&mut pro.pon_prov_olt_id, Some(*id), nm);
                    }
                });

            if let Some(olt) = lab.node_mut(olt_id) {
                ui.label("Vendor:");
                egui::ComboBox::from_id_salt(("pon_vendor_sel", olt_id))
                    .selected_text(olt.pon.vendor_profile.short_label())
                    .width(95.0)
                    .show_ui(ui, |ui| {
                        for &v in PonOltVendor::ALL {
                            if ui.selectable_value(&mut olt.pon.vendor_profile, v, v.label()).changed() {
                                *workspace_dirty = true;
                            }
                        }
                    });

                if ui
                    .checkbox(&mut olt.pon.enforce_provisioning, "Strict ONU Auth (OMCI)")
                    .on_hover_text("When enabled, unregistered ONUs cannot pass Real QEMU PPPoE / VLAN / L2 traffic until authorized below")
                    .changed()
                {
                    *workspace_dirty = true;
                    *toast = Some(if olt.pon.enforce_provisioning {
                        format!("{olt_name}: Strict GPON OMCI authorization enabled")
                    } else {
                        format!("{olt_name}: Open GPON bridge mode enabled")
                    });
                }
            }
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new("Real QEMU PPPoE/VLAN: Cable MikroTik CHR (BNG) <-> OLT <-> Splitter <-> ONU <-> Client. Authorizing an ONU with VLAN 100 tags untagged client PPPoE frames with 802.1Q VID 100 upstream and strips VID 100 downstream.")
                .size(11.0)
                .color(p.fg_dim),
        );
    });

    ui.add_space(8.0);

    // Discovered ONUs (Autofind)
    let paths = compute_pon_paths_for_lab(lab, 1490);
    let olt_paths: Vec<PonOpticalPath> = paths.into_iter().filter(|pt| pt.olt_id == olt_id).collect();
    let mut authorize_req: Option<(String, String)> = None;

    section_card(ui, p, "AUTOFIND ONUS (OPTICALLY DISCOVERED)", None, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("Default VLAN:");
            ui.add(
                egui::TextEdit::singleline(&mut pro.pon_prov_vlan_input)
                    .hint_text("100 (or blank)")
                    .desired_width(64.0),
            );
            ui.label("Speed Cap:");
            egui::ComboBox::from_id_salt("pon_prov_rate_sel")
                .selected_text(format!("{} Mbps", pro.pon_prov_rate_mbps))
                .width(96.0)
                .show_ui(ui, |ui| {
                    for r in [20u32, 50, 100, 300, 500, 1000] {
                        ui.selectable_value(&mut pro.pon_prov_rate_mbps, r, format!("{r} Mbps"));
                    }
                });
            ui.checkbox(&mut pro.pon_prov_tagged_lan, "Trunk LAN")
                .on_hover_text("Unchecked = Access/Bridge VLAN (tags untagged client PPPoE frames); Checked = keep 802.1Q tag on client port");
        });
        ui.add_space(6.0);

        if olt_paths.is_empty() {
            ui.label(RichText::new("No ONUs connected on this OLT's PON ports yet.").size(11.5).color(p.fg_dim));
        } else {
            egui::Grid::new(("pon_autofind_grid", olt_id)).striped(true).spacing([10.0, 5.0]).show(ui, |ui| {
                for h in ["ONU", "Serial Number", "Rx Power", "Auth", "Action"] {
                    ui.label(RichText::new(h).size(10.5).strong().color(p.fg_dim));
                }
                ui.end_row();
                for pt in &olt_paths {
                    ui.label(RichText::new(&pt.onu_name).strong().size(11.5));
                    ui.label(RichText::new(&pt.onu_sn).monospace().size(11.0));
                    let rx_s = pt.onu_rx_dbm.map(|v| format!("{v:+.1} dBm")).unwrap_or_else(|| "LOS".into());
                    ui.label(RichText::new(rx_s).monospace().size(11.0));
                    let registered = lab
                        .node(olt_id)
                        .and_then(|o| o.pon.find_provision_by_sn(&pt.onu_sn))
                        .is_some();
                    if registered {
                        status_dot_pill(ui, p, "Provisioned", p.accent, true);
                        ui.label(RichText::new("Active").size(11.0).color(p.fg_dim));
                    } else {
                        status_dot_pill(ui, p, "Unregistered", p.warn, false);
                        if primary_button(ui, p, "+ Authorize").clicked() {
                            authorize_req = Some((pt.onu_sn.clone(), pt.onu_name.clone()));
                        }
                    }
                    ui.end_row();
                }
            });
        }
    });

    if let Some((sn, desc)) = authorize_req {
        let parsed_vlan = if pro.pon_prov_vlan_input.trim().is_empty() {
            None
        } else {
            match pro.pon_prov_vlan_input.trim().parse::<u16>() {
                Ok(v) if (1..=4094).contains(&v) => Some(v),
                _ => {
                    *toast = Some("Invalid Service VLAN (use 1..4094 or leave empty for untagged)".to_string());
                    return;
                }
            }
        };
        if let Some(olt) = lab.node_mut(olt_id) {
            let ont_id = olt.pon.next_ont_id();
            let rate = pro.pon_prov_rate_mbps.max(1);
            olt.pon.provisioned_onus.push(PonOnuProvision {
                ont_id,
                serial_number: sn.clone(),
                description: desc,
                service_vlan: parsed_vlan,
                vlan_tagged_lan: pro.pon_prov_tagged_lan,
                line_profile: format!("{rate}M-FTTH"),
                rate_limit_mbps: rate,
                enabled: true,
            });
            *workspace_dirty = true;
            *toast = Some(format!(
                "Authorized ONT {ont_id} ({sn}) · {} · {rate} Mbps",
                parsed_vlan.map(|v| format!("VLAN {v}")).unwrap_or_else(|| "Untagged".into())
            ));
        }
    }

    ui.add_space(8.0);

    // Provisioned Service-Ports table
    section_card(ui, p, "PROVISIONED SERVICE-PORTS (ONU -> VLAN -> BNG)", None, |ui| {
        let provs: Vec<PonOnuProvision> = lab
            .node(olt_id)
            .map(|o| o.pon.provisioned_onus.clone())
            .unwrap_or_default();
        if provs.is_empty() {
            ui.label(
                RichText::new("No ONUs provisioned yet. Click '+ Authorize' above or run 'ont add <sn> vlan 100' in the OLT console.")
                    .size(11.5)
                    .color(p.fg_dim),
            );
            return;
        }
        let mut toggle_idx: Option<usize> = None;
        let mut remove_idx: Option<usize> = None;
        let mut cycle_vlan_idx: Option<(usize, Option<u16>)> = None;
        let mut cycle_rate_idx: Option<(usize, u32)> = None;

        egui::Grid::new(("pon_prov_tbl", olt_id)).striped(true).spacing([10.0, 5.0]).show(ui, |ui| {
            for h in ["ONT", "Serial Number", "Service VLAN", "LAN Mode", "Rate", "Actions"] {
                ui.label(RichText::new(h).size(10.5).strong().color(p.fg_dim));
            }
            ui.end_row();
            for (idx, pr) in provs.iter().enumerate() {
                ui.label(RichText::new(format!("0/1/{}", pr.ont_id)).monospace().strong().size(11.0));
                ui.label(RichText::new(&pr.serial_number).monospace().size(11.0));
                let mut cur_v = pr.service_vlan;
                egui::ComboBox::from_id_salt(("pon_row_vlan", olt_id, pr.ont_id))
                    .selected_text(cur_v.map(|v| format!("VLAN {v}")).unwrap_or_else(|| "Untagged".into()))
                    .width(86.0)
                    .show_ui(ui, |ui| {
                        for cand in [None, Some(10), Some(20), Some(100), Some(200), Some(300), Some(400)] {
                            let lbl = cand.map(|v| format!("VLAN {v}")).unwrap_or_else(|| "Untagged".into());
                            if ui.selectable_value(&mut cur_v, cand, lbl).changed() {
                                cycle_vlan_idx = Some((idx, cur_v));
                            }
                        }
                    });
                ui.label(
                    RichText::new(if pr.vlan_tagged_lan { "Trunk" } else { "Access (Untag)" })
                        .size(11.0)
                        .color(p.fg_muted),
                );
                let mut cur_r = pr.rate_limit_mbps;
                egui::ComboBox::from_id_salt(("pon_row_rate", olt_id, pr.ont_id))
                    .selected_text(format!("{cur_r}M"))
                    .width(66.0)
                    .show_ui(ui, |ui| {
                        for r in [10u32, 20, 50, 100, 300, 1000] {
                            if ui.selectable_value(&mut cur_r, r, format!("{r}M")).changed() {
                                cycle_rate_idx = Some((idx, cur_r));
                            }
                        }
                    });
                ui.horizontal(|ui| {
                    let lbl = if pr.enabled { "Suspend" } else { "Enable" };
                    if subtle_button(ui, p, lbl, pr.enabled).clicked() {
                        toggle_idx = Some(idx);
                    }
                    if danger_button(ui, p, "Del").clicked() {
                        remove_idx = Some(idx);
                    }
                });
                ui.end_row();
            }
        });

        if let Some((idx, v)) = cycle_vlan_idx {
            if let Some(olt) = lab.node_mut(olt_id) {
                if let Some(pr) = olt.pon.provisioned_onus.get_mut(idx) {
                    pr.service_vlan = v;
                    *workspace_dirty = true;
                }
            }
        }
        if let Some((idx, r)) = cycle_rate_idx {
            if let Some(olt) = lab.node_mut(olt_id) {
                if let Some(pr) = olt.pon.provisioned_onus.get_mut(idx) {
                    pr.rate_limit_mbps = r;
                    pr.line_profile = format!("{r}M-FTTH");
                    *workspace_dirty = true;
                }
            }
        }
        if let Some(idx) = toggle_idx {
            if let Some(olt) = lab.node_mut(olt_id) {
                if let Some(pr) = olt.pon.provisioned_onus.get_mut(idx) {
                    pr.enabled = !pr.enabled;
                    *workspace_dirty = true;
                    *toast = Some(format!(
                        "ONT {} ({}) {}",
                        pr.ont_id,
                        pr.serial_number,
                        if pr.enabled { "enabled" } else { "suspended" }
                    ));
                }
            }
        }
        if let Some(idx) = remove_idx {
            if let Some(olt) = lab.node_mut(olt_id) {
                if idx < olt.pon.provisioned_onus.len() {
                    let rem = olt.pon.provisioned_onus.remove(idx);
                    *workspace_dirty = true;
                    *toast = Some(format!("Removed ONT {} ({})", rem.ont_id, rem.serial_number));
                }
            }
        }
    });
}

fn render_pon_settings_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &mut Lab,
    pro: &mut ProToolsUiState,
    fiber_nodes: &[(u32, String)],
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    let Some(nid) = pro.pon_selected_node_id else {
        notice_banner(ui, p, "Add an FTTH OLT, Splitter, or ONU to configure optical parameters.", p.info);
        return;
    };
    let sel_label = fiber_nodes
        .iter()
        .find(|(id, _)| *id == nid)
        .map(|(_, l)| l.clone())
        .unwrap_or_else(|| "Select fiber device".to_string());

    ui.horizontal(|ui| {
        ui.label("Optical Device:");
        egui::ComboBox::from_id_salt("pon_cfg_node_sel")
            .selected_text(sel_label)
            .width(240.0)
            .show_ui(ui, |ui| {
                for (id, lbl) in fiber_nodes {
                    ui.selectable_value(&mut pro.pon_selected_node_id, Some(*id), lbl);
                }
            });
    });
    ui.add_space(6.0);

    section_card(ui, p, "OPTICAL TRANSCEIVER & AUTH", None, |ui| {
        if let Some(n) = lab.node_mut(nid) {
            egui::Grid::new("pon_set_grid").spacing([12.0, 8.0]).show(ui, |ui| {
                if n.kind == NodeKind::Splitter {
                    ui.label("Splitter Ratio:");
                    egui::ComboBox::from_id_salt("pon_spl_ratio")
                        .selected_text(format!("{} (-{:.1} dB)", n.pon.splitter_ratio, n.pon.splitter_loss_db()))
                        .show_ui(ui, |ui| {
                            for r in ["1:2", "1:4", "1:8", "1:16", "1:32", "1:64"] {
                                if ui.selectable_value(&mut n.pon.splitter_ratio, r.to_string(), r).changed() {
                                    *workspace_dirty = true;
                                }
                            }
                        });
                    ui.end_row();
                } else {
                    ui.label("Optical TX Power:");
                    if ui.add(egui::Slider::new(&mut n.pon.tx_power_dbm, -2.0..=9.0).suffix(" dBm")).changed() {
                        *workspace_dirty = true;
                    }
                    ui.end_row();

                    ui.label("Serial Number (SN):");
                    if ui.add(egui::TextEdit::singleline(&mut n.pon.serial_number).desired_width(190.0)).changed() {
                        *workspace_dirty = true;
                    }
                    ui.end_row();

                    ui.label("LOID / Auth:");
                    if ui.add(egui::TextEdit::singleline(&mut n.pon.loid).desired_width(190.0)).changed() {
                        *workspace_dirty = true;
                    }
                    ui.end_row();

                    if n.kind == NodeKind::Onu {
                        ui.label("ONU Mode:");
                        egui::ComboBox::from_id_salt(("pon_onu_mode", nid))
                            .selected_text(n.pon.onu_mode.label())
                            .width(230.0)
                            .show_ui(ui, |ui| {
                                for m in [PonOnuMode::Bridge, PonOnuMode::RouterPppoe] {
                                    if ui.selectable_value(&mut n.pon.onu_mode, m, m.label()).changed() {
                                        *workspace_dirty = true;
                                    }
                                }
                            });
                        ui.end_row();

                        ui.label("Power Adapter:");
                        if ui.checkbox(&mut n.pon.power_adapter_on, "Plugged in (uncheck to simulate Dying Gasp)").changed() {
                            *workspace_dirty = true;
                            *toast = Some(if n.pon.power_adapter_on {
                                format!("{} power adapter plugged in", n.name)
                            } else {
                                format!("{} sent Dying Gasp (power lost)", n.name)
                            });
                        }
                        ui.end_row();
                    }
                }
            });
        }
    });
}

fn render_pon_otdr_tab(
    ui: &mut egui::Ui,
    p: &ThemePalette,
    lab: &Lab,
    pro: &mut ProToolsUiState,
) {
    let paths = compute_pon_paths_for_lab(lab, pro.pon_otdr_wavelength);
    ui.horizontal_wrapped(|ui| {
        ui.label("Target ONU:");
        if pro.pon_otdr_onu_id.is_none() {
            pro.pon_otdr_onu_id = paths.first().map(|pt| pt.onu_id);
        }
        let cur_onu = pro
            .pon_otdr_onu_id
            .and_then(|id| paths.iter().find(|pt| pt.onu_id == id).map(|pt| format!("{} -> {}", pt.olt_name, pt.onu_name)))
            .unwrap_or_else(|| "No PON path".to_string());
        egui::ComboBox::from_id_salt("otdr_onu_sel")
            .selected_text(cur_onu)
            .width(180.0)
            .show_ui(ui, |ui| {
                for pt in &paths {
                    ui.selectable_value(&mut pro.pon_otdr_onu_id, Some(pt.onu_id), format!("{} -> {}", pt.olt_name, pt.onu_name));
                }
            });

        ui.label("Wavelength:");
        egui::ComboBox::from_id_salt("otdr_wl_sel")
            .selected_text(format!("{} nm", pro.pon_otdr_wavelength))
            .width(95.0)
            .show_ui(ui, |ui| {
                for wl in [1310u16, 1490, 1550, 1625, 1650] {
                    ui.selectable_value(&mut pro.pon_otdr_wavelength, wl, format!("{wl} nm"));
                }
            });

        ui.label("Pulse:");
        egui::ComboBox::from_id_salt("otdr_pw_sel")
            .selected_text(format!("{} ns", pro.pon_otdr_pulse_ns))
            .width(85.0)
            .show_ui(ui, |ui| {
                for pw in [10u16, 30, 100, 300, 1000] {
                    ui.selectable_value(&mut pro.pon_otdr_pulse_ns, pw, format!("{pw} ns"));
                }
            });
    });
    ui.add_space(6.0);

    let Some(path) = pro
        .pon_otdr_onu_id
        .and_then(|id| paths.iter().find(|pt| pt.onu_id == id))
        .or_else(|| paths.first())
    else {
        notice_banner(
            ui,
            p,
            "Connect an FTTH OLT -> Splitter -> FTTH ONU with fiber cables to run an OTDR trace.",
            p.warn,
        );
        return;
    };

    // Graphical OTDR Backscatter Trace Plot (dB vs Distance km)
    let plot_size = Vec2::new(ui.available_width().max(400.0), 205.0);
    let (rect, _) = ui.allocate_exact_size(plot_size, Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(8), Color32::from_rgb(0x09, 0x11, 0x1E));
    painter.rect_stroke(rect, CornerRadius::same(8), Stroke::new(1.0_f32, p.border_strong), egui::StrokeKind::Inside);

    let max_km = (path.total_km * 1.15).max(1.0);
    let max_db = 42.0_f32;
    let pad_l = 44.0_f32;
    let pad_b = 24.0_f32;
    let pad_t = 16.0_f32;
    let pad_r = 16.0_f32;
    let inner = Rect::from_min_max(
        Pos2::new(rect.min.x + pad_l, rect.min.y + pad_t),
        Pos2::new(rect.max.x - pad_r, rect.max.y - pad_b),
    );

    for i in 0..=4 {
        let frac = i as f32 / 4.0;
        let y = inner.min.y + inner.height() * frac;
        painter.line_segment(
            [Pos2::new(inner.min.x, y), Pos2::new(inner.max.x, y)],
            Stroke::new(0.8_f32, Color32::from_rgba_unmultiplied(148, 163, 184, 35)),
        );
        painter.text(
            Pos2::new(inner.min.x - 4.0, y),
            Align2::RIGHT_CENTER,
            format!("{:.0}dB", -frac * max_db),
            FontId::monospace(9.0),
            p.fg_dim,
        );
    }
    for i in 0..=4 {
        let frac = i as f32 / 4.0;
        let x = inner.min.x + inner.width() * frac;
        painter.line_segment(
            [Pos2::new(x, inner.min.y), Pos2::new(x, inner.max.y)],
            Stroke::new(0.8_f32, Color32::from_rgba_unmultiplied(148, 163, 184, 35)),
        );
        painter.text(
            Pos2::new(x, inner.max.y + 12.0),
            Align2::CENTER_CENTER,
            format!("{:.2}km", frac * max_km),
            FontId::monospace(9.0),
            p.fg_dim,
        );
    }

    let mut pts = Vec::with_capacity(145);
    let slope = fiber_slope_db_per_km(pro.pon_otdr_wavelength);
    let dead_zone_m = (pro.pon_otdr_pulse_ns as f32 * 0.12).clamp(1.2, 120.0);
    let spike_half_km = (dead_zone_m / 1000.0).max(max_km * 0.008);
    let dyn_range_db = match pro.pon_otdr_pulse_ns {
        0..=15 => 28.0_f32,
        16..=50 => 32.0_f32,
        51..=150 => 36.0_f32,
        151..=400 => 39.0_f32,
        _ => 42.0_f32,
    };
    let end_km = path.cut_at_km.unwrap_or(path.total_km);
    for s in 0..=140 {
        let d = (s as f32 / 140.0) * max_km;
        let noise = ((s as f32 * 13.7).sin() * 1.1) + ((s as f32 * 29.3).cos() * 0.4);
        let mut level_db = if d > end_km + spike_half_km {
            -dyn_range_db + noise
        } else {
            let mut loss = d * slope;
            for ev in &path.events {
                if d >= ev.distance_km && ev.distance_km <= end_km && !ev.label.contains("FIBER BREAK") {
                    loss += ev.loss_db;
                }
            }
            let mut v = -(loss.min(dyn_range_db));
            for ev in &path.events {
                if ev.reflection_db > 0.0 && (d - ev.distance_km).abs() <= spike_half_km {
                    v = (v + ev.reflection_db).min(0.0);
                }
            }
            v
        };
        level_db = level_db.clamp(-max_db, 0.0);
        let x = inner.min.x + (d / max_km) * inner.width();
        let y = inner.min.y + (-level_db / max_db) * inner.height();
        pts.push(Pos2::new(x, y));
    }
    painter.add(Shape::line(pts, Stroke::new(1.8_f32, Color32::from_rgb(0x38, 0xBD, 0xF8))));

    for ev in &path.events {
        if ev.distance_km > max_km {
            continue;
        }
        let x = inner.min.x + (ev.distance_km / max_km) * inner.width();
        let col = if ev.is_fault { p.danger } else { p.warn };
        painter.line_segment(
            [Pos2::new(x, inner.min.y), Pos2::new(x, inner.max.y)],
            Stroke::new(1.0_f32, p.tint(col, 110)),
        );
    }

    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        soft_badge(
            ui,
            p,
            &format!("Status: {}", path.state_label),
            if path.cut_at_km.is_some() { p.danger } else { p.accent },
        );
        soft_badge(
            ui,
            p,
            &format!(
                "{}nm Loss: -{:.1} dB · Dead Zone: {:.0}m · Range: {:.0} dB",
                path.otdr_wavelength_nm, path.otdr_loss_db, dead_zone_m, dyn_range_db
            ),
            p.info,
        );
        let vfl = if let Some(ckm) = path.cut_at_km {
            format!("VFL Red Laser Glow: FIBER BREAK at {:.0} m", ckm * 1000.0)
        } else {
            format!("VFL Red Laser: Visible cleanly at {} ({:.0} m)", path.onu_name, path.total_km * 1000.0)
        };
        ui.label(RichText::new(vfl).strong().color(if path.cut_at_km.is_some() { p.danger } else { p.info }));
    });

    ui.add_space(6.0);
    egui::Grid::new("otdr_events_tbl").striped(true).spacing([12.0, 4.0]).show(ui, |ui| {
        for h in ["Distance", "Event", "Loss", "Reflection"] {
            ui.label(RichText::new(h).size(10.5).strong().color(p.fg_dim));
        }
        ui.end_row();
        for ev in &path.events {
            ui.label(RichText::new(format!("{:.0} m", ev.distance_km * 1000.0)).monospace());
            ui.label(RichText::new(&ev.label).color(if ev.is_fault { p.danger } else { p.fg }));
            ui.label(RichText::new(format!("-{:.2} dB", ev.loss_db)).monospace());
            ui.label(if ev.reflection_db > 0.0 {
                format!("+{:.1} dB", ev.reflection_db)
            } else {
                "—".to_string()
            });
            ui.end_row();
        }
    });
}

fn render_fiber_link_modal(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &mut Lab,
    pro: &mut ProToolsUiState,
    workspace_dirty: &mut bool,
    toast: &mut Option<String>,
) {
    let Some(lid) = pro.fiber_modal_link_id else {
        return;
    };
    let mut open = true;
    let mut open_otdr = false;

    egui::Window::new("Optical Fiber Cable Properties")
        .id(egui::Id::new(("pro_fiber_modal", lid)))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(370.0);
            if let Some(link) = lab.link_mut(lid) {
                egui::Grid::new("fiber_cfg_grid").spacing([12.0, 8.0]).show(ui, |ui| {
                    ui.label("Fiber Length (km):");
                    if ui.add(egui::DragValue::new(&mut link.fiber_cfg.length_km).range(0.05..=40.0).speed(0.1)).changed() {
                        *workspace_dirty = true;
                    }
                    ui.end_row();

                    ui.label("Connector Pairs (0.3 dB):");
                    if ui.add(egui::DragValue::new(&mut link.fiber_cfg.connectors).range(0..=10)).changed() {
                        *workspace_dirty = true;
                    }
                    ui.end_row();

                    ui.label("Fusion Splices (0.05 dB):");
                    if ui.add(egui::DragValue::new(&mut link.fiber_cfg.splices).range(0..=20)).changed() {
                        *workspace_dirty = true;
                    }
                    ui.end_row();

                    ui.label("Tight Macro-bends:");
                    if ui.add(egui::DragValue::new(&mut link.fiber_cfg.tight_bends).range(0..=10)).changed() {
                        *workspace_dirty = true;
                    }
                    ui.end_row();
                });

                ui.add_space(6.0);
                if ui.checkbox(&mut link.fiber_cfg.bend_insensitive_g657, "Bend-insensitive drop cable (G.657.A2)").changed() {
                    *workspace_dirty = true;
                }
                if ui.checkbox(&mut link.fiber_cfg.dirty_connector, "Dirty connector (+1.8 dB loss + OTDR reflection spike)").changed() {
                    *workspace_dirty = true;
                }

                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!(
                        "Estimated Cable Loss: -{:.2} dB @ 1310 nm  |  -{:.2} dB @ 1550 nm",
                        link.fiber_cfg.total_loss_db(1310),
                        link.fiber_cfg.total_loss_db(1550)
                    ))
                    .monospace()
                    .size(11.5)
                    .color(p.readable_accent(p.info)),
                );

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if primary_button(ui, p, "Open OTDR Trace").clicked() {
                        open_otdr = true;
                    }
                    if link.up {
                        if danger_button(ui, p, "Cut Fiber").clicked() {
                            link.up = false;
                            *workspace_dirty = true;
                            *toast = Some("Simulated fiber cut (LOS) — inspect with OTDR!".to_string());
                        }
                    } else if primary_button(ui, p, "Repair Fiber").clicked() {
                        link.up = true;
                        *workspace_dirty = true;
                        *toast = Some("Fiber spliced & repaired".to_string());
                    }
                });
            }
        });

    if open_otdr {
        pro.open_pon_otdr(None);
        open = false;
    }
    if !open {
        pro.fiber_modal_link_id = None;
    }
}

fn render_nmap_window(
    ctx: &egui::Context,
    p: &ThemePalette,
    lab: &Lab,
    nmap: &mut NmapProState,
) {
    if !nmap.open {
        return;
    }
    let mut open = nmap.open;
    let src_name = nmap
        .source_node_id
        .and_then(|id| lab.node(id).map(|n| n.name.clone()))
        .unwrap_or_else(|| "Lab Scanner".to_string());

    // Collect lab subnets & device target chips
    let mut subnets: Vec<String> = Vec::new();
    let mut seen_nets: HashSet<String> = HashSet::new();
    let mut devices: Vec<(String, String)> = Vec::new();
    for n in &lab.nodes {
        if let Some(cidr_str) = n.interfaces.first().and_then(|i| i.ip_cidr.as_deref()) {
            if let Some(c) = Ipv4Cidr::parse(cidr_str) {
                let net = format!("{}/{}", format_ipv4(c.network()), c.prefix);
                if seen_nets.insert(net.clone()) {
                    subnets.push(net);
                }
            }
        }
        if let Some(ip) = n.first_ip() {
            devices.push((n.name.clone(), ip));
        }
    }

    egui::Window::new(format!("Nmap Security Scanner — {src_name}"))
        .id(egui::Id::new("pro_nmap_win"))
        .open(&mut open)
        .collapsible(false)
        .default_size([780.0, 500.0])
        .min_width(620.0)
        .resizable(true)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                soft_badge(ui, p, "NMAP SCANNER", p.primary);
                ui.label(
                    RichText::new(if lab.mode == LabMode::Simulation {
                        "ACL-aware lab topology port audit (honors Firewall rules)."
                    } else {
                        "Real VM / Docker topology audit — run real 'nmap' in a Kali/Ubuntu terminal for live packet scans."
                    })
                    .size(11.5)
                    .color(p.fg_muted),
                );
            });
            ui.separator();

            ui.columns(2, |cols| {
                // Left column: Categorized Ready Scans
                cols[0].label(RichText::new("READY SCANS").size(10.5).strong().color(p.fg_dim));
                egui::ScrollArea::vertical().id_salt("nmap_presets_scroll").max_height(410.0).show(&mut cols[0], |ui| {
                    let mut last_group = "";
                    for pr in NMAP_PRESETS {
                        if pr.group != last_group {
                            last_group = pr.group;
                            let gcol = match pr.group {
                                "Find hosts" => p.primary,
                                "Ports" => p.accent,
                                "Services & systems" => p.violet,
                                _ => p.warn,
                            };
                            ui.add_space(4.0);
                            ui.label(RichText::new(pr.group.to_uppercase()).size(10.0).strong().color(gcol));
                        }
                        let selected = nmap.selected_options == pr.options;
                        let resp = egui::Frame::new()
                            .fill(if selected { p.tint(p.primary, 26) } else { p.bg_elev_2 })
                            .stroke(Stroke::new(1.0_f32, if selected { p.primary } else { p.border }))
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(Margin::symmetric(8, 5))
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.label(RichText::new(pr.label).strong().size(12.0));
                                ui.label(RichText::new(pr.explain).size(10.5).color(p.fg_dim));
                                ui.label(
                                    RichText::new(format!("nmap {}", pr.options))
                                        .monospace()
                                        .size(10.5)
                                        .color(p.readable_accent(p.info)),
                                );
                            })
                            .response
                            .interact(Sense::click());
                        if resp.clicked() {
                            nmap.selected_options = pr.options.to_string();
                            nmap.explain_text = pr.explain.to_string();
                            nmap.command_line = format!("nmap {} {}", nmap.selected_options, nmap.target_input).trim().to_string();
                        }
                    }
                });

                // Right column: Target chips + Command + Coloured Nmap Output
                cols[1].label(RichText::new("TARGETS (CLICK TO SELECT)").size(10.5).strong().color(p.fg_dim));
                cols[1].horizontal_wrapped(|ui| {
                    for net in &subnets {
                        if subtle_button(ui, p, net, nmap.target_input == *net).clicked() {
                            nmap.target_input = net.clone();
                            nmap.command_line = format!("nmap {} {}", nmap.selected_options, nmap.target_input).trim().to_string();
                        }
                    }
                    for (nm, ip) in &devices {
                        let lbl = format!("{nm} ({ip})");
                        if subtle_button(ui, p, &lbl, nmap.target_input == *ip).clicked() {
                            nmap.target_input = ip.clone();
                            nmap.command_line = format!("nmap {} {}", nmap.selected_options, nmap.target_input).trim().to_string();
                        }
                    }
                    if subnets.is_empty() && devices.is_empty() {
                        ui.label(RichText::new("Assign IPv4 addresses to devices (or type a device name) to scan.").size(11.0).color(p.fg_dim));
                    }
                });

                cols[1].add_space(6.0);
                let mut trigger_run = false;
                cols[1].horizontal(|ui| {
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut nmap.command_line)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(ui.available_width() - 68.0),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        trigger_run = true;
                    }
                    if primary_button(ui, p, "Run").clicked() {
                        trigger_run = true;
                    }
                });
                if trigger_run {
                    let (lines, sums) = run_lab_nmap_scan(lab, nmap.source_node_id, &nmap.command_line);
                    nmap.output_lines = lines;
                    nmap.host_summaries = sums;
                }

                cols[1].label(RichText::new(&nmap.explain_text).size(11.0).color(p.fg_dim));

                // Parsed Host Summary Badges
                if !nmap.host_summaries.is_empty() {
                    cols[1].add_space(4.0);
                    cols[1].horizontal_wrapped(|ui| {
                        for h in &nmap.host_summaries {
                            egui::Frame::new()
                                .fill(p.bg_elev_2)
                                .stroke(Stroke::new(1.0_f32, p.border))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::symmetric(8, 5))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(&h.label)
                                            .monospace()
                                            .strong()
                                            .size(11.0)
                                            .color(p.readable_accent(p.primary)),
                                    );
                                    if h.open_ports.is_empty() {
                                        ui.label(RichText::new("Host Up").size(10.0).color(p.readable_accent(p.accent)));
                                    } else {
                                        ui.label(
                                            RichText::new(h.open_ports.join(" · "))
                                                .monospace()
                                                .size(10.0)
                                                .color(p.readable_accent(p.accent)),
                                        );
                                    }
                                });
                        }
                    });
                }

                cols[1].add_space(6.0);
                egui::Frame::new()
                    .fill(Color32::from_rgb(0x0B, 0x0F, 0x17))
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(10))
                    .show(&mut cols[1], |ui| {
                        egui::ScrollArea::vertical().id_salt("nmap_out_scroll").max_height(250.0).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            if nmap.output_lines.is_empty() {
                                ui.label(RichText::new("Ready — select a scan preset and target, then press Run.").monospace().size(11.5).color(p.fg_dim));
                            } else {
                                for line in &nmap.output_lines {
                                    let col = if line.starts_with("Nmap scan report") {
                                        Color32::from_rgb(0x60, 0xA5, 0xFA)
                                    } else if line.contains(" open ") {
                                        Color32::from_rgb(0x4A, 0xDE, 0x80)
                                    } else if line.contains(" filtered ") || line.contains("security-hint") {
                                        Color32::from_rgb(0xFB, 0xBF, 0x24)
                                    } else {
                                        Color32::from_rgb(0xD7, 0xDD, 0xE8)
                                    };
                                    ui.label(RichText::new(line).monospace().size(11.5).color(col));
                                }
                            }
                        });
                    });
            });
        });
    nmap.open = open;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rf_wall_attenuates_wifi_signal_realistically() {
        let mut cfg = RfLabConfig { enabled: true, ..Default::default() };
        let tx_rf = RfNodeConfig { radio_enabled: true, band: RfBand::Band5, tx_power_dbm: 20.0, ..Default::default() };
        let open_sig = compute_rf_signal_between_floors(&cfg, Pos2::new(0.0, 0.0), &tx_rf, 0, Pos2::new(200.0, 0.0), None, 0);

        cfg.walls.push(RfWall {
            id: 1,
            x1: 100.0,
            y1: -50.0,
            x2: 100.0,
            y2: 50.0,
            material: RfWallMaterial::Concrete,
            floor: 0,
        });
        let walled_sig = compute_rf_signal_between_floors(&cfg, Pos2::new(0.0, 0.0), &tx_rf, 0, Pos2::new(200.0, 0.0), None, 0);
        assert_eq!(walled_sig.walls_crossed, 1);
        assert!(walled_sig.dbm < open_sig.dbm - 12.0);
    }

    #[test]
    fn rf_walls_are_isolated_per_floor_and_respect_vertical_slices() {
        let mut cfg = RfLabConfig::default();
        cfg.walls.push(RfWall {
            id: 1,
            x1: 100.0,
            y1: -80.0,
            x2: 100.0,
            y2: 80.0,
            material: RfWallMaterial::Concrete,
            floor: 0,
        });
        let tx_rf = RfNodeConfig::default();
        let a = Pos2::new(0.0, 0.0);
        let b = Pos2::new(200.0, 0.0);

        // Same floor 0 hits the concrete wall on floor 0
        let f0 = compute_rf_signal_between_floors(&cfg, a, &tx_rf, 0, b, None, 0);
        assert_eq!(f0.walls_crossed, 1);

        // Same floor 1 must COMPLETELY ignore the wall sitting on floor 0
        let f1 = compute_rf_signal_between_floors(&cfg, a, &tx_rf, 1, b, None, 1);
        assert_eq!(f1.walls_crossed, 0);
        assert!(f1.wall_loss_db.abs() < 0.01);
        assert!(f1.dbm > f0.dbm + 10.0);

        // Multi-floor ray from floor 1 to floor 2 must ignore floor 0 wall completely
        let f1_to_f2 = compute_rf_signal_between_floors(&cfg, a, &tx_rf, 1, b, None, 2);
        // Only the single floor slab crossing counts (no horizontal wall on floor 0!)
        assert_eq!(f1_to_f2.walls_crossed, 1);

        // A wall near TX on floor 0 (x=40, t=0.2 < 0.5) DOES intersect ray from floor 0 -> floor 1
        cfg.walls[0].x1 = 40.0;
        cfg.walls[0].x2 = 40.0;
        let f0_to_f1_hit = compute_rf_signal_between_floors(&cfg, a, &tx_rf, 0, b, None, 1);
        assert_eq!(f0_to_f1_hit.walls_crossed, 2); // 1 horizontal concrete wall on F0 + 1 floor slab
    }

    #[test]
    fn ftth_pon_budget_and_otdr_detect_fiber_cut() {
        let mut lab = Lab::empty("pon-test".into(), "FTTH Test".into(), String::new());
        let olt = lab.add_node("OLT1".into(), NodeKind::Olt, 0.0, 0.0, 4, 256, 1);
        let spl = lab.add_node("SPL1".into(), NodeKind::Splitter, 200.0, 0.0, 4, 0, 1);
        let onu = lab.add_node("ONU1".into(), NodeKind::Onu, 400.0, 0.0, 2, 64, 1);
        let l1 = lab.add_link(olt, "pon1".into(), spl, "opt1".into()).unwrap();
        let _l2 = lab.add_link(spl, "opt2".into(), onu, "lan1".into()).unwrap();
        lab.start_all();

        let paths = compute_pon_paths_for_lab(&lab, 1490);
        assert_eq!(paths.len(), 1);
        assert!(paths[0].onu_rx_dbm.is_some());
        assert!(paths[0].state_label.starts_with("Online"));

        // Cut fiber link -> OTDR detects break distance & LOS!
        lab.link_mut(l1).unwrap().up = false;
        let broken = compute_pon_paths_for_lab(&lab, 1650);
        assert!(broken[0].cut_at_km.is_some());
        assert!(broken[0].state_label.contains("LOS"));
    }

    #[test]
    fn nmap_discovers_router_and_office_printer_ports() {
        let mut lab = Lab::empty("sec-test".into(), "Pentest".into(), String::new());
        let r1 = lab.add_node("R1".into(), NodeKind::Router, 0.0, 0.0, 4, 256, 1);
        let prn = lab.add_node("PRN1".into(), NodeKind::Printer, 200.0, 0.0, 1, 64, 1);
        lab.node_mut(r1).unwrap().set_ip("ether1", "192.168.10.1/24");
        lab.node_mut(prn).unwrap().set_ip("eth1", "192.168.10.50/24");
        lab.add_link(r1, "ether1".into(), prn, "eth1".into());
        lab.start_all();

        let (lines, sums) = run_lab_nmap_scan(&lab, Some(r1), "nmap -A 192.168.10.0/24");
        assert_eq!(sums.len(), 2);
        assert!(lines.iter().any(|l| l.contains("9100/tcp") && l.contains("jetdirect")));
        assert!(lines.iter().any(|l| l.contains("8291/tcp") && l.contains("winbox")));

        // Verify -p filters ports strictly and missing target after -p returns an error
        let (p_lines, _) = run_lab_nmap_scan(&lab, Some(r1), "nmap -p 9100 192.168.10.50");
        assert!(p_lines.iter().any(|l| l.contains("9100/tcp")));
        assert!(!p_lines.iter().any(|l| l.contains("80/tcp")));

        let (err_lines, _) = run_lab_nmap_scan(&lab, Some(r1), "nmap -p 80,443");
        assert!(err_lines.iter().any(|l| l.starts_with("Error:")));

        // Blocking TCP/9100 on PRN1 via Firewall ACL must report 9100/tcp as `filtered` while 80/tcp stays `open`
        lab.node_mut(prn).unwrap().firewall_rules.push(FirewallRule {
            id: 1,
            enabled: true,
            action: FirewallAction::Deny,
            protocol: FirewallProto::Tcp,
            src_cidr: None,
            dst_cidr: None,
            dst_port: Some(9100),
            comment: "Block JetDirect".into(),
        });
        let (acl_lines, _) = run_lab_nmap_scan(&lab, Some(r1), "nmap -p 80,9100 192.168.10.50");
        assert!(acl_lines.iter().any(|l| l.contains("9100/tcp") && l.contains("filtered")));
        assert!(acl_lines.iter().any(|l| l.contains("80/tcp") && l.contains("open")));
    }
}
