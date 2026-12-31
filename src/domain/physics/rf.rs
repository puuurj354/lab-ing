//! Pure 3D Wi-Fi & RF Propagation Engine (headless domain physics, zero GUI dependencies).

use crate::domain::model::{
    Lab, Link, Node, NodeKind, RfAntennaType, RfBand, RfLabConfig, RfNodeConfig, RfWall, NODE_H,
    NODE_W,
};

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

/// Returns the intersection parameter `t` in `[0.0, 1.0]` along segment `a -> b` when it crosses
/// segment `c -> d`, or `None` if parallel/non-intersecting.
fn segment_intersection_t(
    a: (f32, f32),
    b: (f32, f32),
    c: (f32, f32),
    d: (f32, f32),
) -> Option<f32> {
    let rx = b.0 - a.0;
    let ry = b.1 - a.1;
    let sx = d.0 - c.0;
    let sy = d.1 - c.1;
    let denom = rx * sy - ry * sx;
    if denom.abs() < 1e-6 {
        return None;
    }
    let cax = c.0 - a.0;
    let cay = c.1 - a.1;
    let t = (cax * sy - cay * sx) / denom;
    let u = (cax * ry - cay * rx) / denom;
    if (0.0..=1.0).contains(&t) && (0.0..=1.0).contains(&u) {
        Some(t)
    } else {
        None
    }
}

/// Returns whether an RF wall on `w.floor` intersects a 3D radio ray between
/// `(tx_pos, tx_floor)` and `(rx_pos, rx_floor)`.
/// Walls on floors outside `[min(tx_floor, rx_floor), max(tx_floor, rx_floor)]` never attenuate.
fn wall_blocks_ray(
    w: &RfWall,
    tx_pos: (f32, f32),
    tx_floor: u8,
    rx_pos: (f32, f32),
    rx_floor: u8,
) -> bool {
    let lo = tx_floor.min(rx_floor);
    let hi = tx_floor.max(rx_floor);
    if w.floor < lo || w.floor > hi {
        return false;
    }
    let Some(t) = segment_intersection_t(tx_pos, rx_pos, (w.x1, w.y1), (w.x2, w.y2)) else {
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
        (10.0 * rf_cfg.path_loss_exp * (dist_3d.max(1.0) / budget.distance_m.max(1.0)).log10())
            .max(0.0);
    budget.distance_m = dist_3d;
    budget.wall_loss_db += slab_loss;
    budget.walls_crossed += floor_diff as usize;
    budget.dbm = (budget.dbm - slab_loss - extra_dist_loss).clamp(-115.0, -20.0);
    refresh_budget_mcs(budget, band);
}

fn bearing_deg(a: (f32, f32), b: (f32, f32)) -> f32 {
    ((b.1 - a.1).atan2(b.0 - a.0).to_degrees() + 360.0) % 360.0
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

/// Computes full 3D RF link budget between `(tx_xy, tx_floor)` and `(rx_xy, rx_floor)`,
/// counting only RF obstacle walls intersecting the ray on traversed floors plus inter-floor slab loss.
pub fn compute_rf_signal_between_floors_xy(
    rf_cfg: &RfLabConfig,
    tx_pos: (f32, f32),
    tx_rf: &RfNodeConfig,
    tx_floor: u8,
    rx_pos: (f32, f32),
    rx_rf: Option<&RfNodeConfig>,
    rx_floor: u8,
) -> RfLinkBudget {
    let band = tx_rf.band;
    let dx = rx_pos.0 - tx_pos.0;
    let dy = rx_pos.1 - tx_pos.1;
    let dist_px = (dx * dx + dy * dy).sqrt();
    let dist_m = (dist_px * rf_cfg.scale_m_per_100px / 100.0).max(0.5);

    let pl = 20.0 * band.freq_mhz().log10() - 27.55
        + 10.0 * rf_cfg.path_loss_exp * dist_m.max(1.0).log10();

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
        2.0
    };

    let system_loss = 2.0_f32;
    let dbm =
        (tx_rf.tx_power_dbm + tx_gain + rx_gain - pl - wall_loss - system_loss).clamp(-115.0, -20.0);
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

    let is_wired_uplink = |other: NodeKind| {
        matches!(
            other,
            NodeKind::Router
                | NodeKind::Switch
                | NodeKind::Firewall
                | NodeKind::Hub
                | NodeKind::Internet
        )
    };
    let wireless_pair: Option<(&Node, &Node)> =
        if na.kind == NodeKind::WifiAp && !is_wired_uplink(nb.kind) {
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

    let tx_pos = (tx.x + NODE_W * 0.5, tx.y + NODE_H * 0.5);
    let rx_pos = (rx.x + NODE_W * 0.5, rx.y + NODE_H * 0.5);
    let rx_rf = if rx.rf.radio_enabled { Some(&rx.rf) } else { None };
    let budget = compute_rf_signal_between_floors_xy(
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
