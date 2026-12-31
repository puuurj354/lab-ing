//! Pure FTTH / GPON Optical Power Budget, OLT OMCI Gate, and OTDR Trace Engine (headless domain physics).

use crate::domain::model::{Lab, Node, NodeKind, NodeState};
use std::collections::VecDeque;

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

/// Returns fiber attenuation slope in dB/km for standard GPON/OTDR wavelengths.
pub fn fiber_slope_db_per_km(wavelength_nm: u16) -> f32 {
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

        while let Some((cur, visited, dist_km, down_loss, up_loss, otdr_loss, cut_km, events)) =
            queue.pop_front()
        {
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
                let Some(next_node) = lab.node(next_id) else {
                    continue;
                };
                if !matches!(next_node.kind, NodeKind::Splitter | NodeKind::Onu) {
                    continue;
                }

                let mut next_vis = visited.clone();
                next_vis.push(next_id);
                let mut next_events = events.clone();

                let seg_km = link.fiber_cfg.length_km.max(0.05);
                let seg_down = link.fiber_cfg.total_loss_db(1490);
                let seg_up = link.fiber_cfg.total_loss_db(1310);
                let seg_otdr = link.fiber_cfg.total_loss_db(wavelength_nm);

                if link.fiber_cfg.connectors > 0 {
                    let conn_loss = link.fiber_cfg.connectors as f32 * 0.30;
                    next_events.push(OtdrEvent {
                        distance_km: dist_km + seg_km * 0.08,
                        label: format!(
                            "Connectors x{} (-{conn_loss:.2} dB)",
                            link.fiber_cfg.connectors
                        ),
                        loss_db: conn_loss,
                        reflection_db: 1.4,
                        is_fault: false,
                    });
                }
                if link.fiber_cfg.splices > 0 {
                    let sp_loss = link.fiber_cfg.splices as f32 * 0.05;
                    next_events.push(OtdrEvent {
                        distance_km: dist_km + seg_km * 0.35,
                        label: format!(
                            "Fusion Splices x{} (-{sp_loss:.2} dB)",
                            link.fiber_cfg.splices
                        ),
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
                        label: format!(
                            "Macro-bend x{} ({bl:.1} dB @ {wavelength_nm}nm)",
                            link.fiber_cfg.tight_bends
                        ),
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
                        label: format!(
                            "{} Splitter {} (-{spl_loss:.1} dB)",
                            next_node.name, next_node.pon.splitter_ratio
                        ),
                        loss_db: spl_loss,
                        reflection_db: 1.2,
                        is_fault: false,
                    });
                    queue.push_back((
                        next_id,
                        next_vis,
                        new_dist,
                        new_down,
                        new_up,
                        new_otdr,
                        next_cut,
                        next_events,
                    ));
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
                    let service_vlan = prov
                        .and_then(|pr| pr.service_vlan)
                        .or(next_node.pon.lan_vlan);
                    let vlan_tagged_lan = prov.map(|pr| pr.vlan_tagged_lan).unwrap_or(false);
                    let line_profile = prov
                        .map(|pr| pr.line_profile.clone())
                        .unwrap_or_else(|| "default-1G".to_string());
                    let rate_limit_mbps =
                        prov.map(|pr| pr.rate_limit_mbps.max(1)).unwrap_or(1000);
                    let ont_id = prov.map(|pr| pr.ont_id);
                    let onu_pon_port_idx = next_node
                        .interfaces
                        .iter()
                        .position(|i| i.name == next_in_port);

                    let (onu_rx, olt_rx, optical_ok, state_label) = if next_cut.is_some() {
                        (None, None, false, "LOS (Fiber Cut)".to_string())
                    } else if !next_node.pon.power_adapter_on {
                        (None, None, false, "Dying Gasp (Power Off)".to_string())
                    } else if olt.state != NodeState::Running
                        || next_node.state != NodeState::Running
                    {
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
