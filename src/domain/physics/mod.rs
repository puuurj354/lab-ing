//! Pure Domain Physics & Network Telemetry Engines (headless, zero GUI / OS dependencies):
//! - `rf`: 3D Wi-Fi & RF propagation, wall ray-casting, floor slab attenuation, 802.11 MCS link budget
//! - `pon`: FTTH / GPON optical power budget, OLT OMCI provisioning gate, and OTDR event synthesis
//! - `throughput`: End-to-end path telemetry, BDP, TCP (CUBIC/BBR/Reno) & UDP queue-overflow physics

pub mod pon;
pub mod rf;
pub mod throughput;

pub use pon::*;
pub use rf::*;
pub use throughput::*;
