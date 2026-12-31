//! Built-in Traffic Generator & Throughput Benchmark (`iperf3` & Virtual File Download Lab).
//!
//! Pure transport/path physics live in `crate::domain::physics::throughput`, while this UI package
//! manages benchmark execution state (`state`), synthetic Ethernet frame generation (`frames`),
//! the `iperf3` benchmark & history UI (`ui_iperf`), and the zero-disk download lab (`ui_download`).

mod frames;
mod state;
#[cfg(test)]
mod tests;
mod ui_download;
mod ui_iperf;

pub use state::{TrafficGenState, TrafficTab};
pub use ui_iperf::render_traffic_gen_window;
