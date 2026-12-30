mod accounts;
mod app;
mod canvas;
mod catalog_data;
mod catalog_pack;
mod catalog_page;
mod docker_engine;
mod inspector;
mod model;
mod net_tools;
mod office_engine;
mod office_panel;
mod pages;
mod pcap_capture;
mod pro_tools;
mod proxmox_panel;
mod qemu_engine;
mod sim;
mod sim_advanced_ui;
mod theme;
mod ticket_window;
mod traffic_gen;
mod ui_kit;
mod view_3d;

use app::LabingApp;
use std::path::PathBuf;

fn parse_cli_args() -> (Option<PathBuf>, bool, bool) {
    let mut screenshot = None;
    let mut start_qemu_canvas = false;
    let mut show_login_screen = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--screenshot" {
            if let Some(path) = args.next() {
                screenshot = Some(PathBuf::from(path));
            }
        } else if let Some(path) = arg.strip_prefix("--screenshot=") {
            if !path.is_empty() {
                screenshot = Some(PathBuf::from(path));
            }
        } else if arg == "--real-canvas" {
            start_qemu_canvas = true;
        } else if arg == "--login-screen" {
            show_login_screen = true;
        }
    }
    (screenshot, start_qemu_canvas, show_login_screen)
}

fn main() -> eframe::Result<()> {
    let (screenshot_path, start_qemu_canvas, show_login_screen) = parse_cli_args();
    let is_screenshot = screenshot_path.is_some();

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Lab-ing — Interactive Network Laboratory")
        .with_inner_size([1320.0, 820.0])
        .with_min_inner_size([920.0, 600.0]);

    if is_screenshot {
        viewport = viewport.with_active(false);
        #[cfg(target_os = "windows")]
        {
            viewport = viewport.with_window_level(egui::WindowLevel::AlwaysOnBottom);
        }
    }

    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    #[cfg(target_os = "macos")]
    if is_screenshot {
        use winit::platform::macos::EventLoopBuilderExtMacOS;
        options.event_loop_builder = Some(Box::new(|builder| {
            builder.with_activate_ignoring_other_apps(false);
        }));
    }

    eframe::run_native(
        "Lab-ing",
        options,
        Box::new(move |cc| Ok(Box::new(LabingApp::new(cc, screenshot_path, start_qemu_canvas, show_login_screen)))),
    )
}
