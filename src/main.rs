mod app;
mod domain;
mod infra;
mod ui;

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

/// Procedurally rasterizes the Lab-ing SVG emblem (`assets/lab-ing.svg`) into a 64x64 RGBA
/// `egui::IconData` window icon with zero external runtime asset lookups.
fn build_app_icon() -> egui::IconData {
    const SIZE: usize = 64;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];

    let lerp = |a: f32, b: f32, t: f32| a + (b - a) * t.clamp(0.0, 1.0);
    let lerp_rgb = |c0: [f32; 3], c1: [f32; 3], t: f32| -> [f32; 3] {
        [lerp(c0[0], c1[0], t), lerp(c0[1], c1[1], t), lerp(c0[2], c1[2], t)]
    };
    let blend = |dst: [f32; 4], src: [f32; 3], alpha: f32| -> [f32; 4] {
        let a = alpha.clamp(0.0, 1.0);
        let out_a = a + dst[3] * (1.0 - a);
        if out_a <= 1e-6 {
            return [0.0; 4];
        }
        [
            (src[0] * a + dst[0] * dst[3] * (1.0 - a)) / out_a,
            (src[1] * a + dst[1] * dst[3] * (1.0 - a)) / out_a,
            (src[2] * a + dst[2] * dst[3] * (1.0 - a)) / out_a,
            out_a,
        ]
    };
    let dist_seg = |px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32| -> f32 {
        let abx = bx - ax;
        let aby = by - ay;
        let denom = (abx * abx + aby * aby).max(1e-6);
        let t = (((px - ax) * abx + (py - ay) * aby) / denom).clamp(0.0, 1.0);
        let cx = ax + abx * t;
        let cy = ay + aby * t;
        ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
    };
    let sd_rounded_box = |px: f32, py: f32, cx: f32, cy: f32, hx: f32, hy: f32, r: f32| -> f32 {
        let qx = (px - cx).abs() - (hx - r);
        let qy = (py - cy).abs() - (hy - r);
        let out_d = qx.max(0.0).hypot(qy.max(0.0));
        let in_d = qx.max(qy).min(0.0);
        out_d + in_d - r
    };

    // Colors matched to `assets/lab-ing.svg` (128x128 viewBox mapped into 64x64)
    let bg0 = [15.0, 23.0, 42.0];     // #0F172A
    let bg1 = [30.0, 41.0, 59.0];     // #1E293B
    let border = [51.0, 65.0, 85.0];  // #334155
    let sky = [56.0, 189.0, 248.0];   // #38BDF8
    let indigo = [99.0, 102.0, 241.0];// #6366F1
    let violet = [129.0, 140.0, 248.0];// #818CF8
    let emerald = [16.0, 185.0, 129.0];// #10B981
    let white = [248.0, 250.0, 252.0];// #F8FAFC

    let nodes: [(f32, f32, f32, f32, [f32; 3]); 3] = [
        (64.0, 34.0, 13.0, 4.5, sky),
        (34.0, 88.0, 12.0, 4.0, violet),
        (94.0, 88.0, 12.0, 4.0, emerald),
    ];

    for y in 0..SIZE {
        for x in 0..SIZE {
            // 2x2 supersampling in 128x128 SVG coordinates for crisp anti-aliased edges
            let mut acc = [0.0f32; 4];
            for sy in 0..2 {
                for sx in 0..2 {
                    let px = (x as f32 + 0.25 + 0.5 * sx as f32) * 2.0;
                    let py = (y as f32 + 0.25 + 0.5 * sy as f32) * 2.0;
                    let mut col = [0.0f32; 4];

                    // Rounded background + 3px border
                    let sd = sd_rounded_box(px, py, 64.0, 64.0, 58.0, 58.0, 26.0);
                    let diag_t = ((px + py) / 256.0).clamp(0.0, 1.0);
                    let bg_cov = (0.75 - sd).clamp(0.0, 1.0);
                    if bg_cov > 0.0 {
                        col = blend(col, lerp_rgb(bg0, bg1, diag_t), bg_cov);
                    }
                    let stroke_cov = (1.5 - (sd + 1.5).abs()).clamp(0.0, 1.0);
                    if stroke_cov > 0.0 {
                        col = blend(col, border, stroke_cov);
                    }

                    // Network links
                    let d_left = dist_seg(px, py, 64.0, 34.0, 34.0, 88.0);
                    let d_right = dist_seg(px, py, 64.0, 34.0, 94.0, 88.0);
                    let d_base = dist_seg(px, py, 34.0, 88.0, 94.0, 88.0);
                    let accent = lerp_rgb(sky, indigo, diag_t);
                    col = blend(col, accent, (3.5 - d_left).clamp(0.0, 1.0));
                    col = blend(col, accent, (3.5 - d_right).clamp(0.0, 1.0));
                    col = blend(col, emerald, (3.0 - d_base).clamp(0.0, 1.0));

                    // Topology nodes with dark ring and bright core
                    for &(nx, ny, r_outer, r_inner, n_rgb) in &nodes {
                        let d = (px - nx).hypot(py - ny);
                        col = blend(col, bg0, (r_outer + 2.5 - d).clamp(0.0, 1.0));
                        col = blend(col, n_rgb, (r_outer - d).clamp(0.0, 1.0));
                        col = blend(col, white, (r_inner - d).clamp(0.0, 1.0));
                    }

                    for i in 0..4 {
                        acc[i] += col[i] * 0.25;
                    }
                }
            }
            let idx = (y * SIZE + x) * 4;
            rgba[idx] = acc[0].round().clamp(0.0, 255.0) as u8;
            rgba[idx + 1] = acc[1].round().clamp(0.0, 255.0) as u8;
            rgba[idx + 2] = acc[2].round().clamp(0.0, 255.0) as u8;
            rgba[idx + 3] = (acc[3] * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }

    egui::IconData {
        rgba,
        width: SIZE as u32,
        height: SIZE as u32,
    }
}

fn main() -> eframe::Result<()> {
    let (screenshot_path, start_qemu_canvas, show_login_screen) = parse_cli_args();
    let is_screenshot = screenshot_path.is_some();

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Lab-ing — Interactive Network Laboratory")
        .with_app_id("lab-ing")
        .with_icon(build_app_icon())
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
