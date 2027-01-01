//! Headless egui helpers: render UI code without a window or GPU to catch panics and layout regressions.

/// Runs `build` for `frames` frames in a `width` x `height` screen and returns the area egui used
/// on the last frame. Several frames are run because egui settles widget sizes after the first.
pub fn run_frames(width: f32, height: f32, frames: usize, mut build: impl FnMut(&egui::Context)) -> egui::Rect {
    let ctx = egui::Context::default();
    let mut used = egui::Rect::NOTHING;
    for frame in 0..frames.max(1) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, height))),
            time: Some(frame as f64 * 0.016),
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| build(ctx));
        used = ctx.used_rect();
    }
    used
}
