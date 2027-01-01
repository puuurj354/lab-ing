//! Ctrl+K command palette: ranked search over devices and workspace commands.
//!
//! Ranking is a pure function (`rank_entries`) so it is unit-tested without any window.

use crate::ui::theme::ThemePalette;
use egui::{Align2, Key, Modifiers, RichText, Sense, Stroke, Vec2};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaletteCommand {
    GoTopology,
    GoCatalog,
    GoBulk,
    GoLabs,
    GoRuntime,
    GoImages,
    GoSnapshots,
    GoProfile,
    GoSettings,
    AddDevice,
    ToggleLab,
    TakeSnapshot,
    FitTopology,
    ToggleInspector,
    ToggleConsole,
    SwitchToSimulation,
    SwitchToRealVm,
    ToggleTheme,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaletteChoice {
    Command(PaletteCommand),
    Device(u32),
}

#[derive(Debug, Clone)]
pub struct PaletteEntry {
    pub title: String,
    pub detail: String,
    pub keywords: String,
    pub choice: PaletteChoice,
}

impl PaletteEntry {
    pub fn command(title: &str, detail: &str, keywords: &str, cmd: PaletteCommand) -> Self {
        Self {
            title: title.into(),
            detail: detail.into(),
            keywords: keywords.into(),
            choice: PaletteChoice::Command(cmd),
        }
    }
}

#[derive(Default)]
pub struct CommandPaletteState {
    pub open: bool,
    pub query: String,
    pub selected: usize,
    focus_input: bool,
}

impl CommandPaletteState {
    pub fn toggle(&mut self) {
        if self.open {
            self.close();
        } else {
            self.open = true;
            self.query.clear();
            self.selected = 0;
            self.focus_input = true;
        }
    }

    pub fn close(&mut self) {
        self.open = false;
        self.query.clear();
        self.selected = 0;
    }
}

/// Score of one query token against an entry; lower is better, `None` means no match.
fn token_score(entry: &PaletteEntry, token: &str) -> Option<u32> {
    let title = entry.title.to_lowercase();
    if title.starts_with(token) {
        return Some(0);
    }
    let word_start = title
        .match_indices(token)
        .any(|(i, _)| i == 0 || !title[..i].chars().next_back().is_some_and(|c| c.is_alphanumeric()));
    if word_start {
        return Some(1);
    }
    if title.contains(token) {
        return Some(2);
    }
    if entry.keywords.to_lowercase().contains(token) || entry.detail.to_lowercase().contains(token) {
        return Some(4);
    }
    None
}

/// Indices of `entries` matching every whitespace-separated token in `query`, best match first.
/// An empty query keeps the original order.
pub fn rank_entries(entries: &[PaletteEntry], query: &str) -> Vec<usize> {
    let tokens: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
    let mut scored: Vec<(u32, usize)> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| {
            let mut total = 0;
            for t in &tokens {
                total += token_score(e, t)?;
            }
            Some((total, i))
        })
        .collect();
    scored.sort();
    scored.into_iter().map(|(_, i)| i).collect()
}

/// Draws the palette when open and returns the entry the user picked, if any.
pub fn render_command_palette(
    ctx: &egui::Context,
    p: &ThemePalette,
    state: &mut CommandPaletteState,
    entries: &[PaletteEntry],
) -> Option<PaletteChoice> {
    if !state.open {
        return None;
    }
    let ranked = rank_entries(entries, &state.query);
    let last = ranked.len().saturating_sub(1);
    state.selected = state.selected.min(last);

    // Consume navigation keys before the text field sees them so arrows do not move its caret.
    let (down, up, enter, esc) = ctx.input_mut(|i| {
        (
            i.consume_key(Modifiers::NONE, Key::ArrowDown),
            i.consume_key(Modifiers::NONE, Key::ArrowUp),
            i.consume_key(Modifiers::NONE, Key::Enter),
            i.consume_key(Modifiers::NONE, Key::Escape),
        )
    });
    let mut moved = false;
    if down && !ranked.is_empty() {
        state.selected = (state.selected + 1).min(last);
        moved = true;
    }
    if up {
        state.selected = state.selected.saturating_sub(1);
        moved = true;
    }
    if esc {
        state.close();
        return None;
    }

    let mut picked = if enter { ranked.get(state.selected).copied() } else { None };
    let mut window_rect = None;
    egui::Window::new("command_palette")
        .title_bar(false)
        .anchor(Align2::CENTER_TOP, [0.0, 84.0])
        .fixed_size(Vec2::new(540.0, 0.0))
        .collapsible(false)
        .resizable(false)
        .frame(
            egui::Frame::new()
                .fill(p.bg_elev)
                .stroke(Stroke::new(1.0_f32, p.border))
                .corner_radius(egui::CornerRadius::same(12))
                .inner_margin(egui::Margin::same(12))
                .shadow(egui::Shadow {
                    offset: [0, 8],
                    blur: 28,
                    spread: 0,
                    color: egui::Color32::from_black_alpha(70),
                }),
        )
        .show(ctx, |ui| {
            let edit = ui.add(
                egui::TextEdit::singleline(&mut state.query)
                    .hint_text("Search devices and commands…")
                    .margin(egui::Margin::symmetric(10, 8))
                    .desired_width(f32::INFINITY),
            );
            if state.focus_input {
                edit.request_focus();
                state.focus_input = false;
            }
            if edit.changed() {
                state.selected = 0;
            }
            ui.add_space(8.0);
            if ranked.is_empty() {
                ui.label(RichText::new("No matching devices or commands.").size(12.0).color(p.fg_dim));
                return;
            }
            egui::ScrollArea::vertical().max_height(340.0).auto_shrink([false, true]).show(ui, |ui| {
                for (row, &idx) in ranked.iter().enumerate() {
                    let e = &entries[idx];
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::click());
                    let selected = row == state.selected;
                    if selected || resp.hovered() {
                        let fill = if selected { p.tint(p.primary, if p.is_dark() { 44 } else { 26 }) } else { p.bg_hover };
                        ui.painter().rect_filled(rect, egui::CornerRadius::same(7), fill);
                    }
                    if selected && moved {
                        resp.scroll_to_me(None);
                    }
                    let fg = if selected { p.fg } else { p.fg_muted };
                    ui.painter().text(
                        rect.left_center() + Vec2::new(10.0, 0.0),
                        Align2::LEFT_CENTER,
                        &e.title,
                        egui::FontId::proportional(13.0),
                        fg,
                    );
                    ui.painter().text(
                        rect.right_center() - Vec2::new(10.0, 0.0),
                        Align2::RIGHT_CENTER,
                        &e.detail,
                        egui::FontId::proportional(11.0),
                        p.fg_dim,
                    );
                    if resp.clicked() {
                        picked = Some(idx);
                    }
                }
            });
        })
        .map(|r| window_rect = Some(r.response.rect));

    if let (Some(rect), true) = (window_rect, picked.is_none()) {
        let clicked_outside = ctx.input(|i| {
            i.pointer.any_pressed() && i.pointer.interact_pos().is_some_and(|pos| !rect.contains(pos))
        });
        if clicked_outside {
            state.close();
            return None;
        }
    }
    let choice = picked.map(|i| entries[i].choice);
    if choice.is_some() {
        state.close();
    }
    choice
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries() -> Vec<PaletteEntry> {
        vec![
            PaletteEntry::command("Open VM Runtime", "Page", "qemu boot", PaletteCommand::GoRuntime),
            PaletteEntry::command("Add Device", "Topology", "router switch", PaletteCommand::AddDevice),
            PaletteEntry {
                title: "R1".into(),
                detail: "Router · Running".into(),
                keywords: String::new(),
                choice: PaletteChoice::Device(1),
            },
            PaletteEntry {
                title: "Core-R2".into(),
                detail: "Router · Stopped".into(),
                keywords: String::new(),
                choice: PaletteChoice::Device(2),
            },
        ]
    }

    #[test]
    fn empty_query_keeps_original_order() {
        assert_eq!(rank_entries(&entries(), "  "), vec![0, 1, 2, 3]);
    }

    #[test]
    fn prefix_beats_word_start_beats_substring_beats_keyword() {
        let e = entries();
        assert_eq!(rank_entries(&e, "r1"), vec![2]);
        // "r" prefixes "R1", starts a word in "Open VM Runtime" and "Core-R2" (tie keeps list
        // order), and only hits "Add Device" through its keywords, so that one comes last.
        assert_eq!(rank_entries(&e, "r"), vec![2, 0, 3, 1]);
        // "dev" is a word start in "Add Device" but only a substring-free keyword/detail hit elsewhere.
        assert_eq!(rank_entries(&e, "dev"), vec![1]);
        // A substring inside a word ranks below word-start matches.
        assert_eq!(rank_entries(&e, "ore"), vec![3]);
    }

    #[test]
    fn every_token_must_match_and_keywords_are_searchable() {
        let e = entries();
        assert_eq!(rank_entries(&e, "qemu"), vec![0]);
        assert_eq!(rank_entries(&e, "add topo"), vec![1]);
        assert!(rank_entries(&e, "add qemu").is_empty());
        assert_eq!(rank_entries(&e, "ROUTER"), vec![1, 2, 3]);
    }
}
