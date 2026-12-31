//! The folders that are watched in the background.

use egui::{Checkbox, RichText, Ui};

use crate::app::{Order, View};
use crate::dialog::Purpose;
use crate::style::palette;
use crate::widgets::{button, link, next_section, path, quiet, section, separation, small, strong};

/// This system can prevent the start of a file.
const CAN_HOLD: bool = cfg!(any(windows, target_os = "linux"));

pub(crate) fn draw(ui: &mut Ui, view: &mut View<'_>) {
    let texts = view.texts;
    let settings = &view.shared.settings;
    section(ui, texts.protection, |ui| {
        ui.label(texts.watch_means);
        let problem = view.shared.status.as_ref().and_then(|s| s.problem.as_ref());
        if let Some(problem) = problem {
            let text = RichText::new(malyx_core::printable(problem));
            ui.label(text.color(palette(ui).danger));
        }
        // The button that turns it on is on the band, above every page.
        if settings.watch {
            ui.add_space(6.0);
            if button(ui, texts.turn_off) {
                view.order(Order::Change(Box::new(|settings| settings.watch = false)));
            }
        }
    });

    next_section(ui);
    section(ui, texts.folders, |ui| {
        if settings.folders.is_empty() {
            quiet(ui, texts.no_folder);
        }
        for (i, folder) in settings.folders.iter().enumerate() {
            if i > 0 {
                separation(ui);
            }
            self::folder(ui, view, folder);
        }
        ui.add_space(6.0);
        if button(ui, texts.add_folder) {
            view.order(Order::Choose(Purpose::Watch));
        }
        small(ui, texts.already_there, palette(ui).quiet);
    });

    if CAN_HOLD {
        next_section(ui);
        section(ui, texts.blocking, |ui| {
            let mut hold = settings.hold;
            if ui.add(Checkbox::new(&mut hold, texts.hold)).changed() {
                view.order(Order::Change(Box::new(move |settings| {
                    settings.hold = hold;
                })));
            }
            let means = match cfg!(windows) {
                true => texts.hold_on_windows,
                false => texts.hold_on_linux,
            };
            small(ui, means, palette(ui).quiet);
        });
    }

    next_section(ui);
    section(ui, texts.quarantine, |ui| {
        let mut automatic = settings.quarantine;
        let check = Checkbox::new(&mut automatic, texts.automatic);
        if ui.add(check).changed() {
            view.order(Order::Change(Box::new(move |settings| {
                settings.quarantine = automatic;
            })));
        }
        small(ui, texts.automatic_means, palette(ui).quiet);
    });
}

fn folder(ui: &mut Ui, view: &mut View<'_>, folder: &std::path::Path) {
    let texts = view.texts;
    let palette = palette(ui);
    let status = view.shared.status.as_ref();
    let mut states = status.iter().flat_map(|status| &status.folders);
    let state = states.find(|state| state.path() == folder);
    let (color, state) = match state {
        _ if !view.shared.settings.watch => (palette.quiet, texts.paused.to_owned()),
        None => (palette.warning, texts.paused.to_owned()),
        Some(state) => {
            let because = |text: &str, reason: &str| {
                let reason = malyx_core::printable(reason);
                format!("{text} ({reason})")
            };
            if let Some(reason) = &state.missing {
                (palette.danger, because(texts.not_watched, reason))
            } else if state.needs_service() {
                let text = format!("{} {}", texts.not_held, texts.no_service);
                (palette.warning, text)
            } else if let Some(reason) = &state.not_held {
                (palette.warning, because(texts.not_held, reason))
            } else if state.slow.is_some() {
                (palette.good, texts.slow.to_owned())
            } else if CAN_HOLD && view.shared.settings.hold {
                (palette.good, texts.held.to_owned())
            } else {
                (palette.good, texts.watched.to_owned())
            }
        }
    };
    let mut remove = false;
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
        remove = ui.push_id(folder, |ui| link(ui, texts.remove)).inner;
        ui.add_space(8.0);
        ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
            ui.set_width(ui.available_width());
            let shown = view.show(ui, folder);
            path(ui, strong(&shown));
            path(ui, RichText::new(state).small().color(color));
        });
    });
    if remove {
        let folder = folder.to_owned();
        view.order(Order::Change(Box::new(move |settings| {
            settings.folders.retain(|one| *one != folder);
        })));
    }
}
