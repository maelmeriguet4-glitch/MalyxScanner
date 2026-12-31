//! The folders that are watched in the background.

use egui::{Checkbox, RichText, Ui};

use crate::app::{Order, View};
use crate::dialog::Purpose;
use crate::style::palette;
use crate::widgets::{button, link, next_section, path, quiet, section, separation, small, strong};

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
        Some(state) => match (&state.missing, &state.slow) {
            (Some(reason), _) => {
                let reason = malyx_core::printable(reason);
                (palette.danger, format!("{} ({reason})", texts.not_watched))
            }
            (None, Some(_)) => (palette.good, texts.slow.to_owned()),
            (None, None) => (palette.good, texts.watched.to_owned()),
        },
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
