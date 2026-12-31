//! The folders that are watched in the background.

use egui::{Checkbox, RichText, Stroke, Ui};

use crate::app::{Order, View, protection};
use crate::dialog::Purpose;
use crate::style::{BORDER, DANGER, GOOD, QUIET, WARNING};
use crate::widgets::{
    button, card, dot, line, main_button, path, plain_card, quiet, strong, title,
};

pub(crate) fn draw(ui: &mut Ui, view: &mut View<'_>) {
    let texts = view.texts;
    title(ui, texts.protection, "");
    let settings = &view.shared.settings;
    let (color, state) = protection(view);
    let border = if settings.watch { color } else { BORDER };
    card(ui, border, |ui| {
        let mut change = false;
        line(
            ui,
            |ui| {
                change = match settings.watch {
                    true => button(ui, texts.turn_off),
                    false => main_button(ui, texts.turn_on),
                };
            },
            |ui| {
                dot(ui, color);
                ui.label(strong(state).size(17.0));
            },
        );
        if change {
            let watch = !settings.watch;
            view.order(Order::Change(Box::new(move |settings| {
                settings.watch = watch;
            })));
        }
        quiet(ui, texts.watch_means);
        let problem = view.shared.status.as_ref().and_then(|s| s.problem.as_ref());
        if let Some(problem) = problem {
            ui.label(RichText::new(malyx_core::printable(problem)).color(DANGER));
        }
    });

    ui.add_space(8.0);
    ui.label(strong(texts.folders).size(17.0));
    if settings.folders.is_empty() {
        quiet(ui, texts.no_folder);
    }
    for folder in &settings.folders {
        let status = view.shared.status.as_ref();
        let mut states = status.iter().flat_map(|status| &status.folders);
        let state = states.find(|state| state.path() == folder);
        let (color, state) = match state {
            _ if !settings.watch => (QUIET, texts.paused.to_owned()),
            None => (WARNING, texts.paused.to_owned()),
            Some(state) => match (&state.missing, &state.slow) {
                (Some(reason), _) => {
                    let reason = malyx_core::printable(reason);
                    (DANGER, format!("{} ({reason})", texts.not_watched))
                }
                (None, Some(_)) => (GOOD, texts.slow.to_owned()),
                (None, None) => (GOOD, texts.watched.to_owned()),
            },
        };
        plain_card(ui, |ui| {
            let mut remove = false;
            line(
                ui,
                |ui| remove = ui.push_id(folder, |ui| button(ui, texts.remove)).inner,
                |ui| {
                    dot(ui, color);
                    ui.vertical(|ui| {
                        let shown = view.show(ui, folder);
                        path(ui, strong(&shown));
                        path(ui, RichText::new(state).small().color(color));
                    });
                },
            );
            if remove {
                let folder = folder.clone();
                view.order(Order::Change(Box::new(move |settings| {
                    settings.folders.retain(|one| *one != folder);
                })));
            }
        });
    }
    if button(ui, texts.add_folder) {
        view.order(Order::Choose(Purpose::Watch));
    }
    quiet(ui, texts.already_there);

    ui.add_space(8.0);
    plain_card(ui, |ui| {
        let mut automatic = settings.quarantine;
        let text = strong(texts.automatic);
        ui.spacing_mut().icon_width = 20.0;
        let border = Stroke::new(1.5, QUIET);
        ui.visuals_mut().widgets.inactive.bg_stroke = border;
        ui.visuals_mut().widgets.hovered.bg_stroke = border;
        if ui.add(Checkbox::new(&mut automatic, text)).changed() {
            view.order(Order::Change(Box::new(move |settings| {
                settings.quarantine = automatic;
            })));
        }
        quiet(ui, texts.automatic_means);
    });
}
