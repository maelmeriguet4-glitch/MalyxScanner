//! The list of known malware, the language, the colours, and what Malyx is.

use egui::{RichText, Ui};
use malyx_service::{Installed, Updates};

use super::scan::working;
use crate::app::{Order, View};
use crate::dialog::Purpose;
use crate::style::palette;
use crate::tasks::ListState;
use crate::text::{self, Language};
use crate::widgets::{button, choice, next_section, quiet, section, small, strong};

pub(crate) fn draw(ui: &mut Ui, view: &mut View<'_>) {
    let texts = view.texts;
    section(ui, texts.detections, |ui| list(ui, view));

    next_section(ui);
    section(ui, texts.language, |ui| {
        ui.horizontal(|ui| {
            for language in Language::ALL {
                if choice(ui, language.name(), language == view.language) {
                    view.order(Order::Change(Box::new(move |settings| {
                        settings.language = Some(language.code().to_owned());
                    })));
                }
            }
        });
    });

    next_section(ui);
    section(ui, texts.theme, |ui| {
        ui.horizontal_wrapped(|ui| {
            let chosen = view.shared.settings.theme.as_deref();
            // Another word is the same as nothing.
            let chosen = chosen.filter(|chosen| ["light", "dark"].contains(chosen));
            for (theme, name) in [
                (None, texts.theme_system),
                (Some("light"), texts.theme_light),
                (Some("dark"), texts.theme_dark),
            ] {
                if choice(ui, name, theme == chosen) {
                    view.order(Order::Change(Box::new(move |settings| {
                        settings.theme = theme.map(str::to_owned);
                    })));
                }
            }
        });
    });

    next_section(ui);
    section(ui, texts.about, |ui| {
        let name = format!("Malyx {}", env!("CARGO_PKG_VERSION"));
        ui.label(strong(&name));
        ui.label(texts.about_means);
        quiet(ui, env!("CARGO_PKG_REPOSITORY"));
        small(ui, texts.letters, palette(ui).quiet);
    });
}

fn list(ui: &mut Ui, view: &mut View<'_>) {
    let texts = view.texts;
    let palette = palette(ui);
    let list = &view.shared.list;
    if let Some((rules, known, created)) = list.content {
        ui.label(text::list(view.language, rules, known, created));
        if let Some(days) = created.and_then(Updates::is_old) {
            let text = text::old_list(view.language, days);
            ui.label(RichText::new(text).color(palette.warning));
        }
    }
    match &list.state {
        ListState::Updating => {
            working(ui, texts.updating);
            return;
        }
        ListState::Missing => {
            quiet(ui, texts.no_list_means);
        }
        ListState::Damaged(reason) => {
            let reason = malyx_core::printable(reason);
            ui.label(RichText::new(reason).color(palette.danger));
        }
        ListState::Unknown | ListState::Installed => {}
    }
    match &list.last {
        Some(Ok(Installed::Already { .. })) => {
            ui.label(RichText::new(texts.up_to_date).color(palette.good));
        }
        Some(Ok(Installed::New { .. })) => {
            ui.label(RichText::new(texts.updated).color(palette.good));
        }
        Some(Err(problem)) => {
            let text = text::update_problem(view.language, problem);
            ui.label(RichText::new(text).color(palette.danger));
        }
        None => {}
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if button(ui, texts.update) {
            view.order(Order::Update);
        }
        if button(ui, texts.update_from_file) {
            view.order(Order::Choose(Purpose::Update));
        }
    });
}
