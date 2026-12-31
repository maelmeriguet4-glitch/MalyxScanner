//! The list of known malware, the language, and what Malyx is.

use egui::{Button, RichText, Spinner, Ui};
use malyx_service::{Installed, Updates};

use crate::app::{Order, View};
use crate::dialog::Purpose;
use crate::style::{DANGER, GOOD, WARNING};
use crate::tasks::ListState;
use crate::text::{self, Language};
use crate::widgets::{button, main_button, plain_card, quiet, strong, title};

pub(crate) fn draw(ui: &mut Ui, view: &mut View<'_>) {
    let texts = view.texts;
    title(ui, texts.settings, "");
    plain_card(ui, |ui| {
        ui.label(strong(texts.detections).size(17.0));
        list(ui, view);
    });
    ui.add_space(8.0);
    plain_card(ui, |ui| {
        ui.label(strong(texts.language).size(17.0));
        ui.horizontal(|ui| {
            for language in Language::ALL {
                let is_used = language == view.language;
                let choice = Button::selectable(is_used, language.name());
                if ui.add(choice).clicked() && !is_used {
                    view.order(Order::Change(Box::new(move |settings| {
                        settings.language = Some(language.code().to_owned());
                    })));
                }
            }
        });
    });
    ui.add_space(8.0);
    plain_card(ui, |ui| {
        let name = format!("{} : Malyx {}", texts.about, env!("CARGO_PKG_VERSION"));
        ui.label(strong(&name).size(17.0));
        ui.label(texts.about_means);
        quiet(ui, env!("CARGO_PKG_REPOSITORY"));
        quiet(ui, texts.letters);
    });
}

fn list(ui: &mut Ui, view: &mut View<'_>) {
    let texts = view.texts;
    let list = &view.shared.list;
    if let Some((rules, known, created)) = list.content {
        ui.label(text::list(view.language, rules, known, created));
        if let Some(days) = created.and_then(Updates::is_old) {
            let text = text::old_list(view.language, days);
            ui.label(RichText::new(text).color(WARNING));
        }
    }
    match &list.state {
        ListState::Updating => {
            ui.horizontal(|ui| {
                ui.add(Spinner::new().size(18.0));
                ui.label(texts.updating);
            });
            return;
        }
        ListState::Missing => {
            quiet(ui, texts.no_list_means);
        }
        ListState::Damaged(reason) => {
            let reason = malyx_core::printable(reason);
            ui.label(RichText::new(reason).color(DANGER));
        }
        ListState::Unknown | ListState::Installed => {}
    }
    match &list.last {
        Some(Ok(Installed::Already { .. })) => {
            ui.label(RichText::new(texts.up_to_date).color(GOOD));
        }
        Some(Ok(Installed::New { .. })) => {
            ui.label(RichText::new(texts.updated).color(GOOD));
        }
        Some(Err(problem)) => {
            let text = text::update_problem(view.language, problem);
            ui.label(RichText::new(text).color(DANGER));
        }
        None => {}
    }
    ui.horizontal(|ui| {
        if main_button(ui, texts.update) {
            view.order(Order::Update);
        }
        if button(ui, texts.update_from_file) {
            view.order(Order::Choose(Purpose::Update));
        }
    });
}
