//! The files that can no longer be opened by mistake.

use egui::{RichText, Spinner, Ui};
use malyx_service::{Item, Stored};

use crate::app::{Confirm, Order, View};
use crate::style::{DANGER, GOOD, WARNING};
use crate::tasks::Action;
use crate::text;
use crate::widgets::{button, card, line, path, plain_card, quiet, strong, title};

pub(crate) fn draw(ui: &mut Ui, view: &mut View<'_>) {
    let texts = view.texts;
    let shared = view.shared;
    title(ui, texts.quarantine, texts.quarantine_means);
    // A restored file is no longer in the list.
    for action in shared.actions.values() {
        if let Action::Restored(place) = action {
            card(ui, GOOD, |ui| {
                let shown = view.show(ui, place);
                ui.label(text::restored(view.language, &shown));
            });
        }
    }
    if shared.stored.is_empty() {
        plain_card(ui, |ui| ui.label(strong(texts.quarantine_empty)));
    }
    for stored in &shared.stored {
        match stored {
            Stored::Item(item) => {
                ui.push_id(&item.id, |ui| self::item(ui, view, item));
            }
            Stored::Damaged { id, reason } => {
                ui.push_id(id, |ui| {
                    card(ui, WARNING, |ui| {
                        let action = shared.actions.get(id);
                        buttons(ui, view, id, false, action, |ui, _| {
                            path(ui, strong(texts.damaged_copy));
                        });
                        quiet(ui, &malyx_core::printable(&format!("{id}: {reason}")));
                        failure(ui, view, action);
                    });
                });
            }
        }
    }
}

fn item(ui: &mut Ui, view: &mut View<'_>, item: &Item) {
    let action = view.shared.actions.get(&item.id);
    plain_card(ui, |ui| {
        buttons(ui, view, &item.id, true, action, |ui, view| {
            view.name(ui, item.path());
        });
        view.folder(ui, item.path());
        for reason in &item.reasons {
            let text = text::evidence(view.language, reason, &view.shared.explanations);
            ui.label(text);
        }
        if item.reasons.is_empty() {
            ui.label(view.texts.you_chose);
        }
        let size = text::size(view.language, item.size);
        quiet(ui, &format!("{} · {size}", view.when(item.date)));
        failure(ui, view, action);
    });
}

fn buttons(
    ui: &mut Ui,
    view: &mut View<'_>,
    id: &str,
    can_restore: bool,
    action: Option<&Action>,
    name: impl FnOnce(&mut Ui, &mut View<'_>),
) {
    let texts = view.texts;
    let mut asked = None;
    line(
        ui,
        |ui| {
            if matches!(action, Some(Action::Running)) {
                ui.label(texts.in_progress);
                ui.add(Spinner::new().size(16.0));
                return;
            }
            if button(ui, texts.destroy) {
                asked = Some(Confirm::Destroy);
            }
            if can_restore && button(ui, texts.restore) {
                asked = Some(Confirm::Restore);
            }
        },
        |ui| name(ui, view),
    );
    if let Some(confirm) = asked {
        view.order(Order::Confirm(confirm, id.to_owned()));
    }
}

fn failure(ui: &mut Ui, view: &View<'_>, action: Option<&Action>) {
    if let Some(Action::Failed(error)) = action {
        let text = text::quarantine_error(view.language, error);
        ui.label(RichText::new(text).color(DANGER));
    }
}
