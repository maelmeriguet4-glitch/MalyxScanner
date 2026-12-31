//! The files that can no longer be opened by mistake.

use egui::{RichText, Ui};
use malyx_core::{Strength, Verdict};
use malyx_service::{Item, Stored};

use super::scan::working;
use crate::app::{Confirm, Order, View};
use crate::style::palette;
use crate::tasks::Action;
use crate::text;
use crate::widgets::{Mark, button, empty, path, quiet, row, separation, small, strong};

pub(crate) fn draw(ui: &mut Ui, view: &mut View<'_>) {
    let texts = view.texts;
    let shared = view.shared;
    // A restored file is no longer in the list.
    for action in shared.actions.values() {
        if let Action::Restored(place) = action {
            let shown = view.show(ui, place);
            let text = text::restored(view.language, &shown);
            ui.label(strong(&text).color(palette(ui).good));
            ui.add_space(12.0);
        }
    }
    if shared.stored.is_empty() {
        empty(ui, texts.quarantine_empty, texts.quarantine_means);
        return;
    }
    quiet(ui, texts.quarantine_means);
    ui.add_space(14.0);
    for stored in &shared.stored {
        match stored {
            Stored::Item(item) => {
                ui.push_id(&item.id, |ui| self::item(ui, view, item));
            }
            Stored::Damaged { id, reason } => {
                ui.push_id(id, |ui| {
                    let mark = Some(Mark::Attention);
                    line(ui, view, id, mark, false, |ui, _| {
                        path(ui, strong(texts.damaged_copy));
                        quiet(ui, &malyx_core::printable(&format!("{id}: {reason}")));
                    });
                });
            }
        }
    }
    separation(ui);
}

fn item(ui: &mut Ui, view: &mut View<'_>, item: &Item) {
    let mut strengths = item.reasons.iter().map(|reason| reason.strength);
    let mark = match item.reasons.is_empty() {
        true => None,
        false if strengths.any(|one| one == Strength::Proof) => Some(Verdict::Malicious.into()),
        false => Some(Verdict::NeedsReview.into()),
    };
    line(ui, view, &item.id, mark, true, |ui, view| {
        view.name(ui, item.path());
        for reason in &item.reasons {
            let text = text::evidence(view.language, reason, &view.shared.explanations);
            ui.label(text);
        }
        if item.reasons.is_empty() {
            ui.label(view.texts.you_chose);
        }
        view.folder(ui, item.path());
        let size = text::size(view.language, item.size);
        let text = format!("{}, {size}", view.when(item.date));
        small(ui, &text, palette(ui).quiet);
    });
}

fn line(
    ui: &mut Ui,
    view: &mut View<'_>,
    id: &str,
    mark: Option<Mark>,
    can_restore: bool,
    content: impl FnOnce(&mut Ui, &mut View<'_>),
) {
    let texts = view.texts;
    let action = view.shared.actions.get(id);
    let mut asked = None;
    row(
        ui,
        mark,
        |ui| {
            if matches!(action, Some(Action::Running)) {
                working(ui, texts.in_progress);
                return;
            }
            if button(ui, texts.destroy) {
                asked = Some(Confirm::Destroy);
            }
            if can_restore && button(ui, texts.restore) {
                asked = Some(Confirm::Restore);
            }
        },
        |ui| {
            content(ui, view);
            if let Some(Action::Failed(error)) = action {
                let text = text::quarantine_error(view.language, error);
                ui.label(RichText::new(text).color(palette(ui).danger));
            }
        },
    );
    if let Some(confirm) = asked {
        view.order(Order::Confirm(confirm, id.to_owned()));
    }
}
