//! What the background watch found.

use egui::{RichText, Ui};
use malyx_service::Stored;

use crate::app::{Order, Page, View};
use crate::style::{GOOD, QUIET, WARNING, color};
use crate::text;
use crate::widgets::{button, card, line, plain_card, quiet, strong, tag, title};

/// The oldest ones are still in the file of the history.
const SHOWN: usize = 200;

pub(crate) fn draw(ui: &mut Ui, view: &mut View<'_>) {
    let texts = view.texts;
    let shared = view.shared;
    title(ui, texts.history, texts.history_means);
    if shared.history.is_empty() {
        plain_card(ui, |ui| ui.label(strong(texts.history_empty)));
    }
    for (i, entry) in shared.history.iter().take(SHOWN).enumerate() {
        let is_kept = entry.quarantine.as_ref().is_some_and(|id| {
            let mut stored = shared.stored.iter();
            stored.any(|one| matches!(one, Stored::Item(item) if item.id == *id))
        });
        let is_there = shared.still_there.contains(entry.path());
        let border = color(entry.verdict).gamma_multiply(0.55);
        let when = view.when(entry.date);
        ui.push_id(i, |ui| {
            card(ui, border, |ui| {
                line(
                    ui,
                    |ui| {
                        quiet(ui, &when);
                    },
                    |ui| {
                        tag(
                            ui,
                            text::verdict(texts, entry.verdict),
                            color(entry.verdict),
                        );
                        view.name(ui, entry.path());
                    },
                );
                view.folder(ui, entry.path());
                for evidence in &entry.evidence {
                    let text = text::evidence(view.language, evidence, &shared.explanations);
                    ui.label(text);
                }
                ui.horizontal(|ui| {
                    if is_kept {
                        tag(ui, texts.is_in_quarantine, GOOD);
                        if button(ui, texts.quarantine) {
                            view.order(Order::Page(Page::Quarantine));
                        }
                    } else if is_there {
                        ui.label(RichText::new(texts.still_there).color(WARNING));
                        if button(ui, texts.scan) {
                            view.order(Order::Page(Page::Scan));
                            view.order(Order::Scan(vec![entry.path().to_owned()]));
                        }
                        if button(ui, texts.show_in_folder) {
                            view.order(Order::ShowInFolder(entry.path().to_owned()));
                        }
                    } else {
                        ui.label(RichText::new(texts.gone).color(QUIET));
                    }
                });
            });
        });
    }
}
