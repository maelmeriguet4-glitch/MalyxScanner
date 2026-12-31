//! What the background watch found.

use egui::{RichText, Ui};
use malyx_service::Stored;

use super::scan::evidence;
use crate::app::{Order, Page, View};
use crate::style::palette;
use crate::widgets::{empty, link, quiet, row, separation, small, strong};

/// The oldest ones are still in the file of the history.
const SHOWN: usize = 200;

pub(crate) fn draw(ui: &mut Ui, view: &mut View<'_>) {
    let texts = view.texts;
    let shared = view.shared;
    if shared.history.is_empty() {
        empty(ui, texts.history_empty, texts.history_means);
        return;
    }
    quiet(ui, texts.history_means);
    ui.add_space(14.0);
    for (i, entry) in shared.history.iter().take(SHOWN).enumerate() {
        let is_kept = entry.quarantine.as_ref().is_some_and(|id| {
            let mut stored = shared.stored.iter();
            stored.any(|one| matches!(one, Stored::Item(item) if item.id == *id))
        });
        let is_there = shared.still_there.contains(entry.path());
        let when = view.when(entry.date);
        ui.push_id(i, |ui| {
            row(
                ui,
                Some(entry.verdict.into()),
                |ui| {
                    small(ui, &when, palette(ui).quiet);
                },
                |ui| {
                    view.name(ui, entry.path());
                    evidence(ui, view, entry.verdict, &entry.evidence);
                    view.folder(ui, entry.path());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 18.0;
                        if is_kept {
                            ui.label(strong(texts.is_in_quarantine).color(palette(ui).good));
                            if link(ui, texts.see_quarantine) {
                                view.order(Order::Page(Page::Quarantine));
                            }
                        } else if is_there {
                            ui.label(strong(texts.still_there).color(palette(ui).warning));
                            if link(ui, texts.scan_again) {
                                view.order(Order::Page(Page::Scan));
                                view.order(Order::Scan(vec![entry.path().to_owned()]));
                            }
                            if link(ui, texts.show_in_folder) {
                                view.order(Order::ShowInFolder(entry.path().to_owned()));
                            }
                        } else {
                            ui.label(RichText::new(texts.gone).color(palette(ui).quiet));
                        }
                    });
                },
            );
        });
    }
    separation(ui);
}
