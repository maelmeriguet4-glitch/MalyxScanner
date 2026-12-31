//! Scans what the user chooses.

use egui::{Label, Rect, RichText, Spinner, Ui, UiBuilder, pos2, vec2};
use malyx_core::{Report, Verdict};

use crate::app::{Order, View};
use crate::dialog::Purpose;
use crate::style::palette;
use crate::tasks::{Action, ListState, Scan, ScanState, key};
use crate::text;
use crate::widgets::{
    Mark, button, folder, link, main_button, notice, path, quiet, row, sentence, separation, small,
    strong, verdict,
};

/// Below this number, the files where nothing was found are shown too.
const FEW: u64 = 50;

/// Results whose details are visible without a click.
const OPEN: usize = 20;

pub(crate) fn draw(ui: &mut Ui, view: &mut View<'_>) {
    no_list(ui, view);
    if view.shared.scan.state == ScanState::Never {
        first(ui, view);
    } else {
        summary(ui, view);
        results(ui, view);
    }
}

/// Without the list of known malware, the user must know what they miss.
fn no_list(ui: &mut Ui, view: &mut View<'_>) {
    let list = &view.shared.list;
    let is_updating = list.state == ListState::Updating;
    let has_failed = matches!(list.last, Some(Err(_)));
    if list.state != ListState::Missing && !is_updating && !has_failed {
        return;
    }
    notice(ui, Mark::Attention, |ui| {
        if is_updating {
            working(ui, view.texts.updating);
            return;
        }
        if list.state == ListState::Missing {
            ui.label(strong(view.texts.no_list));
            quiet(ui, view.texts.no_list_means);
        }
        if let Some(Err(problem)) = &list.last {
            let text = text::update_problem(view.language, problem);
            ui.label(RichText::new(text).color(palette(ui).danger));
        }
        ui.add_space(6.0);
        if button(ui, view.texts.install_list) {
            view.order(Order::Update);
        }
    });
}

/// Something is being done.
pub(crate) fn working(ui: &mut Ui, text: &str) {
    ui.horizontal(|ui| {
        ui.add(Spinner::new().size(16.0).color(palette(ui).ink));
        ui.label(text);
    });
}

/// A large folder, where files are dropped.
fn first(ui: &mut Ui, view: &mut View<'_>) {
    let min = ui.cursor().min;
    let bottom = ui.clip_rect().max.y - crate::app::MARGIN;
    let height = (bottom - min.y).clamp(230.0, 430.0);
    let area = Rect::from_min_size(min, vec2(ui.available_width(), height));
    folder(ui.painter(), area, palette(ui).sheet);
    ui.allocate_rect(area, egui::Sense::hover());

    // A little above the middle of what is under the flap.
    let content = 118.0;
    let top = area.min.y + 24.0 + (height - 24.0 - content) * 0.44;
    let inside = Rect::from_min_max(pos2(min.x + 36.0, top), area.max - vec2(36.0, 0.0));
    ui.scope_builder(UiBuilder::new().max_rect(inside), |ui| {
        ui.label(strong(view.texts.drop_here).size(23.0));
        quiet(ui, view.texts.stays_here);
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            let files = main_button(ui, view.texts.choose_files);
            choose(view, files, button(ui, view.texts.choose_folder));
        });
    });
}

fn choose(view: &mut View<'_>, files: bool, folder: bool) {
    if files {
        view.order(Order::Choose(Purpose::ScanFiles));
    }
    if folder {
        view.order(Order::Choose(Purpose::ScanFolder));
    }
}

fn summary(ui: &mut Ui, view: &mut View<'_>) {
    let scan = &view.shared.scan;
    let texts = view.texts;
    let state = match &scan.state {
        ScanState::Never => return,
        ScanState::Starting => texts.preparing,
        ScanState::Running => texts.scanning,
        ScanState::Stopping => texts.stopping,
        ScanState::Finished if scan.total() == 0 => texts.nothing_scanned,
        ScanState::Finished => texts.finished,
        ScanState::Stopped => texts.stopped,
        ScanState::Failed(_) => texts.cannot_scan,
    };
    let (mut files, mut folder, mut stop) = (false, false, false);
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
        match scan.state {
            ScanState::Starting | ScanState::Running => stop = button(ui, texts.stop),
            ScanState::Stopping => {}
            _ => {
                folder = button(ui, texts.choose_folder);
                files = main_button(ui, texts.choose_files);
            }
        }
        ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
            ui.set_width(ui.available_width());
            let count = text::files(view.language, scan.total());
            let (large, other) = match scan.total() {
                0 => (state, None),
                _ => (count.as_str(), Some(state)),
            };
            ui.label(strong(large).heading());
            if let Some(other) = other {
                match scan.is_busy() {
                    true => working(ui, other),
                    false => drop(quiet(ui, other)),
                }
            }
        });
    });
    choose(view, files, folder);
    if stop {
        view.order(Order::StopScan);
    }
    if let ScanState::Failed(reason) = &scan.state {
        ui.label(malyx_core::printable(reason));
    }
    if scan.is_busy() && !scan.current.as_os_str().is_empty() {
        let current = view.show(ui, &scan.current);
        path(ui, RichText::new(current).small().color(palette(ui).quiet));
    }
    if scan.total() > 0 {
        ui.add_space(10.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = vec2(22.0, 6.0);
            for one in Scan::ORDER {
                let count = scan.count(one);
                if count > 0 {
                    let name = text::verdict(texts, one);
                    verdict(ui, one, &text::count(view.language, name, count));
                }
            }
        });
    }
    let nothing = scan.count(Verdict::NoThreatFound);
    if scan.state == ScanState::Finished && nothing > 0 {
        ui.add_space(2.0);
        small(ui, texts.no_guarantee, palette(ui).quiet);
    }
    ui.add_space(18.0);
}

fn results(ui: &mut Ui, view: &mut View<'_>) {
    let shared = view.shared;
    let mut is_empty = true;
    for verdict in Scan::ORDER {
        if verdict == Verdict::NoThreatFound && shared.scan.total() > FEW {
            continue;
        }
        let results = shared.scan.results(verdict);
        for (i, report) in results.iter().enumerate() {
            result(ui, view, report, i < OPEN);
            is_empty = false;
        }
        let hidden = shared.scan.count(verdict) - results.len() as u64;
        if hidden > 0 {
            quiet(ui, &text::and_others(view.language, hidden));
            ui.add_space(12.0);
        }
    }
    if !is_empty {
        separation(ui);
    }
}

fn result(ui: &mut Ui, view: &mut View<'_>, report: &Report, is_open: bool) {
    let verdict = report.verdict();
    let texts = view.texts;
    let key = key(report.path());
    let action = view.shared.actions.get(&key);
    // The advice was followed.
    let is_done = matches!(action, Some(Action::Quarantined { .. }));
    let mut wants_quarantine = false;
    ui.push_id(&key, |ui| {
        row(
            ui,
            Some(verdict.into()),
            |ui| match action {
                Some(Action::Quarantined { .. }) => {
                    ui.label(strong(texts.is_in_quarantine).color(palette(ui).good));
                }
                Some(Action::Running) => working(ui, texts.in_progress),
                _ => match verdict {
                    Verdict::Malicious => {
                        wants_quarantine = main_button(ui, texts.put_in_quarantine);
                    }
                    Verdict::NeedsReview => {
                        wants_quarantine = button(ui, texts.put_in_quarantine);
                    }
                    Verdict::Incomplete | Verdict::NoThreatFound => {}
                },
            },
            |ui| {
                view.name(ui, report.path());
                evidence(ui, view, verdict, report.evidence());
                view.folder(ui, report.path());
                outcome(ui, view, action);
                if is_open {
                    explanation(ui, view, report, is_done);
                }
                let id = ui.scope_id().with("details");
                let mut is_shown = ui.data(|data| data.get_temp(id).unwrap_or(false));
                if link(ui, texts.details) {
                    is_shown = !is_shown;
                    ui.data_mut(|data| data.insert_temp(id, is_shown));
                }
                if is_shown {
                    if !is_open {
                        explanation(ui, view, report, is_done);
                    }
                    details(ui, view, report);
                }
            },
        );
    });
    if wants_quarantine {
        view.order(Order::Quarantine(Box::new(report.clone())));
    }
}

/// The verdict, then its reasons.
pub(crate) fn evidence(
    ui: &mut Ui,
    view: &View<'_>,
    verdict: Verdict,
    evidence: &[malyx_core::Evidence],
) {
    let name = text::verdict(view.texts, verdict);
    let color = palette(ui).verdict(verdict);
    let mut texts = evidence
        .iter()
        .map(|one| text::evidence(view.language, one, &view.shared.explanations));
    sentence(ui, name, color, &texts.next().unwrap_or_default());
    for text in texts {
        ui.label(text);
    }
}

/// What to know after the quarantine.
fn outcome(ui: &mut Ui, view: &View<'_>, action: Option<&Action>) {
    let palette = palette(ui);
    match action {
        Some(Action::Quarantined {
            name_is_free,
            other_names,
        }) => {
            if !name_is_free {
                ui.label(RichText::new(view.texts.name_remains).color(palette.warning));
            }
            if *other_names > 0 {
                ui.label(RichText::new(view.texts.others_remain).color(palette.warning));
            }
        }
        Some(Action::Failed(error)) => {
            let text = text::quarantine_error(view.language, error);
            ui.label(RichText::new(text).color(palette.danger));
        }
        Some(Action::Running | Action::Restored(_)) | None => {}
    }
}

fn explanation(ui: &mut Ui, view: &View<'_>, report: &Report, is_done: bool) {
    let texts = view.texts;
    let meaning = match report.verdict() {
        Verdict::Malicious => texts.malicious_means,
        Verdict::NeedsReview => texts.needs_review_means,
        Verdict::Incomplete => texts.incomplete_means,
        Verdict::NoThreatFound => texts.no_threat_means,
    };
    if !is_done {
        ui.label(meaning);
    }
    if report.verdict() == Verdict::Incomplete {
        gaps(ui, view, report);
    }
}

fn gaps(ui: &mut Ui, view: &View<'_>, report: &Report) {
    for gap in report.coverage().gaps() {
        let text = text::gap(view.language, gap);
        ui.add(Label::new(format!("• {text}")).wrap());
    }
}

fn details(ui: &mut Ui, view: &mut View<'_>, report: &Report) {
    let texts = view.texts;
    let row = |ui: &mut Ui, name: &str, value: &str| {
        ui.horizontal(|ui| {
            let name = Label::new(RichText::new(name).small().color(palette(ui).quiet));
            ui.allocate_ui(vec2(96.0, 20.0), |ui| {
                ui.set_width(96.0);
                ui.add(name);
            });
            ui.add(Label::new(RichText::new(value).small()).truncate());
        });
    };
    if report.verdict() != Verdict::Incomplete && !report.coverage().is_complete() {
        ui.label(texts.not_analysed);
        gaps(ui, view, report);
    }
    if let Some(kind) = report.file_type() {
        row(ui, texts.kind, &malyx_core::printable(&kind.name));
    }
    if let Some(signature) = report.signature() {
        let text = text::signature(view.language, signature);
        row(ui, texts.signature, &text);
    }
    if let Some(sha256) = report.sha256() {
        row(ui, texts.fingerprint, sha256);
    }
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 18.0;
        if link(ui, texts.show_in_folder) {
            view.order(Order::ShowInFolder(report.path().to_owned()));
        }
        if let Some(sha256) = report.sha256()
            && link(ui, &format!("{} SHA-256", texts.copy))
        {
            view.order(Order::Copy(sha256.to_owned()));
        }
    });
}
