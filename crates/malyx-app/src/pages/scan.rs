//! Scans what the user chooses.

use egui::{CollapsingHeader, Label, Layout, RichText, Spinner, Ui, vec2};
use malyx_core::{Report, Verdict};

use crate::app::{Order, View};
use crate::dialog::Purpose;
use crate::style::{BORDER, DANGER, GOOD, QUIET, WARNING, color};
use crate::tasks::{Action, ListState, Scan, ScanState, key};
use crate::text;
use crate::widgets::{
    button, card, line, main_button, path, plain_card, quiet, strong, tag, title,
};

/// Below this number, the files where nothing was found are shown too.
const FEW: u64 = 50;

/// Results whose details are visible without a click.
const OPEN: usize = 20;

pub(crate) fn draw(ui: &mut Ui, view: &mut View<'_>) {
    title(ui, view.texts.scan, view.texts.stays_here);
    no_list(ui, view);
    choose(ui, view);
    if view.shared.scan.state != ScanState::Never {
        progress(ui, view);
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
    card(ui, WARNING, |ui| {
        if is_updating {
            ui.horizontal(|ui| {
                ui.add(Spinner::new().size(18.0));
                ui.label(view.texts.updating);
            });
            return;
        }
        if list.state == ListState::Missing {
            ui.label(strong(view.texts.no_list));
            quiet(ui, view.texts.no_list_means);
        }
        if let Some(Err(problem)) = &list.last {
            let text = text::update_problem(view.language, problem);
            ui.label(RichText::new(text).color(DANGER));
        }
        if main_button(ui, view.texts.install_list) {
            view.order(Order::Update);
        }
    });
}

fn choose(ui: &mut Ui, view: &mut View<'_>) {
    let is_new = view.shared.scan.state == ScanState::Never;
    plain_card(ui, |ui| {
        if is_new {
            ui.add_space(40.0);
        }
        ui.vertical_centered(|ui| {
            ui.label(strong(view.texts.drop_here).size(if is_new { 20.0 } else { 15.5 }));
            ui.add_space(if is_new { 10.0 } else { 2.0 });
            // Both buttons are centered together.
            let width = |text: &str| {
                let font = egui::TextStyle::Button.resolve(ui.style());
                let galley = ui.painter().layout_no_wrap(text.into(), font, QUIET);
                galley.size().x + 2.0 * ui.spacing().button_padding.x
            };
            let (files, folder) = (view.texts.choose_files, view.texts.choose_folder);
            let total = width(files) + width(folder) + ui.spacing().item_spacing.x;
            let size = vec2(total + 2.0, ui.spacing().interact_size.y);
            ui.allocate_ui_with_layout(size, Layout::left_to_right(egui::Align::Center), |ui| {
                if main_button(ui, files) {
                    view.order(Order::Choose(Purpose::ScanFiles));
                }
                if button(ui, folder) {
                    view.order(Order::Choose(Purpose::ScanFolder));
                }
            });
        });
        if is_new {
            ui.add_space(40.0);
        }
    });
}

fn progress(ui: &mut Ui, view: &mut View<'_>) {
    let scan = &view.shared.scan;
    let texts = view.texts;
    let (name, border) = match &scan.state {
        ScanState::Never => return,
        ScanState::Starting => (texts.preparing, BORDER),
        ScanState::Running => (texts.scanning, BORDER),
        ScanState::Stopping => (texts.stopping, BORDER),
        ScanState::Finished if scan.total() == 0 => (texts.nothing_scanned, WARNING),
        ScanState::Finished => (texts.finished, BORDER),
        ScanState::Stopped => (texts.stopped, WARNING),
        ScanState::Failed(_) => (texts.cannot_scan, DANGER),
    };
    card(ui, border, |ui| {
        line(
            ui,
            |ui| {
                let can_stop = matches!(scan.state, ScanState::Starting | ScanState::Running);
                if can_stop && button(ui, texts.stop) {
                    view.orders.push(Order::StopScan);
                }
            },
            |ui| {
                if scan.is_busy() {
                    ui.add(Spinner::new().size(18.0));
                }
                ui.label(strong(name).size(15.5));
                if scan.total() > 0 {
                    quiet(ui, &text::files(view.language, scan.total()));
                }
            },
        );
        if let ScanState::Failed(reason) = &scan.state {
            ui.label(malyx_core::printable(reason));
        }
        if scan.is_busy() && !scan.current.as_os_str().is_empty() {
            let current = view.show(ui, &scan.current);
            path(ui, RichText::new(current).small().color(QUIET));
        }
        if scan.total() > 0 {
            ui.horizontal_wrapped(|ui| {
                for verdict in Scan::ORDER {
                    let count = scan.count(verdict);
                    if count > 0 {
                        let name = text::verdict(texts, verdict);
                        let text = text::count(view.language, name, count);
                        tag(ui, &text, color(verdict));
                    }
                }
            });
        }
        let nothing = scan.count(Verdict::NoThreatFound);
        if scan.state == ScanState::Finished && nothing > 0 {
            quiet(ui, texts.no_guarantee);
        }
    });
}

fn results(ui: &mut Ui, view: &mut View<'_>) {
    let shared = view.shared;
    for verdict in Scan::ORDER {
        if verdict == Verdict::NoThreatFound && shared.scan.total() > FEW {
            continue;
        }
        let results = shared.scan.results(verdict);
        for (i, report) in results.iter().enumerate() {
            result(ui, view, report, i < OPEN);
        }
        let hidden = shared.scan.count(verdict) - results.len() as u64;
        if hidden > 0 {
            quiet(ui, &text::and_others(view.language, hidden));
        }
    }
}

fn result(ui: &mut Ui, view: &mut View<'_>, report: &Report, is_open: bool) {
    let verdict = report.verdict();
    let texts = view.texts;
    let border = match verdict {
        Verdict::Malicious | Verdict::NeedsReview => color(verdict).gamma_multiply(0.55),
        Verdict::Incomplete | Verdict::NoThreatFound => BORDER,
    };
    let key = key(report.path());
    let action = view.shared.actions.get(&key);
    // The advice was followed.
    let is_done = matches!(action, Some(Action::Quarantined { .. }));
    ui.push_id(&key, |ui| {
        card(ui, border, |ui| {
            let mut wants_quarantine = false;
            line(
                ui,
                |ui| match action {
                    Some(Action::Quarantined { .. }) => tag(ui, texts.is_in_quarantine, GOOD),
                    Some(Action::Running) => {
                        ui.label(texts.in_progress);
                        ui.add(Spinner::new().size(16.0));
                    }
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
                    tag(ui, text::verdict(texts, verdict), color(verdict));
                    view.name(ui, report.path());
                },
            );
            if wants_quarantine {
                view.order(Order::Quarantine(Box::new(report.clone())));
            }
            view.folder(ui, report.path());
            outcome(ui, view, action);
            if is_open {
                explanation(ui, view, report, is_done);
            }
            CollapsingHeader::new(RichText::new(texts.details).size(13.0).color(QUIET))
                .id_salt("details")
                .show(ui, |ui| {
                    if !is_open {
                        explanation(ui, view, report, is_done);
                    }
                    details(ui, view, report);
                });
        });
    });
}

/// What to know after the quarantine.
fn outcome(ui: &mut Ui, view: &View<'_>, action: Option<&Action>) {
    match action {
        Some(Action::Quarantined {
            name_is_free,
            other_names,
        }) => {
            if !name_is_free {
                ui.label(RichText::new(view.texts.name_remains).color(WARNING));
            }
            if *other_names > 0 {
                ui.label(RichText::new(view.texts.others_remain).color(WARNING));
            }
        }
        Some(Action::Failed(error)) => {
            let text = text::quarantine_error(view.language, error);
            ui.label(RichText::new(text).color(DANGER));
        }
        Some(Action::Running | Action::Restored(_)) | None => {}
    }
}

fn explanation(ui: &mut Ui, view: &View<'_>, report: &Report, is_done: bool) {
    for evidence in report.evidence() {
        let text = text::evidence(view.language, evidence, &view.shared.explanations);
        ui.label(text);
    }
    let texts = view.texts;
    let meaning = match report.verdict() {
        Verdict::Malicious => texts.malicious_means,
        Verdict::NeedsReview => texts.needs_review_means,
        Verdict::Incomplete => texts.incomplete_means,
        Verdict::NoThreatFound => texts.no_threat_means,
    };
    if !is_done {
        quiet(ui, meaning);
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
            ui.add_sized(vec2(110.0, 20.0), Label::new(strong(name).size(13.0)));
            ui.add(Label::new(RichText::new(value).size(13.0)).truncate());
        });
    };
    if report.verdict() != Verdict::Incomplete && !report.coverage().is_complete() {
        ui.label(strong(texts.not_analysed).size(13.0));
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
        if button(ui, texts.show_in_folder) {
            view.order(Order::ShowInFolder(report.path().to_owned()));
        }
        if let Some(sha256) = report.sha256()
            && button(ui, &format!("{} SHA-256", texts.copy))
        {
            view.order(Order::Copy(sha256.to_owned()));
        }
    });
}
