//! What the window shows, whatever the system that draws it.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use egui::{
    Align, Align2, CentralPanel, FontId, Frame, Key, Label, Layout, Margin, Modal, Panel, Rect,
    RichText, ScrollArea, Sense, ThemePreference, Ui, UiBuilder, pos2, vec2,
};
use malyx_core::{Report, printable};
use malyx_service::{Settings, Stored};

use crate::dialog::Purpose;
use crate::letters::Letters;
use crate::pages;
use crate::style::{self, bold, palette};
use crate::tasks::{Problem, Shared, Tasks, lock};
use crate::text::{self, Language, Texts};
use crate::widgets::{
    Mark, State, button, danger_button, filled_button, folder, notice, path, quiet, shield, strong,
    tab,
};

/// Between the texts and the edges of the window.
pub(crate) const MARGIN: f32 = 32.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Page {
    Scan,
    Protection,
    History,
    Quarantine,
    Settings,
}

impl Page {
    const ALL: [Self; 5] = [
        Self::Scan,
        Self::Protection,
        Self::History,
        Self::Quarantine,
        Self::Settings,
    ];

    fn name(self, texts: &Texts) -> &'static str {
        match self {
            Self::Scan => texts.scan,
            Self::Protection => texts.protection,
            Self::History => texts.history,
            Self::Quarantine => texts.quarantine,
            Self::Settings => texts.settings,
        }
    }
}

/// What the user asked for. It is done after the page is drawn, because the
/// shared state is locked meanwhile.
pub(crate) enum Order {
    Scan(Vec<PathBuf>),
    StopScan,
    Choose(Purpose),
    Quarantine(Box<Report>),
    Confirm(Confirm, String),
    Restore(String),
    Destroy(String),
    ShowInFolder(PathBuf),
    Copy(String),
    Change(Box<dyn FnOnce(&mut Settings)>),
    Update,
    CloseProblems,
    Page(Page),
}

/// Something that must be confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Confirm {
    Restore,
    Destroy,
}

/// What a page needs to draw itself.
pub(crate) struct View<'a> {
    pub(crate) shared: &'a Shared,
    pub(crate) language: Language,
    pub(crate) texts: &'static Texts,
    /// In seconds since 1970.
    pub(crate) now: u64,
    pub(crate) orders: &'a mut Vec<Order>,
    missing_letter: &'a mut Option<char>,
    letters: &'a Letters,
}

impl View<'_> {
    pub(crate) fn order(&mut self, order: Order) {
        self.orders.push(order);
    }

    pub(crate) fn when(&self, seconds: u64) -> String {
        text::when(self.language, seconds, self.now)
    }

    /// The name of a file, or a whole path, without deceptive characters.
    pub(crate) fn show(&mut self, ui: &Ui, path: &Path) -> String {
        let text = printable(&path.to_string_lossy());
        // Most names have only common letters.
        let unusual = text.chars().filter(|letter| *letter > '\u{24F}');
        for letter in unusual {
            if self.missing_letter.is_none() && self.letters.is_new(letter) {
                let font = FontId::new(14.5, egui::FontFamily::Proportional);
                if !ui.fonts_mut(|fonts| fonts.has_glyph(&font, letter)) {
                    *self.missing_letter = Some(letter);
                }
            }
        }
        text
    }

    /// The name of the file, then its folder on another line.
    pub(crate) fn name(&mut self, ui: &mut Ui, file: &Path) {
        let name = file.file_name().map_or(file, Path::new);
        let name = self.show(ui, name);
        path(ui, strong(&name).size(16.5));
    }

    pub(crate) fn folder(&mut self, ui: &mut Ui, file: &Path) {
        if let Some(folder) = file.parent().filter(|f| !f.as_os_str().is_empty()) {
            let folder = self.show(ui, folder);
            path(ui, RichText::new(folder).small().color(palette(ui).quiet));
        }
    }
}

pub(crate) struct App {
    pub(crate) tasks: Tasks,
    computer: Option<String>,
    page: Page,
    confirm: Option<(Confirm, String)>,
    letters: Letters,
}

impl App {
    pub(crate) fn new(tasks: Tasks, page: Page, computer: Option<String>) -> Self {
        Self {
            tasks,
            computer,
            page,
            confirm: None,
            letters: Letters::default(),
        }
    }

    /// Prepares the letters and the colours.
    pub(crate) fn prepare(&self, context: &egui::Context) {
        context.set_fonts(style::fonts(vec![]));
        style::apply(context);
    }

    /// Goes to this page as if the user did.
    pub(crate) fn open(&mut self, page: Page) {
        self.page = page;
        self.confirm = None;
    }

    pub(crate) fn draw(&mut self, ui: &mut Ui) {
        let mut orders = vec![];
        let mut missing_letter = None;
        let dropped: Vec<PathBuf> = ui.input(|input| {
            let files = input.raw.dropped_files.iter();
            files.map(|file| file.path().to_owned()).collect()
        });
        let is_dropping = ui.input(|input| !input.raw.hovered_files.is_empty());
        if !dropped.is_empty() {
            orders.push(Order::Page(Page::Scan));
            orders.push(Order::Scan(dropped));
        }

        let shared = self.tasks.shared.clone();
        let mut guard = lock(&shared);
        if std::mem::take(&mut guard.scan_was_asked) {
            self.page = Page::Scan;
        }
        if self.page == Page::History {
            guard.news = 0;
        }
        let shared = &*guard;
        let chosen = shared.settings.language.as_deref();
        let language = Language::find(chosen, self.computer.as_deref());
        let theme = match shared.settings.theme.as_deref() {
            Some("light") => ThemePreference::Light,
            Some("dark") => ThemePreference::Dark,
            _ => ThemePreference::System,
        };
        if ui.ctx().options(|options| options.theme_preference) != theme {
            ui.ctx().set_theme(theme);
        }
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let mut view = View {
            shared,
            language,
            texts: language.texts(),
            now: now.map_or(0, |time| time.as_secs()),
            orders: &mut orders,
            missing_letter: &mut missing_letter,
            letters: &self.letters,
        };

        band(ui, &mut view, self.page);
        let page = Frame::new().fill(palette(ui).page);
        CentralPanel::default().frame(page).show(ui, |ui| {
            // Each page remembers where it was.
            ScrollArea::vertical()
                .id_salt(self.page as u8)
                .auto_shrink(false)
                .show(ui, |ui| {
                    let margin = Margin::symmetric(MARGIN as i8, 26);
                    Frame::new().inner_margin(margin).show(ui, |ui| {
                        // Long lines are hard to read.
                        ui.set_max_width(ui.available_width().min(980.0));
                        problems(ui, &mut view);
                        match self.page {
                            Page::Scan => pages::scan::draw(ui, &mut view),
                            Page::Protection => pages::protection::draw(ui, &mut view),
                            Page::History => pages::history::draw(ui, &mut view),
                            Page::Quarantine => pages::quarantine::draw(ui, &mut view),
                            Page::Settings => pages::settings::draw(ui, &mut view),
                        }
                    });
                });
        });
        if let Some((confirm, id)) = self.confirm.clone()
            && !self::confirm(ui, &mut view, confirm, &id)
        {
            self.confirm = None;
        }
        if is_dropping {
            drop_zone(ui, view.texts);
        }

        // The orders lock it too.
        drop(guard);
        for order in orders {
            self.obey(ui, order);
        }
        if let Some(letter) = missing_letter
            && let Some(others) = self.letters.add(letter)
        {
            ui.ctx().set_fonts(style::fonts(others));
            ui.ctx().request_repaint();
        }
    }

    fn obey(&mut self, ui: &Ui, order: Order) {
        // Shows what just changed.
        ui.ctx().request_repaint();
        match order {
            Order::Scan(paths) => self.tasks.scan(paths),
            Order::StopScan => self.tasks.stop_scan(),
            Order::Choose(purpose) => self.tasks.choose(purpose),
            Order::Quarantine(report) => self.tasks.put_in_quarantine(*report),
            Order::Confirm(confirm, id) => self.confirm = Some((confirm, id)),
            Order::Restore(id) => self.tasks.restore(id),
            Order::Destroy(id) => self.tasks.destroy(id),
            Order::ShowInFolder(path) => self.tasks.show_in_folder(path),
            Order::Copy(text) => ui.ctx().copy_text(text),
            Order::Change(change) => self.tasks.change(change),
            Order::Update => self.tasks.update(None),
            Order::CloseProblems => self.tasks.lock().problems.clear(),
            Order::Page(page) => self.open(page),
        }
    }
}

/// The top of the window: its colour says at once if the computer is protected.
fn band(ui: &mut Ui, view: &mut View<'_>, shown: Page) {
    let texts = view.texts;
    let (state, title, meaning) = protection(view);
    let (back, front) = state.colors();
    Panel::top("band")
        .exact_size(144.0)
        .show_separator_line(false)
        .frame(Frame::new().fill(back))
        .show(ui, |ui| {
            let area = ui.max_rect();
            let right = area.max.x.min(area.min.x + 980.0 + 2.0 * MARGIN) - MARGIN;
            let inside = Rect::from_min_max(
                area.min + vec2(MARGIN, 24.0),
                pos2(right, area.max.y - 40.0),
            );
            ui.scope_builder(UiBuilder::new().max_rect(inside), |ui| {
                let layout = Layout::right_to_left(Align::Min);
                ui.with_layout(layout, |ui| {
                    if view.shared.settings.watch {
                        let size = vec2(56.0, 66.0);
                        let (area, _) = ui.allocate_exact_size(size, Sense::hover());
                        shield(ui.painter(), area, front, back);
                    } else if filled_button(ui, texts.turn_on, front, back) {
                        view.order(Order::Change(Box::new(|settings| settings.watch = true)));
                    }
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(strong(title).heading().color(front));
                        ui.add(Label::new(RichText::new(meaning).color(front)).truncate());
                    });
                });
            });
            // The letters of the tabs are not on the same line as the others: the
            // edge of the shown one would stand out.
            let tabs = Rect::from_min_max(
                pos2(area.min.x + MARGIN - 16.0, area.max.y - 40.0),
                area.max,
            );
            ui.scope_builder(UiBuilder::new().max_rect(tabs), |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    for page in Page::ALL {
                        let news = match page {
                            Page::History => view.shared.news,
                            _ => 0,
                        };
                        let name = page.name(texts);
                        if tab(ui, name, page == shown, news, (back, front)) {
                            view.order(Order::Page(page));
                        }
                    }
                });
            });
        });
}

/// The state of the background watch: its colour, its name, and what it means.
fn protection(view: &View<'_>) -> (State, &'static str, String) {
    let texts = view.texts;
    let settings = &view.shared.settings;
    if !settings.watch {
        return (State::Off, texts.not_protected, texts.only_scans.into());
    }
    let starts = (State::Off, texts.protection_starts, texts.one_moment.into());
    let Some(status) = &view.shared.status else {
        return starts;
    };
    let is_missing = status.folders.iter().any(|folder| folder.missing.is_some());
    if status.problem.is_some() || is_missing {
        let meaning = texts.see_protection.into();
        (State::Problem, texts.protection_fails, meaning)
    } else if status.folders.is_empty() && !settings.folders.is_empty() {
        starts
    } else if status.folders.is_empty() {
        (State::Off, texts.not_protected, texts.no_folder.into())
    } else {
        let meaning = text::watching(view.language, &settings.folders);
        (State::On, texts.protected, meaning)
    }
}

/// What went wrong with the last click.
fn problems(ui: &mut Ui, view: &mut View<'_>) {
    if view.shared.problems.is_empty() {
        return;
    }
    notice(ui, Mark::Attention, |ui| {
        for problem in &view.shared.problems {
            let text = match problem {
                Problem::NoDialog => view.texts.no_dialog.to_owned(),
                Problem::SettingsDamaged => view.texts.settings_damaged.to_owned(),
                Problem::SettingsNotSaved(reason) => {
                    format!("{} {reason}", view.texts.settings_not_saved)
                }
                Problem::LoginFailed(reason) => format!("{} {reason}", view.texts.login_failed),
            };
            ui.label(text);
        }
        ui.add_space(6.0);
        if button(ui, view.texts.close) {
            view.order(Order::CloseProblems);
        }
    });
}

/// `false` when the user has answered.
fn confirm(ui: &Ui, view: &mut View<'_>, confirm: Confirm, id: &str) -> bool {
    let mut stored = view.shared.stored.iter();
    let item = stored.find_map(|one| match one {
        Stored::Item(item) if item.id == id => Some(item),
        _ => None,
    });
    let texts = view.texts;
    let (title, meaning, act) = match confirm {
        Confirm::Restore => {
            let is_malicious = item.is_some_and(|item| {
                let mut reasons = item.reasons.iter();
                reasons.any(|reason| reason.strength == malyx_core::Strength::Proof)
            });
            let meaning = match is_malicious {
                true => texts.restore_malicious,
                false => texts.restore_other,
            };
            (texts.restore_title, meaning, texts.restore)
        }
        Confirm::Destroy => (texts.destroy_title, texts.destroy_means, texts.destroy),
    };
    let mut is_open = true;
    let answer = Modal::new(egui::Id::unique("confirm")).show(ui.ctx(), |ui| {
        ui.set_width(430.0);
        ui.label(strong(title).size(19.0));
        if let Some(item) = item {
            let shown = view.show(ui, item.path());
            quiet(ui, &shown);
        }
        ui.add_space(4.0);
        ui.label(meaning);
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            // First, so that it is the easiest one to press.
            if button(ui, texts.cancel) {
                is_open = false;
            }
            if danger_button(ui, act) {
                view.order(match confirm {
                    Confirm::Restore => Order::Restore(id.to_owned()),
                    Confirm::Destroy => Order::Destroy(id.to_owned()),
                });
                is_open = false;
            }
        });
    });
    is_open && !answer.should_close() && !ui.input(|input| input.key_pressed(Key::Escape))
}

/// Covers the window while files are held above it.
fn drop_zone(ui: &Ui, texts: &Texts) {
    let layer = egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("drop"));
    let painter = ui.ctx().layer_painter(layer);
    let area = ui.ctx().content_rect();
    let palette = palette(ui);
    painter.rect_filled(area, 0.0, palette.page.gamma_multiply(0.94));
    folder(&painter, area.shrink(MARGIN), palette.ink);
    let font = FontId::new(26.0, bold());
    let center = area.center() + vec2(0.0, 12.0);
    painter.text(
        center,
        Align2::CENTER_CENTER,
        texts.drop_now,
        font,
        palette.page,
    );
}
