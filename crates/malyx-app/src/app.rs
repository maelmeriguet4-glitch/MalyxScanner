//! What the window shows, whatever the system that draws it.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use egui::{
    Align2, CentralPanel, Color32, FontId, Frame, Image, Key, Margin, Modal, Panel, RichText,
    ScrollArea, TextureOptions, Ui, vec2,
};
use malyx_core::{Report, printable};
use malyx_service::{Settings, Stored};

use crate::dialog::Purpose;
use crate::letters::Letters;
use crate::pages;
use crate::style::{self, ACCENT, BACK, DANGER, GOOD, QUIET, SIDE, WARNING, bold};
use crate::tasks::{Problem, Shared, Tasks, lock};
use crate::text::{self, Language, Texts};
use crate::widgets::{button, card, dot, page_button, path, quiet, strong};

/// The shield of the project, 96 pixels wide and high, as red, green, blue and
/// opacity. Made from `assets/logo.png`, without its background.
pub(crate) const SHIELD: &[u8] = include_bytes!("../shield-96.rgba");
pub(crate) const SHIELD_SIZE: usize = 96;

/// Its size in the window.
const SHIELD_POINTS: f32 = 32.0;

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
        path(ui, strong(&name).size(15.5));
    }

    pub(crate) fn folder(&mut self, ui: &mut Ui, file: &Path) {
        if let Some(folder) = file.parent().filter(|f| !f.as_os_str().is_empty()) {
            let folder = self.show(ui, folder);
            path(ui, RichText::new(folder).small().color(QUIET));
        }
    }
}

pub(crate) struct App {
    pub(crate) tasks: Tasks,
    computer: Option<String>,
    page: Page,
    confirm: Option<(Confirm, String)>,
    /// With the number of pixels of its side.
    shield: Option<(usize, egui::TextureHandle)>,
    letters: Letters,
}

impl App {
    pub(crate) fn new(tasks: Tasks, page: Page, computer: Option<String>) -> Self {
        Self {
            tasks,
            computer,
            page,
            confirm: None,
            shield: None,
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
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let side = (SHIELD_POINTS * ui.pixels_per_point()).round() as usize;
        if self.shield.as_ref().is_none_or(|(old, _)| *old != side) {
            // The screen changed, or this is the first time.
            let options = TextureOptions::NEAREST;
            let image = ui.ctx().load_texture("shield", shield(side), options);
            self.shield = Some((side, image));
        }
        let size = vec2(SHIELD_POINTS, SHIELD_POINTS);
        let shield = self.shield.as_ref();
        let shield = shield.map(|(_, image)| Image::new(image).fit_to_exact_size(size));
        let mut view = View {
            shared,
            language,
            texts: language.texts(),
            now: now.map_or(0, |time| time.as_secs()),
            orders: &mut orders,
            missing_letter: &mut missing_letter,
            letters: &self.letters,
        };

        let side = Frame::new().fill(SIDE).inner_margin(Margin::same(14));
        Panel::left("pages")
            .exact_size(214.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(side)
            .show(ui, |ui| self::side(ui, &mut view, shield, self.page));
        let page = Frame::new().fill(BACK).inner_margin(Margin::ZERO);
        CentralPanel::default().frame(page).show(ui, |ui| {
            // Each page remembers where it was.
            ScrollArea::vertical()
                .id_salt(self.page as u8)
                .auto_shrink(false)
                .show(ui, |ui| {
                    let margin = Margin::symmetric(26, 24);
                    Frame::new().inner_margin(margin).show(ui, |ui| {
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

/// The shield with exactly the size that is drawn: each pixel is the average of
/// those that it covers.
fn shield(side: usize) -> egui::ColorImage {
    let side = side.clamp(1, SHIELD_SIZE);
    let covered = |i: usize| i * SHIELD_SIZE / side..((i + 1) * SHIELD_SIZE).div_ceil(side);
    let mut pixels = vec![];
    for (y, x) in (0..side).flat_map(|y| (0..side).map(move |x| (y, x))) {
        let (mut sum, mut count) = ([0_u32; 4], 0);
        for row in covered(y) {
            for column in covered(x) {
                let pixel = SHIELD[4 * (row * SHIELD_SIZE + column)..].first_chunk();
                let [r, g, b, a] = pixel.copied().unwrap_or([0; 4]);
                let pixel = Color32::from_rgba_unmultiplied(r, g, b, a);
                for (sum, part) in sum.iter_mut().zip(pixel.to_array()) {
                    *sum += u32::from(part);
                }
                count += 1;
            }
        }
        let [r, g, b, a] = sum.map(|sum| (sum / count) as u8);
        pixels.push(Color32::from_rgba_premultiplied(r, g, b, a));
    }
    egui::ColorImage::new([side, side], pixels)
}

/// The column on the left.
fn side(ui: &mut Ui, view: &mut View<'_>, shield: Option<Image<'_>>, shown: Page) {
    ui.horizontal(|ui| {
        if let Some(shield) = shield {
            ui.add(shield);
        }
        ui.label(strong("Malyx").size(20.0));
    });
    ui.add_space(14.0);
    ui.spacing_mut().item_spacing.y = 4.0;
    for page in Page::ALL {
        let news = match page {
            Page::History => view.shared.news,
            _ => 0,
        };
        if page_button(ui, page.name(view.texts), page == shown, news) {
            view.order(Order::Page(page));
        }
    }
    ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
        let (color, text) = protection(view);
        ui.horizontal(|ui| {
            dot(ui, color);
            let text = RichText::new(text).size(13.0).color(color);
            ui.add(egui::Label::new(text).truncate());
        });
    });
}

/// The state of the background watch, in one line.
pub(crate) fn protection(view: &View<'_>) -> (Color32, &'static str) {
    if !view.shared.settings.watch {
        return (QUIET, view.texts.not_protected);
    }
    let Some(status) = &view.shared.status else {
        return (WARNING, view.texts.protection_starts);
    };
    let is_missing = status.folders.iter().any(|folder| folder.missing.is_some());
    if status.problem.is_some() || is_missing {
        (DANGER, view.texts.protection_fails)
    } else if status.folders.is_empty() && !view.shared.settings.folders.is_empty() {
        (WARNING, view.texts.protection_starts)
    } else if status.folders.is_empty() {
        (WARNING, view.texts.not_protected)
    } else {
        (GOOD, view.texts.protected)
    }
}

/// What went wrong with the last click.
fn problems(ui: &mut Ui, view: &mut View<'_>) {
    if view.shared.problems.is_empty() {
        return;
    }
    card(ui, WARNING, |ui| {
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
        if button(ui, view.texts.close) {
            view.order(Order::CloseProblems);
        }
    });
    ui.add_space(8.0);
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
            let act = RichText::new(act).family(bold()).color(BACK);
            if ui.add(egui::Button::new(act).fill(DANGER)).clicked() {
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
    painter.rect_filled(area, 0.0, BACK.gamma_multiply(0.92));
    let border = egui::Stroke::new(2.0, ACCENT);
    painter.rect_stroke(area.shrink(14.0), 14.0, border, egui::StrokeKind::Inside);
    let font = FontId::new(24.0, bold());
    let text = texts.drop_now;
    painter.text(area.center(), Align2::CENTER_CENTER, text, font, ACCENT);
}
