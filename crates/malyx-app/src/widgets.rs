//! Pieces shared by the pages.

use egui::text::{LayoutJob, TextFormat};
use egui::{
    Color32, CornerRadius, CursorIcon, FontId, Frame, Label, Layout, Margin, Painter, Pos2, Rect,
    Response, RichText, Sense, Shape, Stroke, StrokeKind, TextStyle, Ui, WidgetInfo, pos2, vec2,
};
use malyx_core::Verdict;

use crate::style::{BLACK, GREEN, Palette, RED, WHITE, YELLOW, bold, palette};

/// Width of the drawings on the left of the rows.
const MARK: i8 = 34;

/// Width of the names on the left of the sections.
const NAME: f32 = 190.0;

pub(crate) fn quiet(ui: &mut Ui, text: &str) -> Response {
    let color = palette(ui).quiet;
    ui.label(RichText::new(text).color(color))
}

pub(crate) fn small(ui: &mut Ui, text: &str, color: Color32) -> Response {
    ui.label(RichText::new(text).small().color(color))
}

pub(crate) fn strong(text: &str) -> RichText {
    RichText::new(text).family(bold())
}

/// The most useful button of a page.
pub(crate) fn main_button(ui: &mut Ui, text: &str) -> bool {
    let palette = palette(ui);
    filled_button(ui, text, palette.ink, palette.page)
}

pub(crate) fn danger_button(ui: &mut Ui, text: &str) -> bool {
    filled_button(ui, text, RED, WHITE)
}

pub(crate) fn filled_button(ui: &mut Ui, text: &str, back: Color32, front: Color32) -> bool {
    any_button(ui, text, |painter, area, is_hovered| {
        let back = if is_hovered {
            back.lerp_to_gamma(front, 0.18)
        } else {
            back
        };
        painter.rect_filled(area, CornerRadius::same(4), back);
        front
    })
}

pub(crate) fn button(ui: &mut Ui, text: &str) -> bool {
    let palette = palette(ui);
    any_button(ui, text, |painter, area, is_hovered| {
        let border = if is_hovered {
            palette.ink
        } else {
            palette.quiet
        };
        let border = Stroke::new(1.0, border);
        let back = if is_hovered {
            palette.line
        } else {
            palette.page
        };
        painter.rect(area, 4.0, back, border, StrokeKind::Inside);
        palette.ink
    })
}

/// `back` draws what is behind the text, and gives the colour of the text.
fn any_button(ui: &mut Ui, text: &str, back: impl FnOnce(&Painter, Rect, bool) -> Color32) -> bool {
    let font = TextStyle::Button.resolve(ui.style());
    let painter = ui.painter();
    let letters = painter.layout_no_wrap(text.to_owned(), font, Color32::PLACEHOLDER);
    let space = vec2(16.0, 8.0);
    let (area, response) = ui.allocate_exact_size(letters.size() + 2.0 * space, Sense::click());
    response.widget_info(|| WidgetInfo::labeled(egui::Role::Button, true, text));
    let color = back(ui.painter(), area, response.hovered());
    ui.painter().galley(area.min + space, letters, color);
    focus(ui, &response);
    response.clicked()
}

/// Shows where the keyboard is.
fn focus(ui: &Ui, response: &Response) {
    if response.has_focus() {
        let border = Stroke::new(2.0, palette(ui).ink);
        let area = response.rect.expand(3.0);
        let painter = ui.painter();
        painter.rect_stroke(area, 6.0, border, StrokeKind::Middle);
    }
}

/// A less important button, inside a text.
pub(crate) fn link(ui: &mut Ui, text: &str) -> bool {
    let palette = palette(ui);
    let text = RichText::new(text).small().color(palette.quiet).underline();
    let response = ui.add(egui::Link::new(text));
    response.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

/// One of several answers. Gives `true` when it becomes the chosen one.
pub(crate) fn choice(ui: &mut Ui, text: &str, is_chosen: bool) -> bool {
    let is_clicked = match is_chosen {
        true => main_button(ui, text),
        false => button(ui, text),
    };
    is_clicked && !is_chosen
}

/// The drawing of a verdict. Each one has its own shape, for those who do not see
/// colours well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mark {
    /// Do not go further.
    Stop,
    Attention,
    /// Half of a disc: a part is missing.
    Partial,
    /// An empty circle. Never a tick, which would promise something.
    Nothing,
}

impl From<Verdict> for Mark {
    fn from(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Malicious => Self::Stop,
            Verdict::NeedsReview => Self::Attention,
            Verdict::Incomplete => Self::Partial,
            Verdict::NoThreatFound => Self::Nothing,
        }
    }
}

impl Mark {
    /// Fits in a square of `side`.
    pub(crate) fn draw(self, painter: &Painter, center: Pos2, side: f32, palette: &Palette) {
        let half = side / 2.0;
        let at = |x: f32, y: f32| center + vec2(x, y) * half;
        match self {
            Self::Stop => {
                let cut = 0.42;
                let corners = [
                    at(-cut, -1.0),
                    at(cut, -1.0),
                    at(1.0, -cut),
                    at(1.0, cut),
                    at(cut, 1.0),
                    at(-cut, 1.0),
                    at(-1.0, cut),
                    at(-1.0, -cut),
                ];
                painter.add(Shape::convex_polygon(corners.into(), RED, Stroke::NONE));
                let bar = Rect::from_center_size(center, vec2(side * 0.52, side * 0.15));
                painter.rect_filled(bar, 0.0, WHITE);
            }
            Self::Attention => {
                let corners = vec![at(0.0, -0.95), at(1.05, 0.9), at(-1.05, 0.9)];
                painter.add(Shape::convex_polygon(corners, YELLOW, Stroke::NONE));
                let bar = Rect::from_center_size(at(0.0, 0.1), vec2(side * 0.12, side * 0.32));
                painter.rect_filled(bar, 0.0, BLACK);
                let dot = Rect::from_center_size(at(0.0, 0.65), vec2(side * 0.12, side * 0.12));
                painter.rect_filled(dot, 0.0, BLACK);
            }
            Self::Partial => {
                let border = Stroke::new(1.5, palette.quiet);
                painter.circle_stroke(center, half * 0.85, border);
                let points = (0..=16).map(|i| {
                    let angle = std::f32::consts::PI * (0.5 + i as f32 / 16.0);
                    at(angle.cos() * 0.85, angle.sin() * 0.85)
                });
                let points = points.collect();
                painter.add(Shape::convex_polygon(points, palette.quiet, Stroke::NONE));
            }
            Self::Nothing => {
                painter.circle_stroke(center, half * 0.8, Stroke::new(2.0, palette.good));
            }
        }
    }
}

/// A verdict and its name, in the middle of a text.
pub(crate) fn verdict(ui: &mut Ui, verdict: Verdict, text: &str) {
    let palette = palette(ui);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (area, _) = ui.allocate_exact_size(vec2(16.0, 16.0), Sense::hover());
        Mark::from(verdict).draw(ui.painter(), area.center(), 15.0, palette);
        ui.label(strong(text).color(palette.verdict(verdict)));
    });
}

/// A thin line between two parts of the page.
pub(crate) fn separation(ui: &mut Ui) {
    let size = vec2(ui.available_width(), 1.0);
    let (area, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(area, 0.0, palette(ui).line);
}

/// One file of a list. `left` uses the width that `right` leaves. The buttons of
/// `right` are added from right to left.
pub(crate) fn row(
    ui: &mut Ui,
    mark: Option<Mark>,
    right: impl FnOnce(&mut Ui),
    left: impl FnOnce(&mut Ui),
) {
    separation(ui);
    let margin = Margin {
        left: MARK,
        right: 0,
        top: 12,
        bottom: 12,
    };
    let response = Frame::new().inner_margin(margin).show(ui, |ui| {
        ui.with_layout(Layout::right_to_left(egui::Align::Min), |ui| {
            right(ui);
            ui.add_space(8.0);
            ui.with_layout(Layout::top_down(egui::Align::Min), |ui| {
                ui.set_width(ui.available_width());
                left(ui);
            });
        });
    });
    if let Some(mark) = mark {
        let center = response.response.rect.min + vec2(10.0, 23.0);
        mark.draw(ui.painter(), center, 19.0, palette(ui));
    }
}

/// Something that the user must know, above the page.
pub(crate) fn notice(ui: &mut Ui, mark: Mark, content: impl FnOnce(&mut Ui)) {
    row(ui, Some(mark), |_| {}, content);
    separation(ui);
    ui.add_space(20.0);
}

/// A part of a page, with its name on the left.
pub(crate) fn section(ui: &mut Ui, name: &str, content: impl FnOnce(&mut Ui)) {
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        let layout = Layout::top_down(egui::Align::Min);
        ui.allocate_ui_with_layout(vec2(NAME, 0.0), layout, |ui| {
            ui.set_width(NAME);
            ui.set_max_width(NAME - 20.0);
            ui.label(strong(name));
        });
        ui.vertical(|ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
            content(ui);
        });
    });
    ui.add_space(20.0);
}

/// Between two sections.
pub(crate) fn next_section(ui: &mut Ui) {
    separation(ui);
    ui.add_space(18.0);
}

/// A page where there is nothing to show yet.
pub(crate) fn empty(ui: &mut Ui, text: &str, meaning: &str) {
    ui.label(strong(text).size(19.0));
    quiet(ui, meaning);
}

/// A bold word, then a sentence.
pub(crate) fn sentence(ui: &mut Ui, word: &str, color: Color32, text: &str) {
    let mut job = LayoutJob::default();
    let format = |family, color| TextFormat {
        font_id: FontId::new(15.0, family),
        color,
        ..Default::default()
    };
    job.append(word, 0.0, format(bold(), color));
    if !text.is_empty() {
        let regular = egui::FontFamily::Proportional;
        job.append(text, 7.0, format(regular, palette(ui).ink));
    }
    ui.label(job);
}

/// A path, cut if it is too long. The whole path appears under the pointer.
pub(crate) fn path(ui: &mut Ui, text: RichText) {
    ui.add(Label::new(text).truncate());
}

/// The name of a page, on the coloured band. The shown one joins its page.
pub(crate) fn tab(
    ui: &mut Ui,
    text: &str,
    is_shown: bool,
    news: usize,
    (back, front): (Color32, Color32),
) -> bool {
    let palette = palette(ui);
    let color = if is_shown { palette.ink } else { front };
    let font = FontId::new(15.0, bold());
    let letters = ui.painter().layout_no_wrap(text.to_owned(), font, color);
    let disc = if news > 0 { 26.0 } else { 0.0 };
    let size = vec2(letters.size().x + 32.0 + disc, 40.0);
    let (area, response) = ui.allocate_exact_size(size, Sense::click());
    let info = || WidgetInfo::selected(egui::Role::Button, true, is_shown, text);
    response.widget_info(info);
    let painter = ui.painter();
    let radius = CornerRadius {
        nw: 6,
        ne: 6,
        sw: 0,
        se: 0,
    };
    if is_shown {
        painter.rect_filled(area, radius, palette.page);
    } else if response.hovered() {
        painter.rect_filled(area, radius, front.gamma_multiply(0.16));
    }
    if response.has_focus() {
        let border = Stroke::new(2.0, color);
        painter.rect_stroke(area.shrink(4.0), 3.0, border, StrokeKind::Inside);
    }
    let place = pos2(area.min.x + 16.0, area.center().y - letters.size().y / 2.0);
    painter.galley(place, letters, color);
    if news > 0 {
        let center = area.right_center() - vec2(22.0, 0.0);
        painter.circle_filled(center, 10.0, color);
        let news = if news > 99 {
            "99+".into()
        } else {
            news.to_string()
        };
        let font = FontId::new(12.0, bold());
        let behind = if is_shown { palette.page } else { back };
        painter.text(center, egui::Align2::CENTER_CENTER, news, font, behind);
    }
    response.clicked()
}

/// The shield of the project, in two colours.
pub(crate) fn shield(painter: &Painter, area: Rect, color: Color32, letter: Color32) {
    // The same as `packaging/malyx.svg`.
    let at = |(x, y): (f32, f32)| {
        let scale = area.height() / 743.0;
        area.center_top() + vec2((x - 512.0) * scale, (y - 134.0) * scale)
    };
    let edge = [
        (512.0, 134.0),
        (808.0, 226.0),
        (772.0, 571.0),
        (694.0, 740.0),
        (512.0, 877.0),
        (330.0, 740.0),
        (253.0, 571.0),
        (217.0, 226.0),
    ];
    let edge = edge.map(at).into();
    painter.add(Shape::convex_polygon(edge, color, Stroke::NONE));
    let width = 64.0 * area.height() / 743.0;
    let points = [
        (355.0, 637.0),
        (355.0, 408.0),
        (435.0, 516.0),
        (512.0, 428.0),
        (589.0, 516.0),
        (669.0, 408.0),
        (669.0, 637.0),
    ];
    let points = points.map(at);
    painter.add(Shape::line(points.into(), Stroke::new(width, letter)));
    for end in [points[0], points[6]] {
        painter.circle_filled(end, width / 2.0 - 0.4, letter);
    }
}

/// A closed folder, as wide and high as `area`.
pub(crate) fn folder(painter: &Painter, area: Rect, color: Color32) {
    let mut flap = area;
    flap.set_width(190.0_f32.min(area.width() / 2.0));
    flap.set_height(40.0);
    painter.rect_filled(flap, CornerRadius::same(10), color);
    let mut body = area;
    body.min.y += 24.0;
    let radius = CornerRadius {
        nw: 0,
        ne: 10,
        sw: 10,
        se: 10,
    };
    painter.rect_filled(body, radius, color);
}

/// What the colour of the band says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    On,
    /// Off, or not sure yet.
    Off,
    Problem,
}

impl State {
    /// The band, and what is written on it.
    pub(crate) fn colors(self) -> (Color32, Color32) {
        match self {
            Self::On => (GREEN, WHITE),
            Self::Off => (YELLOW, BLACK),
            Self::Problem => (RED, WHITE),
        }
    }
}
