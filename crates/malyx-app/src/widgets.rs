//! Pieces shared by the pages.

use egui::{
    Align, Align2, Button, Color32, CornerRadius, FontId, Frame, Label, Layout, Margin, Response,
    RichText, Sense, Stroke, Ui, WidgetInfo, vec2,
};

use crate::style::{ACCENT, BACK, BORDER, CARD, CONTROL_HOVERED, QUIET, TEXT, bold};

/// A block of information, as wide as the page.
pub(crate) fn card<R>(ui: &mut Ui, border: Color32, content: impl FnOnce(&mut Ui) -> R) -> R {
    let frame = Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(18, 14));
    let response = frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        content(ui)
    });
    ui.add_space(4.0);
    response.inner
}

pub(crate) fn plain_card<R>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> R) -> R {
    card(ui, BORDER, content)
}

/// The title of a page, and what it is for.
pub(crate) fn title(ui: &mut Ui, title: &str, meaning: &str) {
    ui.label(RichText::new(title).heading().color(TEXT));
    if !meaning.is_empty() {
        quiet(ui, meaning);
    }
    ui.add_space(10.0);
}

pub(crate) fn quiet(ui: &mut Ui, text: &str) -> Response {
    ui.label(RichText::new(text).color(QUIET))
}

pub(crate) fn strong(text: &str) -> RichText {
    RichText::new(text).family(bold()).color(TEXT)
}

/// The most useful button of a block.
pub(crate) fn main_button(ui: &mut Ui, text: &str) -> bool {
    let text = RichText::new(text).family(bold()).color(BACK);
    let button = Button::new(text).fill(ACCENT).stroke(Stroke::NONE);
    ui.add(button).clicked()
}

pub(crate) fn button(ui: &mut Ui, text: &str) -> bool {
    ui.button(strong(text)).clicked()
}

/// A coloured word, such as a verdict.
pub(crate) fn tag(ui: &mut Ui, text: &str, color: Color32) {
    let font = FontId::new(12.5, bold());
    let letters = ui.painter().layout_no_wrap(text.to_owned(), font, color);
    let space = vec2(9.0, 5.0);
    let (area, response) = ui.allocate_exact_size(letters.size() + 2.0 * space, Sense::hover());
    response.widget_info(|| WidgetInfo::labeled(egui::Role::Label, true, text));
    let back = color.gamma_multiply(0.14);
    ui.painter().rect_filled(area, CornerRadius::same(6), back);
    ui.painter().galley(area.min + space, letters, color);
}

/// One line: `left` uses the space that `right` leaves. The buttons of `right`
/// are added from right to left.
pub(crate) fn line(ui: &mut Ui, right: impl FnOnce(&mut Ui), left: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            right(ui);
            ui.with_layout(Layout::left_to_right(Align::Center), left);
        });
    });
}

/// A path, cut if it is too long. The whole path appears under the pointer.
pub(crate) fn path(ui: &mut Ui, text: RichText) {
    ui.add(Label::new(text).truncate());
}

/// The name of a page, in the column on the left.
pub(crate) fn page_button(ui: &mut Ui, text: &str, is_shown: bool, news: usize) -> bool {
    let size = vec2(ui.available_width(), 38.0);
    let (area, response) = ui.allocate_exact_size(size, Sense::click());
    let info = || WidgetInfo::selected(egui::Role::Button, true, is_shown, text);
    response.widget_info(info);
    let painter = ui.painter();
    let radius = CornerRadius::same(8);
    if is_shown {
        painter.rect_filled(area, radius, ACCENT.gamma_multiply(0.16));
    } else if response.hovered() {
        painter.rect_filled(area, radius, CONTROL_HOVERED.gamma_multiply(0.6));
    }
    if response.has_focus() {
        let border = Stroke::new(1.5, ACCENT);
        painter.rect_stroke(area, radius, border, egui::StrokeKind::Inside);
    }
    let color = if is_shown { ACCENT } else { TEXT };
    painter.text(
        area.left_center() + vec2(14.0, 0.0),
        Align2::LEFT_CENTER,
        text,
        FontId::new(14.5, bold()),
        color,
    );
    if news > 0 {
        let center = area.right_center() - vec2(20.0, 0.0);
        painter.circle_filled(center, 10.0, crate::style::DANGER);
        let news = if news > 99 {
            "99+".into()
        } else {
            news.to_string()
        };
        let font = FontId::new(11.5, bold());
        painter.text(center, Align2::CENTER_CENTER, news, font, BACK);
    }
    response.clicked()
}

/// A small disc that sums up a state. It always comes with a text.
pub(crate) fn dot(ui: &mut Ui, color: Color32) {
    let (area, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
    ui.painter().circle_filled(area.center(), 4.5, color);
}
