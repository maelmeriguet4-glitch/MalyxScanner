//! Colours, letters and spaces.

use std::sync::Arc;

use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke,
    TextStyle, Visuals, vec2,
};
use malyx_core::Verdict;

/// Behind everything.
pub(crate) const BACK: Color32 = Color32::from_rgb(0x0B, 0x11, 0x1C);
/// The column of the pages.
pub(crate) const SIDE: Color32 = Color32::from_rgb(0x0E, 0x16, 0x24);
/// A block of information.
pub(crate) const CARD: Color32 = Color32::from_rgb(0x13, 0x1D, 0x2E);
/// Around a block.
pub(crate) const BORDER: Color32 = Color32::from_rgb(0x24, 0x32, 0x49);
/// Buttons.
const CONTROL: Color32 = Color32::from_rgb(0x1D, 0x2A, 0x40);
pub(crate) const CONTROL_HOVERED: Color32 = Color32::from_rgb(0x28, 0x39, 0x55);
pub(crate) const TEXT: Color32 = Color32::from_rgb(0xE8, 0xEE, 0xF7);
/// Less important texts. Still readable on every background above.
pub(crate) const QUIET: Color32 = Color32::from_rgb(0x9D, 0xAD, 0xC4);
/// The blue of the shield.
pub(crate) const ACCENT: Color32 = Color32::from_rgb(0x4C, 0xD7, 0xFF);
pub(crate) const DANGER: Color32 = Color32::from_rgb(0xFF, 0x7B, 0x86);
pub(crate) const WARNING: Color32 = Color32::from_rgb(0xFF, 0xC0, 0x69);
pub(crate) const GOOD: Color32 = Color32::from_rgb(0x4F, 0xE3, 0xC1);

/// The bold letters.
pub(crate) fn bold() -> FontFamily {
    FontFamily::Name("bold".into())
}

pub(crate) fn color(verdict: Verdict) -> Color32 {
    match verdict {
        Verdict::Malicious => DANGER,
        Verdict::NeedsReview => WARNING,
        Verdict::Incomplete => QUIET,
        Verdict::NoThreatFound => GOOD,
    }
}

/// `others` are more letters, for the alphabets that Inter does not have.
pub(crate) fn fonts(others: Vec<Vec<u8>>) -> FontDefinitions {
    let mut fonts = FontDefinitions::empty();
    let mut add = |name: &str, data: FontData| {
        fonts.font_data.insert(name.to_owned(), Arc::new(data));
        name.to_owned()
    };
    let regular = include_bytes!("../fonts/Inter-Regular.otf");
    let regular = add("regular", FontData::from_static(regular));
    let semi_bold = include_bytes!("../fonts/Inter-SemiBold.otf");
    let semi_bold = add("bold", FontData::from_static(semi_bold));
    let others: Vec<String> = others
        .into_iter()
        .enumerate()
        .map(|(i, data)| add(&format!("other {i}"), FontData::from_owned(data)))
        .collect();
    for (family, first) in [
        (FontFamily::Proportional, &regular),
        (FontFamily::Monospace, &regular),
        (bold(), &semi_bold),
    ] {
        let all = [first].into_iter().chain(&others).cloned().collect();
        fonts.families.insert(family, all);
    }
    fonts
}

pub(crate) fn apply(context: &egui::Context) {
    context.set_theme(egui::Theme::Dark);
    // Ready-made discs need images that are stretched, which `paint` does not do
    // well.
    context.tessellation_options_mut(|options| options.prerasterized_discs = false);
    let mut visuals = Visuals::dark();
    visuals.panel_fill = BACK;
    visuals.window_fill = CARD;
    visuals.window_stroke = Stroke::new(1.0, BORDER);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.menu_corner_radius = CornerRadius::same(12);
    visuals.extreme_bg_color = BACK;
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = Color32::from_rgb(0x1B, 0x55, 0x73);
    visuals.selection.stroke = Stroke::new(1.0, TEXT);
    let widgets = &mut visuals.widgets;
    for (widget, fill, border) in [
        (&mut widgets.noninteractive, CARD, BORDER),
        (&mut widgets.inactive, CONTROL, CONTROL),
        (&mut widgets.hovered, CONTROL_HOVERED, CONTROL_HOVERED),
        (&mut widgets.active, CONTROL_HOVERED, ACCENT),
        (&mut widgets.open, CONTROL_HOVERED, CONTROL_HOVERED),
    ] {
        widget.bg_fill = fill;
        widget.weak_bg_fill = fill;
        widget.bg_stroke = Stroke::new(1.0, border);
        widget.fg_stroke = Stroke::new(1.0, TEXT);
        widget.corner_radius = CornerRadius::same(8);
        widget.expansion = 0.0;
    }
    context.set_visuals_of(egui::Theme::Dark, visuals);
    context.style_mut_of(egui::Theme::Dark, |style| {
        let regular = FontFamily::Proportional;
        style.text_styles = [
            (TextStyle::Small, FontId::new(12.5, regular.clone())),
            (TextStyle::Body, FontId::new(14.5, regular)),
            (TextStyle::Button, FontId::new(14.5, bold())),
            (TextStyle::Heading, FontId::new(24.0, bold())),
            (
                TextStyle::Monospace,
                FontId::new(13.0, FontFamily::Monospace),
            ),
        ]
        .into();
        style.spacing.item_spacing = vec2(10.0, 8.0);
        style.spacing.button_padding = vec2(14.0, 8.0);
        style.spacing.interact_size.y = 34.0;
        // Around the questions.
        style.spacing.menu_margin = Margin::same(22);
        style.animation_time = 0.0;
    });
}
