//! Colours, letters and spaces.
//!
//! Colours are only for what they mean: everything else is ink on a page.

use std::sync::Arc;

use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Shadow, Stroke,
    TextStyle, Theme, Ui, Visuals, vec2,
};
use malyx_core::Verdict;

/// The colours of the pages, in the light or in the dark.
pub(crate) struct Palette {
    /// Behind the texts.
    pub(crate) page: Color32,
    /// The folder where files are dropped.
    pub(crate) sheet: Color32,
    pub(crate) ink: Color32,
    /// Less important texts.
    pub(crate) quiet: Color32,
    /// Between two rows.
    pub(crate) line: Color32,
    pub(crate) danger: Color32,
    pub(crate) warning: Color32,
    pub(crate) good: Color32,
}

const LIGHT: Palette = Palette {
    page: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    sheet: Color32::from_rgb(0xEE, 0xF0, 0xEF),
    ink: Color32::from_rgb(0x17, 0x19, 0x1A),
    quiet: Color32::from_rgb(0x5A, 0x60, 0x62),
    line: Color32::from_rgb(0xDC, 0xDF, 0xDE),
    danger: Color32::from_rgb(0xB3, 0x30, 0x1F),
    warning: Color32::from_rgb(0x85, 0x57, 0x00),
    good: Color32::from_rgb(0x1C, 0x6B, 0x4A),
};

const DARK: Palette = Palette {
    page: Color32::from_rgb(0x1D, 0x1F, 0x20),
    sheet: Color32::from_rgb(0x2A, 0x2D, 0x2E),
    ink: Color32::from_rgb(0xF0, 0xF1, 0xEF),
    quiet: Color32::from_rgb(0xA6, 0xAC, 0xAD),
    line: Color32::from_rgb(0x38, 0x3C, 0x3E),
    danger: Color32::from_rgb(0xFF, 0x8A, 0x75),
    warning: Color32::from_rgb(0xEF, 0xB6, 0x2E),
    good: Color32::from_rgb(0x73, 0xC9, 0x9E),
};

/// Large surfaces, which are the same in the light and in the dark.
pub(crate) const GREEN: Color32 = Color32::from_rgb(0x1C, 0x6B, 0x4A);
pub(crate) const YELLOW: Color32 = Color32::from_rgb(0xEF, 0xB6, 0x2E);
pub(crate) const RED: Color32 = Color32::from_rgb(0xB3, 0x30, 0x1F);
pub(crate) const WHITE: Color32 = Color32::WHITE;
pub(crate) const BLACK: Color32 = LIGHT.ink;

impl Palette {
    pub(crate) fn of(theme: Theme) -> &'static Self {
        match theme {
            Theme::Light => &LIGHT,
            Theme::Dark => &DARK,
        }
    }

    pub(crate) fn verdict(&self, verdict: Verdict) -> Color32 {
        match verdict {
            Verdict::Malicious => self.danger,
            Verdict::NeedsReview => self.warning,
            Verdict::Incomplete => self.quiet,
            Verdict::NoThreatFound => self.good,
        }
    }
}

/// The colours of this page.
pub(crate) fn palette(ui: &Ui) -> &'static Palette {
    Palette::of(ui.ctx().theme())
}

/// The bold letters.
pub(crate) fn bold() -> FontFamily {
    FontFamily::Name("bold".into())
}

/// `others` are more letters, for the alphabets that Atkinson does not have.
pub(crate) fn fonts(others: Vec<Vec<u8>>) -> FontDefinitions {
    let mut fonts = FontDefinitions::empty();
    let mut add = |name: &str, data: FontData| {
        fonts.font_data.insert(name.to_owned(), Arc::new(data));
        name.to_owned()
    };
    let regular = include_bytes!("../fonts/Atkinson-Regular.ttf");
    let regular = add("regular", FontData::from_static(regular));
    let heavy = include_bytes!("../fonts/Atkinson-Bold.ttf");
    let heavy = add("bold", FontData::from_static(heavy));
    let others: Vec<String> = others
        .into_iter()
        .enumerate()
        .map(|(i, data)| add(&format!("other {i}"), FontData::from_owned(data)))
        .collect();
    for (family, first) in [
        (FontFamily::Proportional, &regular),
        (FontFamily::Monospace, &regular),
        (bold(), &heavy),
    ] {
        let all = [first].into_iter().chain(&others).cloned().collect();
        fonts.families.insert(family, all);
    }
    fonts
}

pub(crate) fn apply(context: &egui::Context) {
    // Ready-made discs need images that are stretched, which `paint` does not do
    // well.
    context.tessellation_options_mut(|options| options.prerasterized_discs = false);
    // When the computer says nothing.
    context.options_mut(|options| options.fallback_theme = Theme::Light);
    for theme in [Theme::Light, Theme::Dark] {
        context.set_visuals_of(theme, visuals(theme));
        context.style_mut_of(theme, |style| {
            let regular = FontFamily::Proportional;
            style.text_styles = [
                (TextStyle::Small, FontId::new(13.5, regular.clone())),
                (TextStyle::Body, FontId::new(15.0, regular)),
                (TextStyle::Button, FontId::new(15.0, bold())),
                (TextStyle::Heading, FontId::new(26.0, bold())),
                (
                    TextStyle::Monospace,
                    FontId::new(13.5, FontFamily::Monospace),
                ),
            ]
            .into();
            style.spacing.item_spacing = vec2(8.0, 4.0);
            style.spacing.interact_size.y = 24.0;
            style.spacing.icon_width = 20.0;
            style.spacing.icon_spacing = 10.0;
            // Around the questions.
            style.spacing.menu_margin = Margin::same(24);
            style.animation_time = 0.0;
        });
    }
}

fn visuals(theme: Theme) -> Visuals {
    let palette = Palette::of(theme);
    let mut visuals = theme.default_visuals();
    visuals.panel_fill = palette.page;
    visuals.window_fill = palette.page;
    visuals.window_stroke = Stroke::new(1.0, palette.quiet);
    visuals.window_corner_radius = CornerRadius::same(6);
    visuals.menu_corner_radius = CornerRadius::same(6);
    visuals.window_shadow = Shadow::NONE;
    visuals.popup_shadow = Shadow::NONE;
    visuals.extreme_bg_color = palette.sheet;
    visuals.hyperlink_color = palette.quiet;
    visuals.selection.bg_fill = YELLOW;
    visuals.selection.stroke = Stroke::new(1.0, BLACK);
    let widgets = &mut visuals.widgets;
    for (widget, border) in [
        (&mut widgets.noninteractive, palette.line),
        (&mut widgets.inactive, palette.quiet),
        (&mut widgets.hovered, palette.ink),
        (&mut widgets.active, palette.ink),
        (&mut widgets.open, palette.ink),
    ] {
        widget.bg_fill = palette.page;
        widget.weak_bg_fill = palette.page;
        widget.bg_stroke = Stroke::new(1.5, border);
        widget.fg_stroke = Stroke::new(1.5, palette.ink);
        widget.corner_radius = CornerRadius::same(4);
        widget.expansion = 0.0;
    }
    visuals.widgets.noninteractive.bg_stroke.width = 1.0;
    visuals
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How much two colours differ, from 1 to 21, as WCAG 2 defines it.
    fn contrast(one: Color32, other: Color32) -> f32 {
        let light = |color: Color32| {
            let part = |part: u8| {
                let part = f32::from(part) / 255.0;
                match part <= 0.040_45 {
                    true => part / 12.92,
                    false => ((part + 0.055) / 1.055).powf(2.4),
                }
            };
            0.2126 * part(color.r()) + 0.7152 * part(color.g()) + 0.0722 * part(color.b()) + 0.05
        };
        let (one, other) = (light(one), light(other));
        one.max(other) / one.min(other)
    }

    #[test]
    fn every_text_can_be_read_on_its_background() {
        for palette in [&LIGHT, &DARK] {
            let texts = [
                palette.ink,
                palette.quiet,
                palette.danger,
                palette.warning,
                palette.good,
            ];
            for text in texts {
                assert!(contrast(text, palette.page) >= 4.5, "{text:?}");
            }
            for text in [palette.ink, palette.quiet] {
                assert!(contrast(text, palette.sheet) >= 4.5, "{text:?}");
            }
        }
        for (text, back) in [(WHITE, GREEN), (BLACK, YELLOW), (WHITE, RED)] {
            assert!(contrast(text, back) >= 4.5, "{back:?}");
        }
    }
}
