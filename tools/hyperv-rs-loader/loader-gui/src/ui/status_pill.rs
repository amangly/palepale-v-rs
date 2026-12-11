//! Restrained inline/compact semantic status indicator with optional wrapped subline.

use gpui::{App, FontWeight, IntoElement, SharedString, Window, div, prelude::*, px};

use crate::theme::{self, Tone};
use crate::ui::format_wrappable_path;

/// Size presets for [`StatusPill`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatusPillSize {
    Sm,
    #[default]
    Md,
    Lg,
}

/// Read-only semantic status indicator rendered with restrained developer-tool
/// geometry (4px corner radius, subtle border or borderless inline dot+label).
#[derive(IntoElement)]
pub struct StatusPill {
    label: SharedString,
    value: Option<SharedString>,
    tone: Tone,
    size: StatusPillSize,
    subline: Option<SharedString>,
    show_dot: bool,
    inline: bool,
    outline: bool,
    monospace_subline: bool,
    wrap_paths: bool,
}

impl StatusPill {
    pub fn new(label: impl Into<SharedString>, tone: Tone) -> Self {
        Self {
            label: label.into(),
            value: None,
            tone,
            size: StatusPillSize::Md,
            subline: None,
            show_dot: true,
            inline: false,
            outline: false,
            monospace_subline: true,
            wrap_paths: true,
        }
    }

    pub fn success(label: impl Into<SharedString>) -> Self {
        Self::new(label, Tone::Success)
    }

    pub fn warning(label: impl Into<SharedString>) -> Self {
        Self::new(label, Tone::Warning)
    }

    pub fn error(label: impl Into<SharedString>) -> Self {
        Self::new(label, Tone::Error)
    }

    pub fn loading(label: impl Into<SharedString>) -> Self {
        Self::new(label, Tone::Info)
    }

    pub fn unknown(label: impl Into<SharedString>) -> Self {
        Self::new(label, Tone::Neutral)
    }

    pub fn size(mut self, size: StatusPillSize) -> Self {
        self.size = size;
        self
    }

    pub fn subline(mut self, subline: impl Into<SharedString>) -> Self {
        self.subline = Some(subline.into());
        self
    }

    pub fn maybe_subline(mut self, subline: Option<SharedString>) -> Self {
        self.subline = subline;
        self
    }

    pub fn show_dot(mut self, show: bool) -> Self {
        self.show_dot = show;
        self
    }

    /// Renders as a quiet inline dot + label without background fill or border.
    pub fn inline(mut self, inline: bool) -> Self {
        self.inline = inline;
        self
    }

    /// Renders as an outline tag (transparent background + hairline semantic border),
    /// adapted from GPUI Kit's `Tag::outline()` pattern.
    pub fn outline(mut self, outline: bool) -> Self {
        self.outline = outline;
        self
    }

    /// Optional compact secondary value rendered beside the label inside the pill.
    pub fn value(mut self, value: impl Into<SharedString>) -> Self {
        self.value = Some(value.into());
        self
    }

    pub fn monospace_subline(mut self, mono: bool) -> Self {
        self.monospace_subline = mono;
        self
    }

    pub fn wrap_paths(mut self, wrap: bool) -> Self {
        self.wrap_paths = wrap;
        self
    }

    /// Exposes the tone for testing and composition inspection.
    pub fn tone(&self) -> Tone {
        self.tone
    }

    /// Exposes the display label for testing and composition inspection.
    pub fn label(&self) -> &str {
        self.label.as_ref()
    }
}

impl RenderOnce for StatusPill {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let palette = self.tone.palette();

        let (px_pad, py_pad, font_sz, dot_px, weight) = match self.size {
            StatusPillSize::Sm => (
                px(7.0),
                px(2.0),
                theme::type_scale::caption(),
                px(5.5),
                FontWeight::MEDIUM,
            ),
            StatusPillSize::Md => (
                px(8.0),
                px(3.0),
                theme::type_scale::label(),
                px(6.0),
                FontWeight::MEDIUM,
            ),
            StatusPillSize::Lg => (
                px(9.0),
                px(3.5),
                theme::type_scale::body(),
                px(7.0),
                FontWeight::SEMIBOLD,
            ),
        };

        let mut indicator = div()
            .max_w_full()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(5.0));

        if !self.inline {
            let bg = if self.outline {
                gpui::transparent_black()
            } else if matches!(self.tone, Tone::Neutral) {
                theme::badge_neutral_bg()
            } else {
                palette.bg
            };
            let border = if matches!(self.tone, Tone::Neutral) && !self.outline {
                theme::badge_neutral_border()
            } else {
                palette.border
            };
            indicator = indicator
                .px(px_pad)
                .py(py_pad)
                .rounded(theme::radius::sm())
                .bg(bg)
                .border_1()
                .border_color(border);
        }

        let indicator = indicator
            .when(self.show_dot, |el| {
                el.child(
                    div()
                        .flex_shrink_0()
                        .w(dot_px)
                        .h(dot_px)
                        .rounded(theme::radius::pill())
                        .bg(palette.dot),
                )
            })
            .child(
                div()
                    .text_size(font_sz)
                    .font_weight(weight)
                    .text_color(palette.text)
                    .child(self.label),
            )
            .when_some(self.value, |el, val| {
                el.child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(font_sz)
                        .text_color(theme::text_secondary())
                        .child(val),
                )
            });

        if let Some(sub) = self.subline {
            let rendered_sub = if self.wrap_paths {
                SharedString::from(format_wrappable_path(sub.as_ref()))
            } else {
                sub
            };

            div()
                .w_full()
                .min_w_0()
                .flex()
                .flex_col()
                .items_start()
                .gap(theme::space::xs())
                .child(indicator)
                .child(
                    div()
                        .min_w_0()
                        .w_full()
                        .whitespace_normal()
                        .text_size(theme::type_scale::label())
                        .when(self.monospace_subline, |el| el.font_family(theme::FONT_MONO))
                        .text_color(theme::text_secondary())
                        .child(rendered_sub),
                )
                .into_any_element()
        } else {
            indicator.into_any_element()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn convenience_constructors_map_expected_tones() {
        assert_eq!(StatusPill::success("Online").tone(), Tone::Success);
        assert_eq!(StatusPill::warning("Degraded").tone(), Tone::Warning);
        assert_eq!(StatusPill::error("Failed").tone(), Tone::Error);
        assert_eq!(StatusPill::loading("Checking...").tone(), Tone::Info);
        assert_eq!(StatusPill::unknown("Unverified").tone(), Tone::Neutral);
    }

    #[test]
    fn builder_preserves_label_and_subline_configuration() {
        let pill = StatusPill::unknown("Unknown state")
            .size(StatusPillSize::Lg)
            .inline(true)
            .outline(true)
            .value("0x1F")
            .subline(r"C:\very\long\path\status.log")
            .show_dot(true)
            .monospace_subline(true);
        assert_eq!(pill.label(), "Unknown state");
        assert_eq!(pill.size, StatusPillSize::Lg);
        assert!(pill.inline);
        assert!(pill.outline);
        assert_eq!(pill.value.as_ref().map(|s| s.as_ref()), Some("0x1F"));
        assert!(pill.subline.is_some());
    }
}
