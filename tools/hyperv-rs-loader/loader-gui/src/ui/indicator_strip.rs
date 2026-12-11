//! Read-only responsive key/value indicator strip with flat hairline styling.

use gpui::{App, FontWeight, Hsla, IntoElement, SharedString, Window, div, prelude::*, px};

use crate::theme::{self, Tone};
use crate::ui::format_wrappable_path;

/// Single read-only metric or status item in an [`IndicatorStrip`].
#[derive(Debug, Clone, PartialEq)]
pub struct IndicatorItem {
    pub label: SharedString,
    pub value: SharedString,
    pub tone: Tone,
    pub show_dot: bool,
    pub emphasize_value: bool,
    pub monospace_value: bool,
    pub value_color_override: Option<Hsla>,
    pub dot_color_override: Option<Hsla>,
}

impl IndicatorItem {
    pub fn new(
        label: impl Into<SharedString>,
        value: impl Into<SharedString>,
        tone: Tone,
    ) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            tone,
            show_dot: true,
            emphasize_value: false,
            monospace_value: false,
            value_color_override: None,
            dot_color_override: None,
        }
    }

    /// Plain key/value metadata entry without a leading status dot.
    pub fn plain(label: impl Into<SharedString>, value: impl Into<SharedString>) -> Self {
        Self::new(label, value, Tone::Neutral).show_dot(false)
    }

    pub fn unknown(label: impl Into<SharedString>) -> Self {
        Self::new(label, "unknown", Tone::Neutral)
    }

    pub fn loading(label: impl Into<SharedString>) -> Self {
        Self::new(label, "loading…", Tone::Info)
    }

    pub fn show_dot(mut self, show: bool) -> Self {
        self.show_dot = show;
        self
    }

    pub fn emphasize(mut self, emphasize: bool) -> Self {
        self.emphasize_value = emphasize;
        self
    }

    pub fn monospace(mut self, mono: bool) -> Self {
        self.monospace_value = mono;
        self
    }

    pub fn colors(mut self, dot: Hsla, value_color: Hsla) -> Self {
        self.dot_color_override = Some(dot);
        self.value_color_override = Some(value_color);
        self
    }

    pub fn resolved_dot_color(&self) -> Hsla {
        self.dot_color_override
            .unwrap_or_else(|| self.tone.palette().dot)
    }

    pub fn resolved_value_color(&self) -> Hsla {
        if let Some(c) = self.value_color_override {
            return c;
        }
        if self.emphasize_value {
            self.tone.palette().text
        } else {
            theme::text_primary()
        }
    }
}

/// Presentation state of an [`IndicatorStrip`] so empty, loading, error, and
/// unknown states render explicit status messages rather than collapsing blank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndicatorStripState {
    Ready,
    Loading(SharedString),
    Empty(SharedString),
    Error(SharedString),
    Unknown(SharedString),
}

/// Horizontal wrapping read-only key/value bar with flat hairline borders.
#[derive(IntoElement)]
pub struct IndicatorStrip {
    items: Vec<IndicatorItem>,
    state: IndicatorStripState,
    title: Option<SharedString>,
    flat: bool,
}

impl IndicatorStrip {
    pub fn new(items: impl IntoIterator<Item = IndicatorItem>) -> Self {
        let collected: Vec<IndicatorItem> = items.into_iter().collect();
        let state = if collected.is_empty() {
            IndicatorStripState::Empty("No indicators available".into())
        } else {
            IndicatorStripState::Ready
        };
        Self {
            items: collected,
            state,
            title: None,
            flat: false,
        }
    }

    pub fn loading(message: impl Into<SharedString>) -> Self {
        Self {
            items: Vec::new(),
            state: IndicatorStripState::Loading(message.into()),
            title: None,
            flat: false,
        }
    }

    pub fn empty(message: impl Into<SharedString>) -> Self {
        Self {
            items: Vec::new(),
            state: IndicatorStripState::Empty(message.into()),
            title: None,
            flat: false,
        }
    }

    pub fn error(message: impl Into<SharedString>) -> Self {
        Self {
            items: Vec::new(),
            state: IndicatorStripState::Error(message.into()),
            title: None,
            flat: false,
        }
    }

    pub fn unknown(message: impl Into<SharedString>) -> Self {
        Self {
            items: Vec::new(),
            state: IndicatorStripState::Unknown(message.into()),
            title: None,
            flat: false,
        }
    }

    pub fn title(mut self, title: impl Into<SharedString>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Renders as a flush hairline bar with zero outer box radius (for docked layouts).
    pub fn flat(mut self, flat: bool) -> Self {
        self.flat = flat;
        self
    }

    pub fn state(&self) -> &IndicatorStripState {
        &self.state
    }

    pub fn items(&self) -> &[IndicatorItem] {
        &self.items
    }
}

impl RenderOnce for IndicatorStrip {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let mut container = div()
            .w_full()
            .min_w_0()
            .bg(if self.flat {
                theme::bg_sidebar()
            } else {
                theme::glass_panel()
            })
            .when(self.flat, |el| {
                el.border_b_1().border_color(theme::border_hairline())
            })
            .when(!self.flat, |el| {
                el.rounded(theme::radius::md())
                    .border_1()
                    .border_color(theme::border_hairline())
            })
            .px(px(10.0))
            .py(px(6.0))
            .flex()
            .flex_col()
            .gap(theme::space::xs());

        if let Some(title) = self.title {
            container = container.child(
                div()
                    .text_size(theme::type_scale::caption())
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme::text_muted())
                    .child(title),
            );
        }

        match self.state {
            IndicatorStripState::Ready => {
                let row = div()
                    .w_full()
                    .min_w_0()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .justify_start()
                    .gap_x(px(8.0))
                    .gap_y(theme::space::xs())
                    .children(self.items.into_iter().map(render_indicator_item));
                container.child(row)
            }
            IndicatorStripState::Loading(msg) => {
                container.child(render_strip_state(Tone::Info, "Loading", msg))
            }
            IndicatorStripState::Empty(msg) => {
                container.child(render_strip_state(Tone::Neutral, "Empty", msg))
            }
            IndicatorStripState::Error(msg) => {
                container.child(render_strip_state(Tone::Error, "Error", msg))
            }
            IndicatorStripState::Unknown(msg) => {
                container.child(render_strip_state(Tone::Neutral, "Unknown", msg))
            }
        }
    }
}

fn render_indicator_item(item: IndicatorItem) -> impl IntoElement {
    let dot_color = item.resolved_dot_color();
    let value_color = item.resolved_value_color();
    let is_long = item.value.chars().count() > 28;
    let rendered_value = if is_long {
        SharedString::from(format_wrappable_path(item.value.as_ref()))
    } else {
        item.value
    };

    div()
        .max_w_full()
        .px(px(7.0))
        .py(px(3.0))
        .rounded(theme::radius::sm())
        .bg(theme::glass_subtle())
        .border_1()
        .border_color(theme::border_subtle())
        .flex()
        .flex_row()
        .items_center()
        .gap(px(5.0))
        .when(is_long, |el| el.flex_wrap())
        .when(!is_long, |el| el.flex_shrink_0())
        .when(item.show_dot, |el| {
            el.child(
                div()
                    .flex_shrink_0()
                    .w(px(5.5))
                    .h(px(5.5))
                    .rounded(theme::radius::pill())
                    .bg(dot_color),
            )
        })
        .child(
            div()
                .flex_shrink_0()
                .whitespace_nowrap()
                .text_size(theme::type_scale::caption())
                .text_color(theme::text_muted())
                .child(item.label),
        )
        .child(
            div()
                .max_w_full()
                .when(is_long, |el| {
                    el.flex_1().min_w(px(120.0)).whitespace_normal()
                })
                .when(!is_long, |el| el.flex_shrink_0().whitespace_nowrap())
                .text_size(theme::type_scale::label())
                .font_weight(FontWeight::MEDIUM)
                .when(item.monospace_value, |el| el.font_family(theme::FONT_MONO))
                .text_color(value_color)
                .child(rendered_value),
        )
}

fn render_strip_state(tone: Tone, label: &'static str, message: SharedString) -> impl IntoElement {
    let palette = tone.palette();
    div()
        .w_full()
        .min_w_0()
        .flex()
        .flex_row()
        .flex_wrap()
        .items_center()
        .gap(theme::space::sm())
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(6.0))
                .text_size(theme::type_scale::label())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(palette.text)
                .child(
                    div()
                        .w(px(6.0))
                        .h(px(6.0))
                        .rounded(theme::radius::pill())
                        .bg(palette.dot),
                )
                .child(label),
        )
        .child(
            div()
                .min_w(px(160.0))
                .max_w_full()
                .flex_1()
                .whitespace_normal()
                .text_size(theme::type_scale::label())
                .text_color(theme::text_secondary())
                .child(SharedString::from(format_wrappable_path(message.as_ref()))),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_iterator_transitions_to_explicit_empty_state() {
        let strip = IndicatorStrip::new(std::iter::empty());
        assert!(matches!(strip.state(), IndicatorStripState::Empty(_)));
        assert!(strip.items().is_empty());
    }

    #[test]
    fn non_empty_items_preserve_ready_state_and_color_resolution() {
        let item = IndicatorItem::new("Latency", "12 ms", Tone::Success).emphasize(true);
        assert_eq!(item.resolved_dot_color(), theme::status_green_dot());
        assert_eq!(item.resolved_value_color(), theme::status_green_text());

        let custom = IndicatorItem::new("Host", "unverified", Tone::Neutral)
            .colors(theme::status_amber_dot(), theme::status_amber_text());
        assert_eq!(custom.resolved_dot_color(), theme::status_amber_dot());
        assert_eq!(custom.resolved_value_color(), theme::status_amber_text());

        let strip = IndicatorStrip::new([item, custom]);
        assert_eq!(strip.state(), &IndicatorStripState::Ready);
        assert_eq!(strip.items().len(), 2);
    }

    #[test]
    fn explicit_state_constructors_preserve_messages() {
        assert!(matches!(
            IndicatorStrip::loading("Polling metrics").state(),
            IndicatorStripState::Loading(_)
        ));
        assert!(matches!(
            IndicatorStrip::error("Telemetry disconnected").state(),
            IndicatorStripState::Error(_)
        ));
        assert!(matches!(
            IndicatorStrip::unknown("Status unverified").state(),
            IndicatorStripState::Unknown(_)
        ));
    }
}
