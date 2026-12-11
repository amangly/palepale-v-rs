//! Flat hairline-separated `SectionCard` pane container component.

use gpui::{
    AnyElement, App, FontWeight, IntoElement, ParentElement, SharedString, Window, div, prelude::*,
    px,
};

use crate::theme::{self, Tone};
use crate::ui::{ViewState, format_wrappable_path};

/// Reusable flat pane container with optional header bar, badge, header
/// actions, explicit non-ready state notice, body children, and footer.
#[derive(IntoElement)]
pub struct SectionCard {
    title: Option<SharedString>,
    subtitle: Option<SharedString>,
    header_badge: Option<AnyElement>,
    header_actions: Option<AnyElement>,
    footer: Option<AnyElement>,
    state: ViewState,
    elevated: bool,
    outline: bool,
    compact: bool,
    flat: bool,
    flex_grow: bool,
    children: Vec<AnyElement>,
}

impl Default for SectionCard {
    fn default() -> Self {
        Self::new()
    }
}

impl SectionCard {
    pub fn new() -> Self {
        Self {
            title: None,
            subtitle: None,
            header_badge: None,
            header_actions: None,
            footer: None,
            state: ViewState::Ready,
            elevated: false,
            outline: false,
            compact: false,
            flat: false,
            flex_grow: false,
            children: Vec::new(),
        }
    }

    pub fn title(mut self, title: impl Into<SharedString>) -> Self {
        self.title = Some(title.into());
        self
    }

    pub fn subtitle(mut self, subtitle: impl Into<SharedString>) -> Self {
        self.subtitle = Some(subtitle.into());
        self
    }

    pub fn header_badge(mut self, badge: impl IntoElement) -> Self {
        self.header_badge = Some(badge.into_any_element());
        self
    }

    pub fn header_actions(mut self, actions: impl IntoElement) -> Self {
        self.header_actions = Some(actions.into_any_element());
        self
    }

    pub fn footer(mut self, footer: impl IntoElement) -> Self {
        self.footer = Some(footer.into_any_element());
        self
    }

    /// Overrides the pane body with an explicit empty, loading, error, or unknown state notice.
    pub fn view_state(mut self, state: ViewState) -> Self {
        self.state = state;
        self
    }

    pub fn elevated(mut self, elevated: bool) -> Self {
        self.elevated = elevated;
        self
    }

    /// Outline container style (transparent background + hairline border),
    /// adapted from GPUI Kit's `GroupBox::outline()` pattern.
    pub fn outline(mut self, outline: bool) -> Self {
        self.outline = outline;
        self
    }

    pub fn compact(mut self, compact: bool) -> Self {
        self.compact = compact;
        self
    }

    /// Removes outer rounded border box so sections sit flush between hairline dividers.
    pub fn flat(mut self, flat: bool) -> Self {
        self.flat = flat;
        self
    }

    pub fn flex_grow(mut self, grow: bool) -> Self {
        self.flex_grow = grow;
        self
    }
}

impl ParentElement for SectionCard {
    fn extend(&mut self, elements: impl IntoIterator<Item = AnyElement>) {
        self.children.extend(elements);
    }
}

impl RenderOnce for SectionCard {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let pad_x = if self.flat {
            px(0.0)
        } else if self.compact {
            px(12.0)
        } else {
            px(14.0)
        };
        let pad_y = if self.flat {
            px(0.0)
        } else if self.compact {
            px(9.0)
        } else {
            px(12.0)
        };

        let surface_bg = if self.flat || self.outline {
            gpui::transparent_black()
        } else if self.elevated {
            theme::glass_panel_elevated()
        } else {
            theme::glass_panel()
        };

        let gap_px = if self.compact { px(8.0) } else { px(10.0) };

        let has_header = self.title.is_some()
            || self.subtitle.is_some()
            || self.header_badge.is_some()
            || self.header_actions.is_some();

        let mut card = div()
            .w_full()
            .min_w_0()
            .when(self.flex_grow, |el| el.flex_1().min_h_0())
            .bg(surface_bg)
            .when(!self.flat, |el| {
                el.rounded(theme::radius::lg())
                    .border_1()
                    .border_color(theme::border_hairline())
            })
            .px(pad_x)
            .py(pad_y)
            .flex()
            .flex_col()
            .gap(gap_px);

        if has_header {
            let mut title_row = div()
                .min_w_0()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(theme::space::sm());

            if let Some(title) = self.title {
                title_row = title_row.child(
                    div()
                        .text_size(theme::type_scale::subheading())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_primary())
                        .child(title),
                );
            }
            if let Some(badge) = self.header_badge {
                title_row = title_row.child(badge);
            }

            let mut left_col = div()
                .min_w(px(160.0))
                .max_w_full()
                .flex_1()
                .flex()
                .flex_col()
                .gap(theme::space::xxs())
                .child(title_row);

            if let Some(subtitle) = self.subtitle {
                left_col = left_col.child(
                    div()
                        .min_w_0()
                        .w_full()
                        .whitespace_normal()
                        .text_size(theme::type_scale::label())
                        .text_color(theme::text_muted())
                        .child(SharedString::from(format_wrappable_path(subtitle.as_ref()))),
                );
            }

            let mut header = div()
                .w_full()
                .min_w_0()
                .pb(px(8.0))
                .border_b_1()
                .border_color(theme::border_subtle())
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(theme::space::sm())
                .child(left_col);

            if let Some(actions) = self.header_actions {
                header = header.child(
                    div()
                        .max_w_full()
                        .min_w_0()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap(theme::space::xs())
                        .child(actions),
                );
            }

            card = card.child(header);
        }

        match self.state {
            ViewState::Ready => {
                card = card.children(self.children);
            }
            other => {
                card = card.child(render_state_callout(other));
            }
        }

        if let Some(footer) = self.footer {
            card = card.child(
                div()
                    .w_full()
                    .min_w_0()
                    .pt(theme::space::sm())
                    .border_t_1()
                    .border_color(theme::border_subtle())
                    .child(footer),
            );
        }

        card
    }
}

fn render_state_callout(state: ViewState) -> impl IntoElement {
    let tone = state.tone();
    let label = state.label();
    let message = match state {
        ViewState::Ready => String::new(),
        ViewState::Empty { message }
        | ViewState::Loading { message }
        | ViewState::Error { message }
        | ViewState::Unknown { message } => message,
    };
    let palette = tone.palette();

    div()
        .w_full()
        .min_w_0()
        .bg(theme::glass_subtle())
        .border_l_2()
        .border_color(palette.border)
        .px(theme::space::md())
        .py(px(8.0))
        .flex()
        .flex_col()
        .gap(px(3.0))
        .child(
            div()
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
                .min_w_0()
                .w_full()
                .whitespace_normal()
                .text_size(theme::type_scale::label())
                .text_color(if matches!(tone, Tone::Error) {
                    theme::status_red_text()
                } else {
                    theme::text_secondary()
                })
                .child(SharedString::from(format_wrappable_path(&message))),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn section_card_builder_records_configuration() {
        let card = SectionCard::new()
            .title("Diagnostics")
            .subtitle(r"C:\logs\diagnostics\output.txt")
            .elevated(true)
            .outline(true)
            .compact(false)
            .flat(true)
            .view_state(ViewState::unknown("Awaiting first poll"));
        assert_eq!(card.title.as_ref().map(|s| s.as_ref()), Some("Diagnostics"));
        assert!(card.elevated);
        assert!(card.outline);
        assert!(card.flat);
        assert_eq!(card.state.label(), "Unknown");
    }
}
