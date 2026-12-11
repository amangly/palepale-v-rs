//! Semantic alert/callout banner component adapted from GPUI Kit's `Alert`
//! pattern (`https://gpui-kit.com/component/alert`) for GPUI 0.2.2.

use gpui::{App, FontWeight, IntoElement, SharedString, Window, div, prelude::*, px};

use crate::theme::{self, Tone};
use crate::ui::format_wrappable_path;

/// Compact semantic alert box with tone symbol, optional title, concise body,
/// subtle tinted fill, and left semantic accent bar.
#[derive(IntoElement)]
pub struct UiAlert {
    tone: Tone,
    title: Option<SharedString>,
    message: SharedString,
    compact: bool,
    wrap_paths: bool,
}

impl UiAlert {
    pub fn new(tone: Tone, message: impl Into<SharedString>) -> Self {
        Self {
            tone,
            title: None,
            message: message.into(),
            compact: false,
            wrap_paths: true,
        }
    }

    pub fn info(message: impl Into<SharedString>) -> Self {
        Self::new(Tone::Info, message)
    }

    pub fn success(message: impl Into<SharedString>) -> Self {
        Self::new(Tone::Success, message)
    }

    pub fn warning(message: impl Into<SharedString>) -> Self {
        Self::new(Tone::Warning, message)
    }

    pub fn error(message: impl Into<SharedString>) -> Self {
        Self::new(Tone::Error, message)
    }

    pub fn neutral(message: impl Into<SharedString>) -> Self {
        Self::new(Tone::Neutral, message)
    }

    pub fn title(mut self, title: impl Into<SharedString>) -> Self {
        self.title = Some(title.into());
        self
    }

    pub fn compact(mut self, compact: bool) -> Self {
        self.compact = compact;
        self
    }

    pub fn wrap_paths(mut self, wrap: bool) -> Self {
        self.wrap_paths = wrap;
        self
    }

    pub fn tone(&self) -> Tone {
        self.tone
    }

    pub fn message(&self) -> &str {
        self.message.as_ref()
    }
}

impl RenderOnce for UiAlert {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let palette = self.tone.palette();
        let symbol = self.tone.symbol();
        let (pad_x, pad_y) = if self.compact {
            (px(10.0), px(6.0))
        } else {
            (px(12.0), px(8.0))
        };

        let rendered_msg = if self.wrap_paths {
            SharedString::from(format_wrappable_path(self.message.as_ref()))
        } else {
            self.message
        };

        let mut content = div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(theme::space::xxs());

        if let Some(title) = self.title {
            content = content.child(
                div()
                    .text_size(theme::type_scale::label())
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(palette.text)
                    .child(title),
            );
        }

        if !rendered_msg.is_empty() {
            let msg_color = if matches!(self.tone, Tone::Error | Tone::Warning | Tone::Success)
                && self.compact
            {
                palette.text
            } else {
                theme::text_secondary()
            };
            content = content.child(
                div()
                    .min_w_0()
                    .w_full()
                    .whitespace_normal()
                    .text_size(theme::type_scale::label())
                    .text_color(msg_color)
                    .child(rendered_msg),
            );
        }

        div()
            .w_full()
            .min_w_0()
            .px(pad_x)
            .py(pad_y)
            .rounded(theme::radius::md())
            .bg(palette.bg)
            .border_1()
            .border_color(palette.border)
            .flex()
            .flex_row()
            .items_start()
            .gap(theme::space::sm())
            .child(
                div()
                    .flex_shrink_0()
                    .pt(px(1.0))
                    .text_size(theme::type_scale::caption())
                    .font_weight(FontWeight::BOLD)
                    .text_color(palette.dot)
                    .child(symbol),
            )
            .child(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_constructors_set_expected_tones_and_fields() {
        let warn = UiAlert::warning("Disable Secure Boot")
            .title("Firmware")
            .compact(true);
        assert_eq!(warn.tone(), Tone::Warning);
        assert_eq!(warn.title.as_ref().map(|s| s.as_ref()), Some("Firmware"));
        assert_eq!(warn.message(), "Disable Secure Boot");
        assert!(warn.compact);

        assert_eq!(UiAlert::info("i").tone(), Tone::Info);
        assert_eq!(UiAlert::success("s").tone(), Tone::Success);
        assert_eq!(UiAlert::error("e").tone(), Tone::Error);
        assert_eq!(UiAlert::neutral("n").tone(), Tone::Neutral);
    }
}
