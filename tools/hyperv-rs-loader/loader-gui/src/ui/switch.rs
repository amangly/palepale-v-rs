//! Binary toggle switch component adapted from GPUI Kit's `Switch` pattern
//! (`https://gpui-kit.com/component/switch`) for GPUI 0.2.2.

use std::rc::Rc;

use gpui::{
    App, ClickEvent, ElementId, FontWeight, IntoElement, SharedString, Window, div, prelude::*, px,
};

use crate::theme;

type ClickHandler = Rc<dyn Fn(&ClickEvent, &mut Window, &mut App) + 'static>;

/// Compact pill-track toggle switch with optional primary label and muted description.
#[derive(IntoElement)]
pub struct UiSwitch {
    id: ElementId,
    checked: bool,
    disabled: bool,
    label: Option<SharedString>,
    description: Option<SharedString>,
    on_click: Option<ClickHandler>,
}

impl UiSwitch {
    pub fn new(id: impl Into<ElementId>) -> Self {
        Self {
            id: id.into(),
            checked: false,
            disabled: false,
            label: None,
            description: None,
            on_click: None,
        }
    }

    pub fn checked(mut self, checked: bool) -> Self {
        self.checked = checked;
        self
    }

    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    pub fn label(mut self, label: impl Into<SharedString>) -> Self {
        self.label = Some(label.into());
        self
    }

    pub fn description(mut self, description: impl Into<SharedString>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn on_click(
        mut self,
        handler: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_click = Some(Rc::new(handler));
        self
    }

    pub fn is_checked(&self) -> bool {
        self.checked
    }

    pub fn is_disabled(&self) -> bool {
        self.disabled
    }
}

impl RenderOnce for UiSwitch {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let track = div()
            .flex_shrink_0()
            .w(px(30.0))
            .h(px(16.0))
            .px(px(2.0))
            .rounded(theme::radius::pill())
            .border_1()
            .border_color(if self.checked {
                theme::accent()
            } else {
                theme::border_glass_strong()
            })
            .bg(if self.checked {
                theme::switch_track_on()
            } else {
                theme::switch_track_off()
            })
            .flex()
            .flex_row()
            .items_center()
            .when(self.checked, |el| el.justify_end())
            .when(!self.checked, |el| el.justify_start())
            .child(
                div()
                    .w(px(10.0))
                    .h(px(10.0))
                    .rounded(theme::radius::pill())
                    .bg(if self.checked {
                        theme::text_on_accent()
                    } else {
                        theme::switch_thumb()
                    }),
            );

        let mut text_col = div()
            .min_w_0()
            .flex_1()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap_x(theme::space::sm())
            .gap_y(theme::space::xxs());

        if let Some(label) = self.label {
            text_col = text_col.child(
                div()
                    .text_size(theme::type_scale::label())
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(if self.disabled {
                        theme::text_muted()
                    } else {
                        theme::text_primary()
                    })
                    .child(label),
            );
        }

        if let Some(desc) = self.description {
            text_col = text_col.child(
                div()
                    .text_size(theme::type_scale::caption())
                    .text_color(theme::text_muted())
                    .child(desc),
            );
        }

        let mut row = div()
            .id(self.id)
            .w_full()
            .min_w_0()
            .px(px(10.0))
            .py(px(7.0))
            .rounded(theme::radius::md())
            .bg(if self.checked {
                theme::accent_soft_bg()
            } else {
                theme::glass_surface()
            })
            .border_1()
            .border_color(if self.checked {
                theme::accent_border()
            } else {
                theme::border_hairline()
            })
            .flex()
            .flex_row()
            .items_center()
            .gap(theme::space::sm())
            .child(track)
            .child(text_col);

        if self.disabled {
            row = row.opacity(0.6);
        } else {
            row = row.cursor_pointer().hover(|h| {
                h.border_color(if self.checked {
                    theme::accent()
                } else {
                    theme::border_glass_strong()
                })
            });
            if let Some(handler) = self.on_click {
                row = row.on_click(move |ev, w, cx| handler(ev, w, cx));
            }
        }

        row
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switch_builder_tracks_checked_and_disabled_states() {
        let sw = UiSwitch::new("sw-lite")
            .checked(true)
            .label("Lite profile")
            .description("Skip AMI Setup");
        assert!(sw.is_checked());
        assert!(!sw.is_disabled());
        assert_eq!(sw.label.as_ref().map(|s| s.as_ref()), Some("Lite profile"));
        assert_eq!(
            sw.description.as_ref().map(|s| s.as_ref()),
            Some("Skip AMI Setup")
        );

        let off = UiSwitch::new("sw-off").disabled(true);
        assert!(!off.is_checked());
        assert!(off.is_disabled());
    }
}
