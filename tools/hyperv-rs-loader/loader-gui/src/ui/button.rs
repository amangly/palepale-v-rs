//! Keyboard-focusable GPUI 0.2.2 button component with flat desktop styling.

use std::rc::Rc;

use gpui::{
    App, ClickEvent, ElementId, FocusHandle, FontWeight, IntoElement, SharedString, Window, div,
    prelude::*, px,
};

use crate::theme;

/// Visual style variants for [`UiButton`], aligned with GPUI Kit's `Button`
/// (`https://gpui-kit.com/component/button`) variant taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ButtonVariant {
    Primary,
    #[default]
    Secondary,
    Outline,
    Ghost,
    Danger,
    DangerSolid,
    Subtle,
}

/// Size presets for [`UiButton`] (`Xs`/`Sm`/`Md`/`Lg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ButtonSize {
    Xs,
    Sm,
    #[default]
    Md,
    Lg,
}

type ClickHandler = Rc<dyn Fn(&ClickEvent, &mut Window, &mut App) + 'static>;

/// Reusable flat button supporting mouse click, Tab focus navigation,
/// optional explicit `FocusHandle` tracking, visible focus ring,
/// Enter/Space keyboard activation, and disabled/loading/selected states.
#[derive(IntoElement)]
pub struct UiButton {
    id: ElementId,
    label: SharedString,
    variant: ButtonVariant,
    size: ButtonSize,
    disabled: bool,
    loading: bool,
    selected: bool,
    tab_index: Option<isize>,
    min_w: Option<gpui::Pixels>,
    focus_handle: Option<FocusHandle>,
    on_click: Option<ClickHandler>,
}

impl UiButton {
    pub fn new(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            variant: ButtonVariant::Secondary,
            size: ButtonSize::Md,
            disabled: false,
            loading: false,
            selected: false,
            tab_index: None,
            min_w: None,
            focus_handle: None,
            on_click: None,
        }
    }

    pub fn variant(mut self, variant: ButtonVariant) -> Self {
        self.variant = variant;
        self
    }

    pub fn primary(mut self) -> Self {
        self.variant = ButtonVariant::Primary;
        self
    }

    pub fn secondary(mut self) -> Self {
        self.variant = ButtonVariant::Secondary;
        self
    }

    pub fn outline(mut self) -> Self {
        self.variant = ButtonVariant::Outline;
        self
    }

    pub fn ghost(mut self) -> Self {
        self.variant = ButtonVariant::Ghost;
        self
    }

    pub fn danger(mut self) -> Self {
        self.variant = ButtonVariant::Danger;
        self
    }

    pub fn danger_solid(mut self) -> Self {
        self.variant = ButtonVariant::DangerSolid;
        self
    }

    pub fn subtle(mut self) -> Self {
        self.variant = ButtonVariant::Subtle;
        self
    }

    pub fn size(mut self, size: ButtonSize) -> Self {
        self.size = size;
        self
    }

    pub fn xs(mut self) -> Self {
        self.size = ButtonSize::Xs;
        self
    }

    pub fn sm(mut self) -> Self {
        self.size = ButtonSize::Sm;
        self
    }

    pub fn md(mut self) -> Self {
        self.size = ButtonSize::Md;
        self
    }

    pub fn lg(mut self) -> Self {
        self.size = ButtonSize::Lg;
        self
    }

    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    pub fn loading(mut self, loading: bool) -> Self {
        self.loading = loading;
        self
    }

    pub fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    pub fn tab_index(mut self, index: isize) -> Self {
        self.tab_index = Some(index);
        self
    }

    pub fn min_w(mut self, width: gpui::Pixels) -> Self {
        self.min_w = Some(width);
        self
    }

    /// Binds an explicit [`FocusHandle`] so callers can programmatically focus
    /// this control (e.g., modal initial focus or focus restoration).
    pub fn focus_handle(mut self, handle: &FocusHandle) -> Self {
        self.focus_handle = Some(handle.clone());
        self
    }

    pub fn on_click(
        mut self,
        handler: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_click = Some(Rc::new(handler));
        self
    }

    /// Returns true when the button can receive keyboard focus and invoke clicks.
    pub fn is_interactive(&self) -> bool {
        !self.disabled && !self.loading
    }

    /// Computes the displayed text (prefixing a loading indicator when busy).
    pub fn display_label(&self) -> SharedString {
        if self.loading {
            SharedString::from(format!("◌ {}", self.label))
        } else {
            self.label.clone()
        }
    }
}

impl RenderOnce for UiButton {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let interactive = self.is_interactive();
        let display_label = self.display_label();

        let (pad_x, pad_y, font_sz, radius) = match self.size {
            ButtonSize::Xs => (
                px(7.0),
                px(2.5),
                theme::type_scale::caption(),
                theme::radius::sm(),
            ),
            ButtonSize::Sm => (
                px(9.0),
                px(4.0),
                theme::type_scale::label(),
                theme::radius::sm(),
            ),
            ButtonSize::Md => (
                px(12.0),
                px(5.5),
                theme::type_scale::label(),
                theme::radius::md(),
            ),
            ButtonSize::Lg => (
                px(14.0),
                px(6.5),
                theme::type_scale::body(),
                theme::radius::lg(),
            ),
        };

        let weight = match self.variant {
            ButtonVariant::Primary
            | ButtonVariant::Outline
            | ButtonVariant::Danger
            | ButtonVariant::DangerSolid => FontWeight::SEMIBOLD,
            _ => FontWeight::MEDIUM,
        };

        let mut el = div()
            .id(self.id)
            .flex_shrink_0()
            .when_some(self.min_w, |d, w| d.min_w(w))
            .flex()
            .flex_row()
            .items_center()
            .justify_center()
            .gap(theme::space::xs())
            .px(pad_x)
            .py(pad_y)
            .rounded(radius)
            .border_1()
            .text_size(font_sz)
            .font_weight(weight)
            .child(display_label);

        if interactive {
            if let Some(handle) = self.focus_handle.as_ref() {
                el = el.track_focus(handle).tab_stop(true).cursor_pointer();
            } else {
                el = el.focusable().tab_stop(true).cursor_pointer();
            }
            if let Some(idx) = self.tab_index {
                el = el.tab_index(idx);
            }

            el = match self.variant {
                ButtonVariant::Primary => el
                    .bg(theme::accent_glass_fill())
                    .border_color(theme::accent_glass_fill())
                    .text_color(theme::text_on_accent())
                    .hover(|h| {
                        h.bg(theme::accent_glass_hover())
                            .border_color(theme::accent_glass_hover())
                    })
                    .active(|a| {
                        a.bg(theme::accent_glass_active())
                            .border_color(theme::accent_glass_active())
                    }),
                ButtonVariant::Secondary => {
                    if self.selected {
                        el.bg(theme::row_selected())
                            .border_color(theme::accent_border())
                            .text_color(theme::status_info_text())
                            .hover(|h| {
                                h.bg(theme::glass_surface_hover())
                                    .border_color(theme::accent())
                            })
                            .active(|a| a.bg(theme::glass_surface_active()))
                    } else {
                        el.bg(theme::glass_surface())
                            .border_color(theme::border_hairline())
                            .text_color(theme::text_primary())
                            .hover(|h| {
                                h.bg(theme::glass_surface_hover())
                                    .border_color(theme::border_glass_strong())
                            })
                            .active(|a| a.bg(theme::glass_surface_active()))
                    }
                }
                ButtonVariant::Outline => el
                    .bg(theme::glass_surface())
                    .border_color(theme::accent_border())
                    .text_color(theme::text_primary())
                    .hover(|h| {
                        h.bg(theme::accent_soft_bg())
                            .border_color(theme::accent())
                    })
                    .active(|a| {
                        a.bg(theme::row_selected())
                            .border_color(theme::accent())
                    }),
                ButtonVariant::Ghost => {
                    if self.selected {
                        el.bg(theme::row_selected())
                            .border_color(theme::border_glass_strong())
                            .text_color(theme::text_primary())
                            .hover(|h| h.bg(theme::glass_surface_hover()))
                            .active(|a| a.bg(theme::glass_surface_active()))
                    } else {
                        el.bg(gpui::transparent_black())
                            .border_color(gpui::transparent_black())
                            .text_color(theme::text_secondary())
                            .hover(|h| {
                                h.bg(theme::row_hover())
                                    .border_color(theme::border_subtle())
                                    .text_color(theme::text_primary())
                            })
                            .active(|a| a.bg(theme::glass_surface_active()))
                    }
                }
                ButtonVariant::Danger => el
                    .bg(theme::status_red_bg())
                    .border_color(theme::status_red_border())
                    .text_color(theme::status_red_text())
                    .hover(|h| {
                        h.bg(theme::status_red_solid())
                            .border_color(theme::status_red_solid())
                            .text_color(theme::text_primary())
                    })
                    .active(|a| {
                        a.bg(theme::status_red_active())
                            .border_color(theme::status_red_active())
                            .text_color(theme::text_primary())
                    }),
                ButtonVariant::DangerSolid => el
                    .bg(theme::status_red_solid())
                    .border_color(theme::status_red_border())
                    .text_color(theme::text_primary())
                    .hover(|h| {
                        h.bg(theme::status_red_hover())
                            .border_color(theme::status_red_hover())
                    })
                    .active(|a| {
                        a.bg(theme::status_red_active())
                            .border_color(theme::status_red_active())
                    }),
                ButtonVariant::Subtle => {
                    if self.selected {
                        el.bg(theme::row_selected())
                            .border_color(theme::accent_border())
                            .text_color(theme::text_primary())
                    } else {
                        el.bg(theme::glass_subtle())
                            .border_color(theme::border_subtle())
                            .text_color(theme::text_secondary())
                            .hover(|h| {
                                h.bg(theme::row_hover())
                                    .border_color(theme::border_hairline())
                                    .text_color(theme::text_primary())
                            })
                            .active(|a| a.bg(theme::glass_surface_active()))
                    }
                }
            };

            el = el.focus(|f| {
                f.border_color(theme::focus_ring())
                    .shadow(theme::focus_shadow())
            });

            if let Some(handler) = self.on_click {
                el = el.on_click(move |event, window, cx| {
                    handler(event, window, cx);
                });
            }
        } else {
            el = el
                .tab_stop(false)
                .bg(theme::glass_subtle())
                .border_color(theme::border_subtle())
                .text_color(theme::text_muted())
                .opacity(0.65);
        }

        el
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_and_loading_buttons_are_not_interactive() {
        let normal = UiButton::new("btn-normal", "Refresh");
        assert!(normal.is_interactive());
        assert_eq!(normal.display_label().as_ref(), "Refresh");

        let disabled = UiButton::new("btn-disabled", "Export").disabled(true);
        assert!(!disabled.is_interactive());

        let loading = UiButton::new("btn-loading", "Refreshing").loading(true);
        assert!(!loading.is_interactive());
        assert!(loading.display_label().as_ref().contains("Refreshing"));
    }

    #[test]
    fn variant_builders_assign_expected_variants() {
        assert_eq!(
            UiButton::new("a", "A").primary().variant,
            ButtonVariant::Primary
        );
        assert_eq!(
            UiButton::new("b", "B").secondary().variant,
            ButtonVariant::Secondary
        );
        assert_eq!(
            UiButton::new("o", "O").outline().variant,
            ButtonVariant::Outline
        );
        assert_eq!(UiButton::new("c", "C").ghost().variant, ButtonVariant::Ghost);
        assert_eq!(
            UiButton::new("d", "D").danger().variant,
            ButtonVariant::Danger
        );
        assert_eq!(
            UiButton::new("ds", "DS").danger_solid().variant,
            ButtonVariant::DangerSolid
        );
        assert_eq!(
            UiButton::new("e", "E").subtle().variant,
            ButtonVariant::Subtle
        );
        assert_eq!(UiButton::new("s1", "S").xs().size, ButtonSize::Xs);
        assert_eq!(UiButton::new("s2", "S").sm().size, ButtonSize::Sm);
        assert_eq!(UiButton::new("s3", "S").md().size, ButtonSize::Md);
        assert_eq!(UiButton::new("s4", "S").lg().size, ButtonSize::Lg);
    }
}
