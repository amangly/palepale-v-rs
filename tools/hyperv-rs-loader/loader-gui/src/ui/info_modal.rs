//! Compact desktop inspector modal dialog with real focus entry,
//! focus containment/trapping, focus return, and Escape handling.

use std::rc::Rc;

use gpui::{
    AnyElement, App, ClickEvent, ElementId, FocusHandle, FontWeight, IntoElement, KeyDownEvent,
    MouseButton, ParentElement, SharedString, Window, div, prelude::*, px,
};

use crate::theme::{self, Tone};
use crate::ui::{
    ButtonSize, ButtonVariant, StatusPill, StatusPillSize, UiButton, format_wrappable_path,
};

type CloseHandler = Rc<dyn Fn(&ClickEvent, &mut Window, &mut App) + 'static>;
type DismissHandler = Rc<dyn Fn(&mut Window, &mut App) + 'static>;

/// Pure wrap-around index arithmetic for cycling focus strictly within a modal.
pub fn next_focus_ring_index(current: Option<usize>, len: usize, reverse: bool) -> Option<usize> {
    if len == 0 {
        return None;
    }
    Some(match (current, reverse) {
        (Some(idx), false) => (idx + 1) % len,
        (Some(0), true) => len - 1,
        (Some(idx), true) => idx - 1,
        (None, false) => 0,
        (None, true) => len - 1,
    })
}

/// Manages real focus entry, Tab/Shift+Tab focus containment inside [`InfoModal`],
/// and focus restoration to the previously focused control on close.
#[derive(Clone)]
pub struct ModalFocusTrap {
    dialog: FocusHandle,
    close_header: FocusHandle,
    close_primary: FocusHandle,
    extra_stops: Vec<FocusHandle>,
    previous_focus: Option<FocusHandle>,
}

impl ModalFocusTrap {
    pub fn new(cx: &mut App) -> Self {
        Self {
            dialog: cx.focus_handle().tab_stop(false),
            close_header: cx.focus_handle().tab_stop(true),
            close_primary: cx.focus_handle().tab_stop(true),
            extra_stops: Vec::new(),
            previous_focus: None,
        }
    }

    pub fn with_extra_stops(mut self, stops: impl IntoIterator<Item = FocusHandle>) -> Self {
        self.extra_stops = stops.into_iter().map(|h| h.tab_stop(true)).collect();
        self
    }

    pub fn dialog_handle(&self) -> &FocusHandle {
        &self.dialog
    }

    pub fn close_header_handle(&self) -> &FocusHandle {
        &self.close_header
    }

    pub fn close_primary_handle(&self) -> &FocusHandle {
        &self.close_primary
    }

    /// Captures the currently focused element and moves focus into the modal's
    /// primary Close control.
    pub fn enter(&mut self, window: &mut Window, cx: &App) {
        self.previous_focus = window.focused(cx);
        window.focus(&self.close_primary);
    }

    /// Restores focus to the control that was focused before [`Self::enter`],
    /// falling back to `fallback` when none was recorded.
    pub fn restore(&mut self, fallback: &FocusHandle, window: &mut Window) {
        if let Some(prev) = self.previous_focus.take() {
            window.focus(&prev);
        } else {
            window.focus(fallback);
        }
    }

    /// Ensures focus stays inside the modal while open.
    pub fn ensure_contained(&self, window: &mut Window, cx: &App) {
        if !self.dialog.contains_focused(window, cx) {
            window.focus(&self.close_primary);
        }
    }

    /// Cycles focus strictly across controls inside this modal without escaping
    /// to background controls.
    pub fn cycle(&self, reverse: bool, window: &mut Window) -> bool {
        let mut stops: Vec<&FocusHandle> = Vec::with_capacity(2 + self.extra_stops.len());
        stops.push(&self.close_header);
        for extra in &self.extra_stops {
            stops.push(extra);
        }
        stops.push(&self.close_primary);

        let current = stops.iter().position(|h| h.is_focused(window));
        if let Some(next_idx) = next_focus_ring_index(current, stops.len(), reverse) {
            window.focus(stops[next_idx]);
            true
        } else {
            false
        }
    }
}

/// Single key/value metadata row displayed inside [`InfoModal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoRow {
    pub label: SharedString,
    pub value: SharedString,
    pub monospace: bool,
}

impl InfoRow {
    pub fn new(label: impl Into<SharedString>, value: impl Into<SharedString>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            monospace: false,
        }
    }

    pub fn monospace(mut self, mono: bool) -> Self {
        self.monospace = mono;
        self
    }
}

/// Compact read-only inspector modal with hairline borders, scrollable wrapped
/// metadata rows, keyboard focus trap (`ModalFocusTrap`), and Escape dismissal.
#[derive(IntoElement)]
pub struct InfoModal {
    id: ElementId,
    title: SharedString,
    badge: Option<(SharedString, Tone)>,
    summary: Option<(SharedString, Tone)>,
    rows: Vec<InfoRow>,
    children: Vec<AnyElement>,
    close_label: SharedString,
    keyboard_hint: SharedString,
    dismiss_on_backdrop: bool,
    focus_trap: Option<ModalFocusTrap>,
    on_close: Option<CloseHandler>,
    on_dismiss: Option<DismissHandler>,
    footer_extra: Option<AnyElement>,
}

impl InfoModal {
    pub fn new(id: impl Into<ElementId>, title: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            badge: None,
            summary: None,
            rows: Vec::new(),
            children: Vec::new(),
            close_label: "Close".into(),
            keyboard_hint: "Esc to close".into(),
            dismiss_on_backdrop: true,
            focus_trap: None,
            on_close: None,
            on_dismiss: None,
            footer_extra: None,
        }
    }

    pub fn badge(mut self, label: impl Into<SharedString>, tone: Tone) -> Self {
        self.badge = Some((label.into(), tone));
        self
    }

    pub fn summary(mut self, text: impl Into<SharedString>, tone: Tone) -> Self {
        self.summary = Some((text.into(), tone));
        self
    }

    pub fn rows(mut self, rows: impl IntoIterator<Item = InfoRow>) -> Self {
        self.rows.extend(rows);
        self
    }

    pub fn row(mut self, row: InfoRow) -> Self {
        self.rows.push(row);
        self
    }

    pub fn close_label(mut self, label: impl Into<SharedString>) -> Self {
        self.close_label = label.into();
        self
    }

    pub fn keyboard_hint(mut self, hint: impl Into<SharedString>) -> Self {
        self.keyboard_hint = hint.into();
        self
    }

    pub fn dismiss_on_backdrop(mut self, allow: bool) -> Self {
        self.dismiss_on_backdrop = allow;
        self
    }

    /// Attaches a [`ModalFocusTrap`] for real focus entry, Tab containment, and Escape handling.
    pub fn focus_trap(mut self, trap: &ModalFocusTrap) -> Self {
        self.focus_trap = Some(trap.clone());
        self
    }

    pub fn on_close(
        mut self,
        handler: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    ) -> Self {
        self.on_close = Some(Rc::new(handler));
        self
    }

    /// Called for both Escape key dismissal and button/backdrop close actions.
    pub fn on_dismiss(mut self, handler: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        self.on_dismiss = Some(Rc::new(handler));
        self
    }

    pub fn footer_extra(mut self, extra: impl IntoElement) -> Self {
        self.footer_extra = Some(extra.into_any_element());
        self
    }

    pub fn title(&self) -> &str {
        self.title.as_ref()
    }

    pub fn row_count(&self) -> usize {
        self.rows.len()
    }
}

impl ParentElement for InfoModal {
    fn extend(&mut self, elements: impl IntoIterator<Item = AnyElement>) {
        self.children.extend(elements);
    }
}

impl RenderOnce for InfoModal {
    fn render(self, window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let vp = window.viewport_size();
        let narrow = f32::from(vp.width) < 600.0;
        let outer_pad = if narrow { px(12.0) } else { px(24.0) };
        let max_dialog_h =
            (f32::from(vp.height) - if narrow { 24.0 } else { 48.0 }).clamp(220.0, 520.0);

        let on_close_backdrop = self.on_close.clone();
        let on_close_header = self.on_close.clone();
        let on_close_footer = self.on_close.clone();
        let on_dismiss_backdrop = self.on_dismiss.clone();
        let on_dismiss_header = self.on_dismiss.clone();
        let on_dismiss_footer = self.on_dismiss.clone();
        let on_dismiss_key = self.on_dismiss.clone();

        let header_close_btn = {
            let mut btn = UiButton::new("info-modal-close-x", "×")
                .variant(ButtonVariant::Ghost)
                .size(ButtonSize::Sm);
            if let Some(trap) = self.focus_trap.as_ref() {
                btn = btn.focus_handle(trap.close_header_handle());
            }
            if on_close_header.is_some() || on_dismiss_header.is_some() {
                btn = btn.on_click(move |ev, w, cx| {
                    if let Some(cb) = on_close_header.as_ref() {
                        cb(ev, w, cx);
                    }
                    if let Some(cb) = on_dismiss_header.as_ref() {
                        cb(w, cx);
                    }
                });
            }
            btn
        };

        let footer_close_btn = {
            let mut btn = UiButton::new("info-modal-close-primary", self.close_label)
                .variant(ButtonVariant::Secondary)
                .size(ButtonSize::Md);
            if let Some(trap) = self.focus_trap.as_ref() {
                btn = btn.focus_handle(trap.close_primary_handle());
            }
            if on_close_footer.is_some() || on_dismiss_footer.is_some() {
                btn = btn.on_click(move |ev, w, cx| {
                    if let Some(cb) = on_close_footer.as_ref() {
                        cb(ev, w, cx);
                    }
                    if let Some(cb) = on_dismiss_footer.as_ref() {
                        cb(w, cx);
                    }
                });
            }
            btn
        };

        let mut body = div()
            .id("info-modal-scroll-body")
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full()
            .overflow_y_scroll()
            .px(px(14.0))
            .py(px(12.0))
            .flex()
            .flex_col()
            .gap(px(10.0));

        if let Some((summary, tone)) = self.summary {
            let palette = tone.palette();
            body = body.child(
                div()
                    .w_full()
                    .min_w_0()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(theme::radius::sm())
                    .bg(theme::glass_subtle())
                    .border_1()
                    .border_color(theme::border_hairline())
                    .border_l_2()
                    .border_color(palette.border)
                    .whitespace_normal()
                    .text_size(theme::type_scale::label())
                    .text_color(theme::text_secondary())
                    .child(SharedString::from(format_wrappable_path(summary.as_ref()))),
            );
        }

        if !self.rows.is_empty() {
            let total = self.rows.len();
            body = body.child(
                div()
                    .w_full()
                    .min_w_0()
                    .rounded(theme::radius::sm())
                    .bg(theme::glass_console())
                    .border_1()
                    .border_color(theme::border_hairline())
                    .flex()
                    .flex_col()
                    .children(self.rows.into_iter().enumerate().map(move |(ix, row)| {
                        render_info_row(row, ix + 1 < total)
                    })),
            );
        }

        if !self.children.is_empty() {
            body = body.children(self.children);
        }

        let trap_for_keys = self.focus_trap.clone();
        let mut card = div()
            .id("info-modal-dialog")
            .w_full()
            .max_w(px(520.0))
            .max_h(px(max_dialog_h))
            .min_w_0()
            .rounded(theme::radius::lg())
            .bg(theme::glass_modal())
            .border_1()
            .border_color(theme::border_glass_strong())
            .shadow(theme::modal_shadow())
            .overflow_hidden()
            .flex()
            .flex_col()
            .key_context("InfoModal")
            .tab_group()
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .on_click(|_, _, cx| {
                cx.stop_propagation();
            });

        if let Some(trap) = self.focus_trap.as_ref() {
            card = card.track_focus(trap.dialog_handle()).tab_stop(false);
        }

        card = card.on_key_down(move |event: &KeyDownEvent, window, cx| {
            let stroke = &event.keystroke;
            if stroke.key == "escape" && !stroke.modifiers.modified() {
                if let Some(cb) = on_dismiss_key.as_ref() {
                    cb(window, cx);
                    window.prevent_default();
                    cx.stop_propagation();
                }
            } else if stroke.key == "tab"
                && !stroke.modifiers.control
                && !stroke.modifiers.alt
                && !stroke.modifiers.platform
            {
                if let Some(trap) = trap_for_keys.as_ref() {
                    trap.cycle(stroke.modifiers.shift, window);
                    window.prevent_default();
                    cx.stop_propagation();
                }
            }
        });

        let card = card
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .bg(theme::glass_panel())
                    .border_b_1()
                    .border_color(theme::border_hairline())
                    .px(px(14.0))
                    .py(px(9.0))
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(theme::space::sm())
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap(theme::space::sm())
                            .child(
                                div()
                                    .text_size(theme::type_scale::subheading())
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .child(self.title),
                            )
                            .when_some(self.badge, |el, (text, tone)| {
                                el.child(
                                    StatusPill::new(text, tone)
                                        .size(StatusPillSize::Sm)
                                        .inline(true),
                                )
                            }),
                    )
                    .child(header_close_btn),
            )
            .child(body)
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .bg(theme::glass_panel())
                    .border_t_1()
                    .border_color(theme::border_hairline())
                    .px(px(14.0))
                    .py(px(8.0))
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(theme::space::sm())
                    .child(
                        div()
                            .text_size(theme::type_scale::caption())
                            .text_color(theme::text_muted())
                            .child(self.keyboard_hint),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap(theme::space::sm())
                            .when_some(self.footer_extra, |el, extra| el.child(extra))
                            .child(footer_close_btn),
                    ),
            );

        let mut backdrop = div()
            .id(self.id)
            .absolute()
            .inset_0()
            .bg(theme::modal_backdrop())
            .flex()
            .items_center()
            .justify_center()
            .p(outer_pad)
            .child(card);

        if self.dismiss_on_backdrop
            && (on_close_backdrop.is_some() || on_dismiss_backdrop.is_some())
        {
            backdrop = backdrop.on_click(move |ev, w, cx| {
                if let Some(cb) = on_close_backdrop.as_ref() {
                    cb(ev, w, cx);
                }
                if let Some(cb) = on_dismiss_backdrop.as_ref() {
                    cb(w, cx);
                }
            });
        }

        backdrop
    }
}

fn render_info_row(row: InfoRow, has_divider: bool) -> impl IntoElement {
    let wrapped = SharedString::from(format_wrappable_path(row.value.as_ref()));
    div()
        .w_full()
        .min_w_0()
        .px(px(10.0))
        .py(px(7.0))
        .when(has_divider, |el| {
            el.border_b_1().border_color(theme::border_subtle())
        })
        .flex()
        .flex_row()
        .flex_wrap()
        .items_start()
        .gap_x(theme::space::md())
        .gap_y(px(2.0))
        .child(
            div()
                .flex_shrink_0()
                .w(px(108.0))
                .text_size(theme::type_scale::label())
                .text_color(theme::text_muted())
                .child(row.label),
        )
        .child(
            div()
                .flex_1()
                .min_w(px(160.0))
                .max_w_full()
                .whitespace_normal()
                .text_size(theme::type_scale::label())
                .when(row.monospace, |el| el.font_family(theme::FONT_MONO))
                .text_color(theme::text_primary())
                .child(wrapped),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_modal_builder_stores_metadata_rows() {
        let modal = InfoModal::new("about-modal", "Snapshot Inspector")
            .badge("Unverified", Tone::Neutral)
            .summary("Read-only metadata view", Tone::Neutral)
            .row(
                InfoRow::new("Path", r"C:\Users\Example\Long\Directory\preview.log")
                    .monospace(true),
            )
            .row(InfoRow::new("State", "Unverified"));
        assert_eq!(modal.title(), "Snapshot Inspector");
        assert_eq!(modal.row_count(), 2);
        assert!(modal.dismiss_on_backdrop);
    }

    #[test]
    fn modal_focus_ring_wraps_forward_and_backward_without_escaping() {
        assert_eq!(next_focus_ring_index(None, 0, false), None);
        assert_eq!(next_focus_ring_index(None, 2, false), Some(0));
        assert_eq!(next_focus_ring_index(None, 2, true), Some(1));
        assert_eq!(next_focus_ring_index(Some(0), 2, false), Some(1));
        assert_eq!(next_focus_ring_index(Some(1), 2, false), Some(0));
        assert_eq!(next_focus_ring_index(Some(0), 2, true), Some(1));
        assert_eq!(next_focus_ring_index(Some(1), 2, true), Some(0));
    }
}
