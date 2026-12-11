//! Strictly read-only scrollable monospace `LogPanel` component.

use gpui::{
    AnyElement, App, ElementId, FontWeight, Hsla, IntoElement, ScrollHandle, SharedString, Window,
    div, prelude::*, px,
};

use crate::theme::{self, Tone};
use crate::ui::format_wrappable_path;

/// Semantic severity/category for a read-only log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    Info,
    Success,
    Warning,
    Error,
    Muted,
    Accent,
}

impl LogLevel {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Success => "OK",
            Self::Warning => "WARN",
            Self::Error => "ERR",
            Self::Muted => "NOTE",
            Self::Accent => "META",
        }
    }

    pub fn text_color(self) -> Hsla {
        match self {
            Self::Info => theme::text_primary(),
            Self::Success => theme::text_primary(),
            Self::Warning => theme::status_amber_text(),
            Self::Error => theme::status_red_text(),
            Self::Muted => theme::text_secondary(),
            Self::Accent => theme::text_primary(),
        }
    }

    pub fn tag_color(self) -> Hsla {
        match self {
            Self::Info => theme::text_muted(),
            Self::Success => theme::status_green_text(),
            Self::Warning => theme::status_amber_text(),
            Self::Error => theme::status_red_text(),
            Self::Muted => theme::text_muted(),
            Self::Accent => theme::status_info_text(),
        }
    }

    pub fn tone(self) -> Tone {
        match self {
            Self::Info | Self::Muted => Tone::Neutral,
            Self::Success => Tone::Success,
            Self::Warning => Tone::Warning,
            Self::Error => Tone::Error,
            Self::Accent => Tone::Info,
        }
    }
}

/// Single immutable log line rendered inside [`LogPanel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub level: LogLevel,
    pub timestamp: Option<SharedString>,
    pub message: SharedString,
}

impl LogEntry {
    pub fn new(level: LogLevel, message: impl Into<SharedString>) -> Self {
        Self {
            level,
            timestamp: None,
            message: message.into(),
        }
    }

    pub fn with_timestamp(
        level: LogLevel,
        timestamp: impl Into<SharedString>,
        message: impl Into<SharedString>,
    ) -> Self {
        Self {
            level,
            timestamp: Some(timestamp.into()),
            message: message.into(),
        }
    }
}

/// Explicit presentation state for [`LogPanel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogPanelState {
    Ready,
    Empty(SharedString),
    Loading(SharedString),
    Error(SharedString),
    Unknown(SharedString),
}

/// Flat read-only scrollable monospace log display with hairline header bar,
/// wrapping long paths, level filtering, optional line numbers, and explicit states.
#[derive(IntoElement)]
pub struct LogPanel {
    id: ElementId,
    title: Option<SharedString>,
    entries: Vec<LogEntry>,
    filter_level: Option<LogLevel>,
    state: LogPanelState,
    show_line_numbers: bool,
    show_level_tags: bool,
    wrap_lines: bool,
    min_height_px: f32,
    max_height_px: Option<f32>,
    scroll_handle: Option<ScrollHandle>,
    toolbar: Option<AnyElement>,
}

impl LogPanel {
    pub fn new(id: impl Into<ElementId>, entries: Vec<LogEntry>) -> Self {
        let state = if entries.is_empty() {
            LogPanelState::Empty("No log entries recorded yet.".into())
        } else {
            LogPanelState::Ready
        };
        Self {
            id: id.into(),
            title: None,
            entries,
            filter_level: None,
            state,
            show_line_numbers: true,
            show_level_tags: true,
            wrap_lines: true,
            min_height_px: 150.0,
            max_height_px: None,
            scroll_handle: None,
            toolbar: None,
        }
    }

    pub fn title(mut self, title: impl Into<SharedString>) -> Self {
        self.title = Some(title.into());
        self
    }

    pub fn state(mut self, state: LogPanelState) -> Self {
        self.state = state;
        self
    }

    pub fn filter_level(mut self, filter: Option<LogLevel>) -> Self {
        self.filter_level = filter;
        self
    }

    pub fn show_line_numbers(mut self, show: bool) -> Self {
        self.show_line_numbers = show;
        self
    }

    pub fn show_level_tags(mut self, show: bool) -> Self {
        self.show_level_tags = show;
        self
    }

    pub fn wrap_lines(mut self, wrap: bool) -> Self {
        self.wrap_lines = wrap;
        self
    }

    pub fn min_height(mut self, height_px: f32) -> Self {
        self.min_height_px = height_px.max(80.0);
        self
    }

    pub fn max_height(mut self, height_px: f32) -> Self {
        self.max_height_px = Some(height_px.max(self.min_height_px));
        self
    }

    pub fn scroll_handle(mut self, handle: &ScrollHandle) -> Self {
        self.scroll_handle = Some(handle.clone());
        self
    }

    pub fn toolbar(mut self, toolbar: impl IntoElement) -> Self {
        self.toolbar = Some(toolbar.into_any_element());
        self
    }

    /// Returns indices and entries matching the active level filter.
    pub fn filtered_entries(&self) -> Vec<(usize, &LogEntry)> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| self.filter_level.is_none_or(|lvl| entry.level == lvl))
            .collect()
    }

    /// Returns a compact count summary (`"N lines"` or `"M/N (TAG)"` when filtered).
    pub fn count_summary(&self) -> String {
        if !matches!(self.state, LogPanelState::Ready | LogPanelState::Empty(_)) {
            return String::new();
        }
        let total = self.entries.len();
        if let Some(level) = self.filter_level {
            let shown = self.filtered_entries().len();
            format!("{shown}/{total} ({})", level.tag())
        } else {
            format!("{total} lines")
        }
    }
}

impl RenderOnce for LogPanel {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        let count_summary = self.count_summary();
        let has_header = self.title.is_some() || self.toolbar.is_some();

        let mut root = div()
            .flex_1()
            .min_h(px(self.min_height_px))
            .when_some(self.max_height_px, |el, h| el.max_h(px(h)))
            .min_w_0()
            .w_full()
            .rounded(theme::radius::lg())
            .bg(theme::glass_console())
            .border_1()
            .border_color(theme::border_hairline())
            .overflow_hidden()
            .flex()
            .flex_col();

        if has_header {
            let mut left = div()
                .min_w_0()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .gap(theme::space::sm());

            if let Some(title) = self.title {
                left = left.child(
                    div()
                        .text_size(theme::type_scale::label())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme::text_primary())
                        .child(title),
                );
            }

            if !count_summary.is_empty() {
                left = left.child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(theme::type_scale::caption())
                        .text_color(theme::text_muted())
                        .child(count_summary),
                );
            }

            let mut header = div()
                .w_full()
                .min_w_0()
                .bg(theme::glass_panel())
                .border_b_1()
                .border_color(theme::border_hairline())
                .px(theme::space::md())
                .py(px(6.0))
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(theme::space::sm())
                .child(left);

            if let Some(toolbar) = self.toolbar {
                header = header.child(
                    div()
                        .max_w_full()
                        .min_w_0()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .items_center()
                        .gap(theme::space::xs())
                        .child(toolbar),
                );
            }

            root = root.child(header);
        }

        let mut well = div()
            .id(self.id)
            .flex_1()
            .min_h_0()
            .min_w_0()
            .w_full()
            .overflow_y_scroll()
            .when_some(self.scroll_handle.as_ref(), |el, handle| {
                el.track_scroll(handle)
            })
            .px(theme::space::md())
            .py(px(8.0))
            .flex()
            .flex_col()
            .gap(px(4.0))
            .font_family(theme::FONT_MONO)
            .text_size(theme::type_scale::label());

        match self.state {
            LogPanelState::Ready => {
                let filtered: Vec<(usize, LogEntry)> = self
                    .entries
                    .into_iter()
                    .enumerate()
                    .filter(|(_, entry)| self.filter_level.is_none_or(|lvl| entry.level == lvl))
                    .collect();

                if filtered.is_empty() {
                    let msg = match self.filter_level {
                        Some(lvl) => format!("No {} entries match the active filter.", lvl.tag()),
                        None => "No log entries recorded yet.".to_string(),
                    };
                    well = well.child(render_log_placeholder(Tone::Neutral, "Empty", msg.into()));
                } else {
                    let show_nums = self.show_line_numbers;
                    let show_tags = self.show_level_tags;
                    let wrap = self.wrap_lines;

                    well = well.children(filtered.into_iter().map(move |(idx, entry)| {
                        render_log_row(idx + 1, entry, show_nums, show_tags, wrap)
                    }));
                }
            }
            LogPanelState::Empty(msg) => {
                well = well.child(render_log_placeholder(Tone::Neutral, "Empty", msg));
            }
            LogPanelState::Loading(msg) => {
                well = well.child(render_log_placeholder(Tone::Info, "Loading", msg));
            }
            LogPanelState::Error(msg) => {
                well = well.child(render_log_placeholder(Tone::Error, "Error", msg));
            }
            LogPanelState::Unknown(msg) => {
                well = well.child(render_log_placeholder(Tone::Neutral, "Unknown", msg));
            }
        }

        root.child(well)
    }
}

fn render_log_row(
    line_no: usize,
    entry: LogEntry,
    show_line_numbers: bool,
    show_level_tags: bool,
    wrap_lines: bool,
) -> impl IntoElement {
    let text_color = entry.level.text_color();
    let tag_color = entry.level.tag_color();
    let rendered_msg = if entry.message.is_empty() {
        SharedString::from(" ")
    } else if wrap_lines {
        SharedString::from(format_wrappable_path(entry.message.as_ref()))
    } else {
        entry.message
    };

    div()
        .w_full()
        .min_w_0()
        .py(px(1.5))
        .flex()
        .flex_row()
        .flex_wrap()
        .items_start()
        .gap_x(theme::space::sm())
        .gap_y(px(2.0))
        .when(show_line_numbers, |row| {
            row.child(
                div()
                    .flex_shrink_0()
                    .w(px(24.0))
                    .text_right()
                    .text_size(theme::type_scale::caption())
                    .text_color(theme::text_muted())
                    .child(format!("{line_no:>2}")),
            )
        })
        .when_some(entry.timestamp, |row, ts| {
            row.child(
                div()
                    .flex_shrink_0()
                    .text_size(theme::type_scale::caption())
                    .text_color(theme::text_muted())
                    .child(ts),
            )
        })
        .when(show_level_tags, |row| {
            row.child(
                div()
                    .flex_shrink_0()
                    .w(px(36.0))
                    .text_size(theme::type_scale::caption())
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(tag_color)
                    .child(entry.level.tag()),
            )
        })
        .child(
            div()
                .flex_1()
                .min_w(px(150.0))
                .max_w_full()
                .when(wrap_lines, |el| el.whitespace_normal())
                .when(!wrap_lines, |el| el.whitespace_nowrap())
                .text_size(theme::type_scale::label())
                .text_color(text_color)
                .child(rendered_msg),
        )
}

fn render_log_placeholder(tone: Tone, label: &'static str, msg: SharedString) -> impl IntoElement {
    let palette = tone.palette();
    div()
        .w_full()
        .min_w_0()
        .px(theme::space::md())
        .py(px(8.0))
        .bg(theme::glass_subtle())
        .border_l_2()
        .border_color(palette.border)
        .flex()
        .flex_col()
        .gap(px(3.0))
        .child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(6.0))
                .font_family(theme::FONT_SANS)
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
                .font_family(theme::FONT_SANS)
                .text_size(theme::type_scale::label())
                .text_color(theme::text_secondary())
                .child(SharedString::from(format_wrappable_path(msg.as_ref()))),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_entries_default_to_explicit_empty_state() {
        let panel = LogPanel::new("log-empty", Vec::new());
        assert!(matches!(panel.state, LogPanelState::Empty(_)));
        assert_eq!(panel.count_summary(), "0 lines");
    }

    #[test]
    fn filter_level_selects_matching_entries_and_updates_summary() {
        let entries = vec![
            LogEntry::new(LogLevel::Info, "Initialized read-only view"),
            LogEntry::new(LogLevel::Warning, "Missing optional metadata"),
            LogEntry::new(LogLevel::Error, "Sample error message"),
            LogEntry::new(LogLevel::Success, "Snapshot loaded"),
        ];
        let panel = LogPanel::new("log-filter", entries).filter_level(Some(LogLevel::Error));
        let filtered = panel.filtered_entries();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].0, 2);
        assert_eq!(filtered[0].1.level, LogLevel::Error);
        assert_eq!(panel.count_summary(), "1/4 (ERR)");
    }

    #[test]
    fn log_panel_state_override_supports_loading_error_unknown() {
        let loading =
            LogPanel::new("l1", Vec::new()).state(LogPanelState::Loading("Reading...".into()));
        assert!(matches!(loading.state, LogPanelState::Loading(_)));

        let err = LogPanel::new("l2", Vec::new()).state(LogPanelState::Error("Read failed".into()));
        assert!(matches!(err.state, LogPanelState::Error(_)));

        let unk =
            LogPanel::new("l3", Vec::new()).state(LogPanelState::Unknown("Source unverified".into()));
        assert!(matches!(unk.state, LogPanelState::Unknown(_)));
    }
}
