//! Read-only UI preview workspace for `loader_gui`'s GPUI 0.2.2 components.
//!
//! Scope & isolation:
//! - Uses ONLY `gpui` and `loader_gui::{theme, ui}`.
//! - Does NOT import `loader_core`, `bridge`, or any target/privileged code.
//! - Does NOT spawn subprocesses or perform any filesystem/system mutations.
//! - All navigation, filtering, selection, and inspector actions are strictly in-memory.

use gpui::{
    App, Application, Bounds, Context, FocusHandle, FontWeight, KeyBinding, ScrollHandle,
    SharedString, TitlebarOptions, Window, WindowBounds, WindowOptions, actions, div, prelude::*,
    px, size,
};

use loader_gui::theme::{self, Tone};
use loader_gui::ui::{
    ButtonSize, IndicatorItem, IndicatorStrip, InfoModal, InfoRow, LogEntry,
    LogLevel, LogPanel, LogPanelState, ModalFocusTrap, SectionCard, StatusPill, StatusPillSize,
    UiButton, ViewState, format_wrappable_path,
};

actions!(ui_preview, [FocusNext, FocusPrev, DismissModal, QuitPreview]);

const SAMPLE_WORKSPACE_PATH: &str = r"C:\Users\Preview\Workspace\TelemetryArchive\2026-12-10\read_only_snapshots\session_0042_extremelylongunbrokensegmentforwrappingcheck\status_report.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavSection {
    Overview,
    Artifacts,
    Activity,
    /// Optional component sampler reachable only via `--view=sampler`.
    Sampler,
}

impl NavSection {
    fn from_arg(arg: &str) -> Option<Self> {
        match arg.to_ascii_lowercase().as_str() {
            "overview" => Some(Self::Overview),
            "artifacts" => Some(Self::Artifacts),
            "activity" => Some(Self::Activity),
            "sampler" => Some(Self::Sampler),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Artifacts => "Artifacts",
            Self::Activity => "Activity",
            Self::Sampler => "Sampler",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreviewScenario {
    Ready,
    Loading,
    Empty,
    Error,
    Unknown,
}

impl PreviewScenario {
    fn from_arg(arg: &str) -> Option<Self> {
        match arg.to_ascii_lowercase().as_str() {
            "ready" => Some(Self::Ready),
            "loading" => Some(Self::Loading),
            "empty" => Some(Self::Empty),
            "error" => Some(Self::Error),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::Loading => "Loading",
            Self::Empty => "Empty",
            Self::Error => "Error",
            Self::Unknown => "Unknown",
        }
    }

    fn tone(self) -> Tone {
        match self {
            Self::Ready => Tone::Success,
            Self::Loading => Tone::Info,
            Self::Empty | Self::Unknown => Tone::Neutral,
            Self::Error => Tone::Error,
        }
    }

    fn status_summary(self) -> (Tone, &'static str, String) {
        match self {
            Self::Ready => (
                Tone::Success,
                "Ready",
                format!("Snapshot loaded from {SAMPLE_WORKSPACE_PATH}"),
            ),
            Self::Loading => (
                Tone::Info,
                "Loading…",
                "Reading workspace snapshot metadata…".to_string(),
            ),
            Self::Empty => (
                Tone::Neutral,
                "Empty",
                "No snapshot records are present in the active workspace.".to_string(),
            ),
            Self::Error => (
                Tone::Error,
                "Read fault",
                format!("Failed to parse snapshot index at {SAMPLE_WORKSPACE_PATH}"),
            ),
            Self::Unknown => (
                Tone::Neutral,
                "Unknown — unverified",
                "Snapshot state has not been verified yet.".to_string(),
            ),
        }
    }
}

#[derive(Debug, Clone)]
struct SampleArtifact {
    name: &'static str,
    kind: &'static str,
    status_label: &'static str,
    tone: Tone,
    size: &'static str,
    digest: &'static str,
    modified: &'static str,
    path: &'static str,
}

fn sample_artifacts() -> Vec<SampleArtifact> {
    vec![
        SampleArtifact {
            name: "status_report.json",
            kind: "Snapshot",
            status_label: "Verified",
            tone: Tone::Success,
            size: "18.4 KB",
            digest: "sha256:6c9a8c3c…2f8",
            modified: "12:41:08",
            path: SAMPLE_WORKSPACE_PATH,
        },
        SampleArtifact {
            name: "host_telemetry.bin",
            kind: "Telemetry",
            status_label: "Unknown",
            tone: Tone::Neutral,
            size: "—",
            digest: "unverified",
            modified: "—",
            path: r"C:\Users\Preview\Workspace\TelemetryArchive\2026-12-10\pending\host_telemetry.bin",
        },
        SampleArtifact {
            name: "symbols_index.tsv",
            kind: "Metadata",
            status_label: "Verified",
            tone: Tone::Success,
            size: "142.0 KB",
            digest: "sha256:409926e7…b4c",
            modified: "12:39:52",
            path: r"C:\Users\Preview\Workspace\TelemetryArchive\2026-12-10\indices\symbols_index.tsv",
        },
        SampleArtifact {
            name: "layout_metrics.log",
            kind: "Diagnostic",
            status_label: "Stale",
            tone: Tone::Warning,
            size: "6.2 KB",
            digest: "sha256:edbd6aa6…8e8",
            modified: "11:54:19",
            path: r"C:\Users\Preview\Workspace\TelemetryArchive\2026-12-10\logs\layout_metrics.log",
        },
        SampleArtifact {
            name: "checksum_manifest.txt",
            kind: "Manifest",
            status_label: "Verified",
            tone: Tone::Success,
            size: "2.1 KB",
            digest: "sha256:318bec92…4b3",
            modified: "12:41:09",
            path: r"C:\Users\Preview\Workspace\TelemetryArchive\2026-12-10\checksum_manifest.txt",
        },
    ]
}

fn sample_log_entries() -> Vec<LogEntry> {
    vec![
        LogEntry::with_timestamp(
            LogLevel::Info,
            "12:41:01",
            "Opened workspace snapshot archive (read-only).",
        ),
        LogEntry::with_timestamp(
            LogLevel::Success,
            "12:41:03",
            "Indexed 5 workspace artifacts (3 verified, 1 stale, 1 unknown).",
        ),
        LogEntry::with_timestamp(
            LogLevel::Accent,
            "12:41:05",
            format!("Active path: {SAMPLE_WORKSPACE_PATH}"),
        ),
        LogEntry::with_timestamp(
            LogLevel::Warning,
            "12:41:07",
            "layout_metrics.log predates current snapshot window (11:54:19).",
        ),
        LogEntry::with_timestamp(
            LogLevel::Error,
            "12:41:08",
            "checksum_secondary.sig missing; optional signature check skipped.",
        ),
        LogEntry::with_timestamp(
            LogLevel::Muted,
            "12:41:09",
            "Telemetry probe remains unverified; state preserved as unknown.",
        ),
    ]
}

struct PreviewApp {
    root_focus: FocusHandle,
    inspect_btn_focus: FocusHandle,
    modal_focus: ModalFocusTrap,
    log_scroll: ScrollHandle,
    active_nav: NavSection,
    scenario: PreviewScenario,
    selected_artifact: usize,
    filter: Option<LogLevel>,
    wrap_logs: bool,
    show_line_numbers: bool,
    show_info_modal: bool,
    ui_event_seq: usize,
    artifacts: Vec<SampleArtifact>,
    entries: Vec<LogEntry>,
}

impl PreviewApp {
    fn new(
        view: NavSection,
        scenario: PreviewScenario,
        show_info_modal: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let root_focus = cx.focus_handle().tab_stop(false);
        let inspect_btn_focus = cx.focus_handle().tab_stop(true);
        let mut modal_focus = ModalFocusTrap::new(cx);

        if show_info_modal {
            window.focus(&inspect_btn_focus);
            modal_focus.enter(window, cx);
        } else {
            window.focus(&root_focus);
        }

        Self {
            root_focus,
            inspect_btn_focus,
            modal_focus,
            log_scroll: ScrollHandle::new(),
            active_nav: view,
            scenario,
            selected_artifact: 0,
            filter: None,
            wrap_logs: true,
            show_line_numbers: true,
            show_info_modal,
            ui_event_seq: 0,
            artifacts: sample_artifacts(),
            entries: sample_log_entries(),
        }
    }

    fn record_ui_event(
        &mut self,
        level: LogLevel,
        msg: impl Into<SharedString>,
        cx: &mut Context<Self>,
    ) {
        self.ui_event_seq += 1;
        self.entries.push(LogEntry::with_timestamp(
            level,
            format!("12:42:{:02}", self.ui_event_seq % 60),
            msg,
        ));
        self.log_scroll.scroll_to_bottom();
        cx.notify();
    }

    fn open_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.show_info_modal {
            self.show_info_modal = true;
            self.modal_focus.enter(window, cx);
            cx.notify();
        }
    }

    fn close_modal(&mut self, reason: &'static str, window: &mut Window, cx: &mut Context<Self>) {
        if self.show_info_modal {
            self.show_info_modal = false;
            self.modal_focus.restore(&self.root_focus, window);
            self.record_ui_event(LogLevel::Muted, reason, cx);
        }
    }

    fn set_scenario(&mut self, scenario: PreviewScenario, cx: &mut Context<Self>) {
        self.scenario = scenario;
        self.record_ui_event(
            LogLevel::Accent,
            format!("Switched state view -> {}", scenario.label()),
            cx,
        );
    }

    fn on_focus_next(&mut self, _: &FocusNext, window: &mut Window, cx: &mut Context<Self>) {
        if self.show_info_modal {
            self.modal_focus.cycle(false, window);
        } else {
            window.focus_next();
        }
        cx.notify();
    }

    fn on_focus_prev(&mut self, _: &FocusPrev, window: &mut Window, cx: &mut Context<Self>) {
        if self.show_info_modal {
            self.modal_focus.cycle(true, window);
        } else {
            window.focus_prev();
        }
        cx.notify();
    }

    fn on_dismiss_modal(&mut self, _: &DismissModal, window: &mut Window, cx: &mut Context<Self>) {
        self.close_modal("Closed inspector (Esc)", window, cx);
    }

    fn render_topbar(&self, narrow: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let (tone, status_label, _) = self.scenario.status_summary();

        div()
            .w_full()
            .h(px(44.0))
            .flex_shrink_0()
            .bg(theme::bg_sidebar())
            .border_b_1()
            .border_color(theme::border_hairline())
            .px(if narrow { px(10.0) } else { px(14.0) })
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap(theme::space::sm())
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(theme::type_scale::body())
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::text_primary())
            .child("palepale-v"),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(theme::type_scale::body())
                            .text_color(theme::text_muted())
                            .child("/"),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(theme::type_scale::body())
                            .text_color(theme::text_secondary())
                            .child(self.active_nav.label()),
                    )
                    .when(!narrow, |el| {
                        el.child(
                            div()
                                .flex_shrink_0()
                                .w(px(1.0))
                                .h(px(14.0))
                                .bg(theme::border_hairline()),
                        )
                        .child(
                            StatusPill::new(status_label, tone)
                                .size(StatusPillSize::Sm)
                                .inline(true),
                        )
                    }),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(6.0))
                    .when(narrow, |el| {
                        el.child(
                            StatusPill::new(self.scenario.label(), tone)
                                .size(StatusPillSize::Sm)
                                .inline(true),
                        )
                    })
                    .child(
                        UiButton::new("btn-inspect-top", "Inspect")
                            .secondary()
                            .size(ButtonSize::Sm)
                            .focus_handle(&self.inspect_btn_focus)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_modal(window, cx);
                            })),
                    ),
            )
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let nav_items = [
            (NavSection::Overview, None),
            (NavSection::Artifacts, Some(self.artifacts.len())),
            (NavSection::Activity, Some(self.entries.len())),
        ];

        let states = [
            PreviewScenario::Ready,
            PreviewScenario::Loading,
            PreviewScenario::Empty,
            PreviewScenario::Error,
            PreviewScenario::Unknown,
        ];

        div()
            .w(px(176.0))
            .flex_shrink_0()
            .h_full()
            .bg(theme::bg_sidebar())
            .border_r_1()
            .border_color(theme::border_hairline())
            .px(px(8.0))
            .py(px(10.0))
            .flex()
            .flex_col()
            .justify_between()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(14.0))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .px(px(8.0))
                                    .pb(px(4.0))
                                    .text_size(theme::type_scale::caption())
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme::text_muted())
                                    .child("WORKSPACE"),
                            )
                            .children(nav_items.into_iter().enumerate().map(|(ix, (sec, count))| {
                                let active = self.active_nav == sec;
                                div()
                                    .id(("nav-item", ix))
                                    .focusable()
                                    .tab_stop(true)
                                    .cursor_pointer()
                                    .w_full()
                                    .px(px(8.0))
                                    .py(px(6.0))
                                    .rounded(theme::radius::sm())
                                    .border_l_2()
                                    .border_color(if active {
                                        theme::accent()
                                    } else {
                                        gpui::transparent_black()
                                    })
                                    .bg(if active {
                                        theme::row_selected()
                                    } else {
                                        gpui::transparent_black()
                                    })
                                    .hover(|h| h.bg(theme::row_hover()))
                                    .focus(|f| {
                                        f.border_1()
                                            .border_color(theme::focus_ring())
                                            .shadow(theme::focus_shadow())
                                    })
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .justify_between()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.active_nav = sec;
                                        cx.notify();
                                    }))
                                    .child(
                                        div()
                                            .text_size(theme::type_scale::body())
                                            .font_weight(if active {
                                                FontWeight::MEDIUM
                                            } else {
                                                FontWeight::NORMAL
                                            })
                                            .text_color(if active {
                                                theme::text_primary()
                                            } else {
                                                theme::text_secondary()
                                            })
                                            .child(sec.label()),
                                    )
                                    .when_some(count, |el, n| {
                                        el.child(
                                            div()
                                                .font_family(theme::FONT_MONO)
                                                .text_size(theme::type_scale::caption())
                                                .text_color(theme::text_muted())
                                                .child(n.to_string()),
                                        )
                                    })
                            })),
                    )
                    .child(
                        div()
                            .pt(px(10.0))
                            .border_t_1()
                            .border_color(theme::border_subtle())
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .px(px(8.0))
                                    .pb(px(4.0))
                                    .text_size(theme::type_scale::caption())
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme::text_muted())
                                    .child("VIEW STATE"),
                            )
                            .children(states.into_iter().enumerate().map(|(ix, sc)| {
                                let active = self.scenario == sc;
                                let dot = sc.tone().palette().dot;
                                div()
                                    .id(("state-item", ix))
                                    .focusable()
                                    .tab_stop(true)
                                    .cursor_pointer()
                                    .w_full()
                                    .px(px(8.0))
                                    .py(px(5.0))
                                    .rounded(theme::radius::sm())
                                    .bg(if active {
                                        theme::row_selected()
                                    } else {
                                        gpui::transparent_black()
                                    })
                                    .hover(|h| h.bg(theme::row_hover()))
                                    .focus(|f| {
                                        f.border_1()
                                            .border_color(theme::focus_ring())
                                            .shadow(theme::focus_shadow())
                                    })
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(8.0))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.set_scenario(sc, cx);
                                    }))
                                    .child(
                                        div()
                                            .w(px(6.0))
                                            .h(px(6.0))
                                            .rounded(theme::radius::pill())
                                            .bg(dot),
                                    )
                                    .child(
                                        div()
                                            .text_size(theme::type_scale::label())
                                            .text_color(if active {
                                                theme::text_primary()
                                            } else {
                                                theme::text_secondary()
                                            })
                                            .child(sc.label()),
                                    )
                            })),
                    ),
            )
            .child(
                div()
                    .pt(px(8.0))
                    .border_t_1()
                    .border_color(theme::border_subtle())
                    .px(px(8.0))
                    .text_size(theme::type_scale::caption())
                    .text_color(theme::text_muted())
                    .child("Read-only"),
            )
    }

    fn render_narrow_nav(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let nav_items = [
            NavSection::Overview,
            NavSection::Artifacts,
            NavSection::Activity,
        ];

        div()
            .w_full()
            .flex_shrink_0()
            .bg(theme::bg_sidebar())
            .border_b_1()
            .border_color(theme::border_hairline())
            .px(px(10.0))
            .py(px(5.0))
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(4.0))
                    .children(nav_items.into_iter().enumerate().map(|(ix, sec)| {
                        UiButton::new(("narrow-nav", ix), sec.label())
                            .ghost()
                            .size(ButtonSize::Sm)
                            .selected(self.active_nav == sec)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.active_nav = sec;
                                cx.notify();
                            }))
                    })),
            )
    }

    fn render_overview(&self, narrow: bool, _window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (_tone, _status_text, status_detail) = self.scenario.status_summary();

        let state_notice = match self.scenario {
            PreviewScenario::Ready => None,
            PreviewScenario::Loading => Some(ViewState::loading(status_detail.clone())),
            PreviewScenario::Empty => Some(ViewState::empty(status_detail.clone())),
            PreviewScenario::Error => Some(ViewState::error(status_detail.clone())),
            PreviewScenario::Unknown => Some(ViewState::unknown(status_detail.clone())),
        };

        let metrics_strip = match self.scenario {
            PreviewScenario::Ready => IndicatorStrip::new([
                IndicatorItem::new("Snapshot", "ready", Tone::Success),
                IndicatorItem::unknown("Telemetry"),
                IndicatorItem::plain("Target", "x86_64-msvc").monospace(true),
                IndicatorItem::plain("Artifacts", format!("{}", self.artifacts.len()))
                    .monospace(true),
            ]),
            PreviewScenario::Loading => IndicatorStrip::loading("Loading snapshot metrics…"),
            PreviewScenario::Empty => IndicatorStrip::empty("No metrics in empty snapshot."),
            PreviewScenario::Error => {
                IndicatorStrip::error(format!("Metrics unavailable: {SAMPLE_WORKSPACE_PATH}"))
            }
            PreviewScenario::Unknown => {
                IndicatorStrip::unknown("Environment metrics are unverified.")
            }
        };

        let path_row = div()
            .w_full()
            .min_w_0()
            .rounded(theme::radius::sm())
            .bg(theme::glass_panel())
            .border_1()
            .border_color(theme::border_hairline())
            .child(render_kv_row(
                "Snapshot Path",
                SAMPLE_WORKSPACE_PATH,
                None,
                true,
                false,
            ));

        let mut col = div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_baseline()
                    .justify_between()
                    .gap(theme::space::sm())
                    .child(
                        div()
                            .text_size(theme::type_scale::title())
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme::text_primary())
                            .child("Overview"),
                    )
                    .child(
                        div()
                            .font_family(theme::FONT_MONO)
                            .text_size(theme::type_scale::caption())
                            .text_color(theme::text_muted())
                            .child("session_0042"),
                    ),
            )
            .child(metrics_strip);

        if let Some(vs) = state_notice {
            col = col.child(
                SectionCard::new()
                    .title("Workspace Status")
                    .compact(true)
                    .view_state(vs),
            );
        } else {
            col = col.child(path_row);
        }

        col = col
            .child(self.render_artifacts_table(narrow, true, cx))
            .child(self.render_activity_panel(true, cx));

        col
    }

    fn render_artifacts_table(
        &self,
        narrow: bool,
        compact_subset: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let card_state = match self.scenario {
            PreviewScenario::Ready => ViewState::Ready,
            PreviewScenario::Loading => ViewState::loading("Indexing artifact directory…"),
            PreviewScenario::Empty => ViewState::empty("No artifacts in this snapshot."),
            PreviewScenario::Error => {
                ViewState::error(format!("Unable to enumerate {SAMPLE_WORKSPACE_PATH}"))
            }
            PreviewScenario::Unknown => {
                ViewState::unknown("Artifact verification status is unknown.")
            }
        };

        let limit = if compact_subset { 4 } else { self.artifacts.len() };

        let mut table = div()
            .w_full()
            .min_w_0()
            .rounded(theme::radius::sm())
            .bg(theme::glass_console())
            .border_1()
            .border_color(theme::border_hairline())
            .overflow_hidden()
            .flex()
            .flex_col();

        if !narrow {
            table = table.child(
                div()
                    .w_full()
                    .bg(theme::glass_subtle())
                    .border_b_1()
                    .border_color(theme::border_hairline())
                    .px(px(10.0))
                    .py(px(5.0))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(10.0))
                    .text_size(theme::type_scale::caption())
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme::text_muted())
                    .child(div().flex_1().min_w_0().child("Artifact"))
                    .child(div().w(px(76.0)).flex_shrink_0().child("Kind"))
                    .child(div().w(px(86.0)).flex_shrink_0().child("State"))
                    .child(div().w(px(64.0)).flex_shrink_0().text_right().child("Size")),
            );
        }

        let rows = self
            .artifacts
            .iter()
            .take(limit)
            .enumerate()
            .map(|(ix, item)| {
                let selected = self.selected_artifact == ix;
                let has_divider = ix + 1 < limit;
                let dot = item.tone.palette().dot;
                let state_col = item.tone.palette().text;

                if narrow {
                    div()
                        .id(("artifact-row-n", ix))
                        .focusable()
                        .tab_stop(true)
                        .cursor_pointer()
                        .w_full()
                        .min_w_0()
                        .px(px(10.0))
                        .py(px(7.0))
                        .bg(if selected {
                            theme::row_selected()
                        } else {
                            gpui::transparent_black()
                        })
                        .hover(|h| h.bg(theme::row_hover()))
                        .focus(|f| {
                            f.border_1()
                                .border_color(theme::focus_ring())
                                .shadow(theme::focus_shadow())
                        })
                        .when(has_divider, |el| {
                            el.border_b_1().border_color(theme::border_subtle())
                        })
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.selected_artifact = ix;
                            this.open_modal(window, cx);
                        }))
                        .child(
                            div()
                                .w_full()
                                .min_w_0()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .items_center()
                                .justify_between()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(140.0))
                                        .max_w_full()
                                        .whitespace_normal()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(theme::type_scale::label())
                                        .text_color(theme::text_primary())
                                        .child(format_wrappable_path(item.name)),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(5.0))
                                        .child(
                                            div()
                                                .w(px(6.0))
                                                .h(px(6.0))
                                                .rounded(theme::radius::pill())
                                                .bg(dot),
                                        )
                                        .child(
                                            div()
                                                .text_size(theme::type_scale::caption())
                                                .text_color(state_col)
                                                .child(item.status_label),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .justify_between()
                                .text_size(theme::type_scale::caption())
                                .text_color(theme::text_muted())
                                .child(item.kind)
                                .child(
                                    div()
                                        .font_family(theme::FONT_MONO)
                                        .child(item.size),
                                ),
                        )
                        .into_any_element()
                } else {
                    div()
                        .id(("artifact-row", ix))
                        .focusable()
                        .tab_stop(true)
                        .cursor_pointer()
                        .w_full()
                        .min_w_0()
                        .px(px(10.0))
                        .py(px(6.5))
                        .bg(if selected {
                            theme::row_selected()
                        } else {
                            gpui::transparent_black()
                        })
                        .hover(|h| h.bg(theme::row_hover()))
                        .focus(|f| {
                            f.border_1()
                                .border_color(theme::focus_ring())
                                .shadow(theme::focus_shadow())
                        })
                        .when(has_divider, |el| {
                            el.border_b_1().border_color(theme::border_subtle())
                        })
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(10.0))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.selected_artifact = ix;
                            this.open_modal(window, cx);
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(theme::type_scale::label())
                                .text_color(theme::text_primary())
                                .child(item.name),
                        )
                        .child(
                            div()
                                .w(px(76.0))
                                .flex_shrink_0()
                                .text_size(theme::type_scale::label())
                                .text_color(theme::text_secondary())
                                .child(item.kind),
                        )
                        .child(
                            div()
                                .w(px(86.0))
                                .flex_shrink_0()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .w(px(6.0))
                                        .h(px(6.0))
                                        .rounded(theme::radius::pill())
                                        .bg(dot),
                                )
                                .child(
                                    div()
                                        .text_size(theme::type_scale::label())
                                        .text_color(state_col)
                                        .child(item.status_label),
                                ),
                        )
                        .child(
                            div()
                                .w(px(64.0))
                                .flex_shrink_0()
                                .text_right()
                                .font_family(theme::FONT_MONO)
                                .text_size(theme::type_scale::caption())
                                .text_color(theme::text_muted())
                                .child(item.size),
                        )
                        .into_any_element()
                }
            });

        table = table.children(rows);

        let mut card = SectionCard::new()
            .title(if compact_subset {
                "Artifacts"
            } else {
                "Workspace Artifacts"
            })
            .compact(true)
            .view_state(card_state)
            .child(table);

        if compact_subset {
            card = card.header_actions(
                UiButton::new("btn-all-artifacts", "View all")
                    .ghost()
                    .size(ButtonSize::Sm)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.active_nav = NavSection::Artifacts;
                        cx.notify();
                    })),
            );
        }

        card
    }

    fn render_artifacts_view(&self, narrow: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let selected = &self.artifacts[self.selected_artifact.min(self.artifacts.len() - 1)];

        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(px(14.0))
            .child(
                div()
                    .text_size(theme::type_scale::title())
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::text_primary())
                    .child("Artifacts"),
            )
            .child(self.render_artifacts_table(narrow, false, cx))
            .child(
                SectionCard::new()
                    .title(selected.name)
                    .compact(true)
                    .header_actions(
                        UiButton::new("btn-open-selected", "Inspect")
                            .secondary()
                            .size(ButtonSize::Sm)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_modal(window, cx);
                            })),
                    )
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .rounded(theme::radius::sm())
                            .bg(theme::glass_console())
                            .border_1()
                            .border_color(theme::border_hairline())
                            .flex()
                            .flex_col()
                            .child(render_kv_row(
                                "State",
                                selected.status_label,
                                Some(selected.tone),
                                false,
                                true,
                            ))
                            .child(render_kv_row("Digest", selected.digest, None, true, true))
                            .child(render_kv_row("Modified", selected.modified, None, true, true))
                            .child(render_kv_row("Path", selected.path, None, true, false)),
                    ),
            )
    }

    fn render_activity_panel(&self, bounded: bool, cx: &mut Context<Self>) -> impl IntoElement {
        let mut toolbar = div()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .gap(px(4.0))
            .child(
                UiButton::new("filter-all", "All")
                    .ghost()
                    .size(ButtonSize::Sm)
                    .selected(self.filter.is_none())
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.filter = None;
                        cx.notify();
                    })),
            )
            .child(
                UiButton::new("filter-warn", "WARN")
                    .ghost()
                    .size(ButtonSize::Sm)
                    .selected(self.filter == Some(LogLevel::Warning))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.filter = Some(LogLevel::Warning);
                        cx.notify();
                    })),
            )
            .child(
                UiButton::new("filter-err", "ERR")
                    .ghost()
                    .size(ButtonSize::Sm)
                    .selected(self.filter == Some(LogLevel::Error))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.filter = Some(LogLevel::Error);
                        cx.notify();
                    })),
            )
            .child(
                UiButton::new("toggle-wrap", if self.wrap_logs { "Wrap" } else { "No Wrap" })
                    .ghost()
                    .size(ButtonSize::Sm)
                    .selected(self.wrap_logs)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.wrap_logs = !this.wrap_logs;
                        cx.notify();
                    })),
            );

        if !bounded {
            toolbar = toolbar
                .child(
                    UiButton::new("toggle-lines", if self.show_line_numbers { "#" } else { "No #" })
                        .ghost()
                        .size(ButtonSize::Sm)
                        .selected(self.show_line_numbers)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.show_line_numbers = !this.show_line_numbers;
                            cx.notify();
                        })),
                )
                .child(
                    UiButton::new("btn-append-entry", "Add Note")
                        .secondary()
                        .size(ButtonSize::Sm)
                        .on_click(cx.listener(|this, _, _, cx| {
                            let n = this.ui_event_seq + 1;
                            this.record_ui_event(
                                LogLevel::Info,
                                format!("Note #{n}: inspected {SAMPLE_WORKSPACE_PATH}"),
                                cx,
                            );
                        })),
                );
        }

        let panel_state = match self.scenario {
            PreviewScenario::Ready => LogPanelState::Ready,
            PreviewScenario::Loading => LogPanelState::Loading("Reading activity stream…".into()),
            PreviewScenario::Empty => LogPanelState::Empty("No activity recorded.".into()),
            PreviewScenario::Error => {
                LogPanelState::Error(format!("Failed to read log at {SAMPLE_WORKSPACE_PATH}").into())
            }
            PreviewScenario::Unknown => {
                LogPanelState::Unknown("Activity stream state is unverified.".into())
            }
        };

        let mut panel = LogPanel::new("preview-log-panel", self.entries.clone())
            .title("Activity")
            .state(panel_state)
            .filter_level(self.filter)
            .wrap_lines(self.wrap_logs)
            .show_line_numbers(self.show_line_numbers)
            .scroll_handle(&self.log_scroll)
            .toolbar(toolbar);

        if bounded {
            panel = panel.min_height(155.0).max_height(210.0);
        } else {
            panel = panel.min_height(260.0);
        }

        panel
    }

    fn render_activity_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .w_full()
            .min_w_0()
            .flex_1()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .text_size(theme::type_scale::title())
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme::text_primary())
                    .child("Activity"),
            )
            .child(self.render_activity_panel(false, cx))
    }

    fn render_sampler_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        SectionCard::new()
            .title("Control Sampler")
            .compact(true)
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(theme::space::md())
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap(theme::space::sm())
                            .child(UiButton::new("s-primary", "Primary").primary())
                            .child(UiButton::new("s-secondary", "Secondary").secondary())
                            .child(UiButton::new("s-ghost", "Ghost").ghost())
                            .child(UiButton::new("s-subtle", "Subtle").subtle())
                            .child(UiButton::new("s-danger", "Danger").danger())
                            .child(UiButton::new("s-loading", "Loading").loading(true))
                            .child(UiButton::new("s-disabled", "Disabled").disabled(true)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .items_center()
                            .gap(theme::space::sm())
                            .child(StatusPill::success("Verified").size(StatusPillSize::Sm))
                            .child(StatusPill::warning("Stale").size(StatusPillSize::Sm))
                            .child(StatusPill::error("Fault").size(StatusPillSize::Sm))
                            .child(StatusPill::loading("Loading").size(StatusPillSize::Sm))
                            .child(StatusPill::unknown("Unknown").size(StatusPillSize::Sm)),
                    )
                    .child(
                        UiButton::new("s-back", "Back to Overview")
                            .secondary()
                            .size(ButtonSize::Sm)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.active_nav = NavSection::Overview;
                                cx.notify();
                            })),
                    ),
            )
    }

    fn render_statusbar(&self, window: &Window) -> impl IntoElement {
        let vp = window.viewport_size();
        let scale = window.scale_factor();

        div()
            .w_full()
            .h(px(26.0))
            .flex_shrink_0()
            .bg(theme::bg_sidebar())
            .border_t_1()
            .border_color(theme::border_hairline())
            .px(px(12.0))
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .gap(theme::space::sm())
            .child(
                div()
                    .text_size(theme::type_scale::caption())
                    .text_color(theme::text_muted())
                    .child("Sample data · Read-only workspace"),
            )
            .child(
                div()
                    .font_family(theme::FONT_MONO)
                    .text_size(theme::type_scale::caption())
                    .text_color(theme::text_muted())
                    .child(format!(
                        "{:.0}×{:.0} · {:.0}%",
                        f32::from(vp.width),
                        f32::from(vp.height),
                        scale * 100.0
                    )),
            )
    }

    fn render_info_modal(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let vp = window.viewport_size();
        let scale = window.scale_factor();
        let artifact = &self.artifacts[self.selected_artifact.min(self.artifacts.len() - 1)];
        let (sc_tone, sc_label, _) = self.scenario.status_summary();

        let (badge_label, badge_tone) = if self.scenario == PreviewScenario::Ready {
            (artifact.status_label, artifact.tone)
        } else {
            (sc_label, sc_tone)
        };

        InfoModal::new("preview-info-modal", artifact.name)
            .badge(badge_label, badge_tone)
            .focus_trap(&self.modal_focus)
            .rows([
                InfoRow::new("Kind", artifact.kind),
                InfoRow::new("State", badge_label),
                InfoRow::new("Digest", artifact.digest).monospace(true),
                InfoRow::new("Modified", artifact.modified).monospace(true),
                InfoRow::new(
                    "Viewport",
                    format!(
                        "{:.0}×{:.0} ({:.0}% DPI)",
                        f32::from(vp.width),
                        f32::from(vp.height),
                        scale * 100.0
                    ),
                )
                .monospace(true),
                InfoRow::new("Path", artifact.path).monospace(true),
            ])
            .on_dismiss({
                let view = cx.entity();
                move |window, cx| {
                    view.update(cx, |this, cx| {
                        this.close_modal("Closed inspector", window, cx);
                    });
                }
            })
    }
}

fn render_kv_row(
    label: &'static str,
    value: &str,
    dot_tone: Option<Tone>,
    monospace: bool,
    has_divider: bool,
) -> impl IntoElement {
    let wrapped = SharedString::from(format_wrappable_path(value));
    let value_color = match dot_tone {
        Some(Tone::Error) => theme::status_red_text(),
        Some(Tone::Warning) => theme::status_amber_text(),
        _ => theme::text_primary(),
    };

    div()
        .w_full()
        .min_w_0()
        .px(px(12.0))
        .py(px(7.0))
        .when(has_divider, |el| {
            el.border_b_1().border_color(theme::border_subtle())
        })
        .flex()
        .flex_row()
        .flex_wrap()
        .items_start()
        .gap_x(px(12.0))
        .gap_y(px(2.0))
        .child(
            div()
                .flex_shrink_0()
                .w(px(108.0))
                .text_size(theme::type_scale::label())
                .text_color(theme::text_muted())
                .child(label),
        )
        .child(
            div()
                .flex_1()
                .min_w(px(160.0))
                .max_w_full()
                .flex()
                .flex_row()
                .items_start()
                .gap(px(6.0))
                .when_some(dot_tone, |el, tone| {
                    el.child(
                        div()
                            .flex_shrink_0()
                            .mt(px(5.0))
                            .w(px(6.0))
                            .h(px(6.0))
                            .rounded(theme::radius::pill())
                            .bg(tone.palette().dot),
                    )
                })
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .whitespace_normal()
                        .text_size(theme::type_scale::label())
                        .when(monospace, |el| el.font_family(theme::FONT_MONO))
                        .text_color(value_color)
                        .child(wrapped),
                ),
        )
}

impl Render for PreviewApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.show_info_modal {
            self.modal_focus.ensure_contained(window, cx);
        }

        let vp_w = f32::from(window.viewport_size().width);
        let narrow = vp_w < 640.0;
        let main_pad = if narrow { px(10.0) } else { px(16.0) };

        let main_content = match self.active_nav {
            NavSection::Overview => self.render_overview(narrow, window, cx).into_any_element(),
            NavSection::Artifacts => self.render_artifacts_view(narrow, cx).into_any_element(),
            NavSection::Activity => self.render_activity_view(cx).into_any_element(),
            NavSection::Sampler => self.render_sampler_view(cx).into_any_element(),
        };

        div()
            .id("preview-root")
            .track_focus(&self.root_focus)
            .on_action(cx.listener(Self::on_focus_next))
            .on_action(cx.listener(Self::on_focus_prev))
            .on_action(cx.listener(Self::on_dismiss_modal))
            .relative()
            .size_full()
            .bg(theme::bg_canvas())
            .font_family(theme::FONT_SANS)
            .text_color(theme::text_primary())
            .flex()
            .flex_col()
            .child(self.render_topbar(narrow, cx))
            .when(narrow, |el| el.child(self.render_narrow_nav(cx)))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .min_w_0()
                    .flex()
                    .flex_row()
                    .when(!narrow, |el| el.child(self.render_sidebar(cx)))
                    .child(
                        div()
                            .id("preview-main-scroll")
                            .flex_1()
                            .min_h_0()
                            .min_w_0()
                            .overflow_y_scroll()
                            .p(main_pad)
                            .flex()
                            .flex_col()
                            .child(main_content),
                    ),
            )
            .child(self.render_statusbar(window))
            .when(self.show_info_modal, |this| {
                this.child(self.render_info_modal(window, cx))
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct LaunchConfig {
    view: NavSection,
    scenario: PreviewScenario,
    show_modal: bool,
    width: f32,
    height: f32,
}

fn parse_launch_flags(args: impl Iterator<Item = String>) -> LaunchConfig {
    let mut cfg = LaunchConfig {
        view: NavSection::Overview,
        scenario: PreviewScenario::Ready,
        show_modal: false,
        width: 980.0,
        height: 700.0,
    };

    for arg in args {
        if arg == "--modal" {
            cfg.show_modal = true;
        } else if let Some(val) = arg.strip_prefix("--view=")
            && let Some(parsed) = NavSection::from_arg(val)
        {
            cfg.view = parsed;
        } else if let Some(val) = arg.strip_prefix("--scenario=")
            && let Some(parsed) = PreviewScenario::from_arg(val)
        {
            cfg.scenario = parsed;
        } else if let Some(val) = arg.strip_prefix("--width=")
            && let Ok(parsed) = val.parse::<f32>()
        {
            cfg.width = parsed.clamp(400.0, 2400.0);
        } else if let Some(val) = arg.strip_prefix("--height=")
            && let Ok(parsed) = val.parse::<f32>()
        {
            cfg.height = parsed.clamp(480.0, 1600.0);
        }
    }

    cfg
}

fn main() {
    let cfg = parse_launch_flags(std::env::args().skip(1));

    Application::new()
        .with_assets(loader_gui::assets::Assets)
        .run(move |cx: &mut App| {
        let _ = loader_gui::assets::register_fonts(cx);
        cx.bind_keys([
            KeyBinding::new("tab", FocusNext, None),
            KeyBinding::new("shift-tab", FocusPrev, None),
            KeyBinding::new("escape", DismissModal, None),
            KeyBinding::new("ctrl-q", QuitPreview, None),
        ]);

        cx.on_action(|_: &QuitPreview, cx| cx.quit());
        cx.on_window_closed(|cx| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();

        let bounds = Bounds::centered(None, size(px(cfg.width), px(cfg.height)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(400.0), px(480.0))),
            is_resizable: true,
            titlebar: Some(TitlebarOptions {
                title: Some("Workspace Inspector".into()),
                appears_transparent: false,
                traffic_light_position: None,
            }),
            focus: true,
            show: true,
            ..Default::default()
        };

        cx.open_window(options, move |window, cx| {
            cx.new(|cx| PreviewApp::new(cfg.view, cfg.scenario, cfg.show_modal, window, cx))
        })
        .expect("failed to open ui_preview window");

        cx.activate(true);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_flags_parse_views_scenarios_modal_and_dimensions() {
        let cfg = parse_launch_flags(
            [
                "--view=artifacts".to_string(),
                "--scenario=unknown".to_string(),
                "--modal".to_string(),
                "--width=480".to_string(),
                "--height=760".to_string(),
            ]
            .into_iter(),
        );
        assert_eq!(cfg.view, NavSection::Artifacts);
        assert_eq!(cfg.scenario, PreviewScenario::Unknown);
        assert!(cfg.show_modal);
        assert_eq!(cfg.width, 480.0);
        assert_eq!(cfg.height, 760.0);

        let def = parse_launch_flags(std::iter::empty());
        assert_eq!(def.view, NavSection::Overview);
        assert_eq!(def.scenario, PreviewScenario::Ready);
        assert!(!def.show_modal);
        assert_eq!(def.width, 980.0);
        assert_eq!(def.height, 700.0);
    }

    #[test]
    fn unknown_scenario_is_never_green_or_ready() {
        let (tone, title, subline) = PreviewScenario::Unknown.status_summary();
        assert_eq!(tone, Tone::Neutral);
        assert_ne!(tone, Tone::Success);
        assert!(!title.to_ascii_lowercase().contains("ready"));
        assert!(title.to_ascii_lowercase().contains("unknown"));
        assert!(!subline.is_empty());
    }

    #[test]
    fn every_scenario_produces_explicit_non_empty_status_text() {
        for sc in [
            PreviewScenario::Ready,
            PreviewScenario::Loading,
            PreviewScenario::Empty,
            PreviewScenario::Error,
            PreviewScenario::Unknown,
        ] {
            let (_tone, title, subline) = sc.status_summary();
            assert!(!title.is_empty());
            assert!(!subline.is_empty());
        }
    }

    #[test]
    fn sample_log_fixture_covers_multiple_levels_and_long_path() {
        let entries = sample_log_entries();
        assert!(entries.len() >= 5);
        assert!(entries.iter().any(|e| e.level == LogLevel::Info));
        assert!(entries.iter().any(|e| e.level == LogLevel::Success));
        assert!(entries.iter().any(|e| e.level == LogLevel::Warning));
        assert!(entries.iter().any(|e| e.level == LogLevel::Error));
        assert!(entries.iter().any(|e| e.message.contains(SAMPLE_WORKSPACE_PATH)));
    }
}
