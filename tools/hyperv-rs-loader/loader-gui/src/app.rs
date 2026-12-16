//! Compact GPUI state-driven setup flow, diagnostics view, read-only games
//! catalogue, and support screen for `palepale-v`.

use std::path::PathBuf;
use std::time::Duration;

use gpui::{
    App, ClipboardItem, Context, Div, FocusHandle, FontWeight, Hsla, KeyDownEvent, ObjectFit,
    ScrollHandle, SharedString, Stateful, Window, WindowControlArea, actions, div, img,
    prelude::*, px, rgb,
};

use crate::assets;
use crate::bridge::{
    DryRunPreview, ExecMode, HelperGate, HelperOverlap, MutatingAction, ProbeResult, SetupEvent,
    SetupRunSession, SigResult, SystemStatus, UsermodeBridgeSession, detect_system,
    discover_port_root, execute_confirmed_embedded, preview_dry_run_embedded,
    probe_hypervisor_guarded, scan_signatures,
};
use crate::catalogue::{self, CatalogueEntry, CatalogueTier, GameId};
use crate::embedded::EMBEDDED_ARTIFACTS;
use crate::session::{PendingRequestKind, SessionState};
use crate::theme::{
    self, ACCENT, ACCENT_HOVER, ACCENT_SURFACE, BORDER, CANVAS, CAUTION, DANGER, FONT_DISPLAY,
    FONT_MONO, FONT_SANS, MUTED, SURFACE, SURFACE_HOVER, TEXT, TEXT_SECONDARY,
};

actions!(
    loader_gui,
    [
        CancelPending,
        FocusNext,
        FocusPrev,
        QuitApp,
        RefreshHost,
    ]
);

const PRODUCT_NAME: &str = "palepale-v";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const VERSION_LABEL: &str = concat!("v", env!("CARGO_PKG_VERSION"));
const MAX_SCROLLBACK_LINES: usize = 2000;
pub(crate) const STREAM_POLL_INTERVAL: Duration = Duration::from_millis(25);
pub(crate) const ARMED_CONFIRM_TIMEOUT: Duration = Duration::from_secs(15);
const SETUP_FAIL_OUTPUT_TAIL_LINES: usize = 20;
const COMMUNITY_LINK_LABEL: &str = "Discord";
const COMMUNITY_LINK_URL: &str = "https://discord.gg/Y8gRqaQrrM";

/// Clickable external link row rendered on the Support screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SupportLink {
    id: &'static str,
    label: &'static str,
    url: &'static str,
}

const COMMUNITY_LINK: SupportLink = SupportLink {
    id: "support-community-link",
    label: COMMUNITY_LINK_LABEL,
    url: COMMUNITY_LINK_URL,
};

impl SupportLink {
    /// Dispatches this row's exact destination URL to `open_url`.
    fn on_click_with(self, open_url: impl FnOnce(&str)) {
        open_url(self.url);
    }

    /// Opens this row's destination URL in the default browser.
    fn open_in_browser(self, cx: &mut App) {
        self.on_click_with(|url| cx.open_url(url));
    }
}

/// Content row rendered on the Support screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SupportRow {
    Version {
        id: &'static str,
        section: &'static str,
        product: &'static str,
        version: &'static str,
    },
    Community {
        section: &'static str,
        link: SupportLink,
    },
}

const SUPPORT_ROWS: &[SupportRow] = &[
    SupportRow::Version {
        id: "support-version",
        section: "VERSION",
        product: PRODUCT_NAME,
        version: VERSION_LABEL,
    },
    SupportRow::Community {
        section: "COMMUNITY",
        link: COMMUNITY_LINK,
    },
];

fn support_rows() -> &'static [SupportRow] {
    SUPPORT_ROWS
}

/// State-driven primary page shown in the single-window shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum StatePage {
    /// Start of the flow: compact status badges, Setup/Undo actions, and output.
    #[default]
    Setup,
    /// Result summary page reached automatically after a real action succeeds.
    Result,
    /// Top-level read-only catalogue selection screen reached automatically on
    /// startup when the machine is already set up.
    Catalogue,
    /// Lifecycle session workspace backed by the persistent `--bridge` helper.
    Session,
}

/// Secondary pages opened from small footer links with a single back control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecondaryPage {
    Diagnostics,
    Support,
    Catalogue,
}

impl SecondaryPage {
    const FOOTER_LINKS: &'static [Self] = &[Self::Diagnostics, Self::Catalogue, Self::Support];

    const fn footer_id(self) -> &'static str {
        match self {
            Self::Diagnostics => "footer-diagnostics",
            Self::Catalogue => "footer-catalogue",
            Self::Support => "footer-support",
        }
    }

    const fn footer_label(self) -> &'static str {
        match self {
            Self::Diagnostics => "Diagnostics",
            Self::Catalogue => "Catalogue",
            Self::Support => "Support",
        }
    }
}

/// Active sub-view inside the read-only Games catalogue screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum CatalogueView {
    /// Scrollable list of all read-only catalogue entries for selection.
    #[default]
    Selection,
    /// Existing read-only detail view for a selected title.
    Detail(GameId),
}

/// Pure read-only selection and detail state for the Games catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CatalogueState {
    selected: GameId,
    view: CatalogueView,
}

impl Default for CatalogueState {
    fn default() -> Self {
        Self {
            selected: GameId::default(),
            view: CatalogueView::Selection,
        }
    }
}

impl CatalogueState {
    fn highlight(&mut self, id: GameId) {
        self.selected = id;
    }

    fn open_detail(&mut self, id: GameId) -> &'static CatalogueEntry {
        self.selected = id;
        self.view = CatalogueView::Detail(id);
        catalogue::by_id(id)
    }

    fn back_to_selection(&mut self) -> bool {
        match self.view {
            CatalogueView::Detail(_) => {
                self.view = CatalogueView::Selection;
                true
            }
            CatalogueView::Selection => false,
        }
    }

    fn active_detail(&self) -> Option<&'static CatalogueEntry> {
        match self.view {
            CatalogueView::Selection => None,
            CatalogueView::Detail(id) => Some(catalogue::by_id(id)),
        }
    }
}

/// Active screen within the compact single-window shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Page(StatePage),
    Secondary {
        page: SecondaryPage,
        return_to: StatePage,
    },
}

impl Default for Screen {
    fn default() -> Self {
        Self::Page(StatePage::Setup)
    }
}

impl Screen {
    const fn state_page(self) -> StatePage {
        match self {
            Self::Page(page) => page,
            Self::Secondary { return_to, .. } => return_to,
        }
    }

    const fn is_catalogue(self) -> bool {
        matches!(
            self,
            Self::Page(StatePage::Catalogue)
                | Self::Secondary {
                    page: SecondaryPage::Catalogue,
                    ..
                }
        )
    }

    const fn open_secondary(self, page: SecondaryPage) -> Self {
        Self::Secondary {
            page,
            return_to: self.state_page(),
        }
    }

    const fn return_to_state_page(self) -> Self {
        Self::Page(self.state_page())
    }

    const fn return_to_flow_start(self) -> Self {
        let _ = self;
        Self::Page(StatePage::Setup)
    }
}

/// Treats a successful read-only `--check` probe (exit code `0`) with a live
/// `0x1337` sentinel and non-zero guest CR3 as "already set up".
fn is_machine_already_set_up(probe: &ProbeResult) -> bool {
    probe.is_healthy_attachment()
}

/// Decides the initial screen from the existing read-only probe result:
/// - Already set up -> read-only catalogue selection screen.
/// - Not set up -> setup start page (`StatePage::Setup`).
fn initial_screen_for_probe(probe: &ProbeResult) -> Screen {
    if is_machine_already_set_up(probe) {
        Screen::Page(StatePage::Catalogue)
    } else {
        Screen::Page(StatePage::Setup)
    }
}

/// Applies the one-time startup routing decision once the initial read-only
/// probe completes, without overriding a screen the user already chose or
/// re-routing on later manual refreshes.
fn apply_startup_probe_route(
    current: Screen,
    startup_route_pending: &mut bool,
    probe: &ProbeResult,
) -> Screen {
    if !*startup_route_pending {
        return current;
    }
    *startup_route_pending = false;
    initial_screen_for_probe(probe)
}

/// Recorded outcome from the Setup page so the Result page summarizes what ran.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LastActionOutcome {
    DryRunPreviewed {
        action: MutatingAction,
    },
    Succeeded {
        action: MutatingAction,
    },
    Failed {
        action: MutatingAction,
        summary: String,
    },
}

/// Applies the completion of a setup or undo action to `screen` and `last_outcome`:
/// - A real (`ExecMode::Execute`) run that succeeds moves directly to `StatePage::Result`.
/// - A failed real run or any dry-run preview stays on `StatePage::Setup` with output visible.
fn apply_action_outcome(
    current: Screen,
    action: MutatingAction,
    mode: ExecMode,
    succeeded: bool,
    fail_summary: Option<String>,
    last_outcome: &mut Option<LastActionOutcome>,
) -> Screen {
    match (mode, succeeded) {
        (ExecMode::DryRun, true) => {
            *last_outcome = Some(LastActionOutcome::DryRunPreviewed { action });
            current
        }
        (ExecMode::DryRun, false) => {
            if let Some(summary) = fail_summary {
                *last_outcome = Some(LastActionOutcome::Failed { action, summary });
            }
            current
        }
        (ExecMode::Execute, true) => {
            *last_outcome = Some(LastActionOutcome::Succeeded { action });
            Screen::Page(StatePage::Result)
        }
        (ExecMode::Execute, false) => {
            let summary = fail_summary.unwrap_or_else(|| "Failed".to_string());
            *last_outcome = Some(LastActionOutcome::Failed { action, summary });
            Screen::Page(StatePage::Setup)
        }
    }
}

/// Presentation model for the Result page.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FinishSummary {
    badge_label: &'static str,
    badge_color: u32,
    headline: String,
    value: Option<String>,
}

/// Live attachment state reported by `hyper-v-rs.exe --check`.
#[derive(Debug, Clone)]
pub(crate) enum ProbeState {
    Unknown,
    Probing,
    Live { guest_cr3: Option<String> },
    NotLoaded,
}

/// One diagnostic line rendered in the Check view (desktop-gpui `check_line` convention).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DiagnosticLine {
    name: String,
    ok: bool,
    detail: String,
}

impl DiagnosticLine {
    fn formatted(&self) -> String {
        if self.ok {
            if self.detail.is_empty() {
                format!("{:<12} ok", self.name)
            } else {
                format!("{:<12} ok    {}", self.name, self.detail)
            }
        } else if self.detail.is_empty() {
            format!("{:<12} NEED", self.name)
        } else {
            format!("{:<12} NEED  {}", self.name, self.detail)
        }
    }
}

/// Compact hover tooltip rendered on the header status indicator showing probe
/// state and host environment summary tokens.
struct StatusTooltip {
    probe_line: String,
    probe_color: Hsla,
    host_line: String,
    host_color: Hsla,
}

impl Render for StatusTooltip {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(px(10.0))
            .py(px(7.0))
            .rounded(px(0.0))
            .bg(rgb(SURFACE))
            .border_1()
            .border_color(rgb(BORDER))
            .font_family(FONT_SANS)
            .flex()
            .flex_col()
            .gap(px(3.0))
            .child(
                div()
                    .whitespace_nowrap()
                    .text_size(px(11.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(self.probe_color)
                    .child(self.probe_line.clone()),
            )
            .child(
                div()
                    .whitespace_nowrap()
                    .font_family(FONT_MONO)
                    .text_size(px(10.0))
                    .text_color(self.host_color)
                    .child(self.host_line.clone()),
            )
    }
}

/// Visual tone for each line in the output pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LineKind {
    Stdout,
    Stderr,
    System,
    Success,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConsoleLine {
    pub(crate) kind: LineKind,
    pub(crate) text: String,
}

pub(crate) fn append_output_line(
    lines: &mut Vec<ConsoleLine>,
    kind: LineKind,
    text: impl Into<String>,
) {
    lines.push(ConsoleLine {
        kind,
        text: text.into(),
    });
    if lines.len() > MAX_SCROLLBACK_LINES {
        let overflow = lines.len() - MAX_SCROLLBACK_LINES;
        lines.drain(..overflow);
    }
}

fn append_probe_result_lines(lines: &mut Vec<ConsoleLine>, res: &ProbeResult) {
    for line in &res.raw_lines {
        let kind = if line.starts_with("[stderr] ") {
            LineKind::Stderr
        } else if res.is_live {
            LineKind::Success
        } else {
            LineKind::Stdout
        };
        append_output_line(lines, kind, line.clone());
    }
}

fn probe_state_from_result(res: ProbeResult) -> ProbeState {
    if res.is_live {
        ProbeState::Live {
            guest_cr3: res.guest_cr3,
        }
    } else {
        ProbeState::NotLoaded
    }
}

/// Tracks streamed `Setup All` events for a single dry-run or execute session.
#[derive(Debug, Default)]
struct SetupRunTracker {
    saw_dry_run_finished: bool,
    saw_execute_finished: bool,
    saw_failed: bool,
    fail_summary: Option<String>,
}

impl SetupRunTracker {
    fn observe_events(&mut self, output_lines: &mut Vec<ConsoleLine>, events: &[SetupEvent]) {
        for ev in events {
            match ev {
                SetupEvent::Finished {
                    mode: ExecMode::Execute,
                    ..
                } => {
                    self.saw_execute_finished = true;
                }
                SetupEvent::StepFailed(fail) => {
                    self.fail_summary = Some(format!(
                        "Step {}/{}: {}",
                        fail.step_index, fail.step_total, fail.reason
                    ));
                }
                _ => {}
            }
        }
        let (batch_dry_run_finished, batch_failed) = append_setup_events(output_lines, events);
        self.saw_dry_run_finished |= batch_dry_run_finished;
        self.saw_failed |= batch_failed;
    }

    fn dry_run_succeeded(&self) -> bool {
        self.saw_dry_run_finished && !self.saw_failed
    }

    fn execute_succeeded(&self) -> bool {
        self.saw_execute_finished && !self.saw_failed
    }
}

/// Appends formatted one-shot `Setup All` events into the output pane buffer.
/// Returns `(saw_dry_run_finished, saw_failed)`.
fn append_setup_events(lines: &mut Vec<ConsoleLine>, events: &[SetupEvent]) -> (bool, bool) {
    let mut saw_dry_run_finished = false;
    let mut saw_failed = false;
    for ev in events {
        match ev {
            SetupEvent::StepFailed(_) => saw_failed = true,
            SetupEvent::Finished {
                mode: ExecMode::DryRun,
                ..
            } => saw_dry_run_finished = true,
            _ => {}
        }
        for (kind, line) in format_setup_event_lines(ev) {
            append_output_line(lines, kind, line);
        }
    }
    (saw_dry_run_finished, saw_failed)
}

/// Inline two-step confirmation state for `Setup` and `Undo`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfirmState {
    Idle,
    Previewing {
        action: MutatingAction,
        feature: String,
        generation: u64,
    },
    Armed {
        action: MutatingAction,
        feature: String,
        generation: u64,
    },
    Running {
        action: MutatingAction,
        generation: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClickDecision {
    Ignore,
    StartDryRun {
        action: MutatingAction,
        feature: String,
        generation: u64,
    },
    StartExecute {
        action: MutatingAction,
        feature: String,
        generation: u64,
    },
}

/// Pure inline two-step button state machine (`Idle -> Previewing -> Armed ("Run") -> Running -> Idle`).
struct InlineConfirm {
    state: ConfirmState,
    generation: u64,
}

impl InlineConfirm {
    fn new() -> Self {
        Self {
            state: ConfirmState::Idle,
            generation: 0,
        }
    }

    fn next_generation(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.generation
    }

    fn is_running_any(&self) -> bool {
        matches!(self.state, ConfirmState::Running { .. })
    }

    fn is_running(&self, action: MutatingAction) -> bool {
        matches!(self.state, ConfirmState::Running { action: a, .. } if a == action)
    }

    fn is_previewing(&self, action: MutatingAction) -> bool {
        matches!(self.state, ConfirmState::Previewing { action: a, .. } if a == action)
    }

    fn is_armed(&self, action: MutatingAction) -> bool {
        matches!(self.state, ConfirmState::Armed { action: a, .. } if a == action)
    }

    fn armed_action(&self) -> Option<MutatingAction> {
        match self.state {
            ConfirmState::Armed { action, .. } => Some(action),
            _ => None,
        }
    }

    fn is_pending(&self) -> bool {
        matches!(
            self.state,
            ConfirmState::Previewing { .. } | ConfirmState::Armed { .. }
        )
    }

    fn is_pending_for(&self, action: MutatingAction) -> bool {
        matches!(
            self.state,
            ConfirmState::Previewing { action: a, .. } | ConfirmState::Armed { action: a, .. }
                if a == action
        )
    }

    fn is_active_generation(&self, generation: u64) -> bool {
        match self.state {
            ConfirmState::Idle => false,
            ConfirmState::Previewing { generation: g, .. }
            | ConfirmState::Armed { generation: g, .. }
            | ConfirmState::Running { generation: g, .. } => g == generation,
        }
    }

    fn button_label(&self, action: MutatingAction) -> &'static str {
        if self.is_armed(action) {
            "Run"
        } else {
            match action {
                MutatingAction::SetupAll => "Setup",
                MutatingAction::Revert => "Undo",
                MutatingAction::DeployAndReboot => "Deploy",
            }
        }
    }

    fn click_action(
        &mut self,
        action: MutatingAction,
        feature: String,
        host_busy: bool,
    ) -> ClickDecision {
        if host_busy || self.is_running_any() {
            return ClickDecision::Ignore;
        }
        match &self.state {
            ConfirmState::Idle => {
                let generation = self.next_generation();
                self.state = ConfirmState::Previewing {
                    action,
                    feature: feature.clone(),
                    generation,
                };
                ClickDecision::StartDryRun {
                    action,
                    feature,
                    generation,
                }
            }
            ConfirmState::Previewing {
                action: cur_action, ..
            } => {
                if *cur_action == action {
                    ClickDecision::Ignore
                } else {
                    let generation = self.next_generation();
                    self.state = ConfirmState::Previewing {
                        action,
                        feature: feature.clone(),
                        generation,
                    };
                    ClickDecision::StartDryRun {
                        action,
                        feature,
                        generation,
                    }
                }
            }
            ConfirmState::Armed {
                action: armed_action,
                feature: armed_feature,
                ..
            } => {
                if *armed_action == action {
                    let feature = armed_feature.clone();
                    let generation = self.next_generation();
                    self.state = ConfirmState::Running { action, generation };
                    ClickDecision::StartExecute {
                        action,
                        feature,
                        generation,
                    }
                } else {
                    let generation = self.next_generation();
                    self.state = ConfirmState::Previewing {
                        action,
                        feature: feature.clone(),
                        generation,
                    };
                    ClickDecision::StartDryRun {
                        action,
                        feature,
                        generation,
                    }
                }
            }
            ConfirmState::Running { .. } => ClickDecision::Ignore,
        }
    }

    /// Completes a dry-run preview. Returns `Some(armed_generation)` when the
    /// preview succeeded and transitioned into `Armed`, or `None` if failed/stale.
    fn finish_dry_run(
        &mut self,
        generation: u64,
        ok: bool,
        resolved_feature: Option<String>,
    ) -> Option<u64> {
        let ConfirmState::Previewing {
            action,
            feature,
            generation: cur_gen,
        } = &self.state
        else {
            return None;
        };
        if *cur_gen != generation {
            return None;
        }
        let action = *action;
        let feature = resolved_feature.unwrap_or_else(|| feature.clone());
        if ok {
            let armed_gen = self.next_generation();
            self.state = ConfirmState::Armed {
                action,
                feature,
                generation: armed_gen,
            };
            Some(armed_gen)
        } else {
            let _ = self.next_generation();
            self.state = ConfirmState::Idle;
            None
        }
    }

    /// Cancels a pending (`Previewing` or `Armed`) action without a dialog.
    /// Never interrupts an active real execution (`Running`).
    fn cancel_pending(&mut self) -> Option<MutatingAction> {
        match self.state {
            ConfirmState::Previewing { action, .. } | ConfirmState::Armed { action, .. } => {
                let _ = self.next_generation();
                self.state = ConfirmState::Idle;
                Some(action)
            }
            ConfirmState::Idle | ConfirmState::Running { .. } => None,
        }
    }

    /// Auto-reverts an `Armed` button back to `Idle` when its idle timer fires.
    fn expire_armed(&mut self, generation: u64) -> Option<MutatingAction> {
        match self.state {
            ConfirmState::Armed {
                action,
                generation: cur_gen,
                ..
            } if cur_gen == generation => {
                let _ = self.next_generation();
                self.state = ConfirmState::Idle;
                Some(action)
            }
            _ => None,
        }
    }

    /// Finishes an active real execution (`Running`) and returns to `Idle`.
    fn finish_execute(&mut self, generation: u64) -> bool {
        match self.state {
            ConfirmState::Running {
                generation: cur_gen,
                ..
            } if cur_gen == generation => {
                let _ = self.next_generation();
                self.state = ConfirmState::Idle;
                true
            }
            _ => false,
        }
    }
}

/// Compact GPUI state-driven setup flow, diagnostics view, catalogue, and support screen for `palepale-v`.
pub struct LoaderApp {
    root_focus: FocusHandle,
    output_scroll: ScrollHandle,
    games_scroll: ScrollHandle,
    screen: Screen,
    startup_route_pending: bool,
    catalogue: CatalogueState,
    pub(crate) port_root: PathBuf,
    status: Option<SystemStatus>,
    signatures: Vec<SigResult>,
    pub(crate) probe_state: ProbeState,
    scanning_host: bool,
    self_check: Result<Vec<loader_core::EmbeddedFileReport>, String>,
    confirm: InlineConfirm,
    setup_run: Option<SetupRunSession>,
    last_outcome: Option<LastActionOutcome>,
    output_lines: Vec<ConsoleLine>,
    support_notice: String,
    pub(crate) window_notice: String,
    pub(crate) helper_gate: HelperGate,
    pub(crate) bridge_session: Option<UsermodeBridgeSession>,
    pub(crate) bridge_pump_generation: u64,
    pub(crate) session: SessionState,
    pub(crate) closing_bridge: bool,
    pub(crate) pending_close_window: Option<gpui::AnyWindowHandle>,
}

impl LoaderApp {
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        elevation_status: loader_core::ElevationStatus,
    ) -> Self {
        let root_focus = cx.focus_handle();
        window.focus(&root_focus);

        let port_root = discover_port_root();
        let self_check = EMBEDDED_ARTIFACTS.verify_all();
        let initial_line = match &self_check {
            Ok(reports) => format!("Bundle {}/{} ok", reports.len(), reports.len()),
            Err(err) => format!("Bundle error: {err}"),
        };

        let mut output_lines = vec![ConsoleLine {
            kind: LineKind::System,
            text: initial_line,
        }];
        if let Some((kind, msg)) = elevation_startup_note(&elevation_status) {
            output_lines.push(ConsoleLine { kind, text: msg });
        }

        let mut app = Self {
            root_focus,
            output_scroll: ScrollHandle::new(),
            games_scroll: ScrollHandle::new(),
            screen: Screen::default(),
            startup_route_pending: true,
            catalogue: CatalogueState::default(),
            port_root,
            status: None,
            signatures: Vec::new(),
            probe_state: ProbeState::Unknown,
            scanning_host: true,
            self_check,
            confirm: InlineConfirm::new(),
            setup_run: None,
            last_outcome: None,
            output_lines,
            support_notice: String::new(),
            window_notice: String::new(),
            helper_gate: HelperGate::new(),
            bridge_session: None,
            bridge_pump_generation: 0,
            session: SessionState::new(),
            closing_bridge: false,
            pending_close_window: None,
        };

        app.refresh_host(cx);
        app.run_probe(cx);
        app
    }

    pub fn allow_close(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if self.confirm.is_running_any() {
            self.window_notice = "Running…".into();
            cx.notify();
            return false;
        }
        if self.closing_bridge {
            return false;
        }
        if self.session.bridge_connecting {
            self.closing_bridge = true;
            self.pending_close_window = Some(window.window_handle());
            self.window_notice = "Closing…".into();
            cx.notify();
            return false;
        }
        if let Some(bridge) = self.bridge_session.take() {
            let teardown = self.session.is_lifecycle_active();
            self.spawn_async_bridge_shutdown(bridge, teardown, window.window_handle(), cx);
            return false;
        }
        true
    }

    fn is_setup_blocked_by_session(&self) -> bool {
        self.session.is_lifecycle_active() || self.closing_bridge
    }

    fn open_session_page(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.confirm.is_running_any() {
            return;
        }
        self.set_screen(Screen::Page(StatePage::Session), window, cx);
        self.on_enter_session_page(cx);
    }

    fn on_quit_app(&mut self, _: &QuitApp, window: &mut Window, cx: &mut Context<Self>) {
        if self.allow_close(window, cx) {
            window.remove_window();
        }
    }

    fn arch_feature(&self) -> String {
        arch_feature_for_status(self.status.as_ref())
    }

    fn push_line(&mut self, kind: LineKind, text: impl Into<String>) {
        append_output_line(&mut self.output_lines, kind, text);
        self.output_scroll.scroll_to_bottom();
    }

    fn cancel_pending_confirm(&mut self, cx: &mut Context<Self>) {
        if self.confirm.cancel_pending().is_some() {
            self.setup_run = None;
            cx.notify();
        }
    }

    fn set_screen(&mut self, screen: Screen, window: &mut Window, cx: &mut Context<Self>) {
        if self.confirm.is_running_any() {
            return;
        }
        if self.confirm.is_pending() {
            self.cancel_pending_confirm(cx);
        }
        self.startup_route_pending = false;
        self.screen = screen;
        self.window_notice.clear();
        if !matches!(
            screen,
            Screen::Secondary {
                page: SecondaryPage::Diagnostics,
                ..
            }
        ) {
            self.support_notice.clear();
        }
        self.root_focus.focus(window);
        cx.notify();
    }

    fn open_secondary(&mut self, page: SecondaryPage, window: &mut Window, cx: &mut Context<Self>) {
        if self.confirm.is_running_any() {
            return;
        }
        if self.screen == Screen::Page(StatePage::Catalogue) && page == SecondaryPage::Catalogue {
            if self.catalogue.back_to_selection() {
                self.root_focus.focus(window);
                cx.notify();
            }
            return;
        }
        if page == SecondaryPage::Catalogue {
            self.catalogue.view = CatalogueView::Selection;
        }
        let target = self.screen.open_secondary(page);
        if target != self.screen {
            self.set_screen(target, window, cx);
        }
    }

    fn return_to_state_page(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let target = self.screen.return_to_state_page();
        if target != self.screen {
            self.set_screen(target, window, cx);
        }
    }

    fn return_to_flow_start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.confirm.is_running_any() {
            return;
        }
        self.last_outcome = None;
        let target = self.screen.return_to_flow_start();
        self.set_screen(target, window, cx);
    }

    fn open_setup_from_catalogue(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.catalogue.view = CatalogueView::Selection;
        self.set_screen(Screen::Page(StatePage::Setup), window, cx);
    }

    fn on_cancel_pending(
        &mut self,
        _: &CancelPending,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.confirm.is_pending() {
            self.cancel_pending_confirm(cx);
        } else if self.screen == Screen::Page(StatePage::Session)
            && self.session_cancel_pending(cx)
        {
        } else if self.screen.is_catalogue() && self.catalogue.back_to_selection() {
            self.root_focus.focus(window);
            cx.notify();
        } else {
            let next = screen_after_escape(self.screen, false);
            if next != self.screen {
                self.set_screen(next, window, cx);
            }
        }
    }

    fn on_focus_next(&mut self, _: &FocusNext, window: &mut Window, _cx: &mut Context<Self>) {
        window.focus_next();
    }

    fn on_focus_prev(&mut self, _: &FocusPrev, window: &mut Window, _cx: &mut Context<Self>) {
        window.focus_prev();
    }

    fn on_refresh_host(&mut self, _: &RefreshHost, _window: &mut Window, cx: &mut Context<Self>) {
        self.trigger_refresh(cx);
    }

    fn select_game(&mut self, id: GameId, cx: &mut Context<Self>) {
        self.catalogue.highlight(id);
        self.games_scroll.scroll_to_item(catalogue::index(id));
        cx.notify();
    }

    fn open_catalogue_detail(&mut self, id: GameId, window: &mut Window, cx: &mut Context<Self>) {
        let _ = self.catalogue.open_detail(id);
        self.games_scroll.scroll_to_item(catalogue::index(id));
        self.root_focus.focus(window);
        cx.notify();
    }

    fn close_catalogue_detail(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.catalogue.back_to_selection() {
            self.root_focus.focus(window);
            cx.notify();
        }
    }

    fn trigger_refresh(&mut self, cx: &mut Context<Self>) {
        if !self.scanning_host && !self.confirm.is_running_any() {
            self.cancel_pending_confirm(cx);
            self.self_check = EMBEDDED_ARTIFACTS.verify_all();
            self.refresh_host(cx);
            self.run_probe(cx);
        }
    }

    fn refresh_host(&mut self, cx: &mut Context<Self>) {
        self.scanning_host = true;
        cx.notify();

        cx.spawn(async move |this, cx| {
            let (status, sigs) = cx
                .background_executor()
                .spawn(async move {
                    let status = detect_system();
                    let sigs = scan_signatures();
                    (status, sigs)
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.status = Some(status);
                view.signatures = sigs;
                view.scanning_host = false;
                cx.notify();
            });
        })
        .detach();
    }

    fn run_probe(&mut self, cx: &mut Context<Self>) {
        if matches!(self.probe_state, ProbeState::Probing) {
            return;
        }
        // Only one helper process may run at a time: never spawn `--check` while
        // a persistent `--bridge` helper is connecting or alive (BindSession would
        // steal the bridge process's bound CR3).
        if self.helper_gate.is_bridge_active()
            || self.bridge_session.is_some()
            || self.session.bridge_connecting
        {
            self.push_line(
                LineKind::System,
                "[probe] bridge active (skip --check)",
            );
            if self.bridge_session.is_some() {
                self.send_bridge_request(
                    "lcphase",
                    PendingRequestKind::QueryPhase { silent: true },
                );
            }
            cx.notify();
            return;
        }

        let port_root = self.port_root.clone();
        let gate = self.helper_gate.clone();
        self.probe_state = ProbeState::Probing;
        self.push_line(LineKind::System, "[probe] --check");
        cx.notify();

        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    probe_hypervisor_guarded(&gate, &port_root, Some(&EMBEDDED_ARTIFACTS))
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                let res = match res {
                    Ok(r) => r,
                    Err(HelperOverlap::BridgeActive) => {
                        if matches!(view.probe_state, ProbeState::Probing) {
                            view.probe_state = ProbeState::Live { guest_cr3: None };
                        }
                        view.push_line(
                            LineKind::System,
                            "[probe] skipped --check (bridge active)",
                        );
                        cx.notify();
                        return;
                    }
                    Err(HelperOverlap::CheckInProgress) => {
                        cx.notify();
                        return;
                    }
                };
                append_probe_result_lines(&mut view.output_lines, &res);
                if !res.raw_lines.is_empty() {
                    view.output_scroll.scroll_to_bottom();
                }
                let routed = apply_startup_probe_route(
                    view.screen,
                    &mut view.startup_route_pending,
                    &res,
                );
                if routed != view.screen {
                    view.screen = routed;
                    if routed == Screen::Page(StatePage::Catalogue) {
                        view.catalogue.view = CatalogueView::Selection;
                    }
                }
                view.probe_state = probe_state_from_result(res);
                cx.notify();
            });
        })
        .detach();
    }

    /// Handles a click on `Setup` or `Undo`: first click runs dry-run into the
    /// output pane and arms the button as `Run`; second click executes for real.
    fn on_action_clicked(&mut self, action: MutatingAction, cx: &mut Context<Self>) {
        if self.is_setup_blocked_by_session() {
            self.window_notice = "Session active".into();
            cx.notify();
            return;
        }
        self.startup_route_pending = false;
        self.window_notice.clear();
        let feature = self.arch_feature();
        match self.confirm.click_action(action, feature, self.scanning_host) {
            ClickDecision::Ignore => {}
            ClickDecision::StartDryRun {
                action,
                feature,
                generation,
            } => {
                self.start_dry_run(action, feature, generation, cx);
            }
            ClickDecision::StartExecute {
                action,
                feature,
                generation,
            } => {
                self.start_execute(action, feature, generation, cx);
            }
        }
    }

    fn start_dry_run(
        &mut self,
        action: MutatingAction,
        feature: String,
        generation: u64,
        cx: &mut Context<Self>,
    ) {
        self.setup_run = None;
        if action == MutatingAction::SetupAll {
            self.setup_run = Some(SetupRunSession::spawn_dry_run(
                &EMBEDDED_ARTIFACTS,
                feature,
            ));
            self.spawn_setup_pump(generation, ExecMode::DryRun, cx);
            cx.notify();
            return;
        }

        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    preview_dry_run_embedded(action, &EMBEDDED_ARTIFACTS, &feature)
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                if !view.confirm.is_active_generation(generation) {
                    return;
                }
                match res {
                    Ok(preview) => {
                        for (kind, line) in format_dry_run_preview_lines(&preview) {
                            view.push_line(kind, line);
                        }
                        view.screen = apply_action_outcome(
                            view.screen,
                            action,
                            ExecMode::DryRun,
                            true,
                            None,
                            &mut view.last_outcome,
                        );
                        if let Some(armed_gen) =
                            view.confirm
                                .finish_dry_run(generation, true, Some(preview.feature))
                        {
                            view.spawn_armed_timeout(armed_gen, cx);
                        }
                    }
                    Err(err) => {
                        view.push_line(
                            LineKind::Error,
                            format!("[FAIL] {} dry-run failed: {err}", action.title()),
                        );
                        view.screen = apply_action_outcome(
                            view.screen,
                            action,
                            ExecMode::DryRun,
                            false,
                            Some(err),
                            &mut view.last_outcome,
                        );
                        view.confirm.finish_dry_run(generation, false, None);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn start_execute(
        &mut self,
        action: MutatingAction,
        feature: String,
        generation: u64,
        cx: &mut Context<Self>,
    ) {
        if action == MutatingAction::SetupAll {
            self.setup_run = Some(SetupRunSession::spawn_execute(
                &EMBEDDED_ARTIFACTS,
                feature,
            ));
            self.spawn_setup_pump(generation, ExecMode::Execute, cx);
            cx.notify();
            return;
        }

        self.push_line(
            LineKind::System,
            format!("[execute] Starting {} ({feature})…", action.title()),
        );
        cx.notify();

        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    execute_confirmed_embedded(action, &EMBEDDED_ARTIFACTS, &feature)
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.confirm.finish_execute(generation);
                match res {
                    Ok(outcome) => {
                        let summary = outcome.summary.clone();
                        view.push_line(LineKind::Success, format!("[ok] {summary}"));
                        for cmd in outcome.commands {
                            view.push_line(LineKind::System, format!("  $ {cmd}"));
                        }
                        view.screen = apply_action_outcome(
                            view.screen,
                            action,
                            ExecMode::Execute,
                            true,
                            None,
                            &mut view.last_outcome,
                        );
                        view.refresh_host(cx);
                        view.run_probe(cx);
                    }
                    Err(err) => {
                        view.push_line(
                            LineKind::Error,
                            format!("[error] {} failed: {err}", action.title()),
                        );
                        view.screen = apply_action_outcome(
                            view.screen,
                            action,
                            ExecMode::Execute,
                            false,
                            Some(err),
                            &mut view.last_outcome,
                        );
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn spawn_armed_timeout(&self, generation: u64, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(ARMED_CONFIRM_TIMEOUT).await;
            let _ = this.update(cx, |view, cx| {
                if view.confirm.expire_armed(generation).is_some() {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Streams live `Setup All` dry-run or execute step progress, stdout/stderr,
    /// and failure diagnostics into the output pane.
    fn spawn_setup_pump(&self, generation: u64, mode: ExecMode, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let mut tracker = SetupRunTracker::default();

            loop {
                cx.background_executor().timer(STREAM_POLL_INTERVAL).await;

                let keep_going = this
                    .update(cx, |view, cx| {
                        if !view.confirm.is_active_generation(generation) {
                            return false;
                        }
                        let Some(session) = view.setup_run.as_ref() else {
                            return false;
                        };
                        let (events, closed) = session.drain_events();
                        let had_events = !events.is_empty();

                        tracker.observe_events(&mut view.output_lines, &events);
                        if had_events {
                            view.output_scroll.scroll_to_bottom();
                        }

                        if closed {
                            view.setup_run = None;
                            match mode {
                                ExecMode::DryRun => {
                                    let ok = tracker.dry_run_succeeded();
                                    view.screen = apply_action_outcome(
                                        view.screen,
                                        MutatingAction::SetupAll,
                                        ExecMode::DryRun,
                                        ok,
                                        tracker.fail_summary.clone(),
                                        &mut view.last_outcome,
                                    );
                                    if let Some(armed_gen) =
                                        view.confirm.finish_dry_run(generation, ok, None)
                                    {
                                        view.spawn_armed_timeout(armed_gen, cx);
                                    }
                                }
                                ExecMode::Execute => {
                                    view.confirm.finish_execute(generation);
                                    let ok = tracker.execute_succeeded();
                                    view.screen = apply_action_outcome(
                                        view.screen,
                                        MutatingAction::SetupAll,
                                        ExecMode::Execute,
                                        ok,
                                        tracker.fail_summary.clone(),
                                        &mut view.last_outcome,
                                    );
                                }
                            }
                            cx.notify();
                            return false;
                        }

                        if had_events {
                            cx.notify();
                        }
                        true
                    })
                    .unwrap_or(false);

                if !keep_going {
                    break;
                }
            }
        })
        .detach();
    }

    // ── Diagnostics Report Clipboard Action ─────────────────────────────────

    fn copy_local_report(&mut self, cx: &mut Context<Self>) {
        let report = build_local_support_report(
            self.status.as_ref(),
            &self.signatures,
            &self.probe_state,
            &self.self_check,
        );
        cx.write_to_clipboard(ClipboardItem::new_string(report));
        self.support_notice = "Copied".into();
        cx.notify();
    }

    // ── Compact Control Builders (desktop-gpui style) ───────────────────────

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn compact_button(
        &self,
        id: &'static str,
        label: impl Into<SharedString>,
        primary: bool,
        danger: bool,
        enabled: bool,
        on_activate: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let (bg_hex, hover_hex, border_hex, text_hex) = if danger && primary {
            (0x9e2424, 0xb42d2d, DANGER, TEXT)
        } else if danger {
            (SURFACE, 0x1a0b0b, DANGER, DANGER)
        } else if primary {
            (ACCENT, ACCENT_HOVER, if enabled { ACCENT } else { BORDER }, CANVAS)
        } else {
            (SURFACE, SURFACE_HOVER, BORDER, TEXT)
        };

        let on_click_cb = std::rc::Rc::new(on_activate);
        let on_key_cb = std::rc::Rc::clone(&on_click_cb);

        div()
            .id(id)
            .h(px(32.0))
            .flex_none()
            .flex()
            .items_center()
            .justify_center()
            .px(px(10.0))
            .rounded(px(0.0))
            .border_1()
            .border_color(rgb(border_hex))
            .bg(rgb(bg_hex))
            .text_size(px(12.0))
            .font_weight(FontWeight::MEDIUM)
            .text_color(rgb(text_hex))
            .when(!enabled, |button| button.opacity(0.5))
            .child(label.into())
            .when(enabled, |button| {
                button
                    .cursor_pointer()
                    .focusable()
                    .tab_index(0)
                    .focus(move |style| {
                        style.border_color(rgb(if danger { DANGER } else { ACCENT }))
                    })
                    .hover(move |style| style.bg(rgb(hover_hex)))
                    .on_key_down(cx.listener(move |view, event: &KeyDownEvent, window, cx| {
                        if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                            cx.stop_propagation();
                            on_key_cb(view, window, cx);
                        }
                    }))
                    .on_click(cx.listener(move |view, _, window, cx| {
                        on_click_cb(view, window, cx);
                    }))
            })
    }

    fn render_brand_bar(&self, cx: &Context<Self>) -> Div {
        let brand = row()
            .gap(px(10.0))
            .flex_1()
            .min_w_0()
            .window_control_area(WindowControlArea::Drag)
            .block_mouse_except_scroll()
            .child(
                img(assets::embedded_source(assets::LOGO_PATH))
                    .size(px(28.0))
                    .object_fit(ObjectFit::Contain),
            )
            .child(
                row()
                    .gap(px(6.0))
                    .items_baseline()
                    .child(
                        row()
                            .font_family(FONT_DISPLAY)
                            .text_size(px(18.0))
                            .font_weight(FontWeight::SEMIBOLD)
            .child(div().text_color(rgb(0xffffff)).child("palepale-v")),
                    )
                    .child(meta(format!("v{VERSION}"))),
            );

        row().justify_between().gap(px(8.0)).child(brand).child(
            row()
                .gap(px(2.0))
                .child(
                    self.compact_button(
                        "window-minimize",
                        "–",
                        false,
                        false,
                        true,
                        |_, window, _| window.minimize_window(),
                        cx,
                    )
                    .size(px(24.0))
                    .px(px(0.0))
                    .border_0()
                    .bg(rgb(CANVAS))
                    .text_color(rgb(MUTED)),
                )
                .child(
                    self.compact_button(
                        "window-close",
                        "×",
                        false,
                        false,
                        true,
                        |view, window, cx| {
                            if view.allow_close(window, cx) {
                                window.remove_window();
                            }
                        },
                        cx,
                    )
                    .size(px(24.0))
                    .px(px(0.0))
                    .border_0()
                    .bg(rgb(CANVAS))
                    .text_color(rgb(MUTED)),
                ),
        )
    }

    fn render_header_status(&self) -> Stateful<Div> {
        let (dot_color, cr3_text, cr3_color, probe_line, probe_color) =
            header_probe_presentation(&self.probe_state);
        let (host_line, host_color) =
            host_tooltip_summary(self.status.as_ref(), &self.signatures);

        div()
            .id("header-status")
            .flex()
            .items_center()
            .gap(px(6.0))
            .px(px(6.0))
            .py(px(3.0))
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(SURFACE))
            .tooltip(move |_window, cx| {
                let probe_line = probe_line.clone();
                let host_line = host_line.clone();
                cx.new(move |_| StatusTooltip {
                    probe_line,
                    probe_color,
                    host_line,
                    host_color,
                })
                .into()
            })
            .child(div().flex_shrink_0().w(px(6.0)).h(px(6.0)).bg(dot_color))
            .child(
                div()
                    .font_family(FONT_MONO)
                    .text_size(px(10.0))
                    .text_color(cr3_color)
                    .child(cr3_text),
            )
    }

    fn render_catalogue_root_header(&self) -> Div {
        row()
            .flex_none()
            .justify_between()
            .gap(px(8.0))
            .child(
                div()
                    .font_family(FONT_MONO)
                    .text_size(px(10.0))
                    .text_color(rgb(ACCENT))
                    .child("CATALOGUE · READ-ONLY"),
            )
            .child(self.render_header_status())
    }

    fn render_status_bar(&self, cx: &Context<Self>) -> Div {
        let on_session = self.screen == Screen::Page(StatePage::Session);
        let nav_enabled = !self.confirm.is_running_any() && !self.closing_bridge;
        let session_highlight = matches!(self.probe_state, ProbeState::Live { .. })
            || self.session.is_lifecycle_active();

        let left_btn = if on_session {
            self.compact_button(
                "session-back-setup",
                "‹ Setup",
                false,
                false,
                nav_enabled,
                |view, window, cx| view.set_screen(Screen::Page(StatePage::Setup), window, cx),
                cx,
            )
            .h(px(22.0))
            .px(px(0.0))
            .border_0()
            .bg(rgb(CANVAS))
            .font_family(FONT_MONO)
            .text_size(px(10.0))
            .text_color(rgb(MUTED))
        } else {
            self.compact_button(
                "open-session",
                if self.session.is_lifecycle_active() {
                    "SESSION ●"
                } else {
                    "SESSION"
                },
                false,
                false,
                nav_enabled,
                |view, window, cx| view.open_session_page(window, cx),
                cx,
            )
            .h(px(22.0))
            .px(px(6.0))
            .font_family(FONT_MONO)
            .text_size(px(10.0))
            .text_color(rgb(if session_highlight { ACCENT } else { TEXT }))
        };

        row()
            .flex_none()
            .justify_between()
            .gap(px(8.0))
            .child(left_btn)
            .child(self.render_header_status())
    }

    fn render_footer_links(&self, cx: &Context<Self>) -> Stateful<Div> {
        let enabled = !self.confirm.is_running_any() && !self.closing_bridge;
        let on_session = self.screen == Screen::Page(StatePage::Session);
        let session_highlight = matches!(self.probe_state, ProbeState::Live { .. })
            || self.session.is_lifecycle_active();

        let primary_link = if on_session {
            div()
                .id("footer-setup")
                .h(px(22.0))
                .px(px(6.0))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .font_family(FONT_MONO)
                .text_size(px(10.0))
                .text_color(rgb(MUTED))
                .when(!enabled, |link| link.opacity(0.45))
                .child("Setup")
                .when(enabled, |link| {
                    link.cursor_pointer()
                        .focusable()
                        .tab_index(0)
                        .focus(|style| style.text_color(rgb(ACCENT)))
                        .hover(|style| style.text_color(rgb(TEXT)))
                        .on_key_down(cx.listener(
                            |view, event: &KeyDownEvent, window, cx| {
                                if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                                    cx.stop_propagation();
                                    view.set_screen(Screen::Page(StatePage::Setup), window, cx);
                                }
                            },
                        ))
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.set_screen(Screen::Page(StatePage::Setup), window, cx);
                        }))
                })
        } else {
            div()
                .id("footer-session")
                .h(px(22.0))
                .px(px(6.0))
                .flex_none()
                .flex()
                .items_center()
                .justify_center()
                .font_family(FONT_MONO)
                .text_size(px(10.0))
                .text_color(rgb(if session_highlight { ACCENT } else { MUTED }))
                .when(!enabled, |link| link.opacity(0.45))
                .child(if self.session.is_lifecycle_active() {
                    "Session ●"
                } else {
                    "Session"
                })
                .when(enabled, |link| {
                    link.cursor_pointer()
                        .focusable()
                        .tab_index(0)
                        .focus(|style| style.text_color(rgb(ACCENT)))
                        .hover(|style| style.text_color(rgb(TEXT)))
                        .on_key_down(cx.listener(
                            |view, event: &KeyDownEvent, window, cx| {
                                if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                                    cx.stop_propagation();
                                    view.open_session_page(window, cx);
                                }
                            },
                        ))
                        .on_click(cx.listener(|view, _, window, cx| {
                            view.open_session_page(window, cx);
                        }))
                })
        };

        let mut links = row()
            .justify_center()
            .gap(px(4.0))
            .child(primary_link);

        for &page in SecondaryPage::FOOTER_LINKS {
            links = links.child(meta("·").px(px(2.0)));
            links = links.child(
                div()
                    .id(page.footer_id())
                    .h(px(22.0))
                    .px(px(6.0))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .font_family(FONT_MONO)
                    .text_size(px(10.0))
                    .text_color(rgb(MUTED))
                    .when(!enabled, |link| link.opacity(0.45))
                    .child(page.footer_label())
                    .when(enabled, |link| {
                        link.cursor_pointer()
                            .focusable()
                            .tab_index(0)
                            .focus(|style| style.text_color(rgb(ACCENT)))
                            .hover(|style| style.text_color(rgb(TEXT)))
                            .on_key_down(cx.listener(
                                move |view, event: &KeyDownEvent, window, cx| {
                                    if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                                        cx.stop_propagation();
                                        view.open_secondary(page, window, cx);
                                    }
                                },
                            ))
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.open_secondary(page, window, cx);
                            }))
                    }),
            );
        }

        div()
            .id("onboarding-footer")
            .flex_none()
            .pt(px(6.0))
            .border_t_1()
            .border_color(rgb(0x1a1a1a))
            .child(links)
    }

    fn render_status_badges(&self) -> Div {
        let (probe_label, probe_color) = match &self.probe_state {
            ProbeState::Live { .. } => ("LIVE", ACCENT),
            ProbeState::NotLoaded => ("NOT LOADED", CAUTION),
            ProbeState::Probing => ("PROBING…", MUTED),
            ProbeState::Unknown => ("UNKNOWN", MUTED),
        };

        let mut badges = row()
            .flex_wrap()
            .gap(px(4.0))
            .child(badge(probe_label, probe_color));

        if let Some(st) = &self.status {
            badges = badges.child(badge(st.arch_feature.to_ascii_uppercase(), MUTED));

            let il_color = if is_high_integrity(&st.integrity_level) {
                ACCENT
            } else {
                DANGER
            };
            badges = badges.child(badge(st.integrity_level.to_ascii_uppercase(), il_color));

            let (sb_label, sb_color) = secure_boot_badge(st.secure_boot);
            badges = badges.child(badge(sb_label, sb_color));
        } else {
            badges = badges.child(badge("SCANNING…", MUTED));
        }

        if !self.signatures.is_empty() {
            let ok = self.signatures.iter().filter(|s| s.ok).count();
            let total = self.signatures.len();
            let color = if ok == total { MUTED } else { DANGER };
            badges = badges.child(badge(format!("SIG {ok}/{total}"), color));
        }

        match &self.self_check {
            Ok(reports) => {
                badges = badges.child(badge(
                    format!("BUNDLE {}/{}", reports.len(), reports.len()),
                    MUTED,
                ));
            }
            Err(_) => {
                badges = badges.child(badge("BUNDLE ERR", DANGER));
            }
        }

        badges
    }

    fn render_setup(&self, cx: &Context<Self>) -> Div {
        let session_blocked = self.is_setup_blocked_by_session();
        let setup_armed = self.confirm.is_armed(MutatingAction::SetupAll);
        let setup_busy = self.confirm.is_previewing(MutatingAction::SetupAll)
            || self.confirm.is_running(MutatingAction::SetupAll);
        let setup_disabled = setup_action_blocked(
            &self.confirm,
            MutatingAction::SetupAll,
            self.scanning_host,
            session_blocked,
        );
        let setup_pending = self.confirm.is_pending_for(MutatingAction::SetupAll);
        let setup_label = if setup_busy {
            if self.confirm.is_previewing(MutatingAction::SetupAll) {
                "PREVIEW…".to_string()
            } else {
                "RUNNING…".to_string()
            }
        } else {
            self.confirm
                .button_label(MutatingAction::SetupAll)
                .to_ascii_uppercase()
        };

        let undo_armed = self.confirm.is_armed(MutatingAction::Revert);
        let undo_busy = self.confirm.is_previewing(MutatingAction::Revert)
            || self.confirm.is_running(MutatingAction::Revert);
        let undo_disabled = setup_action_blocked(
            &self.confirm,
            MutatingAction::Revert,
            self.scanning_host,
            session_blocked,
        );
        let undo_pending = self.confirm.is_pending_for(MutatingAction::Revert);
        let undo_label = if undo_busy {
            "WORKING…".to_string()
        } else {
            self.confirm
                .button_label(MutatingAction::Revert)
                .to_ascii_uppercase()
        };

        let mut notices = home_notices(self.status.as_ref(), self.confirm.armed_action());
        if session_blocked {
            notices.push(("Session active".into(), CAUTION));
        }
        let has_notices = !notices.is_empty();

        let setup_btn = self
            .compact_button(
                "btn-setup",
                setup_label,
                true,
                setup_armed,
                !setup_disabled,
                |view, _, cx| view.on_action_clicked(MutatingAction::SetupAll, cx),
                cx,
            )
            .w_full();

        let undo_btn = self
            .compact_button(
                "btn-undo",
                undo_label,
                false,
                undo_armed,
                !undo_disabled,
                |view, _, cx| view.on_action_clicked(MutatingAction::Revert, cx),
                cx,
            )
            .min_w(px(76.0));

        column()
            .flex_1()
            .min_h_0()
            .gap(px(10.0))
            .child(self.render_status_badges())
            .when(has_notices, |body| {
                body.child(
                    column().gap(px(3.0)).children(
                        notices
                            .into_iter()
                            .map(|(text, color)| message(text, color)),
                    ),
                )
            })
            .child(
                block("ACTIONS").child(
                    row()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .when(setup_pending, |d| {
                                    d.on_mouse_down_out(cx.listener(|this, _, _, cx| {
                                        this.cancel_pending_confirm(cx);
                                    }))
                                })
                                .child(setup_btn),
                        )
                        .child(
                            div()
                                .flex_none()
                                .when(undo_pending, |d| {
                                    d.on_mouse_down_out(cx.listener(|this, _, _, cx| {
                                        this.cancel_pending_confirm(cx);
                                    }))
                                })
                                .child(undo_btn),
                        ),
                ),
            )
            .child(
                column()
                    .flex_1()
                    .min_h(px(120.0))
                    .gap(px(6.0))
                    .child(
                        row()
                            .justify_between()
                            .gap(px(8.0))
                            .child(meta("OUTPUT"))
                            .child(
                                self.compact_button(
                                    "btn-output-clear",
                                    "CLEAR",
                                    false,
                                    false,
                                    !self.output_lines.is_empty(),
                                    |view, _, cx| {
                                        view.output_lines.clear();
                                        cx.notify();
                                    },
                                    cx,
                                )
                                .h(px(20.0))
                                .px(px(6.0))
                                .font_family(FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(rgb(MUTED)),
                            ),
                    )
                    .child(self.render_output_pane()),
            )
    }

    fn render_result(&self, cx: &Context<Self>) -> Div {
        let summary = build_finish_summary(self.last_outcome.as_ref(), &self.probe_state);
        let nav_enabled = !self.confirm.is_running_any();

        let result_card = column()
            .p(px(12.0))
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(SURFACE))
            .gap(px(6.0))
            .child(
                row()
                    .gap(px(8.0))
                    .child(badge(summary.badge_label, summary.badge_color))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(13.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(TEXT))
                            .child(summary.headline),
                    ),
            )
            .when_some(summary.value, |card, value| {
                card.child(
                    div()
                        .font_family(FONT_MONO)
                        .text_size(px(11.0))
                        .line_height(px(15.0))
                        .text_color(rgb(TEXT_SECONDARY))
                        .child(value),
                )
            });

        let scroll = column()
            .id("result-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .gap(px(12.0))
            .child(block("SUMMARY").child(result_card));

        column()
            .flex_1()
            .min_h_0()
            .gap(px(10.0))
            .child(scroll)
            .child(
                row()
                    .flex_none()
                    .gap(px(8.0))
                    .child(
                        self.compact_button(
                            "btn-return-start",
                            "BACK",
                            false,
                            false,
                            nav_enabled,
                            |view, window, cx| view.return_to_flow_start(window, cx),
                            cx,
                        )
                        .flex_1(),
                    )
                    .child(
                        self.compact_button(
                            "btn-result-done",
                            "DONE",
                            true,
                            false,
                            nav_enabled,
                            |view, window, cx| {
                                if view.allow_close(window, cx) {
                                    window.remove_window();
                                }
                            },
                            cx,
                        )
                        .flex_1(),
                    ),
            )
    }

    fn render_output_pane(&self) -> impl IntoElement {
        div()
            .id("output-scrollback")
            .flex_1()
            .min_h(px(90.0))
            .w_full()
            .overflow_y_scroll()
            .track_scroll(&self.output_scroll)
            .rounded(px(0.0))
            .bg(rgb(0x050505))
            .border_1()
            .border_color(rgb(BORDER))
            .px(px(10.0))
            .py(px(8.0))
            .flex()
            .flex_col()
            .gap(px(2.0))
            .font_family(FONT_MONO)
            .text_size(px(11.0))
            .line_height(px(15.0))
            .children(self.output_lines.iter().map(|line| {
                let color = match line.kind {
                    LineKind::Stdout => TEXT,
                    LineKind::Stderr => DANGER,
                    LineKind::System => MUTED,
                    LineKind::Success => ACCENT,
                    LineKind::Error => DANGER,
                };
                div()
                    .w_full()
                    .text_color(rgb(color))
                    .child(if line.text.is_empty() {
                        " ".to_string()
                    } else {
                        line.text.clone()
                    })
            }))
    }

    fn render_diagnostics(&self, cx: &Context<Self>) -> Div {
        let lines = build_diagnostic_lines(self.status.as_ref(), &self.probe_state);
        let all_host_ok = !self.scanning_host && lines.iter().all(|l| l.ok);
        let all_sigs_ok = !self.signatures.is_empty() && self.signatures.iter().all(|s| s.ok);
        let bundle_ok = self.self_check.is_ok();
        let all_ready = all_host_ok && all_sigs_ok && bundle_ok;

        let heading = if self.scanning_host {
            "Checking…"
        } else if all_ready {
            "Ready"
        } else {
            "Attention"
        };

        let mut scroll = column()
            .id("diagnostics-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .gap(px(12.0))
            .child(
                row()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        self.compact_button(
                            "diagnostics-back",
                            "‹ Back",
                            false,
                            false,
                            true,
                            |view, window, cx| view.return_to_state_page(window, cx),
                            cx,
                        )
                        .h(px(24.0))
                        .border_0()
                        .bg(rgb(CANVAS))
                        .px(px(0.0)),
                    )
                    .child(
                        row()
                            .gap(px(6.0))
                            .child(
                                self.compact_button(
                                    "check-refresh",
                                    "REFRESH",
                                    false,
                                    false,
                                    !self.scanning_host && !self.confirm.is_running_any(),
                                    |view, _, cx| view.trigger_refresh(cx),
                                    cx,
                                )
                                .h(px(24.0))
                                .font_family(FONT_MONO)
                                .text_size(px(10.0)),
                            )
                            .child(
                                self.compact_button(
                                    "check-copy",
                                    "COPY REPORT",
                                    false,
                                    false,
                                    true,
                                    |view, _, cx| view.copy_local_report(cx),
                                    cx,
                                )
                                .h(px(24.0))
                                .font_family(FONT_MONO)
                                .text_size(px(10.0)),
                            ),
                    ),
            )
            .child(
                div()
                    .text_size(px(14.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgb(if self.scanning_host {
                        MUTED
                    } else if all_ready {
                        ACCENT
                    } else {
                        CAUTION
                    }))
                    .child(heading),
            )
            .child(
                block("HOST ENVIRONMENT").child(
                    column()
                        .p(px(10.0))
                        .border_1()
                        .border_color(rgb(BORDER))
                        .bg(rgb(SURFACE))
                        .gap(px(4.0))
                        .children(lines.iter().map(|line| {
                            message(line.formatted(), if line.ok { MUTED } else { DANGER })
                                .font_family(FONT_MONO)
                                .text_size(px(11.0))
                        })),
                ),
            );

        scroll = scroll.child(
            block("BOOT SIGNATURES").child(
                column()
                    .p(px(10.0))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(SURFACE))
                    .gap(px(4.0))
                    .when(self.signatures.is_empty(), |col| {
                        col.child(muted("Scanning…"))
                    })
                    .children(self.signatures.iter().map(|sig| {
                        let detail = if sig.ok {
                            match sig.first_offset {
                                Some(off) => format!("{} ({} match @ 0x{off:x})", sig.binary, sig.matches),
                                None => format!("{} ({} match)", sig.binary, sig.matches),
                            }
                        } else {
                            format!("{} ({} matches)", sig.binary, sig.matches)
                        };
                        let line = DiagnosticLine {
                            name: sig.name.clone(),
                            ok: sig.ok,
                            detail,
                        };
                        message(line.formatted(), if sig.ok { MUTED } else { DANGER })
                            .font_family(FONT_MONO)
                            .text_size(px(11.0))
                    })),
            ),
        );

        let bundle_box = match &self.self_check {
            Ok(reports) => column()
                .p(px(10.0))
                .border_1()
                .border_color(rgb(BORDER))
                .bg(rgb(SURFACE))
                .gap(px(3.0))
                .child(
                    message(
                        format!("{}/{} verified", reports.len(), reports.len()),
                        ACCENT,
                    )
                    .font_family(FONT_MONO)
                    .text_size(px(11.0)),
                )
                .children(reports.iter().map(|r| {
                    message(
                        format!("{:<26} {:>9} B  {}", r.name, r.size, if r.ok { "OK" } else { "FAIL" }),
                        if r.ok { MUTED } else { DANGER },
                    )
                    .font_family(FONT_MONO)
                    .text_size(px(10.0))
                })),
            Err(err) => column()
                .p(px(10.0))
                .border_1()
                .border_color(rgb(DANGER))
                .bg(rgb(SURFACE))
                .child(message(err.clone(), DANGER).font_family(FONT_MONO).text_size(px(11.0))),
        };

        scroll = scroll.child(block("EMBEDDED SELF-CHECK").child(bundle_box));

        if !self.support_notice.is_empty() {
            scroll = scroll.child(message(self.support_notice.clone(), ACCENT));
        }

        column().flex_1().min_h_0().child(scroll)
    }

    fn render_support_version_row(
        &self,
        id: &'static str,
        product: &'static str,
        version: &'static str,
    ) -> Stateful<Div> {
        div()
            .id(id)
            .w_full()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .p(px(10.0))
            .rounded(px(0.0))
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(SURFACE))
            .child(
                div()
                    .flex_none()
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgb(TEXT))
                    .child(product),
            )
            .child(meta(version).flex_none().text_color(rgb(TEXT_SECONDARY)))
    }

    fn render_support_link_row(&self, link: SupportLink, cx: &Context<Self>) -> Stateful<Div> {
        div()
            .id(link.id)
            .w_full()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .p(px(10.0))
            .rounded(px(0.0))
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(SURFACE))
            .cursor_pointer()
            .focusable()
            .tab_index(0)
            .focus(|style| style.border_color(rgb(ACCENT)))
            .hover(|style| style.bg(rgb(SURFACE_HOVER)).border_color(rgb(ACCENT)))
            .on_key_down(cx.listener(move |_view, event: &KeyDownEvent, _, cx| {
                if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                    cx.stop_propagation();
                    link.open_in_browser(cx);
                }
            }))
            .on_click(cx.listener(move |_view, _, _, cx| {
                link.open_in_browser(cx);
            }))
            .child(
                div()
                    .flex_none()
                    .text_size(px(12.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgb(TEXT))
                    .child(link.label),
            )
            .child(meta(link.url).min_w_0().text_color(rgb(ACCENT)))
    }

    fn render_support_row(&self, item: SupportRow, cx: &Context<Self>) -> Div {
        match item {
            SupportRow::Version {
                id,
                section,
                product,
                version,
            } => block(section).child(self.render_support_version_row(id, product, version)),
            SupportRow::Community { section, link } => {
                block(section).child(self.render_support_link_row(link, cx))
            }
        }
    }

    fn render_support(&self, cx: &Context<Self>) -> Div {
        let scroll = column()
            .id("support-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .gap(px(12.0))
            .child(
                row()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        self.compact_button(
                            "support-back",
                            "‹ Back",
                            false,
                            false,
                            true,
                            |view, window, cx| view.return_to_state_page(window, cx),
                            cx,
                        )
                        .h(px(24.0))
                        .border_0()
                        .bg(rgb(CANVAS))
                        .px(px(0.0)),
                    )
                    .child(meta("SUPPORT")),
            )
            .children(
                support_rows()
                    .iter()
                    .copied()
                    .map(|item| self.render_support_row(item, cx)),
            );

        column().flex_1().min_h_0().child(scroll)
    }

    fn render_catalogue_row(
        &self,
        idx: usize,
        entry: &'static CatalogueEntry,
        selected: bool,
        is_last: bool,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let entry_id = entry.id;
        let row_bg = if selected { ACCENT_SURFACE } else { SURFACE };
        let hover_bg = if selected {
            ACCENT_SURFACE
        } else {
            SURFACE_HOVER
        };

        div()
            .id(("catalogue-row", idx))
            .w_full()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .px(px(8.0))
            .py(px(5.0))
            .bg(rgb(row_bg))
            .when(!is_last, |r| r.border_b_1().border_color(rgb(0x1a1a1a)))
            .cursor_pointer()
            .focusable()
            .tab_index(0)
            .focus(|style| style.border_1().border_color(rgb(ACCENT)))
            .hover(move |style| style.bg(rgb(hover_bg)))
            .on_key_down(cx.listener(move |view, event: &KeyDownEvent, window, cx| {
                let key = event.keystroke.key.as_str();
                if let Some(next_id) = catalogue_key_selection(
                    key,
                    view.catalogue.selected,
                    Some(entry_id),
                ) {
                    cx.stop_propagation();
                    if matches!(key, "enter" | "space") {
                        view.open_catalogue_detail(next_id, window, cx);
                    } else {
                        view.select_game(next_id, cx);
                    }
                }
            }))
            .on_click(cx.listener(move |view, _, window, cx| {
                view.open_catalogue_detail(entry_id, window, cx);
            }))
            .child(
                row()
                    .flex_1()
                    .min_w_0()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_none()
                            .w(px(2.0))
                            .h(px(22.0))
                            .bg(rgb(if selected { ACCENT } else { row_bg })),
                    )
                    .child(render_monogram_tile(entry.monogram, entry.tier, selected, false))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(12.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(if selected { ACCENT } else { TEXT }))
                            .child(entry.title),
                    ),
            )
            .child(
                row()
                    .flex_none()
                    .gap(px(4.0))
                    .when_some(entry.region, |tags, region| tags.child(badge(region, TEXT)))
                    .child(badge(entry.tier.badge(), catalogue_tier_color(entry.tier)))
                    .child(
                        meta("›")
                            .pl(px(2.0))
                            .text_color(rgb(if selected { ACCENT } else { MUTED })),
                    ),
            )
    }

    fn render_catalogue_detail(&self, entry: &'static CatalogueEntry) -> Stateful<Div> {
        let identity = row()
            .justify_between()
            .gap(px(8.0))
            .child(
                row()
                    .flex_1()
                    .min_w_0()
                    .gap(px(10.0))
                    .child(render_monogram_tile(entry.monogram, entry.tier, true, true))
                    .child(
                        column()
                            .flex_1()
                            .min_w_0()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT))
                                    .child(entry.title),
                            )
                            .child(meta(entry.rights_holder)),
                    ),
            )
            .child(
                row()
                    .flex_none()
                    .gap(px(4.0))
                    .when_some(entry.region, |tags, region| tags.child(badge(region, TEXT)))
                    .child(badge(entry.tier.badge(), catalogue_tier_color(entry.tier))),
            );

        let metadata_table = column()
            .border_1()
            .border_color(rgb(0x1a1a1a))
            .bg(rgb(0x050505))
            .child(catalogue_meta_row("SCOPE", entry.scope, false, true))
            .child(catalogue_meta_row("EDITION", entry.edition, false, true))
            .child(catalogue_meta_row("PROCESS", entry.process_hint, true, false));

        div()
            .id("games-detail")
            .flex_1()
            .min_h(px(120.0))
            .w_full()
            .overflow_y_scroll()
            .border_1()
            .border_color(rgb(BORDER))
            .bg(rgb(SURFACE))
            .p(px(10.0))
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(identity)
            .child(metadata_table)
    }

    fn render_catalogue(&self, cx: &Context<Self>) -> Div {
        let entries = catalogue::all();
        let is_root = self.screen == Screen::Page(StatePage::Catalogue);
        let last_idx = entries.len().saturating_sub(1);

        match self.catalogue.active_detail() {
            None => {
                let header = row()
                    .justify_between()
                    .gap(px(8.0))
                    .child(if is_root {
                        self.compact_button(
                            "catalogue-setup",
                            "‹ Setup",
                            false,
                            false,
                            !self.confirm.is_running_any(),
                            |view, window, cx| view.open_setup_from_catalogue(window, cx),
                            cx,
                        )
                        .h(px(24.0))
                        .border_0()
                        .bg(rgb(CANVAS))
                        .px(px(0.0))
                    } else {
                        self.compact_button(
                            "catalogue-back",
                            "‹ Back",
                            false,
                            false,
                            true,
                            |view, window, cx| view.return_to_state_page(window, cx),
                            cx,
                        )
                        .h(px(24.0))
                        .border_0()
                        .bg(rgb(CANVAS))
                        .px(px(0.0))
                    })
                    .child(badge(format!("{} TITLES · READ-ONLY", entries.len()), MUTED));

                let list = div()
                    .id("games-list")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.games_scroll)
                    .border_1()
                    .border_color(rgb(BORDER))
                    .bg(rgb(SURFACE))
                    .flex()
                    .flex_col()
                    .children(entries.iter().enumerate().map(|(idx, entry)| {
                        self.render_catalogue_row(
                            idx,
                            entry,
                            entry.id == self.catalogue.selected,
                            idx == last_idx,
                            cx,
                        )
                    }));

                column()
                    .flex_1()
                    .min_h_0()
                    .gap(px(8.0))
                    .child(header)
                    .child(list)
            }
            Some(selected) => {
                let header = row()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        self.compact_button(
                            "catalogue-detail-back",
                            "‹ Back",
                            false,
                            false,
                            true,
                            |view, window, cx| view.close_catalogue_detail(window, cx),
                            cx,
                        )
                        .h(px(24.0))
                        .border_0()
                        .bg(rgb(CANVAS))
                        .px(px(0.0)),
                    )
                    .child(badge("READ-ONLY", MUTED));

                column()
                    .flex_1()
                    .min_h_0()
                    .gap(px(8.0))
                    .child(header)
                    .child(self.render_catalogue_detail(selected))
            }
        }
    }
}

impl Render for LoaderApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let show_status_bar = matches!(
            self.screen,
            Screen::Page(StatePage::Setup | StatePage::Result | StatePage::Session)
        );
        let is_catalogue_root = self.screen == Screen::Page(StatePage::Catalogue);
        let show_footer_links = matches!(self.screen, Screen::Page(_));
        let screen_body = match self.screen {
            Screen::Page(StatePage::Setup) => self.render_setup(cx),
            Screen::Page(StatePage::Result) => self.render_result(cx),
            Screen::Page(StatePage::Session) => self.render_session(cx),
            Screen::Page(StatePage::Catalogue)
            | Screen::Secondary {
                page: SecondaryPage::Catalogue,
                ..
            } => self.render_catalogue(cx),
            Screen::Secondary {
                page: SecondaryPage::Diagnostics,
                ..
            } => self.render_diagnostics(cx),
            Screen::Secondary {
                page: SecondaryPage::Support,
                ..
            } => self.render_support(cx),
        };

        div()
            .id("loader-root")
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .overflow_hidden()
            .px(px(16.0))
            .py(px(12.0))
            .gap(px(10.0))
            .border_t_1()
            .border_color(rgb(ACCENT))
            .bg(rgb(CANVAS))
            .font_family(FONT_SANS)
            .text_size(px(12.0))
            .line_height(px(17.0))
            .text_color(rgb(TEXT))
            .tab_group()
            .track_focus(&self.root_focus)
            .on_action(cx.listener(Self::on_cancel_pending))
            .on_action(cx.listener(Self::on_focus_next))
            .on_action(cx.listener(Self::on_focus_prev))
            .on_action(cx.listener(Self::on_refresh_host))
            .on_action(cx.listener(Self::on_quit_app))
            .on_key_down(cx.listener(|view, event: &KeyDownEvent, _, cx| {
                if view.screen.is_catalogue()
                    && view.catalogue.view == CatalogueView::Selection
                    && let Some(next_id) = catalogue_key_selection(
                        event.keystroke.key.as_str(),
                        view.catalogue.selected,
                        None,
                    )
                {
                    cx.stop_propagation();
                    view.select_game(next_id, cx);
                }
            }))
            .child(self.render_brand_bar(cx))
            .when(show_status_bar, |shell| {
                shell.child(self.render_status_bar(cx))
            })
            .when(is_catalogue_root, |shell| {
                shell.child(self.render_catalogue_root_header())
            })
            .when(!self.window_notice.is_empty(), |shell| {
                shell.child(message(self.window_notice.clone(), CAUTION))
            })
            .child(screen_body)
            .when(show_footer_links, |shell| {
                shell.child(self.render_footer_links(cx))
            })
    }
}

pub(crate) fn column() -> Div {
    div().flex().flex_col().min_w_0()
}

pub(crate) fn row() -> Div {
    div().flex().items_center().min_w_0()
}

fn muted(text: impl Into<SharedString>) -> Div {
    message(text, MUTED)
}

pub(crate) fn message(text: impl Into<SharedString>, color: u32) -> Div {
    div()
        .text_size(px(12.0))
        .text_color(rgb(color))
        .child(text.into())
}

pub(crate) fn meta(text: impl Into<SharedString>) -> Div {
    div()
        .font_family(FONT_MONO)
        .text_size(px(10.0))
        .text_color(rgb(MUTED))
        .child(text.into())
}

fn block(label: &'static str) -> Div {
    column().gap(px(6.0)).child(meta(label))
}

pub(crate) fn badge(text: impl Into<SharedString>, color: u32) -> Div {
    div()
        .flex_none()
        .px(px(5.0))
        .py(px(2.0))
        .border_1()
        .border_color(rgb(BORDER))
        .bg(rgb(SURFACE))
        .font_family(FONT_MONO)
        .text_size(px(10.0))
        .line_height(px(14.0))
        .text_color(rgb(color))
        .child(text.into())
}

fn catalogue_tier_color(tier: CatalogueTier) -> u32 {
    match tier {
        CatalogueTier::Core => ACCENT,
        CatalogueTier::Standard => TEXT_SECONDARY,
        CatalogueTier::Preview => CAUTION,
    }
}

fn render_monogram_tile(
    monogram: &'static str,
    tier: CatalogueTier,
    highlighted: bool,
    large: bool,
) -> Div {
    let side = if large { 34.0 } else { 24.0 };
    let font_size = if large { 13.0 } else { 10.0 };
    let (bg_hex, border_hex, fg_hex) = if highlighted {
        (ACCENT_SURFACE, ACCENT, ACCENT)
    } else {
        (CANVAS, BORDER, catalogue_tier_color(tier))
    };

    div()
        .flex_none()
        .size(px(side))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(0.0))
        .border_1()
        .border_color(rgb(border_hex))
        .bg(rgb(bg_hex))
        .font_family(FONT_DISPLAY)
        .text_size(px(font_size))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(fg_hex))
        .child(monogram)
}

fn catalogue_meta_row(
    label: &'static str,
    value: &'static str,
    mono: bool,
    border_bottom: bool,
) -> Div {
    let value_div = div()
        .flex_1()
        .min_w_0()
        .text_size(px(11.0))
        .line_height(px(14.0))
        .text_color(rgb(if mono { TEXT_SECONDARY } else { TEXT }))
        .when(mono, |d| d.font_family(FONT_MONO))
        .child(value);

    row()
        .gap(px(8.0))
        .px(px(8.0))
        .py(px(4.0))
        .when(border_bottom, |r| {
            r.border_b_1().border_color(rgb(0x1a1a1a))
        })
        .child(meta(label).flex_none().w(px(84.0)))
        .child(value_div)
}

fn is_high_integrity(level: &str) -> bool {
    level.eq_ignore_ascii_case("High")
        || level.eq_ignore_ascii_case("System")
        || level.eq_ignore_ascii_case("Protected Process")
}

fn build_finish_summary(
    last_outcome: Option<&LastActionOutcome>,
    probe_state: &ProbeState,
) -> FinishSummary {
    match last_outcome {
        Some(LastActionOutcome::Succeeded {
            action: MutatingAction::Revert,
        }) => FinishSummary {
            badge_label: "REVERTED",
            badge_color: ACCENT,
            headline: "Undo complete".to_string(),
            value: None,
        },
        Some(LastActionOutcome::Succeeded { .. }) => FinishSummary {
            badge_label: "COMPLETE",
            badge_color: ACCENT,
            headline: "Setup complete".to_string(),
            value: None,
        },
        Some(LastActionOutcome::Failed { action, summary }) => FinishSummary {
            badge_label: "FAILED",
            badge_color: DANGER,
            headline: format!("{} failed", action.title()),
            value: Some(summary.clone()),
        },
        Some(LastActionOutcome::DryRunPreviewed { action }) => FinishSummary {
            badge_label: "PREVIEWED",
            badge_color: CAUTION,
            headline: format!("{} dry-run", action.title()),
            value: None,
        },
        None => match probe_state {
            ProbeState::Live { guest_cr3 } => FinishSummary {
                badge_label: "LIVE",
                badge_color: ACCENT,
                headline: "Live".to_string(),
                value: guest_cr3.as_ref().map(|cr3| format!("CR3 {cr3}")),
            },
            ProbeState::NotLoaded => FinishSummary {
                badge_label: "NOT RUN",
                badge_color: MUTED,
                headline: "Not loaded".to_string(),
                value: None,
            },
            ProbeState::Probing | ProbeState::Unknown => FinishSummary {
                badge_label: "PENDING",
                badge_color: MUTED,
                headline: "Pending".to_string(),
                value: None,
            },
        },
    }
}

fn screen_after_escape(screen: Screen, confirm_pending: bool) -> Screen {
    if confirm_pending {
        screen
    } else {
        match screen {
            Screen::Secondary { return_to, .. } => Screen::Page(return_to),
            Screen::Page(page) => Screen::Page(page),
        }
    }
}

fn catalogue_key_selection(
    key: &str,
    current: GameId,
    focused_row: Option<GameId>,
) -> Option<GameId> {
    match key {
        "up" => Some(catalogue::prev(current)),
        "down" => Some(catalogue::next(current)),
        "enter" | "space" => focused_row,
        _ => None,
    }
}

fn arch_feature_for_status(status: Option<&SystemStatus>) -> String {
    match status.map(|s| s.arch_feature.as_str()) {
        Some("amd") => "amd".to_string(),
        _ => "intel".to_string(),
    }
}

fn secure_boot_badge(secure_boot: Option<bool>) -> (&'static str, u32) {
    let label = match secure_boot {
        Some(true) => "SB ON",
        Some(false) => "SB OFF",
        None => "SB ?",
    };
    (label, MUTED)
}

fn action_button_disabled(
    confirm: &InlineConfirm,
    action: MutatingAction,
    scanning_host: bool,
) -> bool {
    scanning_host || confirm.is_previewing(action) || confirm.is_running_any()
}

fn setup_action_blocked(
    confirm: &InlineConfirm,
    action: MutatingAction,
    scanning_host: bool,
    lifecycle_active: bool,
) -> bool {
    lifecycle_active || action_button_disabled(confirm, action, scanning_host)
}

fn home_notices(
    status: Option<&SystemStatus>,
    armed: Option<MutatingAction>,
) -> Vec<(String, u32)> {
    let mut notices = Vec::new();
    if let Some(st) = status
        && !is_high_integrity(&st.integrity_level)
    {
        notices.push(("Admin required".into(), DANGER));
    }
    if armed.is_some() {
        notices.push(("Dry-run OK".into(), CAUTION));
    }
    notices
}

fn build_diagnostic_lines(
    status: Option<&SystemStatus>,
    probe: &ProbeState,
) -> Vec<DiagnosticLine> {
    let mut lines = Vec::new();
    match status {
        Some(st) => {
            let high = is_high_integrity(&st.integrity_level);
            lines.push(DiagnosticLine {
                name: "elevation".into(),
                ok: high,
                detail: st.integrity_level.clone(),
            });
            lines.push(DiagnosticLine {
                name: "cpu".into(),
                ok: true,
                detail: format!("{} ({})", st.arch_feature, st.cpu_vendor),
            });
            let hv_ok = st.hypervisor_present || st.hyper_v_installed;
            lines.push(DiagnosticLine {
                name: "hyper-v".into(),
                ok: hv_ok,
                detail: if hv_ok {
                    "enabled".into()
                } else {
                    "disabled".into()
                },
            });
            let sb_detail = match st.secure_boot {
                Some(true) => "enabled",
                Some(false) => "disabled",
                None => "unknown",
            };
            lines.push(DiagnosticLine {
                name: "secure-boot".into(),
                ok: true,
                detail: sb_detail.into(),
            });
            lines.push(DiagnosticLine {
                name: "windows".into(),
                ok: true,
                detail: st.windows_build.clone(),
            });
        }
        None => {
            lines.push(DiagnosticLine {
                name: "host".into(),
                ok: false,
                detail: "Scanning…".into(),
            });
        }
    }

    let (probe_ok, probe_detail) = match probe {
        ProbeState::Live { guest_cr3 } => (
            true,
            guest_cr3
                .as_deref()
                .map(|cr3| format!("CR3 {cr3}"))
                .unwrap_or_else(|| "live".into()),
        ),
        ProbeState::NotLoaded => (false, "not loaded".into()),
        ProbeState::Probing => (false, "Probing…".into()),
        ProbeState::Unknown => (false, "Unknown".into()),
    };
    lines.push(DiagnosticLine {
        name: "probe".into(),
        ok: probe_ok,
        detail: probe_detail,
    });

    lines
}

fn build_local_support_report(
    status: Option<&SystemStatus>,
    signatures: &[SigResult],
    probe: &ProbeState,
    self_check: &Result<Vec<loader_core::EmbeddedFileReport>, String>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("{PRODUCT_NAME} v{VERSION}\n"));
    out.push_str("Renderer: GPUI / Windows\n");
    out.push_str("Mode: local-only diagnostics\n\n");

    out.push_str("[Host Checks]\n");
    for line in build_diagnostic_lines(status, probe) {
        out.push_str(&line.formatted());
        out.push('\n');
    }

    out.push_str("\n[Boot Signatures]\n");
    if signatures.is_empty() {
        out.push_str("(none scanned yet)\n");
    } else {
        let ok = signatures.iter().filter(|s| s.ok).count();
        out.push_str(&format!("Summary: {ok}/{} matched\n", signatures.len()));
        for sig in signatures {
            out.push_str(&format!(
                "{:<16} {:<16} {} (matches={})\n",
                sig.name,
                sig.binary,
                if sig.ok { "ok" } else { "NEED" },
                sig.matches
            ));
        }
    }

    out.push_str("\n[Embedded Self-Check]\n");
    match self_check {
        Ok(reports) => {
            out.push_str(&format!(
                "Summary: {}/{} embedded artifacts verified\n",
                reports.len(),
                reports.len()
            ));
        }
        Err(err) => {
            out.push_str(&format!("Error: {err}\n"));
        }
    }

    out
}

fn header_probe_presentation(
    probe_state: &ProbeState,
) -> (Hsla, String, Hsla, String, Hsla) {
    match probe_state {
        ProbeState::Live { guest_cr3 } => {
            let (cr3_text, cr3_color) = match guest_cr3 {
                Some(cr3) => (format!("CR3 {cr3}"), theme::text_secondary()),
                None => ("CR3 —".to_string(), theme::text_muted()),
            };
            (
                theme::status_green_dot(),
                cr3_text,
                cr3_color,
                "Live".to_string(),
                theme::status_green_text(),
            )
        }
        ProbeState::NotLoaded => (
            theme::status_amber_dot(),
            "CR3 —".to_string(),
            theme::text_muted(),
            "Not loaded".to_string(),
            theme::status_amber_text(),
        ),
        ProbeState::Probing => (
            theme::status_info_dot(),
            "CR3 …".to_string(),
            theme::text_muted(),
            "Probing…".to_string(),
            theme::status_info_text(),
        ),
        ProbeState::Unknown => (
            theme::status_grey_dot(),
            "CR3 —".to_string(),
            theme::text_muted(),
            "Unknown".to_string(),
            theme::text_muted(),
        ),
    }
}

fn host_tooltip_summary(status: Option<&SystemStatus>, signatures: &[SigResult]) -> (String, Hsla) {
    let Some(st) = status else {
        return ("Scanning…".to_string(), theme::text_muted());
    };

    let hv = if st.hypervisor_present || st.hyper_v_installed {
        "HV on"
    } else {
        "HV off"
    };
    let sb = match st.secure_boot {
        Some(true) => "SB ON",
        Some(false) => "SB OFF",
        None => "SB ?",
    };
    let sig_total = signatures.len();
    let sig_ok = signatures.iter().filter(|s| s.ok).count();
    let sig = if sig_total == 0 {
        "Sig …".to_string()
    } else {
        format!("Sig {sig_ok}/{sig_total}")
    };
    let (il_dot, il_val, il_color) = integrity_indicator_state(Some(st));

    let color = if (sig_total > 0 && sig_ok < sig_total) || il_dot == theme::status_red_dot() {
        theme::status_red_text()
    } else if il_dot == theme::status_amber_dot()
        || !(st.hypervisor_present || st.hyper_v_installed)
    {
        theme::status_amber_text()
    } else {
        il_color
    };

    let line = format!("{} · {hv} · {sb} · {sig} · {il_val}", st.arch_feature);
    (line, color)
}

/// Formats a non-streaming [`DryRunPreview`] (such as `Undo` / `Revert`) into
/// console pane lines so the first click streams directly into the output pane.
fn format_dry_run_preview_lines(preview: &DryRunPreview) -> Vec<(LineKind, String)> {
    let mut out = Vec::with_capacity(preview.commands.len() + preview.notes.len() + 2);
    out.push((
        LineKind::System,
        format!(
            "[dry-run] {} ({}) — {} command(s):",
            preview.action.title(),
            preview.feature,
            preview.commands.len()
        ),
    ));
    for cmd in &preview.commands {
        out.push((LineKind::System, format!("  $ [dry-run] {cmd}")));
    }
    for note in &preview.notes {
        out.push((LineKind::System, format!("  {note}")));
    }
    out.push((
        LineKind::Success,
        "[ok] Dry-run preview complete (no files or BCD modified).".to_string(),
    ));
    out
}

/// Converts a streaming [`SetupEvent`] into console pane lines with semantic tones.
fn format_setup_event_lines(event: &SetupEvent) -> Vec<(LineKind, String)> {
    match event {
        SetupEvent::PlanAnnounced {
            mode,
            arch_feature,
            steps,
        } => {
            let mode_str = match mode {
                crate::bridge::ExecMode::DryRun => "dry-run",
                crate::bridge::ExecMode::Execute => "execute",
            };
            let mut out = Vec::with_capacity(steps.len() + 1);
            out.push((
                LineKind::System,
                format!(
                    "[setup-all] Starting Setup All ({arch_feature}, mode={mode_str}) — {} steps:",
                    steps.len()
                ),
            ));
            for step in steps {
                out.push((LineKind::System, format!("  {step}")));
            }
            out
        }
        SetupEvent::StepStarted { step } => vec![(
            LineKind::System,
            format!("[setup-all] === {} ===", step.display_label()),
        )],
        SetupEvent::CommandStarted { command, .. } => {
            vec![(LineKind::System, format!("  $ {command}"))]
        }
        SetupEvent::Stdout { line, .. } => vec![(LineKind::Stdout, format!("  {line}"))],
        SetupEvent::Stderr { line, .. } => vec![(LineKind::Stderr, format!("  [stderr] {line}"))],
        SetupEvent::Info { message, .. } => vec![(LineKind::System, format!("  {message}"))],
        SetupEvent::StepSucceeded { step, summary } => vec![(
            LineKind::Success,
            format!("[ok] {}: {summary}", step.display_label()),
        )],
        SetupEvent::StepFailed(fail) => {
            let mut out = Vec::new();
            out.push((
                LineKind::Error,
                format!(
                    "[FAIL] Step [{}/{}] {} failed: {}",
                    fail.step_index, fail.step_total, fail.step_name, fail.reason
                ),
            ));
            if let Some(cmd) = &fail.command {
                out.push((LineKind::Error, format!("  command: {cmd}")));
            }
            if let Some(code) = fail.exit_code {
                out.push((LineKind::Error, format!("  exit code: {code}")));
            }
            if !fail.output_lines.is_empty() {
                let total = fail.output_lines.len();
                let start = total.saturating_sub(SETUP_FAIL_OUTPUT_TAIL_LINES);
                let header = if start > 0 {
                    format!(
                        "  failing step output (last {} of {} line(s)):",
                        total - start,
                        total
                    )
                } else {
                    format!("  failing step output ({total} line(s)):")
                };
                out.push((LineKind::Error, header));
                for line in &fail.output_lines[start..] {
                    out.push((LineKind::Error, format!("    {line}")));
                }
            }
            if !fail.skipped_steps.is_empty() {
                out.push((
                    LineKind::Error,
                    format!(
                        "[STOP] Halted Setup All; skipped remaining steps: {}",
                        fail.skipped_steps.join(", ")
                    ),
                ));
            } else {
                out.push((
                    LineKind::Error,
                    "[STOP] Halted Setup All at final step.".to_string(),
                ));
            }
            out
        }
        SetupEvent::Finished { summary, .. } => {
            vec![(LineKind::Success, format!("[ok] {summary}"))]
        }
    }
}

fn elevation_startup_note(status: &loader_core::ElevationStatus) -> Option<(LineKind, String)> {
    match status {
        loader_core::ElevationStatus::DirectHigh
        | loader_core::ElevationStatus::UnprivilegedCli => None,
        loader_core::ElevationStatus::SelfElevated { token } if token.is_high_admin() => Some((
            LineKind::Success,
            format!(
                "[elevation] Self-elevated to {} integrity via staged copy.",
                token.integrity_name()
            ),
        )),
        loader_core::ElevationStatus::SelfElevated { token } => Some((
            LineKind::Error,
            format!(
                "[elevation] Relaunched with sentinel active, but token integrity is still {} — privileged operations may be denied.",
                token.integrity_name()
            ),
        )),
        loader_core::ElevationStatus::DeclinedOrUnavailable { token, reason } => Some((
            LineKind::Error,
            format!(
                "[elevation] Self-elevation declined or unavailable ({reason}); running at {} integrity.",
                token.integrity_name()
            ),
        )),
    }
}

fn integrity_indicator_state(status: Option<&SystemStatus>) -> (gpui::Hsla, String, gpui::Hsla) {
    match status {
        Some(st) if st.integrity_level.eq_ignore_ascii_case("High") => (
            theme::status_green_dot(),
            "High".to_string(),
            theme::text_primary(),
        ),
        Some(st)
            if st.integrity_level.eq_ignore_ascii_case("System")
                || st.integrity_level.eq_ignore_ascii_case("Protected Process") =>
        {
            (
                theme::status_green_dot(),
                st.integrity_level.clone(),
                theme::text_primary(),
            )
        }
        Some(st)
            if st.integrity_level.eq_ignore_ascii_case("Low")
                || st.integrity_level.eq_ignore_ascii_case("Untrusted") =>
        {
            (
                theme::status_red_dot(),
                st.integrity_level.clone(),
                theme::status_red_text(),
            )
        }
        Some(st) => (
            theme::status_amber_dot(),
            st.integrity_level.clone(),
            theme::status_amber_text(),
        ),
        None => (
            theme::status_grey_dot(),
            "…".to_string(),
            theme::text_secondary(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::SetupStepId;

    fn sample_status(integrity_level: &str) -> SystemStatus {
        SystemStatus {
            cpu_vendor: "GenuineIntel".to_string(),
            arch_feature: "intel".to_string(),
            hypervisor_present: true,
            hyper_v_installed: true,
            secure_boot: Some(false),
            is_elevated: integrity_level.eq_ignore_ascii_case("High"),
            integrity_level: integrity_level.to_string(),
            windows_build: "10.0.26100.1".to_string(),
        }
    }

    #[test]
    fn integrity_indicator_high_is_green() {
        let st = sample_status("High");
        let (dot, val, col) = integrity_indicator_state(Some(&st));
        assert_eq!(dot, theme::status_green_dot());
        assert_eq!(val, "High");
        assert_eq!(col, theme::text_primary());
    }

    #[test]
    fn integrity_indicator_medium_warns_amber() {
        let st = sample_status("Medium");
        let (dot, val, col) = integrity_indicator_state(Some(&st));
        assert_eq!(dot, theme::status_amber_dot());
        assert_eq!(val, "Medium");
        assert_eq!(col, theme::status_amber_text());
    }

    #[test]
    fn integrity_indicator_low_warns_red() {
        let st = sample_status("Low");
        let (dot, val, col) = integrity_indicator_state(Some(&st));
        assert_eq!(dot, theme::status_red_dot());
        assert_eq!(val, "Low");
        assert_eq!(col, theme::status_red_text());
    }

    #[test]
    fn integrity_indicator_none_is_pending_grey() {
        let (dot, val, col) = integrity_indicator_state(None);
        assert_eq!(dot, theme::status_grey_dot());
        assert_eq!(val, "…");
        assert_eq!(col, theme::text_secondary());
    }

    #[test]
    fn elevation_startup_note_reflects_self_elevated_and_declined_states() {
        use loader_core::{ElevationStatus, IntegrityLevel, TokenPrivilegeInfo};

        assert!(elevation_startup_note(&ElevationStatus::DirectHigh).is_none());

        let high_tok = TokenPrivilegeInfo {
            is_elevated: true,
            is_admin_group: true,
            integrity_level: IntegrityLevel::High,
        };
        let (_, msg_hi) = elevation_startup_note(&ElevationStatus::SelfElevated { token: high_tok })
            .expect("self-elevated High produces startup note");
        assert!(msg_hi.contains("Self-elevated to High integrity"));

        let low_tok = TokenPrivilegeInfo {
            is_elevated: true,
            is_admin_group: true,
            integrity_level: IntegrityLevel::Low,
        };
        let (_, msg_declined) = elevation_startup_note(&ElevationStatus::DeclinedOrUnavailable {
            token: low_tok,
            reason: "UAC cancelled".to_string(),
        })
        .expect("declined elevation produces warning note");
        assert!(msg_declined.contains("declined or unavailable"));
        assert!(msg_declined.contains("Low integrity"));
    }

    #[test]
    fn inline_confirm_setup_two_step_preview_arm_execute_and_reset() {
        let mut sm = InlineConfirm::new();
        assert_eq!(sm.button_label(MutatingAction::SetupAll), "Setup");
        assert_eq!(sm.button_label(MutatingAction::Revert), "Undo");
        assert!(!sm.is_pending());

        // Host busy blocks clicks.
        assert_eq!(
            sm.click_action(MutatingAction::SetupAll, "intel".to_string(), true),
            ClickDecision::Ignore
        );

        // 1st click runs dry-run; button stays "Setup" while previewing.
        let ClickDecision::StartDryRun {
            action,
            feature,
            generation: dry_gen,
        } = sm.click_action(MutatingAction::SetupAll, "intel".to_string(), false)
        else {
            panic!("first click must start dry-run");
        };
        assert_eq!(action, MutatingAction::SetupAll);
        assert_eq!(feature, "intel");
        assert!(sm.is_previewing(MutatingAction::SetupAll));
        assert_eq!(sm.button_label(MutatingAction::SetupAll), "Setup");

        // Repeat click while previewing must NOT execute prematurely.
        assert_eq!(
            sm.click_action(MutatingAction::SetupAll, "intel".to_string(), false),
            ClickDecision::Ignore
        );

        // Dry-run succeeds -> arms button as "Run".
        let armed_gen = sm
            .finish_dry_run(dry_gen, true, None)
            .expect("successful dry-run arms button");
        assert!(sm.is_armed(MutatingAction::SetupAll));
        assert_eq!(sm.button_label(MutatingAction::SetupAll), "Run");
        assert_eq!(sm.button_label(MutatingAction::Revert), "Undo");
        assert!(sm.is_active_generation(armed_gen));

        // 2nd click executes the same plan for real; button immediately returns to "Setup".
        let ClickDecision::StartExecute {
            action: exec_action,
            feature: exec_feature,
            generation: exec_gen,
        } = sm.click_action(MutatingAction::SetupAll, "amd".to_string(), false)
        else {
            panic!("second click while armed must execute");
        };
        assert_eq!(exec_action, MutatingAction::SetupAll);
        assert_eq!(exec_feature, "intel");
        assert!(sm.is_running(MutatingAction::SetupAll));
        assert_eq!(sm.button_label(MutatingAction::SetupAll), "Setup");

        // Cannot cancel or click anything else while running.
        assert_eq!(sm.cancel_pending(), None);
        assert_eq!(sm.expire_armed(armed_gen), None);
        assert_eq!(
            sm.click_action(MutatingAction::Revert, "intel".to_string(), false),
            ClickDecision::Ignore
        );

        // Completion returns cleanly to Idle.
        assert!(sm.finish_execute(exec_gen));
        assert!(!sm.is_running_any());
        assert!(!sm.is_pending());
        assert_eq!(sm.button_label(MutatingAction::SetupAll), "Setup");
    }

    #[test]
    fn inline_confirm_undo_behaves_identically_and_blocks_failed_dry_run() {
        let mut sm = InlineConfirm::new();

        // Failed dry-run returns to Idle without ever arming.
        let ClickDecision::StartDryRun {
            generation: fail_gen,
            ..
        } = sm.click_action(MutatingAction::Revert, "intel".to_string(), false)
        else {
            panic!("first Undo click must start dry-run");
        };
        assert_eq!(sm.finish_dry_run(fail_gen, false, None), None);
        assert!(!sm.is_armed(MutatingAction::Revert));
        assert_eq!(sm.button_label(MutatingAction::Revert), "Undo");

        // Successful Undo dry-run arms as "Run", then second click executes and reverts to "Undo".
        let ClickDecision::StartDryRun {
            generation: ok_gen, ..
        } = sm.click_action(MutatingAction::Revert, "intel".to_string(), false)
        else {
            panic!("Undo click from Idle must start dry-run");
        };
        assert!(sm.finish_dry_run(ok_gen, true, Some("intel".to_string())).is_some());
        assert!(sm.is_armed(MutatingAction::Revert));
        assert_eq!(sm.button_label(MutatingAction::Revert), "Run");

        let ClickDecision::StartExecute {
            action,
            feature,
            generation: exec_gen,
        } = sm.click_action(MutatingAction::Revert, "intel".to_string(), false)
        else {
            panic!("second Undo click must execute");
        };
        assert_eq!(action, MutatingAction::Revert);
        assert_eq!(feature, "intel");
        assert!(sm.is_running(MutatingAction::Revert));
        assert_eq!(sm.button_label(MutatingAction::Revert), "Undo");
        assert!(sm.finish_execute(exec_gen));
        assert!(!sm.is_running_any());
    }

    #[test]
    fn inline_confirm_cancels_on_outside_click_timeout_or_switching_buttons() {
        let mut sm = InlineConfirm::new();

        // Clicking elsewhere / Esc cancels Armed state and invalidates old generation.
        let ClickDecision::StartDryRun { generation: g1, .. } =
            sm.click_action(MutatingAction::SetupAll, "intel".to_string(), false)
        else {
            panic!("expected dry-run");
        };
        let armed_g1 = sm.finish_dry_run(g1, true, None).expect("armed");
        assert_eq!(sm.cancel_pending(), Some(MutatingAction::SetupAll));
        assert_eq!(sm.button_label(MutatingAction::SetupAll), "Setup");
        assert_eq!(sm.expire_armed(armed_g1), None);

        // Idle timeout reverts Armed -> Idle; stale timers cannot disarm a newer Armed state.
        let ClickDecision::StartDryRun { generation: g2, .. } =
            sm.click_action(MutatingAction::SetupAll, "intel".to_string(), false)
        else {
            panic!("expected dry-run");
        };
        let armed_g2 = sm.finish_dry_run(g2, true, None).expect("armed");
        assert_eq!(sm.expire_armed(armed_g1), None);
        assert!(sm.is_armed(MutatingAction::SetupAll));
        assert_eq!(sm.expire_armed(armed_g2), Some(MutatingAction::SetupAll));
        assert!(!sm.is_pending());
        assert_eq!(sm.button_label(MutatingAction::SetupAll), "Setup");

        // Switching to the other button cancels the armed run and previews the newly clicked one.
        let ClickDecision::StartDryRun { generation: g3, .. } =
            sm.click_action(MutatingAction::SetupAll, "intel".to_string(), false)
        else {
            panic!("expected dry-run");
        };
        assert!(sm.finish_dry_run(g3, true, None).is_some());
        let ClickDecision::StartDryRun {
            action: switched,
            generation: g4,
            ..
        } = sm.click_action(MutatingAction::Revert, "intel".to_string(), false)
        else {
            panic!("clicking Undo while Setup is armed must switch to Undo dry-run");
        };
        assert_eq!(switched, MutatingAction::Revert);
        assert!(!sm.is_armed(MutatingAction::SetupAll));
        assert_eq!(sm.button_label(MutatingAction::SetupAll), "Setup");
        assert!(sm.is_previewing(MutatingAction::Revert));
        assert!(sm.is_active_generation(g4));
    }

    #[test]
    fn one_shot_setup_streams_events_into_output_pane_and_preserves_stop_on_failure() {
        use std::thread;
        use std::time::Instant;

        // 1. Successful one-shot Setup All dry-run streams all 5 steps into the output pane.
        let session = SetupRunSession::spawn_dry_run(&EMBEDDED_ARTIFACTS, "intel".to_string());
        let mut pane_lines = Vec::new();
        let mut saw_dry_run_finished = false;
        let mut saw_failed = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let (batch, closed) = session.drain_events();
            let (done, failed) = append_setup_events(&mut pane_lines, &batch);
            saw_dry_run_finished |= done;
            saw_failed |= failed;
            if closed {
                break;
            }
            assert!(Instant::now() < deadline, "one-shot setup dry-run timed out");
            thread::sleep(Duration::from_millis(10));
        }

        assert!(saw_dry_run_finished);
        assert!(!saw_failed);
        assert!(pane_lines
            .iter()
            .any(|l| l.kind == LineKind::System && l.text.contains("Starting Setup All")));
        for step_num in 1..=5 {
            let marker = format!("[{step_num}/5]");
            assert!(
                pane_lines.iter().any(|l| l.text.contains(&marker)),
                "output pane missing streamed step {marker}"
            );
        }
        assert!(pane_lines
            .iter()
            .any(|l| l.kind == LineKind::Success && l.text.starts_with("[ok] ")));

        // 2. Failing one-shot run halts on first failure, reports [FAIL]/[STOP], and skips remaining steps.
        let mut invalid_cfg = crate::bridge::SetupAllConfig::self_contained("intel");
        invalid_cfg.child_mode = loader_core::ChildImageMode::Standalone;
        let fail_session = SetupRunSession::spawn_with_config(
            invalid_cfg,
            Some(&EMBEDDED_ARTIFACTS),
            ExecMode::DryRun,
        );
        let mut fail_lines = Vec::new();
        let mut fail_done = false;
        let mut fail_seen = false;
        let fail_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let (batch, closed) = fail_session.drain_events();
            let (done, failed) = append_setup_events(&mut fail_lines, &batch);
            fail_done |= done;
            fail_seen |= failed;
            if closed {
                break;
            }
            assert!(
                Instant::now() < fail_deadline,
                "one-shot failing setup timed out"
            );
            thread::sleep(Duration::from_millis(10));
        }

        assert!(!fail_done);
        assert!(fail_seen);
        assert!(fail_lines
            .iter()
            .any(|l| l.kind == LineKind::Error && l.text.contains("[FAIL] Step [1/5]")));
        assert!(fail_lines.iter().any(|l| {
            l.kind == LineKind::Error
                && l.text.contains("[STOP] Halted Setup All; skipped remaining steps:")
        }));
        assert!(fail_lines
            .iter()
            .all(|l| !l.text.contains("[setup-all] === [2/5]")));
    }

    #[test]
    fn one_shot_probe_streams_output_into_pane_and_updates_state() {
        let mut pane_lines = Vec::new();
        let live_res = crate::bridge::parse_probe_output(
            "hyper-v probe: 0x1337 (expected 0x1337)\nguest CR3: 0x2cd07000\n",
            "",
            Some(0),
        );
        append_probe_result_lines(&mut pane_lines, &live_res);
        assert_eq!(pane_lines.len(), 2);
        assert!(pane_lines.iter().all(|l| l.kind == LineKind::Success));
        assert!(pane_lines[0].text.contains("0x1337"));
        assert!(matches!(
            probe_state_from_result(live_res),
            ProbeState::Live {
                guest_cr3: Some(ref cr3),
                ..
            } if cr3 == "0x2cd07000"
        ));

        let err_res = crate::bridge::parse_probe_output(
            "hyper-v probe: 0x0 (expected 0x1337)\n",
            "driver not attached\n",
            Some(2),
        );
        append_probe_result_lines(&mut pane_lines, &err_res);
        assert_eq!(pane_lines.len(), 4);
        assert_eq!(pane_lines[2].kind, LineKind::Stdout);
        assert_eq!(pane_lines[3].kind, LineKind::Stderr);
        assert_eq!(pane_lines[3].text, "[stderr] driver not attached");
        assert!(matches!(
            probe_state_from_result(err_res),
            ProbeState::NotLoaded
        ));
    }

    #[test]
    fn format_dry_run_preview_lines_formats_undo_plan_for_output_pane() {
        let preview = DryRunPreview {
            action: MutatingAction::Revert,
            feature: "intel".to_string(),
            commands: vec![
                "bcdedit /delete {guid}".to_string(),
                r"del S:\EFI\BOOT\jonas.efi".to_string(),
            ],
            notes: vec!["bootmgfw.efi untouched".to_string()],
        };
        let lines = format_dry_run_preview_lines(&preview);
        assert_eq!(lines.len(), 5);
        assert!(lines[0].1.contains("[dry-run] Revert (intel)"));
        assert_eq!(lines[1].1, "  $ [dry-run] bcdedit /delete {guid}");
        assert_eq!(lines[2].1, r"  $ [dry-run] del S:\EFI\BOOT\jonas.efi");
        assert_eq!(lines[3].1, "  bootmgfw.efi untouched");
        assert_eq!(lines[4].0, LineKind::Success);
        assert!(lines[4].1.contains("Dry-run preview complete"));
    }

    #[test]
    fn format_setup_event_lines_renders_five_step_plan_and_failure_report() {
        let steps = crate::bridge::setup_step_labels();
        let plan_lines = format_setup_event_lines(&SetupEvent::PlanAnnounced {
            mode: crate::bridge::ExecMode::Execute,
            arch_feature: "intel".to_string(),
            steps: steps.clone(),
        });
        assert_eq!(plan_lines.len(), 6);
        assert!(plan_lines[0].1.contains("Starting Setup All"));
        for (idx, step) in steps.iter().enumerate() {
            assert_eq!(plan_lines[idx + 1].1, format!("  {step}"));
        }

        let start_lines = format_setup_event_lines(&SetupEvent::StepStarted {
            step: SetupStepId::FirmwareInsert,
        });
        assert_eq!(start_lines.len(), 1);
        assert!(start_lines[0].1.contains("[2/5]"));

        // Failure with > 20 lines verifies tail truncation and skipped-step notice.
        let output_lines: Vec<String> = (1..=25).map(|i| format!("line-{i}")).collect();
        let failure = crate::bridge::SetupStepFailure {
            step: SetupStepId::FlashAndVerify,
            step_index: 3,
            step_total: 5,
            step_name: SetupStepId::FlashAndVerify.title().to_string(),
            command: Some("FPTW64.exe -F bios_region_patched.bin -BIOS".to_string()),
            exit_code: Some(28),
            reason: "command exited with code 28".to_string(),
            output_lines,
            skipped_steps: vec![
                SetupStepId::StageEsp.display_label(),
                SetupStepId::Reboot.display_label(),
            ],
        };
        let fail_lines = format_setup_event_lines(&SetupEvent::StepFailed(failure));
        assert!(fail_lines.iter().all(|(kind, _)| *kind == LineKind::Error));
        assert!(fail_lines[0].1.contains("[FAIL] Step [3/5]"));
        assert!(fail_lines.iter().any(|(_, l)| l.contains("command: FPTW64.exe")));
        assert!(fail_lines.iter().any(|(_, l)| l.contains("exit code: 28")));
        assert!(
            fail_lines
                .iter()
                .any(|(_, l)| l.contains("failing step output (last 20 of 25 line(s)):"))
        );
        assert!(fail_lines.iter().any(|(_, l)| l.contains("line-25")));
        assert!(!fail_lines.iter().any(|(_, l)| l.contains("line-1\n") || l.trim() == "line-1"));
        assert!(fail_lines.iter().any(|(_, l)| {
            l.contains("[STOP] Halted Setup All; skipped remaining steps:")
                && l.contains("[4/5]")
                && l.contains("[5/5]")
        }));
    }

    #[test]
    fn header_probe_presentation_maps_status_dot_cr3_and_tooltip() {
        let live = ProbeState::Live {
            guest_cr3: Some("0x2cd07000".to_string()),
        };
        let (dot, cr3, _, tip, _) = header_probe_presentation(&live);
        assert_eq!(dot, theme::status_green_dot());
        assert_eq!(cr3, "CR3 0x2cd07000");
        assert_eq!(tip, "Live");

        let (dot, cr3, _, tip, _) = header_probe_presentation(&ProbeState::NotLoaded);
        assert_eq!(dot, theme::status_amber_dot());
        assert_eq!(cr3, "CR3 —");
        assert_eq!(tip, "Not loaded");

        let (dot, cr3, _, tip, _) = header_probe_presentation(&ProbeState::Probing);
        assert_eq!(dot, theme::status_info_dot());
        assert_eq!(cr3, "CR3 …");
        assert_eq!(tip, "Probing…");

        let (dot, cr3, _, tip, _) = header_probe_presentation(&ProbeState::Unknown);
        assert_eq!(dot, theme::status_grey_dot());
        assert_eq!(cr3, "CR3 —");
        assert_eq!(tip, "Unknown");
    }

    #[test]
    fn host_tooltip_summary_merges_status_tokens() {
        let (pending, col) = host_tooltip_summary(None, &[]);
        assert_eq!(pending, "Scanning…");
        assert_eq!(col, theme::text_muted());

        let sigs = vec![
            SigResult {
                name: "S1".to_string(),
                binary: "winload.efi".to_string(),
                pattern: "48 89".to_string(),
                matches: 1,
                first_offset: Some(0x10),
                ok: true,
            },
            SigResult {
                name: "S2".to_string(),
                binary: "hvloader.dll".to_string(),
                pattern: "48 53".to_string(),
                matches: 1,
                first_offset: Some(0x20),
                ok: true,
            },
        ];
        let st = sample_status("High");
        let (line, col) = host_tooltip_summary(Some(&st), &sigs);
        assert_eq!(line, "intel · HV on · SB OFF · Sig 2/2 · High");
        assert_eq!(col, theme::text_primary());

        let mut sb_on = sample_status("High");
        sb_on.secure_boot = Some(true);
        let (line_sb, col_sb) = host_tooltip_summary(Some(&sb_on), &sigs);
        assert_eq!(line_sb, "intel · HV on · SB ON · Sig 2/2 · High");
        assert_eq!(col_sb, theme::text_primary());

        let mut sb_unknown = sample_status("High");
        sb_unknown.secure_boot = None;
        let (line_unknown, col_unknown) = host_tooltip_summary(Some(&sb_unknown), &sigs);
        assert_eq!(line_unknown, "intel · HV on · SB ? · Sig 2/2 · High");
        assert_eq!(col_unknown, theme::text_primary());
    }

    #[test]
    fn actions_and_notices_are_unaffected_by_secure_boot_state() {
        use std::thread;
        use std::time::Instant;

        let probe = ProbeState::Live {
            guest_cr3: Some("0x1a2b3000".into()),
        };

        let cases = [
            (Some(true), "SB ON", "enabled"),
            (Some(false), "SB OFF", "disabled"),
            (None, "SB ?", "unknown"),
        ];

        for (sb_state, expected_badge, expected_diag_detail) in cases {
            let mut st = sample_status("High");
            st.secure_boot = sb_state;

            // Informational status badge is preserved in neutral muted style.
            assert_eq!(secure_boot_badge(st.secure_boot), (expected_badge, MUTED));

            // No Secure Boot warning notice is shown on Home, while the armed dry-run notice still works.
            let idle_notices = home_notices(Some(&st), None);
            assert!(
                idle_notices.is_empty(),
                "expected no home warnings for secure_boot={sb_state:?}, got {idle_notices:?}"
            );
            let armed_notices = home_notices(Some(&st), Some(MutatingAction::SetupAll));
            assert_eq!(armed_notices.len(), 1);
            assert_eq!(armed_notices[0].0, "Dry-run OK");
            assert_eq!(armed_notices[0].1, CAUTION);

            // Check diagnostics keep secure-boot informational (ok=true) without any disable warning.
            let diag_lines = build_diagnostic_lines(Some(&st), &probe);
            assert!(
                diag_lines.iter().all(|l| l.ok),
                "secure_boot={sb_state:?} must not fail host diagnostics: {diag_lines:?}"
            );
            let sb_line = diag_lines
                .iter()
                .find(|l| l.name == "secure-boot")
                .expect("secure-boot diagnostic line present");
            assert!(sb_line.ok);
            assert_eq!(sb_line.detail, expected_diag_detail);

            // Actions (Setup and Undo) remain enabled and follow the exact same
            // two-step inline confirm + dry-run + execute flow regardless of Secure Boot state.
            let feature = arch_feature_for_status(Some(&st));
            assert_eq!(feature, "intel");
            for action in [MutatingAction::SetupAll, MutatingAction::Revert] {
                let mut sm = InlineConfirm::new();
                assert!(!action_button_disabled(&sm, action, false));

                let ClickDecision::StartDryRun {
                    action: dry_action,
                    feature: dry_feature,
                    generation: dry_gen,
                } = sm.click_action(action, feature.clone(), false)
                else {
                    panic!(
                        "first click on {action:?} must start dry-run when secure_boot={sb_state:?}"
                    );
                };
                assert_eq!(dry_action, action);
                assert_eq!(dry_feature, "intel");
                assert!(action_button_disabled(&sm, action, false));

                let armed_gen = sm
                    .finish_dry_run(dry_gen, true, None)
                    .expect("dry-run completion must arm button regardless of secure_boot");
                assert!(sm.is_active_generation(armed_gen));
                assert_eq!(sm.button_label(action), "Run");
                assert!(!action_button_disabled(&sm, action, false));

                let ClickDecision::StartExecute {
                    action: exec_action,
                    feature: exec_feature,
                    generation: exec_gen,
                } = sm.click_action(action, feature.clone(), false)
                else {
                    panic!(
                        "second click on armed {action:?} must start execute when secure_boot={sb_state:?}"
                    );
                };
                assert_eq!(exec_action, action);
                assert_eq!(exec_feature, "intel");
                assert!(action_button_disabled(&sm, action, false));
                assert!(sm.finish_execute(exec_gen));
                assert!(!action_button_disabled(&sm, action, false));
            }
        }

        // Verify dry-run streaming and stop-on-failure behave identically for SB ON vs SB OFF.
        let run_dry_setup = |sb_state: Option<bool>| -> (bool, bool, Vec<ConsoleLine>) {
            let mut st = sample_status("High");
            st.secure_boot = sb_state;
            let session = SetupRunSession::spawn_dry_run(
                &EMBEDDED_ARTIFACTS,
                arch_feature_for_status(Some(&st)),
            );
            let mut lines = Vec::new();
            let mut saw_done = false;
            let mut saw_fail = false;
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let (batch, closed) = session.drain_events();
                let (done, failed) = append_setup_events(&mut lines, &batch);
                saw_done |= done;
                saw_fail |= failed;
                if closed {
                    break;
                }
                assert!(Instant::now() < deadline, "setup dry-run timed out");
                thread::sleep(Duration::from_millis(10));
            }
            (saw_done, saw_fail, lines)
        };

        let (done_on, fail_on, lines_on) = run_dry_setup(Some(true));
        let (done_off, fail_off, lines_off) = run_dry_setup(Some(false));
        assert!(done_on && !fail_on);
        assert!(done_off && !fail_off);
        assert_eq!(lines_on, lines_off);

        let run_stop_on_failure = |sb_state: Option<bool>| -> (bool, bool, Vec<ConsoleLine>) {
            let mut st = sample_status("High");
            st.secure_boot = sb_state;
            let mut cfg =
                crate::bridge::SetupAllConfig::self_contained(&arch_feature_for_status(Some(&st)));
            cfg.child_mode = loader_core::ChildImageMode::Standalone;
            let session = SetupRunSession::spawn_with_config(
                cfg,
                Some(&EMBEDDED_ARTIFACTS),
                ExecMode::DryRun,
            );
            let mut lines = Vec::new();
            let mut saw_done = false;
            let mut saw_fail = false;
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let (batch, closed) = session.drain_events();
                let (done, failed) = append_setup_events(&mut lines, &batch);
                saw_done |= done;
                saw_fail |= failed;
                if closed {
                    break;
                }
                assert!(Instant::now() < deadline, "stop-on-failure setup timed out");
                thread::sleep(Duration::from_millis(10));
            }
            (saw_done, saw_fail, lines)
        };

        let (stop_done_on, stop_fail_on, stop_lines_on) = run_stop_on_failure(Some(true));
        let (stop_done_off, stop_fail_off, stop_lines_off) = run_stop_on_failure(Some(false));
        assert!(!stop_done_on && stop_fail_on);
        assert!(!stop_done_off && stop_fail_off);
        assert_eq!(stop_lines_on, stop_lines_off);
        assert!(stop_lines_on.iter().any(|l| {
            l.kind == LineKind::Error
                && l.text.contains("[STOP] Halted Setup All; skipped remaining steps:")
        }));
    }

    #[test]
    fn diagnostic_check_lines_and_local_support_report_are_self_contained() {
        let st = sample_status("High");
        let probe = ProbeState::Live {
            guest_cr3: Some("0x1a2b3000".into()),
        };
        let lines = build_diagnostic_lines(Some(&st), &probe);
        assert!(lines.iter().all(|l| l.ok));
        assert!(lines.iter().any(|l| l.formatted().starts_with("hyper-v") && l.formatted().contains("ok")));

        let report = build_local_support_report(
            Some(&st),
            &[],
            &probe,
            &EMBEDDED_ARTIFACTS.verify_all(),
        );
        assert!(report.contains("palepale-v"));
        assert!(report.contains("local-only diagnostics"));
        assert!(report.contains("embedded artifacts verified"));
    }

    #[test]
    fn support_community_link_opens_exact_discord_url() {
        const EXPECTED_URL: &str = "https://discord.gg/Y8gRqaQrrM";

        assert_eq!(COMMUNITY_LINK_URL, EXPECTED_URL);
        assert_eq!(COMMUNITY_LINK.label, "Discord");
        assert_eq!(COMMUNITY_LINK.url, EXPECTED_URL);

        let mut opened_urls = Vec::new();
        COMMUNITY_LINK.on_click_with(|url| opened_urls.push(url.to_string()));
        assert_eq!(opened_urls, vec![EXPECTED_URL]);
    }

    #[test]
    fn support_screen_contains_only_version_and_community_rows() {
        let rows = support_rows();
        assert_eq!(
            rows,
            &[
                SupportRow::Version {
                    id: "support-version",
                    section: "VERSION",
                    product: "palepale-v",
                    version: VERSION_LABEL,
                },
                SupportRow::Community {
                    section: "COMMUNITY",
                    link: COMMUNITY_LINK,
                },
            ]
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(VERSION_LABEL, format!("v{VERSION}"));

        let SupportRow::Community { link, .. } = rows[1] else {
            panic!("second Support row must be the community link");
        };
        let mut opened_urls = Vec::new();
        link.on_click_with(|url| opened_urls.push(url.to_string()));
        assert_eq!(opened_urls, vec![COMMUNITY_LINK_URL]);

        // Verify removed Support screen rows and state no longer exist in production code.
        let source = include_str!("app.rs");
        let prod_source = source
            .split("#[cfg(test)]")
            .next()
            .expect("app.rs production section");
        for removed in [
            "support-pc-check",
            "support-copy-report",
            "PC CHECK",
            "STARTUP LOG",
            "choose-log",
            "log-copy",
            "LICENCES",
            "licence-outfit",
            "licence-oxanium",
            "licence-catalogue",
            "licence-text",
            "LicenceView",
            "open_licence",
            "LogState",
        ] {
            assert!(
                !prod_source.contains(removed),
                "Support screen production code must not retain `{removed}`"
            );
        }

        // Bundled font licence texts and catalogue notice remain retained in assets.
        assert!(assets::OUTFIT_OFL.contains("SIL OPEN FONT LICENSE Version 1.1"));
        assert!(assets::OXANIUM_OFL.contains("SIL OPEN FONT LICENSE Version 1.1"));
        assert!(assets::CATALOGUE_NOTICE.contains("THIRD-PARTY TRADEMARK & CATALOGUE NOTICE"));
    }

    #[test]
    fn state_flow_navigation_secondary_pages_escape_and_catalogue_keys() {
        // Default screen is the Setup start page; returning from Result goes back to Setup.
        let start = Screen::default();
        assert_eq!(start, Screen::Page(StatePage::Setup));
        assert_eq!(
            Screen::Page(StatePage::Result).return_to_flow_start(),
            Screen::Page(StatePage::Setup)
        );
        assert_eq!(
            Screen::Page(StatePage::Catalogue).return_to_flow_start(),
            Screen::Page(StatePage::Setup)
        );

        // Footer links expose Diagnostics, Catalogue, and Support (no top tabs).
        assert_eq!(
            SecondaryPage::FOOTER_LINKS,
            &[
                SecondaryPage::Diagnostics,
                SecondaryPage::Catalogue,
                SecondaryPage::Support,
            ]
        );

        // Opening any secondary page from any state-driven page returns to that exact page via Back or Escape.
        for page in [StatePage::Setup, StatePage::Result, StatePage::Catalogue] {
            let active = Screen::Page(page);
            assert_eq!(screen_after_escape(active, false), active);
            assert_eq!(screen_after_escape(active, true), active);

            for &secondary in SecondaryPage::FOOTER_LINKS {
                let opened = active.open_secondary(secondary);
                assert_eq!(
                    opened,
                    Screen::Secondary {
                        page: secondary,
                        return_to: page,
                    }
                );
                assert_eq!(opened.return_to_state_page(), active);
                assert_eq!(screen_after_escape(opened, false), active);
                assert_eq!(screen_after_escape(opened, true), opened);
            }
        }

        // Read-only catalogue keyboard selection remains intact.
        let first = GameId::ApexLegends;
        let second = GameId::DeltaForce;
        let last = GameId::TheFinals;

        assert_eq!(catalogue_key_selection("down", first, None), Some(second));
        assert_eq!(catalogue_key_selection("up", first, None), Some(last));
        assert_eq!(catalogue_key_selection("down", last, None), Some(first));
        assert_eq!(
            catalogue_key_selection("enter", first, Some(GameId::CounterStrike2)),
            Some(GameId::CounterStrike2)
        );
        assert_eq!(
            catalogue_key_selection("space", first, Some(GameId::ValorantCn)),
            Some(GameId::ValorantCn)
        );
        assert_eq!(catalogue_key_selection("enter", first, None), None);
        assert_eq!(catalogue_key_selection("space", first, None), None);
        assert_eq!(catalogue_key_selection("a", first, Some(second)), None);
    }

    #[test]
    fn setup_run_auto_advances_to_result_on_execute_success_and_stays_on_setup_on_failure() {
        use std::thread;
        use std::time::Instant;

        // 1. Dry-run preview streams output and stays on Setup (never advances to Result).
        let session = SetupRunSession::spawn_dry_run(&EMBEDDED_ARTIFACTS, "intel".to_string());
        let mut dry_tracker = SetupRunTracker::default();
        let mut dry_lines = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let (batch, closed) = session.drain_events();
            dry_tracker.observe_events(&mut dry_lines, &batch);
            if closed {
                break;
            }
            assert!(Instant::now() < deadline, "setup dry-run timed out");
            thread::sleep(Duration::from_millis(10));
        }
        assert!(dry_tracker.dry_run_succeeded());
        assert!(!dry_lines.is_empty());

        let mut last_outcome = None;
        let after_dry = apply_action_outcome(
            Screen::Page(StatePage::Setup),
            MutatingAction::SetupAll,
            ExecMode::DryRun,
            dry_tracker.dry_run_succeeded(),
            dry_tracker.fail_summary.clone(),
            &mut last_outcome,
        );
        assert_eq!(after_dry, Screen::Page(StatePage::Setup));
        assert_eq!(
            last_outcome,
            Some(LastActionOutcome::DryRunPreviewed {
                action: MutatingAction::SetupAll,
            })
        );

        // 2. Real execute finishing successfully advances directly to Result without an extra click.
        let mut ok_tracker = SetupRunTracker::default();
        let mut ok_lines = Vec::new();
        ok_tracker.observe_events(
            &mut ok_lines,
            &[
                SetupEvent::StepStarted {
                    step: SetupStepId::VerifyArtifacts,
                },
                SetupEvent::StepSucceeded {
                    step: SetupStepId::VerifyArtifacts,
                    summary: "verified".to_string(),
                },
                SetupEvent::Finished {
                    mode: ExecMode::Execute,
                    completed_steps: 5,
                    total_steps: 5,
                    summary: "Setup All execute completed".to_string(),
                },
            ],
        );
        assert!(ok_tracker.execute_succeeded());

        let after_ok = apply_action_outcome(
            Screen::Page(StatePage::Setup),
            MutatingAction::SetupAll,
            ExecMode::Execute,
            ok_tracker.execute_succeeded(),
            ok_tracker.fail_summary.clone(),
            &mut last_outcome,
        );
        assert_eq!(after_ok, Screen::Page(StatePage::Result));
        assert_eq!(
            last_outcome,
            Some(LastActionOutcome::Succeeded {
                action: MutatingAction::SetupAll,
            })
        );
        let summary = build_finish_summary(last_outcome.as_ref(), &ProbeState::NotLoaded);
        assert_eq!(summary.badge_label, "COMPLETE");
        assert_eq!(summary.headline, "Setup complete");
        assert_eq!(after_ok.return_to_flow_start(), Screen::Page(StatePage::Setup));

        // 3. Real execute failing stays on Setup with streamed failure output visible.
        let mut fail_tracker = SetupRunTracker::default();
        let mut fail_lines = Vec::new();
        fail_tracker.observe_events(
            &mut fail_lines,
            &[
                SetupEvent::StepStarted {
                    step: SetupStepId::FlashAndVerify,
                },
                SetupEvent::StepFailed(crate::bridge::SetupStepFailure {
                    step: SetupStepId::FlashAndVerify,
                    step_index: 3,
                    step_total: 5,
                    step_name: SetupStepId::FlashAndVerify.title().to_string(),
                    command: Some("FPTW64.exe -F bios_region_patched.bin -BIOS".to_string()),
                    exit_code: Some(28),
                    reason: "command exited with code 28".to_string(),
                    output_lines: vec!["Error 28: Protected Range Registers are currently set".to_string()],
                    skipped_steps: vec![
                        SetupStepId::StageEsp.display_label(),
                        SetupStepId::Reboot.display_label(),
                    ],
                }),
            ],
        );
        assert!(!fail_tracker.execute_succeeded());
        assert!(fail_lines.iter().any(|l| l.kind == LineKind::Error && l.text.contains("[FAIL] Step [3/5]")));
        assert!(fail_lines.iter().any(|l| l.kind == LineKind::Error && l.text.contains("[STOP]")));

        let after_fail = apply_action_outcome(
            Screen::Page(StatePage::Setup),
            MutatingAction::SetupAll,
            ExecMode::Execute,
            fail_tracker.execute_succeeded(),
            fail_tracker.fail_summary.clone(),
            &mut last_outcome,
        );
        assert_eq!(after_fail, Screen::Page(StatePage::Setup));
        assert_eq!(
            last_outcome,
            Some(LastActionOutcome::Failed {
                action: MutatingAction::SetupAll,
                summary: "Step 3/5: command exited with code 28".to_string(),
            })
        );

        // Unexpected stream close without Finished also stays on Setup and records failure.
        let incomplete_tracker = SetupRunTracker::default();
        assert!(!incomplete_tracker.execute_succeeded());
        let after_incomplete = apply_action_outcome(
            Screen::Page(StatePage::Setup),
            MutatingAction::SetupAll,
            ExecMode::Execute,
            incomplete_tracker.execute_succeeded(),
            incomplete_tracker.fail_summary.clone(),
            &mut last_outcome,
        );
        assert_eq!(after_incomplete, Screen::Page(StatePage::Setup));
        assert!(matches!(
            last_outcome,
            Some(LastActionOutcome::Failed {
                action: MutatingAction::SetupAll,
                ..
            })
        ));

        // 4. Undo real execute follows the same rule: success -> Result, failure -> Setup.
        let after_undo_ok = apply_action_outcome(
            Screen::Page(StatePage::Setup),
            MutatingAction::Revert,
            ExecMode::Execute,
            true,
            None,
            &mut last_outcome,
        );
        assert_eq!(after_undo_ok, Screen::Page(StatePage::Result));
        let undo_summary = build_finish_summary(last_outcome.as_ref(), &ProbeState::NotLoaded);
        assert_eq!(undo_summary.badge_label, "REVERTED");
        assert_eq!(undo_summary.headline, "Undo complete");

        let after_undo_fail = apply_action_outcome(
            Screen::Page(StatePage::Setup),
            MutatingAction::Revert,
            ExecMode::Execute,
            false,
            Some("bcdedit failed".to_string()),
            &mut last_outcome,
        );
        assert_eq!(after_undo_fail, Screen::Page(StatePage::Setup));
    }

    #[test]
    fn step_strip_progress_bar_and_manual_step_buttons_are_removed() {
        let app_prod = include_str!("app.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("app.rs production section");

        for removed in [
            "FlowStep",
            "render_step_header",
            "render_step_status",
            "STEP {} OF {}",
            "btn-step-continue",
            "btn-step-prev",
            "btn-step-next",
            "‹ PREVIOUS",
            "NEXT ›",
            "go_next_step",
            "go_prev_step",
        ] {
            assert!(
                !app_prod.contains(removed),
                "app.rs production code must not retain removed step strip or manual step button `{removed}`"
            );
        }

        for kept in [
            "fn render_status_bar(",
            "fn render_header_status(",
            "\"btn-setup\"",
            "\"btn-undo\"",
            "\"btn-return-start\"",
            "fn render_footer_links(",
            "\"diagnostics-back\"",
            "\"catalogue-back\"",
            "\"support-back\"",
        ] {
            assert!(
                app_prod.contains(kept),
                "app.rs production code must keep `{kept}`"
            );
        }
    }

    #[test]
    fn result_summary_covers_expected_states() {
        let live = ProbeState::Live {
            guest_cr3: Some("0x1a2b3000".into()),
        };
        let not_loaded = ProbeState::NotLoaded;

        let ok_setup = build_finish_summary(
            Some(&LastActionOutcome::Succeeded {
                action: MutatingAction::SetupAll,
            }),
            &not_loaded,
        );
        assert_eq!(ok_setup.badge_label, "COMPLETE");
        assert_eq!(ok_setup.badge_color, ACCENT);
        assert_eq!(ok_setup.headline, "Setup complete");
        assert_eq!(ok_setup.value, None);

        let ok_undo = build_finish_summary(
            Some(&LastActionOutcome::Succeeded {
                action: MutatingAction::Revert,
            }),
            &not_loaded,
        );
        assert_eq!(ok_undo.badge_label, "REVERTED");
        assert_eq!(ok_undo.badge_color, ACCENT);
        assert_eq!(ok_undo.headline, "Undo complete");
        assert_eq!(ok_undo.value, None);

        let failed = build_finish_summary(
            Some(&LastActionOutcome::Failed {
                action: MutatingAction::SetupAll,
                summary: "Step 3/5: exit 28".into(),
            }),
            &not_loaded,
        );
        assert_eq!(failed.badge_label, "FAILED");
        assert_eq!(failed.badge_color, DANGER);
        assert_eq!(failed.headline, "Setup All failed");
        assert_eq!(failed.value.as_deref(), Some("Step 3/5: exit 28"));

        let dry = build_finish_summary(
            Some(&LastActionOutcome::DryRunPreviewed {
                action: MutatingAction::SetupAll,
            }),
            &not_loaded,
        );
        assert_eq!(dry.badge_label, "PREVIEWED");
        assert_eq!(dry.badge_color, CAUTION);
        assert_eq!(dry.headline, "Setup All dry-run");
        assert_eq!(dry.value, None);

        let idle_live = build_finish_summary(None, &live);
        assert_eq!(idle_live.badge_label, "LIVE");
        assert_eq!(idle_live.headline, "Live");
        assert_eq!(idle_live.value.as_deref(), Some("CR3 0x1a2b3000"));

        let idle_not_loaded = build_finish_summary(None, &not_loaded);
        assert_eq!(idle_not_loaded.badge_label, "NOT RUN");
        assert_eq!(idle_not_loaded.headline, "Not loaded");
        assert_eq!(idle_not_loaded.value, None);

        let idle_pending = build_finish_summary(None, &ProbeState::Unknown);
        assert_eq!(idle_pending.badge_label, "PENDING");
        assert_eq!(idle_pending.headline, "Pending");
        assert_eq!(idle_pending.value, None);
    }

    #[test]
    fn top_tab_bar_and_tab_shortcuts_are_removed_while_global_shortcuts_remain() {
        let app_prod = include_str!("app.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("app.rs production section");
        let main_prod = include_str!("main.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("main.rs production section");

        for removed in [
            "render_nav_bar",
            "nav-home",
            "nav-check",
            "nav-support",
            "nav-games",
            "ShowHome",
            "ShowCheck",
            "ShowSupport",
            "ShowGames",
            "on_show_home",
            "on_show_check",
            "on_show_support",
            "on_show_games",
            "ctrl-1",
            "ctrl-2",
            "ctrl-3",
            "ctrl-4",
        ] {
            assert!(
                !app_prod.contains(removed),
                "app.rs production code must not retain removed tab bar/shortcut `{removed}`"
            );
            assert!(
                !main_prod.contains(removed),
                "main.rs production code must not retain removed tab bar/shortcut `{removed}`"
            );
        }

        for kept in ["\"tab\"", "\"shift-tab\"", "\"f5\"", "\"escape\"", "\"ctrl-q\""] {
            assert!(
                main_prod.contains(kept),
                "main.rs must keep global shortcut {kept}"
            );
        }
    }

    #[test]
    fn startup_routing_not_set_up_lands_on_setup_page() {
        let not_loaded = crate::bridge::parse_probe_output(
            "hyper-v probe: 0x0 (expected 0x1337)\nhyper-v attachment did not respond to the presence probe\n",
            "",
            Some(2),
        );
        assert!(!is_machine_already_set_up(&not_loaded));
        assert_eq!(
            initial_screen_for_probe(&not_loaded),
            Screen::Page(StatePage::Setup)
        );

        // Presence sentinel passed, but zero guest CR3 (exit code 3) is NOT a healthy attachment.
        let unhealthy_zero_cr3 = crate::bridge::parse_probe_output(
            "hyper-v probe: 0x1337 (expected 0x1337)\nguest CR3: 0x0\nhyper-v presence probe passed, but the CR3 query returned zero\n",
            "",
            Some(3),
        );
        assert!(!is_machine_already_set_up(&unhealthy_zero_cr3));
        assert_eq!(
            initial_screen_for_probe(&unhealthy_zero_cr3),
            Screen::Page(StatePage::Setup)
        );

        // Missing CR3 or non-zero exit code must also land on Setup.
        let missing_cr3 = crate::bridge::parse_probe_output(
            "hyper-v probe: 0x1337 (expected 0x1337)\n",
            "",
            Some(0),
        );
        assert_eq!(
            initial_screen_for_probe(&missing_cr3),
            Screen::Page(StatePage::Setup)
        );

        let nonzero_exit = crate::bridge::parse_probe_output(
            "hyper-v probe: 0x1337 (expected 0x1337)\nguest CR3: 0x2cd07000\n",
            "",
            Some(1),
        );
        assert_eq!(
            initial_screen_for_probe(&nonzero_exit),
            Screen::Page(StatePage::Setup)
        );

        let probe_unavailable = ProbeResult {
            is_live: false,
            probe_value: None,
            guest_cr3: None,
            exit_code: None,
            raw_lines: vec!["Elevation required".to_string()],
            subline: "Elevation required".to_string(),
        };
        assert_eq!(
            initial_screen_for_probe(&probe_unavailable),
            Screen::Page(StatePage::Setup)
        );

        // One-time startup routing resolves to Setup and clears the pending flag.
        let mut pending = true;
        let routed = apply_startup_probe_route(Screen::default(), &mut pending, &not_loaded);
        assert_eq!(routed, Screen::Page(StatePage::Setup));
        assert!(!pending);
    }

    #[test]
    fn startup_routing_already_set_up_lands_on_catalogue_selection() {
        let healthy = crate::bridge::parse_probe_output(
            "hyper-v probe: 0x1337 (expected 0x1337)\nguest CR3: 0x2cd07000\nhyper-v attachment is loaded and responding\n",
            "",
            Some(0),
        );
        assert!(is_machine_already_set_up(&healthy));
        assert_eq!(
            initial_screen_for_probe(&healthy),
            Screen::Page(StatePage::Catalogue)
        );

        // Startup routing transitions from default screen to the Catalogue selection root once.
        let mut pending = true;
        let routed = apply_startup_probe_route(Screen::default(), &mut pending, &healthy);
        assert_eq!(routed, Screen::Page(StatePage::Catalogue));
        assert!(!pending);
        assert!(routed.is_catalogue());
        assert_eq!(
            screen_after_escape(routed, false),
            Screen::Page(StatePage::Catalogue)
        );
        assert_eq!(
            routed.return_to_flow_start(),
            Screen::Page(StatePage::Setup)
        );

        // Default catalogue landing view is the read-only selection list with all 9 entries.
        let cat = CatalogueState::default();
        assert_eq!(cat.view, CatalogueView::Selection);
        assert_eq!(cat.active_detail(), None);
        assert_eq!(catalogue::all().len(), 9);

        // Once startup routing is no longer pending (e.g., user already navigated or refreshed
        // later via F5), subsequent probe completions must not hijack the active screen.
        let stayed_on_setup = apply_startup_probe_route(
            Screen::Page(StatePage::Setup),
            &mut pending,
            &healthy,
        );
        assert_eq!(stayed_on_setup, Screen::Page(StatePage::Setup));
        let stayed_on_catalogue = apply_startup_probe_route(
            Screen::Page(StatePage::Catalogue),
            &mut pending,
            &crate::bridge::parse_probe_output(
                "hyper-v probe: 0x0 (expected 0x1337)\n",
                "",
                Some(2),
            ),
        );
        assert_eq!(stayed_on_catalogue, Screen::Page(StatePage::Catalogue));
    }

    #[test]
    fn catalogue_selection_opens_read_only_detail_view() {
        let mut state = CatalogueState::default();
        assert_eq!(state.view, CatalogueView::Selection);
        assert_eq!(state.active_detail(), None);

        // Arrow navigation highlights another row without prematurely leaving selection.
        let next_id = catalogue_key_selection("down", state.selected, None)
            .expect("down arrow selects next entry");
        state.highlight(next_id);
        assert_eq!(state.selected, GameId::DeltaForce);
        assert_eq!(state.view, CatalogueView::Selection);
        assert_eq!(state.active_detail(), None);

        // Selecting every catalogued entry opens its exact read-only detail view and returns cleanly.
        for entry in catalogue::all() {
            assert_eq!(
                catalogue_key_selection("enter", state.selected, Some(entry.id)),
                Some(entry.id)
            );
            assert_eq!(
                catalogue_key_selection("space", state.selected, Some(entry.id)),
                Some(entry.id)
            );

            let detail = state.open_detail(entry.id);
            assert_eq!(detail, entry);
            assert_eq!(state.selected, entry.id);
            assert_eq!(state.view, CatalogueView::Detail(entry.id));
            assert_eq!(state.active_detail(), Some(entry));
            assert!(!detail.title.is_empty());
            assert!(!detail.edition.is_empty());
            assert!(!detail.scope.is_empty());
            assert!(!detail.process_hint.is_empty());
            assert!(!detail.rights_holder.is_empty());

            assert!(state.back_to_selection());
            assert_eq!(state.view, CatalogueView::Selection);
            assert_eq!(state.selected, entry.id);
            assert_eq!(state.active_detail(), None);
            assert!(!state.back_to_selection());
        }
    }

    #[test]
    fn catalogue_has_no_launch_inject_overlay_or_attach_actions() {
        // Compile-time exhaustive checks guarantee no per-title launch, inject,
        // overlay, or process-attach variants or fields exist.
        for action in [
            MutatingAction::SetupAll,
            MutatingAction::DeployAndReboot,
            MutatingAction::Revert,
        ] {
            match action {
                MutatingAction::SetupAll
                | MutatingAction::DeployAndReboot
                | MutatingAction::Revert => {}
            }
        }

        let cat = CatalogueState::default();
        let CatalogueState { selected: _, view } = cat;
        match view {
            CatalogueView::Selection | CatalogueView::Detail(_) => {}
        }

        let app_prod = include_str!("app.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("app.rs production section");

        // Isolate the catalogue rendering implementation and verify it stays strictly read-only.
        let cat_start = app_prod
            .find("fn render_catalogue_row(")
            .expect("render_catalogue_row present");
        let cat_end = app_prod[cat_start..]
            .find("impl Render for LoaderApp")
            .map(|rel| cat_start + rel)
            .expect("impl Render for LoaderApp follows catalogue helpers");
        let catalogue_ui = &app_prod[cat_start..cat_end];
        let catalogue_ui_lower = catalogue_ui.to_ascii_lowercase();

        for forbidden_in_catalogue in [
            "launch",
            "inject",
            "overlay",
            "attach",
            "no_window_command",
            "command::new",
            "on_action_clicked",
            "start_execute",
            "start_dry_run",
        ] {
            assert!(
                !catalogue_ui_lower.contains(forbidden_in_catalogue),
                "catalogue UI must remain strictly read-only and must not contain `{forbidden_in_catalogue}`"
            );
        }

        // Across all of app.rs production code, no per-title launch/inject/overlay/attach actions exist.
        let app_prod_lower = app_prod.to_ascii_lowercase();
        for forbidden_global in [
            "btn-launch",
            "btn-inject",
            "btn-overlay",
            "btn-attach",
            "launch_game",
            "launch_title",
            "inject_game",
            "inject_title",
            "attach_game",
            "attach_process",
            "open_overlay",
            "toggle_overlay",
        ] {
            assert!(
                !app_prod_lower.contains(forbidden_global),
                "app.rs production code must not define `{forbidden_global}`"
            );
        }

        // Startup reuses the single existing read-only probe without adding a second probe.
        let new_start = app_prod
            .find("pub fn new(")
            .expect("LoaderApp::new present");
        let new_end = app_prod[new_start..]
            .find("pub fn allow_close(")
            .map(|rel| new_start + rel)
            .expect("allow_close follows LoaderApp::new");
        let new_body = &app_prod[new_start..new_end];
        assert_eq!(
            new_body.matches("run_probe(").count(),
            1,
            "LoaderApp::new must reuse the single existing read-only probe"
        );
        assert!(
            !new_body.contains("probe_hypervisor"),
            "LoaderApp::new must not invoke a separate startup probe"
        );
        assert!(
            !new_body.contains("start_execute") && !new_body.contains("execute_confirmed"),
            "LoaderApp::new must not execute mutating operations at startup"
        );
    }

    fn extract_fn_body<'a>(source: &'a str, signature_prefix: &str) -> &'a str {
        let start = source
            .find(signature_prefix)
            .unwrap_or_else(|| panic!("missing function `{signature_prefix}`"));
        let rest = &source[start..];
        let bytes = rest.as_bytes();
        let mut i = 0;
        let mut depth = 0usize;
        let mut entered = false;
        while i < bytes.len() {
            match bytes[i] {
                b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                    i += 2;
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                }
                b'"' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'"' {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                }
                b'\'' => {
                    // Distinguish char literals ('x', '\n') from lifetimes ('a, 'static).
                    if i + 2 < bytes.len()
                        && bytes[i + 1] == b'\\'
                        && i + 3 < bytes.len()
                        && bytes[i + 3] == b'\''
                    {
                        i += 4;
                    } else if i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
                b'{' => {
                    depth += 1;
                    entered = true;
                    i += 1;
                }
                b'}' if entered => {
                    depth -= 1;
                    i += 1;
                    if depth == 0 {
                        return &rest[..i];
                    }
                }
                _ => i += 1,
            }
        }
        panic!("unterminated function body for `{signature_prefix}`");
    }

    fn extract_double_quoted_literals(snippet: &str) -> Vec<String> {
        let mut literals = Vec::new();
        let bytes = snippet.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'"' {
                i += 1;
                let mut buf = String::new();
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        buf.push(bytes[i + 1] as char);
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    let ch = snippet[i..].chars().next().expect("valid utf-8 char");
                    buf.push(ch);
                    i += ch.len_utf8();
                }
                literals.push(buf);
                continue;
            }
            i += 1;
        }
        literals
    }

    #[test]
    fn rendered_ui_labels_stay_short_and_removed_prose_is_absent() {
        const MAX_UI_LABEL_CHARS: usize = 24;

        let assert_short_label = |context: &str, text: &str| {
            let len = text.chars().count();
            assert!(
                len <= MAX_UI_LABEL_CHARS,
                "{context}: rendered label exceeds {MAX_UI_LABEL_CHARS} chars ({len}): `{text}`"
            );
            assert!(
                !text.ends_with('.'),
                "{context}: rendered label must not be a prose sentence: `{text}`"
            );
        };

        // 1. Footer links.
        for &page in SecondaryPage::FOOTER_LINKS {
            assert_short_label("footer link", page.footer_label());
        }

        // 2. Header status indicator & tooltip across all probe states.
        let probe_states = [
            ProbeState::Live {
                guest_cr3: Some("0x2cd07000".into()),
            },
            ProbeState::Live { guest_cr3: None },
            ProbeState::NotLoaded,
            ProbeState::Probing,
            ProbeState::Unknown,
        ];
        for probe in &probe_states {
            let (_, cr3_text, _, tip, _) = header_probe_presentation(probe);
            assert_short_label("header cr3", &cr3_text);
            assert_short_label("header tooltip probe", &tip);
        }

        // 3. Host tooltip, integrity state, notices, and diagnostics across host states.
        let mut hv_off_med = sample_status("Medium");
        hv_off_med.hypervisor_present = false;
        hv_off_med.hyper_v_installed = false;
        hv_off_med.secure_boot = None;

        let mut sb_on_high = sample_status("High");
        sb_on_high.secure_boot = Some(true);

        let low_st = sample_status("Low");
        let statuses: [Option<&SystemStatus>; 4] = [
            None,
            Some(&sb_on_high),
            Some(&hv_off_med),
            Some(&low_st),
        ];

        for st in statuses {
            let (_, il_val, _) = integrity_indicator_state(st);
            assert_short_label("integrity indicator", &il_val);

            let (tip_host, _) = host_tooltip_summary(st, &[]);
            if st.is_none() {
                assert_short_label("host tooltip scanning", &tip_host);
            } else {
                assert!(!tip_host.contains("run as Admin"));
                assert!(!tip_host.contains("Scanning host"));
                assert!(!tip_host.contains("SB unknown"));
            }

            for armed in [
                None,
                Some(MutatingAction::SetupAll),
                Some(MutatingAction::Revert),
            ] {
                for (notice, _) in home_notices(st, armed) {
                    assert_short_label("home notice", &notice);
                }
            }

            for probe in &probe_states {
                for line in build_diagnostic_lines(st, probe) {
                    assert_short_label("diagnostic name", &line.name);
                    if !matches!(line.name.as_str(), "cpu" | "windows")
                        && !line.detail.starts_with("CR3 ")
                    {
                        assert_short_label("diagnostic status", &line.detail);
                    }
                }
            }
        }

        // 4. Result summary across all outcomes and probe states.
        let outcomes = [
            Some(LastActionOutcome::Succeeded {
                action: MutatingAction::Revert,
            }),
            Some(LastActionOutcome::Succeeded {
                action: MutatingAction::SetupAll,
            }),
            Some(LastActionOutcome::Failed {
                action: MutatingAction::SetupAll,
                summary: "Step 3/5: exit 28".into(),
            }),
            Some(LastActionOutcome::Failed {
                action: MutatingAction::Revert,
                summary: "bcdedit failed".into(),
            }),
            Some(LastActionOutcome::DryRunPreviewed {
                action: MutatingAction::SetupAll,
            }),
            Some(LastActionOutcome::DryRunPreviewed {
                action: MutatingAction::Revert,
            }),
            None,
        ];
        for outcome in &outcomes {
            for probe in &probe_states {
                let summary = build_finish_summary(outcome.as_ref(), probe);
                assert_short_label("finish badge", summary.badge_label);
                assert_short_label("finish headline", &summary.headline);
                match outcome {
                    Some(LastActionOutcome::Failed { .. }) => assert!(summary.value.is_some()),
                    None if matches!(probe, ProbeState::Live { guest_cr3: Some(_) }) => {
                        assert!(
                            summary
                                .value
                                .as_deref()
                                .is_some_and(|v| v.starts_with("CR3 "))
                        );
                    }
                    _ => assert_eq!(
                        summary.value, None,
                        "finish summary must not carry prose detail for outcome={outcome:?}, probe={probe:?}"
                    ),
                }
            }
        }

        // 5. Support screen labels (leaving only COMMUNITY_LINK_URL as an external URL value).
        for &row in support_rows() {
            match row {
                SupportRow::Version {
                    section,
                    product,
                    version,
                    ..
                } => {
                    assert_short_label("support section", section);
                    assert_short_label("support product", product);
                    assert_short_label("support version", version);
                }
                SupportRow::Community { section, link } => {
                    assert_short_label("support section", section);
                    assert_short_label("support link label", link.label);
                    assert_eq!(link.url, COMMUNITY_LINK_URL);
                }
            }
        }

        // 6. Catalogue badges, scopes, and non-value labels stay short.
        for entry in catalogue::all() {
            assert_short_label("catalogue tier label", entry.tier.label());
            assert_short_label("catalogue tier badge", entry.tier.badge());
            assert_short_label("catalogue scope", entry.scope);
            if let Some(region) = entry.region {
                assert_short_label("catalogue region", region);
            }
        }

        // 7. Static audit: every non-format string literal inside UI render & presentation
        //    functions in app.rs must stay within the short label length budget.
        let app_prod = include_str!("app.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("app.rs production section");
        let ui_functions = [
            "pub fn allow_close(",
            "fn copy_local_report(",
            "fn render_brand_bar(",
            "fn render_header_status(",
            "fn render_catalogue_root_header(",
            "fn render_status_bar(",
            "fn render_footer_links(",
            "fn render_status_badges(",
            "fn render_setup(",
            "fn render_result(",
            "fn render_diagnostics(",
            "fn render_support_version_row(",
            "fn render_support_link_row(",
            "fn render_support(",
            "fn render_catalogue_row(",
            "fn render_catalogue_detail(",
            "fn render_catalogue(",
            "fn build_finish_summary(",
            "fn home_notices(",
            "fn build_diagnostic_lines(",
            "fn header_probe_presentation(",
            "fn host_tooltip_summary(",
            "fn integrity_indicator_state(",
        ];
        for fn_sig in ui_functions {
            let body = extract_fn_body(app_prod, fn_sig);
            for lit in extract_double_quoted_literals(body) {
                if !lit.contains('{') {
                    assert_short_label(fn_sig, &lit);
                }
            }
        }

        // 8. All removed prose strings must be absent from production UI & catalogue sources.
        let cat_prod = include_str!("catalogue.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("catalogue.rs production section");
        for removed_prose in [
            "CATALOGUE_FOOTER_NOTICE",
            "Read-only reference catalogue",
            "Trademarks belong to their respective owners",
            "Full notice in bundled NOTICE.txt",
            "Please wait for the active Setup/Undo step to finish before closing.",
            "Report copied.",
            "First press previews the dry-run plan below. Press Run to execute.",
            "WHAT TO DO NEXT",
            "next_steps",
            "Live — hypervisor attached",
            "Probing hypervisor…",
            "Checking live attachment (--check)…",
            "Status unknown",
            "Hypervisor has not been probed yet.",
            "run as Administrator",
            "run as Admin",
            "Scanning host environment…",
            "Restart Windows if you want to confirm",
            "If SPI firmware was previously flashed",
            "Return to Setup anytime",
            "Wait for Windows to reboot",
            "Reopen palepale-v after boot",
            "Use Setup → Undo anytime",
            "Go back to Setup (Previous)",
            "Open Diagnostics below",
            "Resolve the reported issue",
            "Only the dry-run plan was previewed.",
            "No files, BCD entries, or firmware were modified.",
            "Press Done when you are finished reviewing.",
            "Hypervisor is already live",
            "No setup or undo action was run during this session.",
            "No further setup is required",
            "Press F5 anytime to refresh",
            "No setup action run yet",
            "Current probe status:",
            "Make sure palepale-v is running elevated",
            "Waiting on host status",
            "No setup action has been run in this session yet.",
            "Press F5 to refresh host status",
            "Use Step 2 (Setup) to preview",
            "Run palepale-v as Administrator to use firmware and ESP controls.",
            "Dry-run complete — press RUN to execute",
            "Esc or click outside to cancel",
            "Enable Hyper-V / hypervisorlaunchtype auto",
            "Probing hypervisor (--check)…",
            "Not probed",
            "Scanning host (",
            "Static reference entry for",
            "Static preview entry for",
            "Display-only catalogue record.",
            "Shown for static reference only",
            "Listed strictly as a static reference",
            "This screen is read-only",
            "Listed for static reference only",
            "Displayed purely as static documentation.",
            "This entry is informational only",
            "Read-only reference entry with zero runtime interaction.",
            "Provided solely as a static read-only reference record.",
            "Read-only Windows x64 runtime profile",
            "Preview desktop client reference",
            "Regional Windows x64 client profile",
            "PROCESS HINT",
        ] {
            assert!(
                !app_prod.contains(removed_prose),
                "app.rs production code must not retain removed prose `{removed_prose}`"
            );
            assert!(
                !cat_prod.contains(removed_prose),
                "catalogue.rs production code must not retain removed prose `{removed_prose}`"
            );
        }
    }

    #[test]
    fn session_page_navigation_and_active_lifecycle_setup_guard() {
        let session_screen = Screen::Page(StatePage::Session);
        assert_eq!(session_screen.state_page(), StatePage::Session);
        assert!(!session_screen.is_catalogue());
        assert_eq!(session_screen.return_to_flow_start(), Screen::Page(StatePage::Setup));

        for &secondary in SecondaryPage::FOOTER_LINKS {
            let opened = session_screen.open_secondary(secondary);
            assert_eq!(
                opened,
                Screen::Secondary {
                    page: secondary,
                    return_to: StatePage::Session,
                }
            );
            assert_eq!(opened.return_to_state_page(), session_screen);
            assert_eq!(screen_after_escape(opened, false), session_screen);
        }

        // Active lifecycle blocks both Setup and Undo even when host scan is complete and idle.
        let confirm = InlineConfirm::new();
        for action in [MutatingAction::SetupAll, MutatingAction::Revert] {
            assert!(!setup_action_blocked(&confirm, action, false, false));
            assert!(setup_action_blocked(&confirm, action, false, true));
        }
    }
}
