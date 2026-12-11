//! Flat desktop control panel and embedded usermode REPL for `hyper-v-rs`,
//! composed with GPUI-Kit-aligned components (`UiButton`, `UiAlert`, `UiSwitch`,
//! `StatusPill`, `SectionCard`, `IndicatorStrip`).

use std::path::PathBuf;
use std::time::Duration;

use gpui::{
    Context, FocusHandle, FontWeight, KeyDownEvent, MouseButton, ScrollHandle, SharedString,
    Window, actions, div, prelude::*, px,
};

use crate::bridge::{
    DryRunPreview, LITE_PROFILE_SENTINEL, LOADER_REL_PATH, MutatingAction, ReplEvent, ReplSession,
    ResolvedSecureChainExecArgs, SECURE_CHAIN_CONFIRM_PHRASE, SecureChainPreviewInfo,
    SetupOffsetProbeState, SigResult, SystemStatus, apply_secure_chain_offset_probe, detect_system,
    discover_port_root, execute_confirmed_embedded,
    execute_secure_chain_confirmed_embedded_with_profile, mark_secure_chain_offset_probing,
    preview_dry_run_embedded, probe_hypervisor_with_embedded, probe_setup_byte_at_readonly,
    resolve_secure_chain_exec_args, scan_signatures, set_secure_chain_preview_lite,
    update_secure_chain_offset_input,
};
use crate::embedded::EMBEDDED_ARTIFACTS;
use crate::theme::{self, Tone};
use crate::ui::{
    IndicatorItem, IndicatorStrip, SectionCard, StatusPill, StatusPillSize, UiAlert, UiButton,
    UiSwitch,
};

actions!(loader_gui, [DismissModal, QuitApp]);

const MAX_SCROLLBACK_LINES: usize = 2000;
const REPL_POLL_INTERVAL: Duration = Duration::from_millis(25);
const OFFSET_PROBE_DEBOUNCE: Duration = Duration::from_millis(150);

/// Live attachment state reported by `hyper-v-rs.exe --check`.
#[derive(Debug, Clone)]
enum ProbeState {
    Unknown,
    Probing,
    Live { subline: String },
    NotLoaded { subline: String },
}

/// Visual tone for each line in the embedded REPL scrollback.
#[derive(Debug, Clone, Copy)]
enum LineKind {
    Stdout,
    Stderr,
    Input,
    System,
    Success,
    Error,
}

#[derive(Debug, Clone)]
struct ConsoleLine {
    kind: LineKind,
    text: String,
}

/// Loading state of the confirmation modal's read-only Dry-Run preview.
enum ModalPreviewState {
    Checking,
    Ready(Box<DryRunPreview>),
    Failed(String),
}

/// Active confirmation modal gating `ExecMode::Execute`.
struct ConfirmModal {
    generation: u64,
    action: MutatingAction,
    feature: String,
    state: ModalPreviewState,
    risk_acknowledged: bool,
    typed_confirm: String,
}

/// Single-window glassmorphism control panel + embedded usermode REPL.
pub struct LoaderApp {
    root_focus: FocusHandle,
    input_focus: FocusHandle,
    modal_confirm_focus: FocusHandle,
    modal_offset_focus: FocusHandle,
    repl_scroll: ScrollHandle,
    port_root: PathBuf,
    status: Option<SystemStatus>,
    signatures: Vec<SigResult>,
    probe_state: ProbeState,
    modal: Option<ConfirmModal>,
    modal_generation: u64,
    offset_probe_generation: u64,
    busy_label: Option<SharedString>,
    repl: Option<ReplSession>,
    repl_generation: u64,
    repl_ready: bool,
    repl_lines: Vec<ConsoleLine>,
    input_text: String,
    input_cursor: usize,
    history: Vec<String>,
    history_index: Option<usize>,
    history_draft: String,
}

impl LoaderApp {
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        elevation_status: loader_core::ElevationStatus,
    ) -> Self {
        let root_focus = cx.focus_handle();
        let input_focus = cx.focus_handle();
        let modal_confirm_focus = cx.focus_handle();
        let modal_offset_focus = cx.focus_handle();
        window.focus(&root_focus);

        let port_root = discover_port_root();
        let initial_line = match EMBEDDED_ARTIFACTS.verify_all() {
            Ok(reports) => format!(
                "Ready · {} artifacts verified. Use Probe or Start.",
                reports.len()
            ),
            Err(err) => format!("Integrity check failed: {err}"),
        };

        let mut repl_lines = vec![ConsoleLine {
            kind: LineKind::System,
            text: initial_line,
        }];
        if let Some((kind, msg)) = elevation_startup_note(&elevation_status) {
            repl_lines.push(ConsoleLine { kind, text: msg });
        }

        let mut app = Self {
            root_focus,
            input_focus,
            modal_confirm_focus,
            modal_offset_focus,
            repl_scroll: ScrollHandle::new(),
            port_root,
            status: None,
            signatures: Vec::new(),
            probe_state: ProbeState::Unknown,
            modal: None,
            modal_generation: 0,
            offset_probe_generation: 0,
            busy_label: Some("Scanning host…".into()),
            repl: None,
            repl_generation: 0,
            repl_ready: false,
            repl_lines,
            input_text: String::new(),
            input_cursor: 0,
            history: Vec::new(),
            history_index: None,
            history_draft: String::new(),
        };

        app.refresh_host(cx);
        app
    }

    fn arch_feature(&self) -> String {
        match self.status.as_ref().map(|s| s.arch_feature.as_str()) {
            Some("amd") => "amd".to_string(),
            _ => "intel".to_string(),
        }
    }

    fn push_line(&mut self, kind: LineKind, text: impl Into<String>) {
        self.repl_lines.push(ConsoleLine {
            kind,
            text: text.into(),
        });
        if self.repl_lines.len() > MAX_SCROLLBACK_LINES {
            let overflow = self.repl_lines.len() - MAX_SCROLLBACK_LINES;
            self.repl_lines.drain(..overflow);
        }
        self.repl_scroll.scroll_to_bottom();
    }

    fn on_dismiss_modal(&mut self, _: &DismissModal, _window: &mut Window, cx: &mut Context<Self>) {
        if let Some(modal) = self.modal.take() {
            self.modal_generation = self.modal_generation.wrapping_add(1);
            self.offset_probe_generation = self.offset_probe_generation.wrapping_add(1);
            self.push_line(
                LineKind::System,
                format!("[dry-run] Cancelled {} (no changes).", modal.action.title()),
            );
            cx.notify();
        }
    }

    fn refresh_host(&mut self, cx: &mut Context<Self>) {
        self.busy_label = Some("Scanning host…".into());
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
                view.busy_label = None;
                cx.notify();
            });
        })
        .detach();
    }

    fn run_probe(&mut self, cx: &mut Context<Self>) {
        if matches!(self.probe_state, ProbeState::Probing) {
            return;
        }
        let port_root = self.port_root.clone();
        self.probe_state = ProbeState::Probing;
        self.push_line(LineKind::System, "[probe] Checking hypervisor (--check)…");
        cx.notify();

        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    probe_hypervisor_with_embedded(&port_root, Some(&EMBEDDED_ARTIFACTS))
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                for line in &res.raw_lines {
                    let kind = if res.is_live {
                        LineKind::Success
                    } else {
                        LineKind::Stdout
                    };
                    view.push_line(kind, line.clone());
                }
                view.probe_state = if res.is_live {
                    ProbeState::Live {
                        subline: res.subline,
                    }
                } else {
                    ProbeState::NotLoaded {
                        subline: res.subline,
                    }
                };
                cx.notify();
            });
        })
        .detach();
    }

    /// Immediately opens the confirmation modal in a lightweight `Checking`
    /// state and computes the read-only `ExecMode::DryRun` preview on the
    /// background executor so the UI thread never blocks on host/BCD probes.
    fn open_confirm_modal(
        &mut self,
        action: MutatingAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy_label.is_some() {
            return;
        }
        let feature = self.arch_feature();
        self.modal_generation = self.modal_generation.wrapping_add(1);
        self.offset_probe_generation = self.offset_probe_generation.wrapping_add(1);
        let generation = self.modal_generation;
        self.modal = Some(ConfirmModal {
            generation,
            action,
            feature: feature.clone(),
            state: ModalPreviewState::Checking,
            risk_acknowledged: false,
            typed_confirm: String::new(),
        });
        cx.notify();

        cx.spawn_in(window, async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    preview_dry_run_embedded(action, &EMBEDDED_ARTIFACTS, &feature)
                })
                .await;

            let _ = this.update_in(cx, |view, window, cx| {
                let matches_gen = view
                    .modal
                    .as_ref()
                    .is_some_and(|m| m.generation == generation);
                if !matches_gen {
                    return;
                }
                match res {
                    Ok(preview) => {
                        let is_secure_chain =
                            preview.action == MutatingAction::DeploySecureChainAndReboot;
                        if let Some(modal) = view.modal.as_mut() {
                            modal.feature = preview.feature.clone();
                            modal.state = ModalPreviewState::Ready(Box::new(preview));
                        }
                        if is_secure_chain {
                            window.focus(&view.modal_confirm_focus);
                        }
                    }
                    Err(err) => {
                        view.push_line(LineKind::Error, format!("[dry-run error] {err}"));
                        if let Some(modal) = view.modal.as_mut() {
                            modal.state = ModalPreviewState::Failed(err);
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn on_modal_confirm_key_down(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(modal) = self.modal.as_mut() else {
            return;
        };
        if modal.action != MutatingAction::DeploySecureChainAndReboot
            || !matches!(modal.state, ModalPreviewState::Ready(_))
        {
            return;
        }

        let ks = &event.keystroke;
        if ks.modifiers.control || ks.modifiers.alt || ks.modifiers.platform {
            return;
        }

        match ks.key.as_str() {
            "backspace" => {
                modal.typed_confirm.pop();
                cx.notify();
            }
            "escape" | "enter" | "tab" => {}
            _ => {
                if let Some(ch) = ks.key_char.as_deref()
                    && !ch.is_empty()
                    && !ch.chars().any(char::is_control)
                    && modal.typed_confirm.len() + ch.len() <= 32
                {
                    modal.typed_confirm.push_str(ch);
                    cx.notify();
                }
            }
        }
    }

    fn on_modal_offset_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(modal) = self.modal.as_mut() else {
            return;
        };
        if modal.action != MutatingAction::DeploySecureChainAndReboot {
            return;
        }
        let modal_generation = modal.generation;
        let ModalPreviewState::Ready(preview) = &mut modal.state else {
            return;
        };
        let Some(sc) = preview.secure_chain.as_mut() else {
            return;
        };
        if sc.lite {
            return;
        }

        let ks = &event.keystroke;
        let mods = ks.modifiers;

        let mut next_input: Option<String> = None;
        if mods.control && !mods.alt && !mods.platform {
            match ks.key.to_ascii_lowercase().as_str() {
                "v" => {
                    if let Some(item) = cx.read_from_clipboard()
                        && let Some(text) = item.text()
                    {
                        let cleaned: String = text
                            .lines()
                            .next()
                            .unwrap_or("")
                            .chars()
                            .filter(|c| !c.is_control())
                            .take(16)
                            .collect();
                        if !cleaned.is_empty() {
                            next_input = Some(cleaned);
                        }
                    }
                }
                "u" => {
                    next_input = Some(String::new());
                }
                _ => return,
            }
        } else if mods.control || mods.alt || mods.platform {
            return;
        } else {
            match ks.key.as_str() {
                "backspace" => {
                    let mut s = sc.offset_input.clone();
                    s.pop();
                    next_input = Some(s);
                }
                "enter" => {
                    self.trigger_setup_offset_reprobe(cx);
                    return;
                }
                "tab" => {
                    window.focus(&self.modal_confirm_focus);
                    cx.notify();
                    return;
                }
                "escape" => return,
                _ => {
                    if let Some(ch) = ks.key_char.as_deref()
                        && !ch.is_empty()
                        && !ch.chars().any(char::is_control)
                        && sc.offset_input.len() + ch.len() <= 16
                    {
                        let mut s = sc.offset_input.clone();
                        s.push_str(ch);
                        next_input = Some(s);
                    }
                }
            }
        }

        let Some(updated) = next_input else {
            return;
        };
        if updated == sc.offset_input {
            return;
        }

        let need_probe = update_secure_chain_offset_input(sc, updated);
        self.offset_probe_generation = self.offset_probe_generation.wrapping_add(1);
        let probe_generation = self.offset_probe_generation;
        if let Some(offset) = need_probe {
            self.spawn_setup_offset_probe(
                modal_generation,
                probe_generation,
                offset,
                OFFSET_PROBE_DEBOUNCE,
                cx,
            );
        }
        cx.notify();
    }

    fn trigger_setup_offset_reprobe(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = self.modal.as_mut() else {
            return;
        };
        if modal.action != MutatingAction::DeploySecureChainAndReboot {
            return;
        }
        let modal_generation = modal.generation;
        let ModalPreviewState::Ready(preview) = &mut modal.state else {
            return;
        };
        let Some(sc) = preview.secure_chain.as_mut() else {
            return;
        };
        if sc.lite {
            return;
        }

        let Some(offset) = mark_secure_chain_offset_probing(sc) else {
            return;
        };
        self.offset_probe_generation = self.offset_probe_generation.wrapping_add(1);
        let probe_generation = self.offset_probe_generation;
        self.spawn_setup_offset_probe(
            modal_generation,
            probe_generation,
            offset,
            Duration::ZERO,
            cx,
        );
        cx.notify();
    }

    fn spawn_setup_offset_probe(
        &self,
        modal_generation: u64,
        probe_generation: u64,
        offset: u16,
        delay: Duration,
        cx: &mut Context<Self>,
    ) {
        cx.spawn(async move |this, cx| {
            if !delay.is_zero() {
                cx.background_executor().timer(delay).await;
            }
            let still_current = this
                .update(cx, |view, _| {
                    view.offset_probe_generation == probe_generation
                        && view
                            .modal
                            .as_ref()
                            .is_some_and(|m| m.generation == modal_generation)
                })
                .unwrap_or(false);
            if !still_current {
                return;
            }

            let probe = cx
                .background_executor()
                .spawn(async move { probe_setup_byte_at_readonly(offset) })
                .await;

            let _ = this.update(cx, |view, cx| {
                if view.offset_probe_generation != probe_generation {
                    return;
                }
                let Some(modal) = view.modal.as_mut() else {
                    return;
                };
                if modal.generation != modal_generation {
                    return;
                }
                if let ModalPreviewState::Ready(preview) = &mut modal.state
                    && let Some(sc) = preview.secure_chain.as_mut()
                {
                    apply_secure_chain_offset_probe(sc, probe);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn toggle_secure_chain_lite(&mut self, cx: &mut Context<Self>) {
        if let Some(modal) = self.modal.as_mut()
            && let ModalPreviewState::Ready(preview) = &mut modal.state
            && let Some(sc) = preview.secure_chain.as_ref()
        {
            let next_lite = !sc.lite;
            set_secure_chain_preview_lite(preview, next_lite);
            cx.notify();
        }
    }

    /// Invoked ONLY from the confirmation modal's confirmed button after
    /// Dry-Run review and explicit risk acknowledgement (or typed `DEPLOY`
    /// plus all prerequisites satisfied for Secure-Chain).
    fn execute_modal(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = self.modal.take() else {
            return;
        };
        if !can_execute_confirm_modal(&modal, self.busy_label.is_some()) {
            self.modal = Some(modal);
            return;
        }
        let sc_exec_args = if modal.action == MutatingAction::DeploySecureChainAndReboot {
            match prepare_secure_chain_modal_execute(&modal, self.busy_label.is_some()) {
                Ok(args) => Some(args),
                Err(_) => {
                    self.modal = Some(modal);
                    return;
                }
            }
        } else {
            None
        };
        let ModalPreviewState::Ready(preview) = modal.state else {
            self.modal = Some(modal);
            return;
        };
        self.offset_probe_generation = self.offset_probe_generation.wrapping_add(1);
        let action = preview.action;
        let feature = preview.feature;
        let sc_lite = sc_exec_args.as_ref().is_some_and(|args| args.lite);

        self.busy_label = Some(match action {
            MutatingAction::DeployAndReboot => {
                format!("Staging embedded ({feature}), installing, scheduling reboot…").into()
            }
            MutatingAction::DeploySecureChainAndReboot if sc_lite => {
                format!("Executing Secure-Chain Lite ({feature}): ib-install --lite, HVA, reboot…")
                    .into()
            }
            MutatingAction::DeploySecureChainAndReboot => {
                format!("Executing Secure-Chain ({feature}): tcg-dump, ib-install, HVA, reboot…")
                    .into()
            }
            MutatingAction::Revert => "Reverting clean-BCD entry…".into(),
        });
        self.push_line(
            LineKind::System,
            format!(
                "[execute] Starting {}{} ({feature})…",
                action.title(),
                if sc_lite { " [Lite]" } else { "" }
            ),
        );
        cx.notify();

        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    if action == MutatingAction::DeploySecureChainAndReboot {
                        let Some(args) = sc_exec_args else {
                            return Err("missing Secure-Chain execution arguments".to_string());
                        };
                        execute_secure_chain_confirmed_embedded_with_profile(
                            &args.dist_dir,
                            &EMBEDDED_ARTIFACTS,
                            &args.feature,
                            args.setup_offset,
                            args.lite,
                            true,
                        )
                    } else {
                        execute_confirmed_embedded(action, &EMBEDDED_ARTIFACTS, &feature)
                    }
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.busy_label = None;
                match res {
                    Ok(outcome) => {
                        view.push_line(LineKind::Success, format!("[ok] {}", outcome.summary));
                        for cmd in outcome.commands {
                            view.push_line(LineKind::System, format!("  $ {cmd}"));
                        }
                    }
                    Err(err) => {
                        view.push_line(
                            LineKind::Error,
                            format!("[error] {} failed: {err}", action.title()),
                        );
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    // ── Embedded Usermode REPL ──────────────────────────────────────────────

    fn start_repl(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.repl.is_some() {
            return;
        }
        match ReplSession::spawn_with_embedded(&self.port_root, Some(&EMBEDDED_ARTIFACTS)) {
            Ok(session) => {
                let pid = session.pid();
                let exe = session.exe_path().display().to_string();
                self.repl_generation = self.repl_generation.wrapping_add(1);
                let generation = self.repl_generation;
                self.repl = Some(session);
                self.repl_ready = false;
                self.push_line(
                    LineKind::Success,
                    format!("[repl] Started pid={pid} ({exe})"),
                );
                window.focus(&self.input_focus);
                self.spawn_repl_pump(generation, cx);
            }
            Err(err) => {
                self.push_line(LineKind::Error, format!("[repl] {err}"));
            }
        }
        cx.notify();
    }

    fn stop_repl(&mut self, cx: &mut Context<Self>) {
        let Some(session) = self.repl.take() else {
            return;
        };
        self.repl_generation = self.repl_generation.wrapping_add(1);
        self.repl_ready = false;
        self.push_line(LineKind::System, "[repl] Stopping hyper-v-rs.exe…");
        cx.notify();

        cx.spawn(async move |this, cx| {
            let msg = cx
                .background_executor()
                .spawn(async move { session.stop_and_reap() })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.push_line(LineKind::System, format!("[repl] {msg}"));
                cx.notify();
            });
        })
        .detach();
    }

    fn spawn_repl_pump(&self, generation: u64, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(REPL_POLL_INTERVAL).await;

                let keep_going = this
                    .update(cx, |view, cx| {
                        if view.repl_generation != generation {
                            return false;
                        }
                        let Some(session) = view.repl.as_ref() else {
                            return false;
                        };
                        let (events, closed) = session.drain_events();
                        let had_events = !events.is_empty();

                        for ev in events {
                            match ev {
                                ReplEvent::Stdout(line) => view.push_line(LineKind::Stdout, line),
                                ReplEvent::Stderr(line) => view.push_line(LineKind::Stderr, line),
                                ReplEvent::Ready => {
                                    if !view.repl_ready {
                                        view.repl_ready = true;
                                    }
                                }
                            }
                        }

                        if closed {
                            let status_msg = view
                                .repl
                                .as_mut()
                                .and_then(ReplSession::try_exit_status)
                                .unwrap_or_else(|| "closed".to_string());
                            view.repl = None;
                            view.repl_ready = false;
                            view.push_line(
                                LineKind::System,
                                format!("[repl] Process exited ({status_msg})."),
                            );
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

    fn submit_repl_input(&mut self, cx: &mut Context<Self>) {
        let cmd = self.input_text.trim_end_matches(['\r', '\n']).to_string();
        self.input_text.clear();
        self.input_cursor = 0;
        self.history_index = None;
        self.history_draft.clear();

        if cmd.trim().is_empty() {
            cx.notify();
            return;
        }

        if self.history.last().map(String::as_str) != Some(cmd.as_str()) {
            self.history.push(cmd.clone());
        }

        self.push_line(LineKind::Input, format!("> {cmd}"));

        let Some(session) = self.repl.as_mut() else {
            self.push_line(LineKind::Error, "[repl] Not running. Click Start first.");
            cx.notify();
            return;
        };

        if let Err(err) = session.send_line(&cmd) {
            self.push_line(LineKind::Error, format!("[repl] {err}"));
        }
        cx.notify();
    }

    fn on_input_key_down(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.modal.is_some() {
            return;
        }

        let ks = &event.keystroke;
        let mods = ks.modifiers;

        if mods.control && !mods.alt {
            match ks.key.to_ascii_lowercase().as_str() {
                "v" => {
                    if let Some(item) = cx.read_from_clipboard()
                        && let Some(text) = item.text()
                    {
                        let single_line = text
                            .lines()
                            .next()
                            .unwrap_or("")
                            .replace(['\r', '\n'], "");
                        self.insert_str_at_cursor(&single_line);
                        cx.notify();
                    }
                    return;
                }
                "u" => {
                    self.input_text.clear();
                    self.input_cursor = 0;
                    self.history_index = None;
                    cx.notify();
                    return;
                }
                "l" => {
                    self.repl_lines.clear();
                    cx.notify();
                    return;
                }
                _ => return,
            }
        }

        if mods.alt || mods.platform {
            return;
        }

        match ks.key.as_str() {
            "enter" => {
                self.submit_repl_input(cx);
            }
            "backspace" => {
                if self.input_cursor > 0 {
                    let prev = prev_char_boundary(&self.input_text, self.input_cursor);
                    self.input_text.drain(prev..self.input_cursor);
                    self.input_cursor = prev;
                    self.history_index = None;
                    cx.notify();
                }
            }
            "delete" => {
                if self.input_cursor < self.input_text.len() {
                    let next = next_char_boundary(&self.input_text, self.input_cursor);
                    self.input_text.drain(self.input_cursor..next);
                    self.history_index = None;
                    cx.notify();
                }
            }
            "left" => {
                if self.input_cursor > 0 {
                    self.input_cursor = prev_char_boundary(&self.input_text, self.input_cursor);
                    cx.notify();
                }
            }
            "right" => {
                if self.input_cursor < self.input_text.len() {
                    self.input_cursor = next_char_boundary(&self.input_text, self.input_cursor);
                    cx.notify();
                }
            }
            "home" => {
                self.input_cursor = 0;
                cx.notify();
            }
            "end" => {
                self.input_cursor = self.input_text.len();
                cx.notify();
            }
            "up" => {
                self.history_up();
                cx.notify();
            }
            "down" => {
                self.history_down();
                cx.notify();
            }
            "escape" | "tab" => {}
            _ => {
                if let Some(ch) = ks.key_char.as_deref() {
                    if !ch.is_empty() && !ch.chars().any(char::is_control) {
                        self.insert_str_at_cursor(ch);
                        cx.notify();
                    }
                } else if ks.key == "space" {
                    self.insert_str_at_cursor(" ");
                    cx.notify();
                }
            }
        }
    }

    fn insert_str_at_cursor(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        self.input_text.insert_str(self.input_cursor, s);
        self.input_cursor += s.len();
        self.history_index = None;
    }

    fn history_up(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let next_idx = match self.history_index {
            None => {
                self.history_draft = self.input_text.clone();
                self.history.len() - 1
            }
            Some(0) => 0,
            Some(idx) => idx - 1,
        };
        self.history_index = Some(next_idx);
        self.input_text = self.history[next_idx].clone();
        self.input_cursor = self.input_text.len();
    }

    fn history_down(&mut self) {
        let Some(idx) = self.history_index else {
            return;
        };
        if idx + 1 < self.history.len() {
            let next_idx = idx + 1;
            self.history_index = Some(next_idx);
            self.input_text = self.history[next_idx].clone();
            self.input_cursor = self.input_text.len();
        } else {
            self.history_index = None;
            self.input_text = std::mem::take(&mut self.history_draft);
            self.input_cursor = self.input_text.len();
        }
    }

    // ── View Rendering ──────────────────────────────────────────────────────

    /// 1) Top: Compact status header bar with inline indicator and refresh control.
    fn render_status_hero(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (pill_tone, title_text, subline) = match &self.probe_state {
            ProbeState::Live { subline } => (Tone::Success, "Live", subline.clone()),
            ProbeState::NotLoaded { subline } => (Tone::Warning, "Not loaded", subline.clone()),
            ProbeState::Probing => (
                Tone::Info,
                "Probing…",
                "hyper-v-rs.exe --check".to_string(),
            ),
            ProbeState::Unknown => (
                Tone::Neutral,
                "Not probed",
                "Run Probe (--check)".to_string(),
            ),
        };

        let busy = self.busy_label.is_some();

        SectionCard::new().compact(true).child(
            div()
                .w_full()
                .min_w_0()
                .flex()
                .flex_row()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(theme::space::md())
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
                                .child("hyper-v-rs"),
                        )
                        .child(div().w(px(1.0)).h(px(14.0)).bg(theme::border_hairline()))
                        .child(StatusPill::new(title_text, pill_tone).size(StatusPillSize::Sm))
                        .child(
                            div()
                                .min_w_0()
                                .flex_1()
                                .font_family(theme::FONT_MONO)
                                .text_size(theme::type_scale::caption())
                                .text_color(theme::text_muted())
                                .child(subline),
                        ),
                )
                .child(
                    UiButton::new("btn-refresh", "Refresh")
                        .secondary()
                        .xs()
                        .loading(busy)
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.busy_label.is_none() {
                                this.refresh_host(cx);
                            }
                        })),
                ),
        )
    }

    /// 2) Compact single row of small dot-indicators (CPU, Hyper-V, Secure Boot, Signatures, Admin, Integrity).
    fn render_indicators_row(&self) -> impl IntoElement {
        let (cpu_dot, cpu_val) = match &self.status {
            Some(st) => (theme::accent(), st.arch_feature.clone()),
            None => (theme::status_grey_dot(), "…".to_string()),
        };

        let (hv_dot, hv_val) = match &self.status {
            Some(st) if st.hypervisor_present || st.hyper_v_installed => {
                (theme::status_green_dot(), "on".to_string())
            }
            Some(_) => (theme::status_amber_dot(), "off".to_string()),
            None => (theme::status_grey_dot(), "…".to_string()),
        };

        let (sb_dot, sb_val, sb_color) = match self.status.as_ref().and_then(|s| s.secure_boot) {
            Some(true) => (
                theme::status_red_dot(),
                "ON".to_string(),
                theme::status_red_text(),
            ),
            Some(false) => (
                theme::status_green_dot(),
                "off".to_string(),
                theme::text_primary(),
            ),
            None if self.status.is_some() => (
                theme::status_amber_dot(),
                "unknown".to_string(),
                theme::status_amber_text(),
            ),
            None => (
                theme::status_grey_dot(),
                "…".to_string(),
                theme::text_secondary(),
            ),
        };

        let sig_total = self.signatures.len();
        let sig_ok = self.signatures.iter().filter(|s| s.ok).count();
        let (sig_dot, sig_val) = if sig_total == 0 {
            (theme::status_grey_dot(), "…".to_string())
        } else if sig_ok == sig_total {
            (theme::status_green_dot(), format!("{sig_ok}/{sig_total}"))
        } else {
            (theme::status_red_dot(), format!("{sig_ok}/{sig_total}"))
        };

        let (admin_dot, admin_val) = match &self.status {
            Some(st) if st.is_elevated => (theme::status_green_dot(), "elevated".to_string()),
            Some(_) => (theme::status_amber_dot(), "standard".to_string()),
            None => (theme::status_grey_dot(), "…".to_string()),
        };

        let (il_dot, il_val, il_color) = integrity_indicator_state(self.status.as_ref());

        IndicatorStrip::new([
            IndicatorItem::new("CPU", cpu_val, Tone::Info)
                .monospace(true)
                .colors(cpu_dot, theme::text_primary()),
            IndicatorItem::new("Hyper-V", hv_val, Tone::Neutral)
                .colors(hv_dot, theme::text_primary()),
            IndicatorItem::new("Secure Boot", sb_val, Tone::Neutral)
                .colors(sb_dot, sb_color),
            IndicatorItem::new("Signatures", sig_val, Tone::Neutral)
                .monospace(true)
                .colors(sig_dot, theme::text_primary()),
            IndicatorItem::new("Admin", admin_val, Tone::Neutral)
                .colors(admin_dot, theme::text_primary()),
            IndicatorItem::new("Integrity", il_val, Tone::Neutral)
                .colors(il_dot, il_color),
        ])
    }

    /// 3) Primary action bar: Deploy & Reboot (primary), Deploy Secure-Chain & Reboot (outline),
    /// Revert (secondary), and compact right-aligned status pill.
    fn render_action_row(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.busy_label.is_some();
        let secure_boot_on = self
            .status
            .as_ref()
            .and_then(|s| s.secure_boot)
            .unwrap_or(false);
        let arch = self.arch_feature();

        let status_note = if let Some(label) = &self.busy_label {
            StatusPill::loading(label.clone())
                .size(StatusPillSize::Sm)
                .inline(true)
                .into_any_element()
        } else if secure_boot_on {
            StatusPill::error("Secure Boot ON — disable in UEFI")
                .size(StatusPillSize::Sm)
                .into_any_element()
        } else {
            div()
                .text_size(theme::type_scale::caption())
                .text_color(theme::text_muted())
                .child(format!("Target: {arch} · Dry-Run gated"))
                .into_any_element()
        };

        div()
            .w_full()
            .flex()
            .flex_row()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(theme::space::md())
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .items_center()
                    .gap(theme::space::sm())
                    .child(
                        UiButton::new("btn-deploy-reboot", "Deploy & Reboot")
                            .primary()
                            .md()
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_confirm_modal(
                                    MutatingAction::DeployAndReboot,
                                    window,
                                    cx,
                                );
                            })),
                    )
                    .child(
                        UiButton::new("btn-deploy-secure-chain", "Deploy Secure-Chain & Reboot")
                            .outline()
                            .md()
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_confirm_modal(
                                    MutatingAction::DeploySecureChainAndReboot,
                                    window,
                                    cx,
                                );
                            })),
                    )
                    .child(
                        UiButton::new("btn-revert", "Revert")
                            .secondary()
                            .md()
                            .disabled(busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_confirm_modal(MutatingAction::Revert, window, cx);
                            })),
                    ),
            )
            .child(status_note)
    }

    /// 4) Bottom: Embedded usermode REPL card with toolbar, scrollback well, and command input.
    fn render_repl_panel(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let running = self.repl.is_some();
        let probing = matches!(self.probe_state, ProbeState::Probing);
        let input_focused = self.input_focus.is_focused(window);

        let (badge_tone, badge_text) = if running {
            (
                Tone::Success,
                if self.repl_ready { "ready" } else { "running" },
            )
        } else {
            (Tone::Neutral, "stopped")
        };

        let cursor = self.input_cursor.min(self.input_text.len());
        let before = self.input_text[..cursor].to_string();
        let after = self.input_text[cursor..].to_string();
        let is_empty = self.input_text.is_empty();

        let toolbar = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(theme::space::xs())
            .child(
                UiButton::new("btn-probe", "Probe (--check)")
                    .secondary()
                    .xs()
                    .loading(probing)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.run_probe(cx);
                    })),
            )
            .child(if running {
                UiButton::new("btn-repl-stop", "Stop")
                    .danger()
                    .xs()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.stop_repl(cx);
                    }))
            } else {
                UiButton::new("btn-repl-start", "Start")
                    .secondary()
                    .xs()
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.start_repl(window, cx);
                    }))
            })
            .child(
                UiButton::new("btn-repl-clear", "Clear")
                    .ghost()
                    .xs()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.repl_lines.clear();
                        cx.notify();
                    })),
            );

        SectionCard::new()
            .title("Usermode REPL")
            .header_badge(
                StatusPill::new(badge_text, badge_tone)
                    .size(StatusPillSize::Sm)
                    .outline(true),
            )
            .header_actions(toolbar)
            .compact(true)
            .flex_grow(true)
            // Scrollback area
            .child(
                div()
                    .id("repl-scrollback")
                    .flex_1()
                    .min_h(px(160.0))
                    .w_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.repl_scroll)
                    .rounded(theme::radius::md())
                    .bg(theme::glass_console())
                    .border_1()
                    .border_color(theme::border_hairline())
                    .px(px(10.0))
                    .py(px(8.0))
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .font_family(theme::FONT_MONO)
                    .text_size(theme::type_scale::label())
                    .children(self.repl_lines.iter().map(|line| {
                        let color = match line.kind {
                            LineKind::Stdout => theme::text_primary(),
                            LineKind::Stderr => theme::status_red_text(),
                            LineKind::Input => theme::accent(),
                            LineKind::System => theme::text_muted(),
                            LineKind::Success => theme::status_green_text(),
                            LineKind::Error => theme::status_red_text(),
                        };
                        div()
                            .w_full()
                            .text_color(color)
                            .child(if line.text.is_empty() {
                                " ".to_string()
                            } else {
                                line.text.clone()
                            })
                    })),
            )
            // Single-line command input row (GPUI Kit Input pattern)
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(theme::space::sm())
                    .child(
                        div()
                            .id("repl-input")
                            .flex_1()
                            .h(px(30.0))
                            .px(px(10.0))
                            .rounded(theme::radius::md())
                            .bg(theme::glass_input())
                            .border_1()
                            .border_color(if input_focused {
                                theme::focus_ring()
                            } else {
                                theme::border_hairline()
                            })
                            .when(input_focused, |s| s.shadow(theme::focus_shadow()))
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(theme::space::sm())
                            .overflow_x_hidden()
                            .cursor_text()
                            .track_focus(&self.input_focus)
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    window.focus(&this.input_focus);
                                    cx.notify();
                                }),
                            )
                            .on_key_down(cx.listener(Self::on_input_key_down))
                            .child(
                                div()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(theme::type_scale::label())
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(theme::accent())
                                    .child(">"),
                            )
                            .child(if is_empty && !input_focused {
                                div()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(theme::type_scale::label())
                                    .text_color(theme::text_muted())
                                    .child("Command (lkm, gva, gvat, akh, exit)…")
                                    .into_any_element()
                            } else {
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(theme::type_scale::label())
                                    .text_color(theme::text_primary())
                                    .child(before)
                                    .when(input_focused, |s| {
                                        s.child(div().w(px(1.5)).h(px(13.0)).bg(theme::accent()))
                                    })
                                    .child(after)
                                    .when(is_empty && input_focused, |s| {
                                        s.child(
                                            div()
                                                .pl_1p5()
                                                .text_color(theme::text_muted())
                                                .child("lkm · gva · gvat · akh"),
                                        )
                                    })
                                    .into_any_element()
                            }),
                    )
                    .child(
                        UiButton::new("btn-repl-send", "Send")
                            .secondary()
                            .sm()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.submit_repl_input(cx);
                            })),
                    ),
            )
    }

    /// Lightweight modal state displayed while the background Dry-Run preview
    /// is running (`Checking`) or if preview generation returned an error
    /// (`Failed`). Cancel remains active; Confirm stays disabled and gated.
    fn render_pending_confirm_modal(
        &self,
        modal: &ConfirmModal,
        error: Option<&str>,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let action = modal.action;
        let is_failed = error.is_some();
        let (badge_tone, badge_label) = if is_failed {
            (Tone::Error, "FAILED")
        } else {
            (Tone::Warning, "CHECKING…")
        };

        div()
            .id("modal-backdrop")
            .absolute()
            .inset_0()
            .bg(theme::modal_backdrop())
            .flex()
            .items_center()
            .justify_center()
            .p(theme::space::lg())
            .child(
                div()
                    .w(px(620.0))
                    .max_h(px(540.0))
                    .rounded(theme::radius::lg())
                    .bg(theme::glass_modal())
                    .border_1()
                    .border_color(theme::border_glass_strong())
                    .shadow(theme::modal_shadow())
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    // Dialog header
                    .child(
                        div()
                            .w_full()
                            .bg(theme::glass_panel())
                            .border_b_1()
                            .border_color(theme::border_hairline())
                            .px(px(16.0))
                            .py(px(10.0))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap(theme::space::sm())
                            .child(
                                div()
                                    .text_size(theme::type_scale::subheading())
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .child(format!("{} ({})", action.title(), modal.feature)),
                            )
                            .child(StatusPill::new(badge_label, badge_tone).size(StatusPillSize::Sm)),
                    )
                    // Dialog body
                    .child(
                        div()
                            .p(px(16.0))
                            .child(if let Some(err) = error {
                                UiAlert::error(err.to_string())
                                    .title("Dry-Run preview failed")
                                    .into_any_element()
                            } else {
                                UiAlert::info(
                                    "Running read-only dry-run plan. No ESP, BCD, or NVRAM changes.",
                                )
                                .title("Checking prerequisites…")
                                .into_any_element()
                            }),
                    )
                    // Dialog footer
                    .child(
                        div()
                            .w_full()
                            .bg(theme::glass_panel())
                            .border_t_1()
                            .border_color(theme::border_hairline())
                            .px(px(16.0))
                            .py(px(10.0))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap(theme::space::sm())
                            .child(
                                div()
                                    .text_size(theme::type_scale::caption())
                                    .text_color(theme::text_muted())
                                    .child("Esc to cancel"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(theme::space::sm())
                                    .child(
                                        UiButton::new("modal-cancel", "Cancel")
                                            .secondary()
                                            .md()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                if let Some(m) = this.modal.take() {
                                                    this.modal_generation =
                                                        this.modal_generation.wrapping_add(1);
                                                    this.push_line(
                                                        LineKind::System,
                                                        format!(
                                                            "[dry-run] Cancelled {} (no changes).",
                                                            m.action.title()
                                                        ),
                                                    );
                                                    cx.notify();
                                                }
                                            })),
                                    )
                                    .child(
                                        UiButton::new("modal-confirm", action.confirm_label())
                                            .danger_solid()
                                            .md()
                                            .disabled(true),
                                    ),
                            ),
                    ),
            )
    }

    /// Confirmation modal gating `ExecMode::Execute` behind Dry-Run preview + acknowledgement.
    fn render_confirm_modal(
        &self,
        modal: &ConfirmModal,
        preview: &DryRunPreview,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let action = preview.action;
        let secure_boot = self.status.as_ref().and_then(|s| s.secure_boot);
        let is_elevated = self.status.as_ref().is_some_and(|s| s.is_elevated);
        let can_execute = can_execute_confirm_modal(modal, self.busy_label.is_some());

        let sb_alert = match secure_boot {
            Some(true) => UiAlert::error(format!(
                "Secure Boot ON — blocks unsigned {LOADER_REL_PATH}. Disable in UEFI."
            ))
            .compact(true),
            Some(false) => {
                UiAlert::success("Secure Boot OFF — ready for unsigned loader.").compact(true)
            }
            None => UiAlert::warning("Secure Boot unknown — verify OFF in UEFI before rebooting.")
                .compact(true),
        };

        let mut notes = preview.notes.clone();
        if !is_elevated {
            notes.push("Not elevated — run as Administrator before Execute.".to_string());
        }

        div()
            .id("modal-backdrop")
            .absolute()
            .inset_0()
            .bg(theme::modal_backdrop())
            .flex()
            .items_center()
            .justify_center()
            .p(theme::space::lg())
            .child(
                div()
                    .w(px(640.0))
                    .max_h(px(560.0))
                    .rounded(theme::radius::lg())
                    .bg(theme::glass_modal())
                    .border_1()
                    .border_color(theme::border_glass_strong())
                    .shadow(theme::modal_shadow())
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    // Dialog header
                    .child(
                        div()
                            .w_full()
                            .bg(theme::glass_panel())
                            .border_b_1()
                            .border_color(theme::border_hairline())
                            .px(px(16.0))
                            .py(px(10.0))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap(theme::space::sm())
                            .child(
                                div()
                                    .text_size(theme::type_scale::subheading())
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .child(format!("{} ({})", action.title(), preview.feature)),
                            )
                            .child(StatusPill::warning("DRY-RUN").size(StatusPillSize::Sm)),
                    )
                    // Dialog body
                    .child(
                        div()
                            .id("modal-confirm-scroll-body")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .p(px(16.0))
                            .flex()
                            .flex_col()
                            .gap(theme::space::sm())
                            .child(UiAlert::warning(action.risk_summary()))
                            .child(sb_alert)
                            .when(!notes.is_empty(), |this| {
                                this.child(
                                    div()
                                        .px(px(10.0))
                                        .py(px(7.0))
                                        .rounded(theme::radius::md())
                                        .bg(theme::glass_surface())
                                        .border_1()
                                        .border_color(theme::border_hairline())
                                        .flex()
                                        .flex_col()
                                        .gap(px(3.0))
                                        .children(notes.into_iter().map(|n| {
                                            div()
                                                .text_size(theme::type_scale::caption())
                                                .text_color(theme::status_amber_text())
                                                .child(format!("• {n}"))
                                        })),
                                )
                            })
                            .child(
                                div()
                                    .id("modal-dryrun-commands")
                                    .max_h(px(160.0))
                                    .overflow_y_scroll()
                                    .px(px(10.0))
                                    .py(px(8.0))
                                    .rounded(theme::radius::md())
                                    .bg(theme::glass_console())
                                    .border_1()
                                    .border_color(theme::border_hairline())
                                    .flex()
                                    .flex_col()
                                    .gap(px(3.0))
                                    .font_family(theme::FONT_MONO)
                                    .text_size(theme::type_scale::caption())
                                    .text_color(theme::text_primary())
                                    .children(preview.commands.iter().enumerate().map(|(i, cmd)| {
                                        div().child(format!("{:>2}. {cmd}", i + 1))
                                    })),
                            )
                            .child(
                                div()
                                    .id("modal-ack")
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(theme::space::sm())
                                    .px(px(10.0))
                                    .py(px(8.0))
                                    .rounded(theme::radius::md())
                                    .bg(if modal.risk_acknowledged {
                                        theme::accent_soft_bg()
                                    } else {
                                        theme::glass_surface()
                                    })
                                    .border_1()
                                    .border_color(if modal.risk_acknowledged {
                                        theme::accent_border()
                                    } else {
                                        theme::border_hairline()
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(m) = &mut this.modal {
                                            m.risk_acknowledged = !m.risk_acknowledged;
                                            cx.notify();
                                        }
                                    }))
                                    .child(
                                        div()
                                            .w(px(15.0))
                                            .h(px(15.0))
                                            .flex_shrink_0()
                                            .rounded(theme::radius::xs())
                                            .border_1()
                                            .border_color(if modal.risk_acknowledged {
                                                theme::accent()
                                            } else {
                                                theme::border_glass_strong()
                                            })
                                            .bg(if modal.risk_acknowledged {
                                                theme::accent_glass_fill()
                                            } else {
                                                theme::glass_console()
                                            })
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .text_size(theme::type_scale::caption())
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(theme::text_on_accent())
                                            .child(if modal.risk_acknowledged { "✓" } else { "" }),
                                    )
                                    .child(
                                        div()
                                            .text_size(theme::type_scale::label())
                                            .text_color(theme::text_primary())
                                            .child(
                                                "Reviewed dry-run plan, accept one-shot boot risks, and confirmed Secure Boot is OFF.",
                                            ),
                                    ),
                            ),
                    )
                    // Dialog footer
                    .child(
                        div()
                            .w_full()
                            .bg(theme::glass_panel())
                            .border_t_1()
                            .border_color(theme::border_hairline())
                            .px(px(16.0))
                            .py(px(10.0))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap(theme::space::sm())
                            .child(
                                div()
                                    .text_size(theme::type_scale::caption())
                                    .text_color(theme::text_muted())
                                    .child("Esc to cancel"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(theme::space::sm())
                                    .child(
                                        UiButton::new("modal-cancel", "Cancel")
                                            .secondary()
                                            .md()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                if let Some(m) = this.modal.take() {
                                                    this.modal_generation =
                                                        this.modal_generation.wrapping_add(1);
                                                    this.push_line(
                                                        LineKind::System,
                                                        format!(
                                                            "[dry-run] Cancelled {} (no changes).",
                                                            m.action.title()
                                                        ),
                                                    );
                                                    cx.notify();
                                                }
                                            })),
                                    )
                                    .child(
                                        UiButton::new("modal-confirm", action.confirm_label())
                                            .danger_solid()
                                            .md()
                                            .disabled(!can_execute)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.execute_modal(cx);
                                            })),
                                    ),
                            ),
                    ),
            )
    }

    /// Confirmation modal dedicated to Secure-Chain deployment: shows detected
    /// prerequisite states, ordered dry-run plan, reboot + one-time MokManager
    /// firmware-screen enrollment notice (with password), and requires typing
    /// `DEPLOY` (plus zero missing prerequisites) before arming Execute.
    fn render_secure_chain_confirm_modal(
        &self,
        modal: &ConfirmModal,
        preview: &DryRunPreview,
        sc: &SecureChainPreviewInfo,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let action = preview.action;
        let prereqs_ok = sc.missing_gates.is_empty();
        let typed_ok = modal.typed_confirm == SECURE_CHAIN_CONFIRM_PHRASE;
        let can_execute = can_execute_confirm_modal(modal, self.busy_label.is_some());
        let confirm_focused = self.modal_confirm_focus.is_focused(window);
        let offset_focused = self.modal_offset_focus.is_focused(window);
        let offset_valid_byte = sc.is_offset_ready_for_execute();
        let offset_parse_err = sc.parsed_offset.as_ref().err().cloned();
        let can_verify_offset = !sc.lite && sc.parsed_offset.is_ok();
        let prereq_rows = secure_chain_prereq_rows(sc);
        let prereq_total = prereq_rows.len();

        let mok_notice_body = if sc.lite {
            format!(
                "Enroll in MokManager (mmx64.efi) on next boot with \"{}\" (or \\ib-mok.der). Lite (0x{LITE_PROFILE_SENTINEL:X}): Setup untouched, measured-boot not preserved.",
                sc.mok_password
            )
        } else {
            match sc.parsed_offset {
                Ok(offset) => format!(
                    "Enroll in MokManager (mmx64.efi) on next boot with password \"{}\" (Setup offset 0x{offset:X}).",
                    sc.mok_password
                ),
                Err(_) => format!(
                    "Enroll in MokManager (mmx64.efi) on next boot with password \"{}\" (enter a valid Setup offset first).",
                    sc.mok_password
                ),
            }
        };

        div()
            .id("modal-backdrop")
            .absolute()
            .inset_0()
            .bg(theme::modal_backdrop())
            .flex()
            .items_center()
            .justify_center()
            .p(theme::space::md())
            .child(
                div()
                    .id("modal-sc-card")
                    .w(px(700.0))
                    .max_h_full()
                    .rounded(theme::radius::lg())
                    .bg(theme::glass_modal())
                    .border_1()
                    .border_color(theme::border_glass_strong())
                    .shadow(theme::modal_shadow())
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    // Dialog header
                    .child(
                        div()
                            .w_full()
                            .bg(theme::glass_panel())
                            .border_b_1()
                            .border_color(theme::border_hairline())
                            .px(px(16.0))
                            .py(px(10.0))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap(theme::space::sm())
                            .child(
                                div()
                                    .text_size(theme::type_scale::subheading())
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme::text_primary())
                                    .child(format!("{} ({})", action.title(), preview.feature)),
                            )
                            .child(
                                StatusPill::warning(if sc.lite {
                                    "LITE DRY-RUN"
                                } else {
                                    "DRY-RUN"
                                })
                                .size(StatusPillSize::Sm),
                            ),
                    )
                    // Scrollable dialog body
                    .child(
                        div()
                            .id("modal-sc-scroll-body")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .px(px(16.0))
                            .py(px(12.0))
                            .flex()
                            .flex_col()
                            .gap(theme::space::sm())
                            // Lite compatibility profile toggle (GPUI Kit Switch pattern)
                            .child(
                                UiSwitch::new("modal-sc-lite-toggle")
                                    .checked(sc.lite)
                                    .label("Lite profile")
                                    .description("Skip AMI Setup & measured-boot preservation")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_secure_chain_lite(cx);
                                    })),
                            )
                            // Editable AMI Setup NVRAM byte offset input (hex 0x.. or decimal)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(theme::space::xs())
                                    .child(
                                        div()
                                            .flex()
                                            .flex_row()
                                            .flex_wrap()
                                            .items_center()
                                            .gap(theme::space::sm())
                                            .child(
                                                div()
                                                    .text_size(theme::type_scale::label())
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(if sc.lite {
                                                        theme::text_muted()
                                                    } else {
                                                        theme::text_primary()
                                                    })
                                                    .child("AMI Setup offset"),
                                            )
                                            .child(
                                                div()
                                                    .id("modal-sc-offset")
                                                    .w(px(136.0))
                                                    .h(px(28.0))
                                                    .px(px(8.0))
                                                    .rounded(theme::radius::sm())
                                                    .bg(theme::glass_input())
                                                    .border_1()
                                                    .border_color(if sc.lite {
                                                        theme::border_subtle()
                                                    } else if offset_parse_err.is_some()
                                                        || (!offset_valid_byte
                                                            && !matches!(
                                                                sc.setup_byte_probe,
                                                                SetupOffsetProbeState::Probing { .. }
                                                            ))
                                                    {
                                                        theme::status_red_border()
                                                    } else if offset_valid_byte {
                                                        theme::status_green_border()
                                                    } else if offset_focused {
                                                        theme::focus_ring()
                                                    } else {
                                                        theme::border_glass_strong()
                                                    })
                                                    .when(!sc.lite && offset_focused, |s| {
                                                        s.shadow(theme::focus_shadow())
                                                    })
                                                    .flex()
                                                    .flex_row()
                                                    .items_center()
                                                    .when(!sc.lite, |s| {
                                                        s.cursor_text()
                                                            .track_focus(&self.modal_offset_focus)
                                                            .on_mouse_down(
                                                                MouseButton::Left,
                                                                cx.listener(|this, _, window, cx| {
                                                                    window.focus(
                                                                        &this.modal_offset_focus,
                                                                    );
                                                                    cx.notify();
                                                                }),
                                                            )
                                                            .on_key_down(cx.listener(
                                                                Self::on_modal_offset_key_down,
                                                            ))
                                                    })
                                                    .when(sc.lite, |s| s.opacity(0.55))
                                                    .child(if sc.lite {
                                                        div()
                                                            .font_family(theme::FONT_MONO)
                                                            .text_size(theme::type_scale::label())
                                                            .text_color(theme::text_muted())
                                                            .child(format!(
                                                                "0x{LITE_PROFILE_SENTINEL:X} (lite)"
                                                            ))
                                                            .into_any_element()
                                                    } else if sc.offset_input.is_empty() {
                                                        div()
                                                            .font_family(theme::FONT_MONO)
                                                            .text_size(theme::type_scale::label())
                                                            .text_color(theme::text_muted())
                                                            .child("0x1F")
                                                            .into_any_element()
                                                    } else {
                                                        div()
                                                            .flex()
                                                            .flex_row()
                                                            .items_center()
                                                            .font_family(theme::FONT_MONO)
                                                            .text_size(theme::type_scale::label())
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(if offset_parse_err
                                                                .is_some()
                                                            {
                                                                theme::status_red_text()
                                                            } else if offset_valid_byte {
                                                                theme::status_green_text()
                                                            } else {
                                                                theme::text_primary()
                                                            })
                                                            .child(sc.offset_input.clone())
                                                            .when(offset_focused, |s| {
                                                                s.child(
                                                                    div()
                                                                        .w(px(1.5))
                                                                        .h(px(12.0))
                                                                        .ml_0p5()
                                                                        .bg(theme::accent()),
                                                                )
                                                            })
                                                            .into_any_element()
                                                    }),
                                            )
                                            .child(
                                                UiButton::new("modal-sc-offset-verify", "Verify")
                                                    .secondary()
                                                    .xs()
                                                    .disabled(!can_verify_offset)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.trigger_setup_offset_reprobe(cx);
                                                    })),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w(px(140.0))
                                                    .text_size(theme::type_scale::caption())
                                                    .text_color(theme::text_muted())
                                                    .child(if sc.lite {
                                                        "Skipped in Lite"
                                                    } else {
                                                        "Hex/dec · expects 0x02 (TCG 2.0) or 0x01 (1.2)"
                                                    }),
                                            ),
                                    )
                                    .when(!sc.lite && offset_parse_err.is_some(), |this| {
                                        this.child(
                                            div()
                                                .id("modal-sc-offset-error")
                                                .text_size(theme::type_scale::caption())
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(theme::status_red_text())
                                                .child(format!(
                                                    "Invalid offset: {}",
                                                    offset_parse_err.as_deref().unwrap_or("")
                                                )),
                                        )
                                    }),
                            )
                            // Detected prerequisite states (GPUI Kit DescriptionList pattern)
                            .child(
                                div()
                                    .w_full()
                                    .rounded(theme::radius::md())
                                    .bg(theme::glass_console())
                                    .border_1()
                                    .border_color(if prereqs_ok {
                                        theme::status_green_border()
                                    } else {
                                        theme::status_red_border()
                                    })
                                    .overflow_hidden()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .w_full()
                                            .px(px(10.0))
                                            .py(px(6.0))
                                            .bg(theme::glass_surface())
                                            .border_b_1()
                                            .border_color(theme::border_hairline())
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_size(theme::type_scale::caption())
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(theme::text_secondary())
                                                    .child("Prerequisites"),
                                            )
                                            .child(if prereqs_ok {
                                                StatusPill::success("ALL PASS")
                                                    .size(StatusPillSize::Sm)
                                                    .inline(true)
                                            } else {
                                                StatusPill::error("BLOCKED")
                                                    .size(StatusPillSize::Sm)
                                                    .inline(true)
                                            }),
                                    )
                                    .children(prereq_rows.into_iter().enumerate().map(
                                        move |(ix, (label, value, ok))| {
                                            div()
                                                .px(px(10.0))
                                                .py(px(5.0))
                                                .when(ix + 1 < prereq_total, |el| {
                                                    el.border_b_1().border_color(theme::divider())
                                                })
                                                .flex()
                                                .flex_row()
                                                .items_center()
                                                .justify_between()
                                                .gap(theme::space::sm())
                                                .child(
                                                    div()
                                                        .text_size(theme::type_scale::caption())
                                                        .text_color(theme::text_muted())
                                                        .child(label),
                                                )
                                                .child(
                                                    div()
                                                        .flex()
                                                        .flex_row()
                                                        .items_center()
                                                        .gap(theme::space::sm())
                                                        .child(
                                                            div()
                                                                .font_family(theme::FONT_MONO)
                                                                .text_size(
                                                                    theme::type_scale::caption(),
                                                                )
                                                                .text_color(if ok {
                                                                    theme::text_primary()
                                                                } else {
                                                                    theme::status_red_text()
                                                                })
                                                                .child(value),
                                                        )
                                                        .child(
                                                            div()
                                                                .px(px(5.0))
                                                                .py(px(1.0))
                                                                .rounded(theme::radius::xs())
                                                                .bg(if ok {
                                                                    theme::status_green_bg()
                                                                } else {
                                                                    theme::status_red_bg()
                                                                })
                                                                .border_1()
                                                                .border_color(if ok {
                                                                    theme::status_green_border()
                                                                } else {
                                                                    theme::status_red_border()
                                                                })
                                                                .font_family(theme::FONT_MONO)
                                                                .text_size(
                                                                    theme::type_scale::caption(),
                                                                )
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .text_color(if ok {
                                                                    theme::status_green_text()
                                                                } else {
                                                                    theme::status_red_text()
                                                                })
                                                                .child(if ok {
                                                                    "PASS"
                                                                } else {
                                                                    "FAIL"
                                                                }),
                                                        ),
                                                )
                                        },
                                    )),
                            )
                            // Missing prerequisites detail banner (when any are absent)
                            .when(!prereqs_ok, |this| {
                                this.child(
                                    div()
                                        .id("modal-sc-missing")
                                        .max_h(px(76.0))
                                        .overflow_y_scroll()
                                        .px(px(10.0))
                                        .py(px(6.0))
                                        .rounded(theme::radius::md())
                                        .bg(theme::status_red_bg())
                                        .border_1()
                                        .border_color(theme::status_red_border())
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.0))
                                        .children(sc.missing_gates.iter().map(|gap| {
                                            div()
                                                .text_size(theme::type_scale::caption())
                                                .text_color(theme::status_red_text())
                                                .child(format!("• {gap}"))
                                        })),
                                )
                            })
                            // Reboot + one-time MokManager firmware-screen enrollment notice
                            .child(
                                UiAlert::warning(mok_notice_body).title(format!(
                                    "Reboot (5s) · MOK password: {}",
                                    sc.mok_password
                                )),
                            )
                            // Ordered dry-run plan steps
                            .child(
                                div()
                                    .id("modal-sc-dryrun-steps")
                                    .max_h(px(120.0))
                                    .overflow_y_scroll()
                                    .px(px(10.0))
                                    .py(px(7.0))
                                    .rounded(theme::radius::md())
                                    .bg(theme::glass_console())
                                    .border_1()
                                    .border_color(theme::border_hairline())
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.5))
                                    .font_family(theme::FONT_MONO)
                                    .text_size(theme::type_scale::caption())
                                    .text_color(theme::text_primary())
                                    .children(
                                        preview.commands.iter().map(|step| div().child(step.clone())),
                                    ),
                            )
                            // Explicit typed DEPLOY confirmation
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(theme::space::sm())
                                    .child(
                                        div()
                                            .text_size(theme::type_scale::label())
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme::text_primary())
                                            .child(format!("Type {SECURE_CHAIN_CONFIRM_PHRASE}")),
                                    )
                                    .child(
                                        div()
                                            .id("modal-sc-confirm-input")
                                            .flex_1()
                                            .h(px(30.0))
                                            .px(px(10.0))
                                            .rounded(theme::radius::sm())
                                            .bg(theme::glass_input())
                                            .border_1()
                                            .border_color(if typed_ok {
                                                theme::status_green_border()
                                            } else if confirm_focused {
                                                theme::focus_ring()
                                            } else {
                                                theme::border_glass_strong()
                                            })
                                            .when(confirm_focused, |s| {
                                                s.shadow(theme::focus_shadow())
                                            })
                                            .flex()
                                            .flex_row()
                                            .items_center()
                                            .cursor_text()
                                            .track_focus(&self.modal_confirm_focus)
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, window, cx| {
                                                    window.focus(&this.modal_confirm_focus);
                                                    cx.notify();
                                                }),
                                            )
                                            .on_key_down(
                                                cx.listener(Self::on_modal_confirm_key_down),
                                            )
                                            .child(if modal.typed_confirm.is_empty() {
                                                div()
                                                    .flex()
                                                    .flex_row()
                                                    .items_center()
                                                    .font_family(theme::FONT_MONO)
                                                    .text_size(theme::type_scale::label())
                                                    .when(confirm_focused, |s| {
                                                        s.child(
                                                            div()
                                                                .w(px(1.5))
                                                                .h(px(12.0))
                                                                .mr_1()
                                                                .bg(theme::accent()),
                                                        )
                                                    })
                                                    .child(
                                                        div()
                                                            .text_color(theme::text_muted())
                                                            .child(SECURE_CHAIN_CONFIRM_PHRASE),
                                                    )
                                                    .into_any_element()
                                            } else {
                                                div()
                                                    .flex()
                                                    .flex_row()
                                                    .items_center()
                                                    .font_family(theme::FONT_MONO)
                                                    .text_size(theme::type_scale::label())
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(if typed_ok {
                                                        theme::status_green_text()
                                                    } else {
                                                        theme::text_primary()
                                                    })
                                                    .child(modal.typed_confirm.clone())
                                                    .when(confirm_focused, |s| {
                                                        s.child(
                                                            div()
                                                                .w(px(1.5))
                                                                .h(px(12.0))
                                                                .ml_0p5()
                                                                .bg(theme::accent()),
                                                        )
                                                    })
                                                    .into_any_element()
                                            }),
                                    ),
                            ),
                    )
                    // Dialog footer
                    .child(
                        div()
                            .w_full()
                            .bg(theme::glass_panel())
                            .border_t_1()
                            .border_color(theme::border_hairline())
                            .px(px(16.0))
                            .py(px(10.0))
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .gap(theme::space::sm())
                            .child(
                                div()
                                    .text_size(theme::type_scale::caption())
                                    .text_color(theme::text_muted())
                                    .child("Esc to cancel"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(theme::space::sm())
                                    .child(
                                        UiButton::new("modal-sc-cancel", "Cancel")
                                            .secondary()
                                            .md()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                if let Some(m) = this.modal.take() {
                                                    this.modal_generation =
                                                        this.modal_generation.wrapping_add(1);
                                                    this.offset_probe_generation =
                                                        this.offset_probe_generation
                                                            .wrapping_add(1);
                                                    this.push_line(
                                                        LineKind::System,
                                                        format!(
                                                            "[dry-run] Cancelled {} (no changes).",
                                                            m.action.title()
                                                        ),
                                                    );
                                                    cx.notify();
                                                }
                                            })),
                                    )
                                    .child(
                                        UiButton::new("modal-sc-confirm", action.confirm_label())
                                            .danger_solid()
                                            .md()
                                            .disabled(!can_execute)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.execute_modal(cx);
                                            })),
                                    ),
                            ),
                    ),
            )
    }
}

impl Render for LoaderApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .id("loader-root")
            .track_focus(&self.root_focus)
            .on_action(cx.listener(Self::on_dismiss_modal))
            .relative()
            .size_full()
            .bg(theme::bg_canvas())
            .font_family(theme::FONT_SANS)
            .text_color(theme::text_primary())
            .p(theme::space::lg())
            .flex()
            .flex_col()
            .gap(theme::space::md())
            .child(self.render_status_hero(cx))
            .child(self.render_indicators_row())
            .child(self.render_action_row(cx))
            .child(self.render_repl_panel(window, cx))
            .when_some(self.modal.as_ref(), |this, modal| match &modal.state {
                ModalPreviewState::Ready(preview) => {
                    if preview.action == MutatingAction::DeploySecureChainAndReboot
                        && let Some(sc) = preview.secure_chain.as_ref()
                    {
                        this.child(
                            self.render_secure_chain_confirm_modal(modal, preview, sc, window, cx)
                                .into_any_element(),
                        )
                    } else {
                        this.child(
                            self.render_confirm_modal(modal, preview, cx)
                                .into_any_element(),
                        )
                    }
                }
                ModalPreviewState::Checking => this.child(
                    self.render_pending_confirm_modal(modal, None, cx)
                        .into_any_element(),
                ),
                ModalPreviewState::Failed(err) => this.child(
                    self.render_pending_confirm_modal(modal, Some(err.as_str()), cx)
                        .into_any_element(),
                ),
            })
    }
}

fn can_execute_confirm_modal(modal: &ConfirmModal, busy: bool) -> bool {
    if busy {
        return false;
    }
    let ModalPreviewState::Ready(preview) = &modal.state else {
        return false;
    };
    if preview.action == MutatingAction::DeploySecureChainAndReboot {
        preview.secure_chain.as_ref().is_some_and(|sc| {
            can_execute_secure_chain_modal(sc, &modal.typed_confirm, busy)
        })
    } else {
        modal.risk_acknowledged
    }
}

fn prepare_secure_chain_modal_execute(
    modal: &ConfirmModal,
    busy: bool,
) -> Result<ResolvedSecureChainExecArgs, String> {
    if !can_execute_confirm_modal(modal, busy) {
        return Err("confirmation modal gates are not satisfied".to_string());
    }
    let ModalPreviewState::Ready(preview) = &modal.state else {
        return Err("confirmation preview is not ready".to_string());
    };
    let Some(sc) = preview.secure_chain.as_ref() else {
        return Err("missing Secure-Chain preview metadata".to_string());
    };
    resolve_secure_chain_exec_args(sc, &preview.feature)
}

fn can_execute_secure_chain_modal(
    sc: &SecureChainPreviewInfo,
    typed_confirm: &str,
    busy: bool,
) -> bool {
    let offset_gate_ok = sc.lite || sc.is_offset_ready_for_execute();
    !busy
        && offset_gate_ok
        && sc.missing_gates.is_empty()
        && typed_confirm == SECURE_CHAIN_CONFIRM_PHRASE
}

fn secure_chain_prereq_rows(sc: &SecureChainPreviewInfo) -> Vec<(&'static str, String, bool)> {
    let p = &sc.prereqs;
    let elev_ok = p.is_elevated && p.integrity_at_least_high;
    let sb_ok = p.secure_boot == Some(true);
    let sb_val = match p.secure_boot {
        Some(true) => "ON".to_string(),
        Some(false) => "OFF".to_string(),
        None => "Unknown".to_string(),
    };
    let (tpm_val, tpm_ok) = if sc.lite {
        ("Skipped (lite)".to_string(), true)
    } else {
        let ok = p.tpm_is_2_0();
        let val = if !p.tpm_present {
            "Not detected".to_string()
        } else if ok {
            match p.tpm_spec_version.as_deref() {
                Some(v) => format!("TPM {v}"),
                None => "TPM 2.0".to_string(),
            }
        } else {
            match p.tpm_spec_version.as_deref().map(str::trim) {
                Some(v) if !v.is_empty() => format!("TPM {v} (need 2.0)"),
                _ => "TPM unknown (need 2.0)".to_string(),
            }
        };
        (val, ok)
    };
    let (offset_val, offset_ok) = if sc.lite {
        (format!("Skipped (0x{LITE_PROFILE_SENTINEL:X} lite)"), true)
    } else if let Err(err) = &sc.parsed_offset {
        (format!("invalid ({err})"), false)
    } else if p.setup_offset.is_none() {
        ("not set".to_string(), false)
    } else {
        let offset = sc.setup_offset;
        match &sc.setup_byte_probe {
            SetupOffsetProbeState::Probing { .. } => (format!("0x{offset:X} — verifying…"), false),
            SetupOffsetProbeState::Ready(probe) if probe.offset() != offset => {
                (format!("0x{offset:X} — verifying…"), false)
            }
            SetupOffsetProbeState::Ready(probe) => {
                (probe.format_display(), probe.is_valid_tcg_spec())
            }
        }
    };
    let shim_ok = p.shim_path.is_some() && p.mokmanager_path.is_some();
    let shim_val = match (&p.shim_path, &p.mokmanager_path) {
        (Some(_), Some(_)) => "shimx64 + mmx64".to_string(),
        (None, Some(_)) => "shimx64.efi missing".to_string(),
        (Some(_), None) => "mmx64.efi missing".to_string(),
        (None, None) => "shimx64 & mmx64 missing".to_string(),
    };
    let (tcg_val, tcg_ok) = if sc.lite {
        ("Skipped (lite)".to_string(), true)
    } else if p.tcglog_path.is_some() {
        ("present".to_string(), true)
    } else {
        ("missing".to_string(), false)
    };
    let effective_missing: Vec<&str> = p
        .missing_artifacts
        .iter()
        .map(String::as_str)
        .filter(|name| !(sc.lite && *name == "ib-tcg-dump.exe"))
        .collect();
    let comp_ok = effective_missing.is_empty();
    let comp_val = if comp_ok {
        format!("ok ({})", p.arch_feature)
    } else {
        format!("missing: {}", effective_missing.join(", "))
    };

    let elev_val = if p.is_elevated {
        format!("{} · Elevated", p.integrity_level)
    } else {
        format!("{} · Standard", p.integrity_level)
    };

    vec![
        ("Integrity / Elevation", elev_val, elev_ok),
        ("Firmware Secure Boot", sb_val, sb_ok),
        ("TPM", tpm_val, tpm_ok),
        ("AMI Setup Offset", offset_val, offset_ok),
        ("Shim / MokManager", shim_val, shim_ok),
        ("Measurement Log (tcglog.ib)", tcg_val, tcg_ok),
        ("Companion Binaries", comp_val, comp_ok),
    ]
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
                format!("{} (run as Admin)", st.integrity_level),
                theme::status_red_text(),
            )
        }
        Some(st) => (
            theme::status_amber_dot(),
            format!("{} (run as Admin)", st.integrity_level),
            theme::status_amber_text(),
        ),
        None => (
            theme::status_grey_dot(),
            "…".to_string(),
            theme::text_secondary(),
        ),
    }
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    let mut pos = idx.min(s.len());
    if pos == 0 {
        return 0;
    }
    pos -= 1;
    while pos > 0 && !s.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let mut pos = idx.min(s.len());
    if pos >= s.len() {
        return s.len();
    }
    pos += 1;
    while pos < s.len() && !s.is_char_boundary(pos) {
        pos += 1;
    }
    pos
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(val, "Medium (run as Admin)");
        assert_eq!(col, theme::status_amber_text());
    }

    #[test]
    fn integrity_indicator_low_warns_red() {
        let st = sample_status("Low");
        let (dot, val, col) = integrity_indicator_state(Some(&st));
        assert_eq!(dot, theme::status_red_dot());
        assert_eq!(val, "Low (run as Admin)");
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
    fn secure_chain_modal_gating_requires_all_prereqs_and_exact_deploy_phrase() {
        use crate::bridge::{SetupByteProbe, SetupTcgSpecByte, format_setup_offset};
        use loader_core::{DEFAULT_SETUP_OFFSET, SECURE_CHAIN_MOK_PASSWORD, SecureChainPrereqs};

        let ready_prereqs = SecureChainPrereqs {
            is_elevated: true,
            integrity_level: "High".to_string(),
            integrity_at_least_high: true,
            secure_boot: Some(true),
            tpm_present: true,
            tpm_spec_version: Some("2.0".to_string()),
            setup_offset: Some(DEFAULT_SETUP_OFFSET),
            shim_path: Some(PathBuf::from("shimx64.efi")),
            mokmanager_path: Some(PathBuf::from("mmx64.efi")),
            tcglog_path: Some(PathBuf::from("tcglog.ib")),
            arch_feature: "intel".to_string(),
            missing_artifacts: Vec::new(),
        };
        let ready_info = SecureChainPreviewInfo {
            dist_dir: PathBuf::from(r"C:\dist"),
            setup_offset: DEFAULT_SETUP_OFFSET,
            offset_input: format_setup_offset(DEFAULT_SETUP_OFFSET),
            parsed_offset: Ok(DEFAULT_SETUP_OFFSET),
            setup_byte_probe: SetupOffsetProbeState::Ready(SetupByteProbe::Decoded {
                offset: DEFAULT_SETUP_OFFSET,
                setup_len: 128,
                decoded: SetupTcgSpecByte::Tcg20,
            }),
            mok_password: SECURE_CHAIN_MOK_PASSWORD.to_string(),
            lite: false,
            missing_gates: ready_prereqs.missing_gates(),
            prereqs: ready_prereqs,
            normal_commands: vec!["normal-step".to_string()],
            lite_commands: vec!["lite-step".to_string()],
        };
        assert!(ready_info.missing_gates.is_empty());

        // Must refuse until exact "DEPLOY" is typed and not busy.
        assert!(!can_execute_secure_chain_modal(&ready_info, "", false));
        assert!(!can_execute_secure_chain_modal(&ready_info, "deploy", false));
        assert!(!can_execute_secure_chain_modal(&ready_info, "DEPLO", false));
        assert!(!can_execute_secure_chain_modal(&ready_info, " DEPLOY ", false));
        assert!(!can_execute_secure_chain_modal(&ready_info, "DEPLOY ", false));
        assert!(!can_execute_secure_chain_modal(&ready_info, "DEPLOY", true));
        assert!(can_execute_secure_chain_modal(&ready_info, "DEPLOY", false));

        // TPM 1.2 or unknown TPM spec version must fail the TPM row and block Execute.
        let mut tpm12_info = ready_info.clone();
        tpm12_info.prereqs.tpm_spec_version = Some("1.2".to_string());
        tpm12_info.missing_gates = tpm12_info.prereqs.missing_gates();
        assert!(tpm12_info.missing_gates.iter().any(|g| g.contains("1.2")));
        assert!(!can_execute_secure_chain_modal(&tpm12_info, "DEPLOY", false));
        let tpm12_rows = secure_chain_prereq_rows(&tpm12_info);
        assert!(tpm12_rows.iter().any(|(label, val, ok)| {
            *label == "TPM" && !*ok && val.contains("1.2") && val.contains("2.0")
        }));

        let mut tpm_unknown_info = ready_info.clone();
        tpm_unknown_info.prereqs.tpm_spec_version = None;
        tpm_unknown_info.missing_gates = tpm_unknown_info.prereqs.missing_gates();
        assert!(!tpm_unknown_info.missing_gates.is_empty());
        assert!(!can_execute_secure_chain_modal(
            &tpm_unknown_info,
            "DEPLOY",
            false
        ));
        let tpm_unknown_rows = secure_chain_prereq_rows(&tpm_unknown_info);
        assert!(tpm_unknown_rows
            .iter()
            .any(|(label, val, ok)| *label == "TPM" && !*ok && val.contains("unknown")));

        // Any missing prerequisite keeps execution a no-op even when "DEPLOY" is typed.
        let mut blocked_info = ready_info.clone();
        blocked_info.prereqs.shim_path = None;
        blocked_info.missing_gates = blocked_info.prereqs.missing_gates();
        assert!(!blocked_info.missing_gates.is_empty());
        assert!(!can_execute_secure_chain_modal(
            &blocked_info,
            "DEPLOY",
            false
        ));

        let rows = secure_chain_prereq_rows(&blocked_info);
        assert_eq!(rows.len(), 7);
        assert!(rows.iter().any(|(label, _, ok)| *label == "Integrity / Elevation" && *ok));
        assert!(rows.iter().any(|(label, _, ok)| *label == "Firmware Secure Boot" && *ok));
        assert!(rows.iter().any(|(label, _, ok)| *label == "TPM" && *ok));
        assert!(rows.iter().any(|(label, _, ok)| *label == "AMI Setup Offset" && *ok));
        assert!(rows.iter().any(|(label, _, ok)| *label == "Shim / MokManager" && !*ok));
        assert!(rows.iter().any(|(label, _, ok)| *label == "Measurement Log (tcglog.ib)" && *ok));
    }

    #[test]
    fn confirm_modal_gating_blocks_checking_and_failed_states() {
        use loader_core::{DEFAULT_SETUP_OFFSET, SECURE_CHAIN_MOK_PASSWORD, SecureChainPrereqs};

        // Even with typed "DEPLOY" and risk_acknowledged=true, Checking and Failed
        // states must never arm execution.
        let checking_sc = ConfirmModal {
            generation: 1,
            action: MutatingAction::DeploySecureChainAndReboot,
            feature: "intel".to_string(),
            state: ModalPreviewState::Checking,
            risk_acknowledged: true,
            typed_confirm: SECURE_CHAIN_CONFIRM_PHRASE.to_string(),
        };
        assert!(!can_execute_confirm_modal(&checking_sc, false));

        let failed_sc = ConfirmModal {
            generation: 1,
            action: MutatingAction::DeploySecureChainAndReboot,
            feature: "intel".to_string(),
            state: ModalPreviewState::Failed("preview failed".to_string()),
            risk_acknowledged: true,
            typed_confirm: SECURE_CHAIN_CONFIRM_PHRASE.to_string(),
        };
        assert!(!can_execute_confirm_modal(&failed_sc, false));

        let checking_standalone = ConfirmModal {
            generation: 2,
            action: MutatingAction::DeployAndReboot,
            feature: "intel".to_string(),
            state: ModalPreviewState::Checking,
            risk_acknowledged: true,
            typed_confirm: String::new(),
        };
        assert!(!can_execute_confirm_modal(&checking_standalone, false));

        // Ready Secure-Chain preview missing secure_chain metadata stays blocked.
        let ready_sc_missing_meta = ConfirmModal {
            generation: 3,
            action: MutatingAction::DeploySecureChainAndReboot,
            feature: "intel".to_string(),
            state: ModalPreviewState::Ready(Box::new(DryRunPreview {
                action: MutatingAction::DeploySecureChainAndReboot,
                feature: "intel".to_string(),
                commands: Vec::new(),
                notes: Vec::new(),
                secure_chain: None,
            })),
            risk_acknowledged: true,
            typed_confirm: SECURE_CHAIN_CONFIRM_PHRASE.to_string(),
        };
        assert!(!can_execute_confirm_modal(&ready_sc_missing_meta, false));

        // Ready Secure-Chain preview with all prereqs green + exact "DEPLOY" + not busy arms.
        let ready_prereqs = SecureChainPrereqs {
            is_elevated: true,
            integrity_level: "High".to_string(),
            integrity_at_least_high: true,
            secure_boot: Some(true),
            tpm_present: true,
            tpm_spec_version: Some("2.0".to_string()),
            setup_offset: Some(DEFAULT_SETUP_OFFSET),
            shim_path: Some(PathBuf::from("shimx64.efi")),
            mokmanager_path: Some(PathBuf::from("mmx64.efi")),
            tcglog_path: Some(PathBuf::from("tcglog.ib")),
            arch_feature: "intel".to_string(),
            missing_artifacts: Vec::new(),
        };
        let ready_sc = ConfirmModal {
            generation: 4,
            action: MutatingAction::DeploySecureChainAndReboot,
            feature: "intel".to_string(),
            state: ModalPreviewState::Ready(Box::new(DryRunPreview {
                action: MutatingAction::DeploySecureChainAndReboot,
                feature: "intel".to_string(),
                commands: vec!["step".to_string()],
                notes: Vec::new(),
                secure_chain: Some(SecureChainPreviewInfo {
                    dist_dir: PathBuf::from(r"C:\dist"),
                    setup_offset: DEFAULT_SETUP_OFFSET,
                    offset_input: crate::bridge::format_setup_offset(DEFAULT_SETUP_OFFSET),
                    parsed_offset: Ok(DEFAULT_SETUP_OFFSET),
                    setup_byte_probe: SetupOffsetProbeState::Ready(
                        crate::bridge::SetupByteProbe::Decoded {
                            offset: DEFAULT_SETUP_OFFSET,
                            setup_len: 128,
                            decoded: crate::bridge::SetupTcgSpecByte::Tcg20,
                        },
                    ),
                    mok_password: SECURE_CHAIN_MOK_PASSWORD.to_string(),
                    lite: false,
                    missing_gates: ready_prereqs.missing_gates(),
                    prereqs: ready_prereqs,
                    normal_commands: vec!["step".to_string()],
                    lite_commands: vec!["lite-step".to_string()],
                }),
            })),
            risk_acknowledged: false,
            typed_confirm: SECURE_CHAIN_CONFIRM_PHRASE.to_string(),
        };
        assert!(can_execute_confirm_modal(&ready_sc, false));
        assert!(!can_execute_confirm_modal(&ready_sc, true));

        // Ready standalone DeployAndReboot requires risk_acknowledged && !busy.
        let mut ready_standalone = ConfirmModal {
            generation: 5,
            action: MutatingAction::DeployAndReboot,
            feature: "intel".to_string(),
            state: ModalPreviewState::Ready(Box::new(DryRunPreview {
                action: MutatingAction::DeployAndReboot,
                feature: "intel".to_string(),
                commands: vec!["cmd".to_string()],
                notes: Vec::new(),
                secure_chain: None,
            })),
            risk_acknowledged: false,
            typed_confirm: String::new(),
        };
        assert!(!can_execute_confirm_modal(&ready_standalone, false));
        ready_standalone.risk_acknowledged = true;
        assert!(can_execute_confirm_modal(&ready_standalone, false));
        assert!(!can_execute_confirm_modal(&ready_standalone, true));
    }

    #[test]
    fn secure_chain_lite_modal_relaxes_tpm_offset_tcglog_but_keeps_deploy_and_sb_gates() {
        use loader_core::{DEFAULT_SETUP_OFFSET, SECURE_CHAIN_MOK_PASSWORD, SecureChainPrereqs};

        // Host has elevation + Secure Boot ON + shim + mmx64, but NO TPM, NO Setup offset,
        // NO tcglog.ib, and NO ib-tcg-dump.exe.
        let prereqs = SecureChainPrereqs {
            is_elevated: true,
            integrity_level: "High".to_string(),
            integrity_at_least_high: true,
            secure_boot: Some(true),
            tpm_present: false,
            tpm_spec_version: None,
            setup_offset: None,
            shim_path: Some(PathBuf::from("shimx64.efi")),
            mokmanager_path: Some(PathBuf::from("mmx64.efi")),
            tcglog_path: None,
            arch_feature: "intel".to_string(),
            missing_artifacts: vec!["ib-tcg-dump.exe".to_string()],
        };
        let mut preview = DryRunPreview {
            action: MutatingAction::DeploySecureChainAndReboot,
            feature: "intel".to_string(),
            commands: vec!["[Step 1] ib-tcg-dump.exe".to_string()],
            notes: Vec::new(),
            secure_chain: Some(SecureChainPreviewInfo {
                dist_dir: PathBuf::from(r"C:\dist"),
                setup_offset: DEFAULT_SETUP_OFFSET,
                offset_input: crate::bridge::format_setup_offset(DEFAULT_SETUP_OFFSET),
                parsed_offset: Ok(DEFAULT_SETUP_OFFSET),
                setup_byte_probe: SetupOffsetProbeState::Ready(
                    crate::bridge::SetupByteProbe::Decoded {
                        offset: DEFAULT_SETUP_OFFSET,
                        setup_len: 128,
                        decoded: crate::bridge::SetupTcgSpecByte::Invalid(0x00),
                    },
                ),
                mok_password: SECURE_CHAIN_MOK_PASSWORD.to_string(),
                lite: false,
                missing_gates: prereqs.missing_gates_for_profile(false),
                prereqs,
                normal_commands: vec!["[Step 1] ib-tcg-dump.exe".to_string()],
                lite_commands: vec!["[Step 1] ib-install.exe --lite".to_string()],
            }),
        };

        // In normal mode: blocked even with exact "DEPLOY".
        {
            let sc = preview.secure_chain.as_ref().expect("sc");
            assert!(!sc.missing_gates.is_empty());
            assert!(!can_execute_secure_chain_modal(sc, "DEPLOY", false));
            let rows = secure_chain_prereq_rows(sc);
            assert!(rows.iter().any(|(l, _, ok)| *l == "TPM" && !*ok));
            assert!(rows.iter().any(|(l, _, ok)| *l == "AMI Setup Offset" && !*ok));
            assert!(rows.iter().any(|(l, _, ok)| *l == "Measurement Log (tcglog.ib)" && !*ok));
            assert!(rows.iter().any(|(l, _, ok)| *l == "Companion Binaries" && !*ok));
        }

        // Toggle to lite profile: TPM/offset/tcglog/ib-tcg-dump relaxed, commands switch to lite.
        set_secure_chain_preview_lite(&mut preview, true);
        assert_eq!(preview.commands, vec!["[Step 1] ib-install.exe --lite".to_string()]);
        {
            let sc = preview.secure_chain.as_ref().expect("sc");
            assert!(sc.lite);
            assert!(
                sc.missing_gates.is_empty(),
                "lite missing_gates should be empty: {:?}",
                sc.missing_gates
            );
            let rows = secure_chain_prereq_rows(sc);
            assert!(rows.iter().all(|(_, _, ok)| *ok), "all lite rows should pass: {rows:?}");
            // Typed DEPLOY gate remains strictly required.
            assert!(!can_execute_secure_chain_modal(sc, "", false));
            assert!(!can_execute_secure_chain_modal(sc, "deploy", false));
            assert!(!can_execute_secure_chain_modal(sc, "DEPLOY", true));
            assert!(can_execute_secure_chain_modal(sc, "DEPLOY", false));
        }

        // Secure Boot OFF or missing shim STILL blocks lite Execute even with "DEPLOY" typed.
        {
            let sc = preview.secure_chain.as_mut().expect("sc");
            sc.prereqs.secure_boot = Some(false);
            sc.missing_gates = sc.prereqs.missing_gates_for_profile(true);
            assert!(!sc.missing_gates.is_empty());
            assert!(!can_execute_secure_chain_modal(sc, "DEPLOY", false));
            let rows = secure_chain_prereq_rows(sc);
            assert!(rows.iter().any(|(l, _, ok)| *l == "Firmware Secure Boot" && !*ok));
        }
    }

    #[test]
    fn secure_chain_prereq_row_offset_gate_requires_tcg_12_or_20_byte() {
        use crate::bridge::{
            SetupByteProbe, SetupTcgSpecByte, format_setup_offset,
            recompute_secure_chain_missing_gates,
        };
        use loader_core::{SECURE_CHAIN_MOK_PASSWORD, SecureChainPrereqs};

        let make_sc = |offset: u16, probe: SetupOffsetProbeState| {
            let prereqs = SecureChainPrereqs {
                is_elevated: true,
                integrity_level: "High".to_string(),
                integrity_at_least_high: true,
                secure_boot: Some(true),
                tpm_present: true,
                tpm_spec_version: Some("2.0".to_string()),
                setup_offset: Some(offset),
                shim_path: Some(PathBuf::from("shimx64.efi")),
                mokmanager_path: Some(PathBuf::from("mmx64.efi")),
                tcglog_path: Some(PathBuf::from("tcglog.ib")),
                arch_feature: "intel".to_string(),
                missing_artifacts: Vec::new(),
            };
            let mut sc = SecureChainPreviewInfo {
                dist_dir: PathBuf::from(r"C:\dist"),
                setup_offset: offset,
                offset_input: format_setup_offset(offset),
                parsed_offset: Ok(offset),
                setup_byte_probe: probe,
                mok_password: SECURE_CHAIN_MOK_PASSWORD.to_string(),
                lite: false,
                prereqs,
                missing_gates: Vec::new(),
                normal_commands: vec!["normal".to_string()],
                lite_commands: vec!["lite".to_string()],
            };
            recompute_secure_chain_missing_gates(&mut sc);
            sc
        };

        // 0x02 (TCG 2.0) -> ok=true, execute allowed with exact DEPLOY.
        let sc_20 = make_sc(
            0x1F,
            SetupOffsetProbeState::Ready(SetupByteProbe::Decoded {
                offset: 0x1F,
                setup_len: 128,
                decoded: SetupTcgSpecByte::Tcg20,
            }),
        );
        let rows_20 = secure_chain_prereq_rows(&sc_20);
        assert!(rows_20.iter().any(|(l, v, ok)| {
            *l == "AMI Setup Offset" && *ok && v == "0x1F -> 0x02 (TCG 2.0)"
        }));
        assert!(can_execute_secure_chain_modal(&sc_20, "DEPLOY", false));

        // 0x01 (TCG 1.2) -> ok=true, execute allowed with exact DEPLOY.
        let sc_12 = make_sc(
            0x1F,
            SetupOffsetProbeState::Ready(SetupByteProbe::Decoded {
                offset: 0x1F,
                setup_len: 128,
                decoded: SetupTcgSpecByte::Tcg12,
            }),
        );
        let rows_12 = secure_chain_prereq_rows(&sc_12);
        assert!(rows_12.iter().any(|(l, v, ok)| {
            *l == "AMI Setup Offset" && *ok && v == "0x1F -> 0x01 (TCG 1.2)"
        }));
        assert!(can_execute_secure_chain_modal(&sc_12, "DEPLOY", false));

        // Any byte outside {0x01, 0x02} -> ok=false and blocks execute even with DEPLOY.
        for bad_byte in [0x00u8, 0x03, 0xFF] {
            let sc_bad = make_sc(
                0x1F,
                SetupOffsetProbeState::Ready(SetupByteProbe::Decoded {
                    offset: 0x1F,
                    setup_len: 128,
                    decoded: SetupTcgSpecByte::Invalid(bad_byte),
                }),
            );
            let rows_bad = secure_chain_prereq_rows(&sc_bad);
            assert!(rows_bad.iter().any(|(l, v, ok)| {
                *l == "AMI Setup Offset" && !*ok && v.contains("INVALID")
            }));
            assert!(!sc_bad.missing_gates.is_empty());
            assert!(!can_execute_secure_chain_modal(&sc_bad, "DEPLOY", false));
        }

        // Out-of-range offset -> ok=false and blocks execute.
        let sc_oor = make_sc(
            0x1F,
            SetupOffsetProbeState::Ready(SetupByteProbe::OutOfRange {
                offset: 0x1F,
                setup_len: 16,
            }),
        );
        let rows_oor = secure_chain_prereq_rows(&sc_oor);
        assert!(rows_oor.iter().any(|(l, v, ok)| {
            *l == "AMI Setup Offset" && !*ok && v.contains("offset out of range (Setup is 16 bytes)")
        }));
        assert!(!can_execute_secure_chain_modal(&sc_oor, "DEPLOY", false));

        // Unreadable Setup (e.g. not elevated) -> ok=false, graceful message, blocks execute.
        let sc_unreadable = make_sc(
            0x1F,
            SetupOffsetProbeState::Ready(SetupByteProbe::Unreadable {
                offset: 0x1F,
                reason: "not elevated".to_string(),
            }),
        );
        let rows_unreadable = secure_chain_prereq_rows(&sc_unreadable);
        assert!(rows_unreadable.iter().any(|(l, v, ok)| {
            *l == "AMI Setup Offset" && !*ok && v.contains("Setup unreadable")
        }));
        assert!(!can_execute_secure_chain_modal(&sc_unreadable, "DEPLOY", false));

        // In-flight Probing -> ok=false and blocks execute.
        let sc_probing = make_sc(0x1F, SetupOffsetProbeState::Probing { offset: 0x1F });
        let rows_probing = secure_chain_prereq_rows(&sc_probing);
        assert!(rows_probing.iter().any(|(l, v, ok)| {
            *l == "AMI Setup Offset" && !*ok && v.contains("verifying")
        }));
        assert!(!can_execute_secure_chain_modal(&sc_probing, "DEPLOY", false));
    }

    #[test]
    fn secure_chain_modal_edited_offset_flows_to_execute_call() {
        use crate::bridge::{
            SetupByteProbe, SetupTcgSpecByte, format_setup_offset,
            recompute_secure_chain_missing_gates,
        };
        use loader_core::{DEFAULT_SETUP_OFFSET, SECURE_CHAIN_MOK_PASSWORD, SecureChainPrereqs};

        let prereqs = SecureChainPrereqs {
            is_elevated: true,
            integrity_level: "High".to_string(),
            integrity_at_least_high: true,
            secure_boot: Some(true),
            tpm_present: true,
            tpm_spec_version: Some("2.0".to_string()),
            setup_offset: Some(DEFAULT_SETUP_OFFSET),
            shim_path: Some(PathBuf::from("shimx64.efi")),
            mokmanager_path: Some(PathBuf::from("mmx64.efi")),
            tcglog_path: Some(PathBuf::from("tcglog.ib")),
            arch_feature: "intel".to_string(),
            missing_artifacts: Vec::new(),
        };
        let mut sc = SecureChainPreviewInfo {
            dist_dir: PathBuf::from(r"C:\dist"),
            setup_offset: DEFAULT_SETUP_OFFSET,
            offset_input: format_setup_offset(DEFAULT_SETUP_OFFSET),
            parsed_offset: Ok(DEFAULT_SETUP_OFFSET),
            setup_byte_probe: SetupOffsetProbeState::Ready(SetupByteProbe::Decoded {
                offset: DEFAULT_SETUP_OFFSET,
                setup_len: 128,
                decoded: SetupTcgSpecByte::Invalid(0x00),
            }),
            mok_password: SECURE_CHAIN_MOK_PASSWORD.to_string(),
            lite: false,
            prereqs,
            missing_gates: Vec::new(),
            normal_commands: vec!["normal".to_string()],
            lite_commands: vec!["lite".to_string()],
        };
        recompute_secure_chain_missing_gates(&mut sc);

        let mut modal = ConfirmModal {
            generation: 10,
            action: MutatingAction::DeploySecureChainAndReboot,
            feature: "intel".to_string(),
            state: ModalPreviewState::Ready(Box::new(DryRunPreview {
                action: MutatingAction::DeploySecureChainAndReboot,
                feature: "intel".to_string(),
                commands: vec!["normal".to_string()],
                notes: Vec::new(),
                secure_chain: Some(sc),
            })),
            risk_acknowledged: false,
            typed_confirm: SECURE_CHAIN_CONFIRM_PHRASE.to_string(),
        };

        // At default 0x1B with byte 0x00, execute is blocked even though DEPLOY is typed.
        assert!(!can_execute_confirm_modal(&modal, false));
        assert!(prepare_secure_chain_modal_execute(&modal, false).is_err());

        // User edits modal-sc-offset to "0x1F" (Gigabyte B660 board offset).
        {
            let ModalPreviewState::Ready(preview) = &mut modal.state else {
                unreachable!();
            };
            let sc = preview.secure_chain.as_mut().expect("sc");
            assert_eq!(update_secure_chain_offset_input(sc, "0x1F".to_string()), Some(0x1F));
        }
        // Still blocked while background probe is in flight.
        assert!(!can_execute_confirm_modal(&modal, false));
        assert!(prepare_secure_chain_modal_execute(&modal, false).is_err());

        // Background read-only probe returns 0x02 (TCG 2.0) at 0x1F.
        {
            let ModalPreviewState::Ready(preview) = &mut modal.state else {
                unreachable!();
            };
            let sc = preview.secure_chain.as_mut().expect("sc");
            apply_secure_chain_offset_probe(
                sc,
                SetupByteProbe::Decoded {
                    offset: 0x1F,
                    setup_len: 128,
                    decoded: SetupTcgSpecByte::Tcg20,
                },
            );
        }

        // Now all gates pass; dispatch to mock execute callback and verify 0x1F flows through.
        assert!(can_execute_confirm_modal(&modal, false));
        let mut captured: Option<(PathBuf, String, u16, bool, bool)> = None;
        let mut mock_execute =
            |dist_dir: &std::path::Path, feature: &str, setup_offset: u16, lite: bool, confirm: bool| {
                captured = Some((
                    dist_dir.to_path_buf(),
                    feature.to_string(),
                    setup_offset,
                    lite,
                    confirm,
                ));
            };
        let args = prepare_secure_chain_modal_execute(&modal, false)
            .expect("verified edited offset 0x1F must prepare execute args");
        mock_execute(
            &args.dist_dir,
            &args.feature,
            args.setup_offset,
            args.lite,
            true,
        );
        assert_eq!(
            captured,
            Some((
                PathBuf::from(r"C:\dist"),
                "intel".to_string(),
                0x1F,
                false,
                true
            ))
        );

        // Editing to invalid text re-blocks execute immediately.
        {
            let ModalPreviewState::Ready(preview) = &mut modal.state else {
                unreachable!();
            };
            let sc = preview.secure_chain.as_mut().expect("sc");
            assert_eq!(update_secure_chain_offset_input(sc, "not-a-num".to_string()), None);
        }
        assert!(!can_execute_confirm_modal(&modal, false));
        assert!(prepare_secure_chain_modal_execute(&modal, false).is_err());
    }
}
