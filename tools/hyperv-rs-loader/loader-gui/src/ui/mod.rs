//! Reusable GPUI 0.2.2 visual components for status presentation, cards,
//! ordinary UI buttons, read-only log panels, and informational modals.
//!
//! Every component in this module takes plain presentation data and ordinary
//! UI-only callbacks; none spawn subprocesses or depend on privileged APIs.

pub mod alert;
pub mod button;
pub mod indicator_strip;
pub mod info_modal;
pub mod log_panel;
pub mod section_card;
pub mod status_pill;
pub mod switch;

pub use alert::UiAlert;
pub use button::{ButtonSize, ButtonVariant, UiButton};
pub use indicator_strip::{IndicatorItem, IndicatorStrip, IndicatorStripState};
pub use info_modal::{InfoModal, InfoRow, ModalFocusTrap, next_focus_ring_index};
pub use log_panel::{LogEntry, LogLevel, LogPanel, LogPanelState};
pub use section_card::SectionCard;
pub use status_pill::{StatusPill, StatusPillSize};
pub use switch::UiSwitch;

/// High-level presentation state for read-only data views so empty, loading,
/// error, and unknown conditions are always explicit and never silently blank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewState {
    Ready,
    Empty { message: String },
    Loading { message: String },
    Error { message: String },
    Unknown { message: String },
}

impl ViewState {
    pub fn empty(message: impl Into<String>) -> Self {
        Self::Empty {
            message: message.into(),
        }
    }

    pub fn loading(message: impl Into<String>) -> Self {
        Self::Loading {
            message: message.into(),
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self::Error {
            message: message.into(),
        }
    }

    pub fn unknown(message: impl Into<String>) -> Self {
        Self::Unknown {
            message: message.into(),
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::Empty { .. } => "Empty",
            Self::Loading { .. } => "Loading",
            Self::Error { .. } => "Error",
            Self::Unknown { .. } => "Unknown",
        }
    }

    pub fn tone(&self) -> crate::theme::Tone {
        match self {
            Self::Ready => crate::theme::Tone::Success,
            Self::Empty { .. } | Self::Unknown { .. } => crate::theme::Tone::Neutral,
            Self::Loading { .. } => crate::theme::Tone::Info,
            Self::Error { .. } => crate::theme::Tone::Error,
        }
    }
}

/// Inserts zero-width break opportunities (`\u{200B}`) after path separators
/// (`\`, `/`) and deep punctuation (`:`, `_`) when segments exceed a threshold,
/// guaranteeing that arbitrarily long Windows/UNC paths or hex identifiers wrap
/// cleanly inside narrow GPUI containers without horizontal overflow.
pub fn format_wrappable_path(raw: &str) -> String {
    const MAX_UNBROKEN_SEGMENT: usize = 16;

    let mut out = String::with_capacity(raw.len() + 24);
    let mut run_len = 0usize;

    for ch in raw.chars() {
        out.push(ch);
        if matches!(ch, '\\' | '/' | ':' | ',' | ';' | '?' | '&') {
            out.push('\u{200B}');
            run_len = 0;
        } else if ch.is_whitespace() {
            run_len = 0;
        } else {
            run_len += 1;
            if run_len >= MAX_UNBROKEN_SEGMENT {
                out.push('\u{200B}');
                run_len = 0;
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Tone;

    #[test]
    fn view_state_labels_and_tones_are_explicit() {
        assert_eq!(ViewState::Ready.tone(), Tone::Success);
        assert_eq!(ViewState::empty("none").label(), "Empty");
        assert_eq!(ViewState::loading("wait").tone(), Tone::Info);
        assert_eq!(ViewState::error("boom").tone(), Tone::Error);
        assert_eq!(ViewState::unknown("unverified").tone(), Tone::Neutral);
        assert_ne!(ViewState::unknown("unverified").tone(), Tone::Success);
    }

    #[test]
    fn format_wrappable_path_inserts_breaks_after_separators_and_long_runs() {
        let win_path = r"C:\Users\Administrator\Documents\hyper-v-rs\tools\hyperv-rs-loader\loader-gui\extremelylongunbrokenfilenamethatexceedstwentyfourchars.log";
        let wrapped = format_wrappable_path(win_path);
        assert!(wrapped.contains("\\\u{200B}"));
        assert!(wrapped.contains(":\u{200B}"));
        // No uninterrupted segment without a break opportunity exceeds 16 chars + separator.
        for piece in wrapped.split('\u{200B}') {
            assert!(
                piece.chars().count() <= 17,
                "unbroken segment too long ({} chars): {piece}",
                piece.chars().count()
            );
        }
        // Stripping zero-width spaces recovers the exact original path.
        assert_eq!(wrapped.replace('\u{200B}', ""), win_path);
    }
}
