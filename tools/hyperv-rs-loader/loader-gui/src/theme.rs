//! Restrained dark charcoal/slate design system and styling tokens for `loader-gui`.
//!
//! Designed for dense desktop developer-tool interfaces:
//! - Flat neutral charcoal/slate surfaces with crisp 1px hairline borders.
//! - Zero gradients, faux glass fills, or glowing drop shadows.
//! - One subdued steel-blue accent (`accent`) plus desaturated semantic tones.
//! - Restrained 4–6px control corner radii and `rem`-based DPI-scaling metrics.
//!
//! All legacy token function names (`glass_panel`, `bg_canvas`, etc.) are
//! preserved as flat neutral aliases so existing callers remain compatible.

use gpui::{Background, BoxShadow, Hsla, Pixels, Rems, Rgba, point, px, rems, rgb, rgba};

/// Clean system sans font stack (DirectWrite on Windows).
pub const FONT_SANS: &str = "Segoe UI";

/// Monospace font for logs, paths, identifiers, and tabular values.
pub const FONT_MONO: &str = "Consolas";

/// Semantic visual tone shared across status indicators, panes, logs, and modals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tone {
    Success,
    Warning,
    Error,
    Info,
    Neutral,
}

/// Complete foreground/background/border/dot token set for a [`Tone`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TonePalette {
    pub dot: Hsla,
    pub bg: Hsla,
    pub border: Hsla,
    pub text: Hsla,
}

impl Tone {
    /// Returns the cohesive color palette for this semantic tone.
    pub fn palette(self) -> TonePalette {
        match self {
            Self::Success => TonePalette {
                dot: status_green_dot(),
                bg: status_green_bg(),
                border: status_green_border(),
                text: status_green_text(),
            },
            Self::Warning => TonePalette {
                dot: status_amber_dot(),
                bg: status_amber_bg(),
                border: status_amber_border(),
                text: status_amber_text(),
            },
            Self::Error => TonePalette {
                dot: status_red_dot(),
                bg: status_red_bg(),
                border: status_red_border(),
                text: status_red_text(),
            },
            Self::Info => TonePalette {
                dot: status_info_dot(),
                bg: status_info_bg(),
                border: status_info_border(),
                text: status_info_text(),
            },
            Self::Neutral => TonePalette {
                dot: status_grey_dot(),
                bg: status_grey_bg(),
                border: status_grey_border(),
                text: status_grey_text(),
            },
        }
    }

    /// Short accessible text prefix that complements color coding (never color-only).
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Success => "●",
            Self::Warning => "▲",
            Self::Error => "■",
            Self::Info => "◌",
            Self::Neutral => "—",
        }
    }
}

/// DPI-aware spacing scale based on `rem` (1 rem = 16 logical px at 100% scale).
pub mod space {
    use super::{Pixels, Rems, px, rems};

    pub fn xxs() -> Rems {
        rems(0.125) // 2px
    }
    pub fn xs() -> Rems {
        rems(0.25) // 4px
    }
    pub fn sm() -> Rems {
        rems(0.5) // 8px
    }
    pub fn md() -> Rems {
        rems(0.75) // 12px
    }
    pub fn lg() -> Rems {
        rems(1.0) // 16px
    }
    pub fn xl() -> Rems {
        rems(1.25) // 20px
    }
    pub fn xxl() -> Rems {
        rems(1.5) // 24px
    }

    pub fn hairline() -> Pixels {
        px(1.0)
    }

    pub fn focus_ring_width() -> Pixels {
        px(1.0)
    }
}

/// DPI-aware typography scale tuned for desktop developer tools
/// (11px caption/meta, 12px UI/mono, 13px body, 14px pane heading, 16–18px headings).
pub mod type_scale {
    use super::{Rems, rems};

    pub fn caption() -> Rems {
        rems(0.6875) // 11px
    }
    pub fn label() -> Rems {
        rems(0.75) // 12px
    }
    pub fn body() -> Rems {
        rems(0.8125) // 13px
    }
    pub fn subheading() -> Rems {
        rems(0.875) // 14px
    }
    pub fn title() -> Rems {
        rems(1.0) // 16px
    }
    pub fn hero() -> Rems {
        rems(1.125) // 18px
    }

    pub fn leading_tight() -> Rems {
        rems(1.05)
    }
    pub fn leading_normal() -> Rems {
        rems(1.25)
    }
    pub fn leading_relaxed() -> Rems {
        rems(1.4)
    }
}

/// Restrained border radius tokens (4–6px for interactive controls and dialogs).
pub mod radius {
    use super::{Pixels, px};

    pub fn xs() -> Pixels {
        px(2.0)
    }
    pub fn sm() -> Pixels {
        px(4.0)
    }
    pub fn md() -> Pixels {
        px(5.0)
    }
    pub fn lg() -> Pixels {
        px(6.0)
    }
    pub fn xl() -> Pixels {
        px(8.0)
    }
    pub fn pill() -> Pixels {
        px(9999.0)
    }
}

// ── Flat Charcoal / Slate Surfaces ──────────────────────────────────────────

/// Flat application canvas background color (`#111317`).
pub fn bg_canvas_top() -> Hsla {
    rgb(0x111317).into()
}

/// Flat application canvas bottom color (identical to top — zero gradient).
pub fn bg_canvas_bottom() -> Hsla {
    rgb(0x111317).into()
}

/// Flat charcoal canvas background (no vertical gradient).
pub fn bg_canvas() -> Background {
    bg_canvas_top().into()
}

/// Sidebar, topbar, and statusbar surface (`#15181d`).
pub fn bg_sidebar() -> Hsla {
    rgb(0x15181d).into()
}

/// Primary flat pane / card surface (`#181b21`).
pub fn glass_panel() -> Hsla {
    rgb(0x181b21).into()
}

/// Slightly raised flat pane surface (`#1d2129`).
pub fn glass_panel_elevated() -> Hsla {
    rgb(0x1d2129).into()
}

/// Subtle inset surface for sidebar chrome, secondary headers, and key/value rows (`#15181d`).
pub fn glass_subtle() -> Hsla {
    rgb(0x15181d).into()
}

/// Neutral flat surface for interactive controls (`#20242c`).
pub fn glass_surface() -> Hsla {
    rgb(0x20242c).into()
}

/// Hover fill for neutral interactive controls (`#282d37`).
pub fn glass_surface_hover() -> Hsla {
    rgb(0x282d37).into()
}

/// Active/pressed fill for neutral interactive controls (`#303642`).
pub fn glass_surface_active() -> Hsla {
    rgb(0x303642).into()
}

/// Subtle row hover fill for lists and navigation items (`#1d212a`).
pub fn row_hover() -> Hsla {
    rgb(0x1d212a).into()
}

/// Active/selected row fill for navigation items and table selections (`#222834`).
pub fn row_selected() -> Hsla {
    rgb(0x222834).into()
}

/// Recessed flat well for monospace log output and scrollback (`#0f1115`).
pub fn glass_console() -> Hsla {
    rgb(0x0f1115).into()
}

/// Recessed flat fill for text input controls (`#12151a`).
pub fn glass_input() -> Hsla {
    rgb(0x12151a).into()
}

/// Restrained dark scrim behind inspector modal dialogs.
pub fn modal_backdrop() -> Hsla {
    rgba(0x080a0dc4).into()
}

/// Solid flat inspector modal surface (`#1b1f26`).
pub fn glass_modal() -> Hsla {
    rgb(0x1b1f26).into()
}

/// Crisp 1px neutral hairline border (`#282d37`).
pub fn border_glass() -> Hsla {
    rgb(0x282d37).into()
}

/// Alias for [`border_glass`] emphasizing flat hairline styling.
pub fn border_hairline() -> Hsla {
    border_glass()
}

/// Quiet internal row divider (`#20242d`).
pub fn border_subtle() -> Hsla {
    rgb(0x20242d).into()
}

/// Alias for [`border_subtle`] used for key/value and list row dividers.
pub fn divider() -> Hsla {
    border_subtle()
}

/// Quiet neutral badge/tag background (`#1c2028`), aligned with GPUI Kit badge restraint.
pub fn badge_neutral_bg() -> Hsla {
    rgb(0x1c2028).into()
}

/// Quiet neutral badge/tag hairline border (`#2c323e`).
pub fn badge_neutral_border() -> Hsla {
    rgb(0x2c323e).into()
}

/// Off-state track background for toggle switches (`#2a303b`).
pub fn switch_track_off() -> Hsla {
    rgb(0x2a303b).into()
}

/// On-state track background for toggle switches (steel-blue accent).
pub fn switch_track_on() -> Hsla {
    accent_glass_fill()
}

/// Sliding thumb fill for toggle switches (`#e6e9ef`).
pub fn switch_thumb() -> Hsla {
    text_primary()
}

/// Slightly stronger border for hovered controls and modal frames (`#39404f`).
pub fn border_glass_strong() -> Hsla {
    rgb(0x39404f).into()
}

/// Crisp keyboard focus ring border color (subdued steel blue).
pub fn focus_ring() -> Hsla {
    rgb(0x78b0e2).into()
}

// ── Single Subdued Accent (Steel Blue) ──────────────────────────────────────

pub fn accent() -> Hsla {
    rgb(0x6ea8de).into()
}

pub fn accent_glass_fill() -> Hsla {
    rgb(0x5b9bd5).into()
}

pub fn accent_glass_hover() -> Hsla {
    rgb(0x6ea8de).into()
}

pub fn accent_glass_active() -> Hsla {
    rgb(0x4c89c2).into()
}

pub fn accent_border() -> Hsla {
    rgba(0x6ea8de70).into()
}

pub fn accent_soft_bg() -> Hsla {
    rgba(0x5b9bd522).into()
}

// ── Typography ──────────────────────────────────────────────────────────────

pub fn text_primary() -> Hsla {
    rgb(0xe6e9ef).into()
}

pub fn text_secondary() -> Hsla {
    rgb(0xb4bcc8).into()
}

/// Muted label color calibrated for >= 4.5:1 WCAG AA legibility on all flat charcoal surfaces.
pub fn text_muted() -> Hsla {
    rgb(0x8b94a3).into()
}

pub fn text_on_accent() -> Hsla {
    rgb(0x0d1117).into()
}

// ── Desaturated Semantic Status Tones ───────────────────────────────────────

pub fn status_green_dot() -> Hsla {
    rgb(0x4ea876).into()
}

pub fn status_green_bg() -> Hsla {
    rgba(0x3c8c601f).into()
}

pub fn status_green_border() -> Hsla {
    rgba(0x4ea8764d).into()
}

pub fn status_green_text() -> Hsla {
    rgb(0x7ec89e).into()
}

pub fn status_amber_dot() -> Hsla {
    rgb(0xd29922).into()
}

pub fn status_amber_bg() -> Hsla {
    rgba(0xd299221f).into()
}

pub fn status_amber_border() -> Hsla {
    rgba(0xd299224d).into()
}

pub fn status_amber_text() -> Hsla {
    rgb(0xe0b054).into()
}

pub fn status_red_dot() -> Hsla {
    rgb(0xd46363).into()
}

pub fn status_red_bg() -> Hsla {
    rgba(0xc94a4a24).into()
}

pub fn status_red_border() -> Hsla {
    rgba(0xd4636355).into()
}

pub fn status_red_text() -> Hsla {
    rgb(0xea8c8c).into()
}

pub fn status_red_solid() -> Hsla {
    rgb(0xb93a3a).into()
}

pub fn status_red_hover() -> Hsla {
    rgb(0xc94444).into()
}

pub fn status_red_active() -> Hsla {
    rgb(0xa13232).into()
}

pub fn status_info_dot() -> Hsla {
    rgb(0x6ea8de).into()
}

pub fn status_info_bg() -> Hsla {
    rgba(0x5b9bd51f).into()
}

pub fn status_info_border() -> Hsla {
    rgba(0x6ea8de4d).into()
}

pub fn status_info_text() -> Hsla {
    rgb(0x8ec0ec).into()
}

pub fn status_grey_dot() -> Hsla {
    rgb(0x768091).into()
}

pub fn status_grey_bg() -> Hsla {
    rgba(0x7680911f).into()
}

pub fn status_grey_border() -> Hsla {
    rgba(0x76809144).into()
}

pub fn status_grey_text() -> Hsla {
    rgb(0xb4bcc8).into()
}

// ── Elevation & Focus Outlines (Flat, Zero Glow) ────────────────────────────

/// Flat panes use 1px hairline borders rather than drop shadows.
pub fn panel_shadow() -> Vec<BoxShadow> {
    Vec::new()
}

/// Primary controls stay flat with zero neon glow.
pub fn accent_button_shadow() -> Vec<BoxShadow> {
    Vec::new()
}

/// Crisp 1px outer keyboard focus outline with zero blur.
pub fn focus_shadow() -> Vec<BoxShadow> {
    vec![BoxShadow {
        color: rgba(0x6ea8de66).into(),
        offset: point(px(0.0), px(0.0)),
        blur_radius: px(0.0),
        spread_radius: px(1.0),
    }]
}

/// Subtle elevation shadow reserved strictly for floating inspector modals.
pub fn modal_shadow() -> Vec<BoxShadow> {
    vec![BoxShadow {
        color: rgba(0x00000077).into(),
        offset: point(px(0.0), px(10.0)),
        blur_radius: px(24.0),
        spread_radius: px(-6.0),
    }]
}

// ── WCAG 2.1 Contrast & Compositing Utilities ───────────────────────────────

/// Alpha-composites a translucent `top` color over an opaque `bottom` color (source-over).
pub fn composite_over(top: Hsla, bottom: Hsla) -> Rgba {
    let t = Rgba::from(top);
    let b = Rgba::from(bottom);
    let a = t.a.clamp(0.0, 1.0);
    Rgba {
        r: t.r * a + b.r * (1.0 - a),
        g: t.g * a + b.g * (1.0 - a),
        b: t.b * a + b.b * (1.0 - a),
        a: 1.0,
    }
}

fn linearize_channel(c: f32) -> f32 {
    if c <= 0.03928 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// Computes WCAG 2.1 relative luminance for an opaque sRGB color.
pub fn relative_luminance(color: Rgba) -> f32 {
    0.2126 * linearize_channel(color.r)
        + 0.7152 * linearize_channel(color.g)
        + 0.0722 * linearize_channel(color.b)
}

/// Computes the WCAG 2.1 contrast ratio between `fg` and `bg` (compositing translucent layers
/// over the canvas backdrop so worst-case dark-theme legibility is verified).
pub fn contrast_ratio_on_canvas(fg: Hsla, surface: Hsla) -> f32 {
    let resolved_bg = composite_over(surface, bg_canvas_bottom());
    let fg_rgba = Rgba::from(fg);
    let a = fg_rgba.a.clamp(0.0, 1.0);
    let resolved_fg = Rgba {
        r: fg_rgba.r * a + resolved_bg.r * (1.0 - a),
        g: fg_rgba.g * a + resolved_bg.g * (1.0 - a),
        b: fg_rgba.b * a + resolved_bg.b * (1.0 - a),
        a: 1.0,
    };

    let l1 = relative_luminance(resolved_fg);
    let l2 = relative_luminance(resolved_bg);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typography_and_spacing_scales_are_strictly_monotonic() {
        assert!(space::xxs().0 < space::xs().0);
        assert!(space::xs().0 < space::sm().0);
        assert!(space::sm().0 < space::md().0);
        assert!(space::md().0 < space::lg().0);
        assert!(space::lg().0 < space::xl().0);
        assert!(space::xl().0 < space::xxl().0);

        assert!(type_scale::caption().0 < type_scale::label().0);
        assert!(type_scale::label().0 < type_scale::body().0);
        assert!(type_scale::body().0 < type_scale::subheading().0);
        assert!(type_scale::subheading().0 < type_scale::title().0);
        assert!(type_scale::title().0 < type_scale::hero().0);

        assert!(radius::xs() < radius::sm());
        assert!(radius::sm() < radius::md());
        assert!(radius::md() < radius::lg());
        assert!(radius::lg() < radius::xl());
        assert!(radius::xl() < radius::pill());
    }

    #[test]
    fn primary_secondary_muted_text_meet_wcag_aa_on_glass_surfaces() {
        for surface in [
            bg_sidebar(),
            glass_panel(),
            glass_surface(),
            glass_console(),
            glass_modal(),
        ] {
            let primary = contrast_ratio_on_canvas(text_primary(), surface);
            let secondary = contrast_ratio_on_canvas(text_secondary(), surface);
            let muted = contrast_ratio_on_canvas(text_muted(), surface);
            assert!(primary >= 10.0, "primary contrast too low: {primary:.2}");
            assert!(secondary >= 7.0, "secondary contrast too low: {secondary:.2}");
            assert!(muted >= 4.5, "muted contrast below WCAG AA: {muted:.2}");
        }
    }

    #[test]
    fn semantic_tone_text_meets_wcag_aa_on_panel_and_pill_bg() {
        let tones = [
            Tone::Success,
            Tone::Warning,
            Tone::Error,
            Tone::Info,
            Tone::Neutral,
        ];
        for tone in tones {
            let p = tone.palette();
            let on_panel = contrast_ratio_on_canvas(p.text, glass_panel());
            let on_modal = contrast_ratio_on_canvas(p.text, glass_modal());
            let pill_over_panel = composite_over(p.bg, glass_panel()).into();
            let on_pill = contrast_ratio_on_canvas(p.text, pill_over_panel);
            assert!(
                on_panel >= 4.5,
                "{tone:?} text on glass_panel contrast too low: {on_panel:.2}"
            );
            assert!(
                on_modal >= 4.5,
                "{tone:?} text on glass_modal contrast too low: {on_modal:.2}"
            );
            assert!(
                on_pill >= 4.5,
                "{tone:?} text on pill bg contrast too low: {on_pill:.2}"
            );
            assert!(!tone.symbol().is_empty());
        }
    }

    #[test]
    fn accent_button_and_danger_button_meet_wcag_aa() {
        let on_accent = contrast_ratio_on_canvas(text_on_accent(), accent_glass_fill());
        assert!(
            on_accent >= 4.5,
            "text_on_accent contrast below WCAG AA: {on_accent:.2}"
        );
        let on_danger = contrast_ratio_on_canvas(text_primary(), status_red_solid());
        assert!(
            on_danger >= 4.5,
            "danger button text contrast below WCAG AA: {on_danger:.2}"
        );
    }

    #[test]
    fn flat_surfaces_use_restrained_radii_and_zero_glow_shadows() {
        assert_eq!(bg_canvas_top(), bg_canvas_bottom());
        assert!(panel_shadow().is_empty());
        assert!(accent_button_shadow().is_empty());
        assert!(radius::sm() >= px(4.0) && radius::lg() <= px(6.0));
        assert_eq!(divider(), border_subtle());
        assert_eq!(switch_track_on(), accent_glass_fill());
        assert_ne!(switch_track_off(), switch_track_on());
    }
}
