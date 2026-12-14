//! Embedded GPUI assets, TrueType font registration, bundled OFL licence texts,
//! and static catalogue attribution notice text.

use std::borrow::Cow;

use gpui::{App, AssetSource, ImageSource, Resource, SharedString};

pub const LOGO_PATH: &str = "logo.png";

pub const LOGO_PNG: &[u8] = include_bytes!("../assets/logo.png");
pub const OUTFIT_FONT: &[u8] = include_bytes!("../assets/fonts/Outfit.ttf");
pub const OXANIUM_FONT: &[u8] = include_bytes!("../assets/fonts/Oxanium.ttf");
pub const OUTFIT_OFL: &str = include_str!("../assets/fonts/Outfit-OFL.txt");
pub const OXANIUM_OFL: &str = include_str!("../assets/fonts/Oxanium-OFL.txt");
pub const CATALOGUE_NOTICE: &str = include_str!("../assets/catalogue/NOTICE.txt");

/// Wraps an embedded asset name so GPUI never parses a bare filename as a network URI.
pub fn embedded_source(path: impl Into<SharedString>) -> ImageSource {
    ImageSource::Resource(Resource::Embedded(path.into()))
}

/// Registers the embedded Outfit and Oxanium TrueType fonts into GPUI's text system.
pub fn register_fonts(cx: &mut App) -> gpui::Result<()> {
    cx.text_system().add_fonts(vec![
        Cow::Borrowed(OUTFIT_FONT),
        Cow::Borrowed(OXANIUM_FONT),
    ])
}

/// Read-only embedded `AssetSource` serving compiled-in artwork without disk or network I/O.
pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        let bytes: Option<&'static [u8]> = match path {
            LOGO_PATH => Some(LOGO_PNG),
            _ => None,
        };
        Ok(bytes.map(Cow::Borrowed))
    }

    fn list(&self, path: &str) -> gpui::Result<Vec<SharedString>> {
        Ok([LOGO_PATH]
            .into_iter()
            .filter(|name| name.starts_with(path))
            .map(Into::into)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logo_is_embedded_png_within_downscaled_budget() {
        let ImageSource::Resource(Resource::Embedded(path)) = embedded_source(LOGO_PATH) else {
            panic!("Logo must be an embedded GPUI resource");
        };
        let bytes = Assets
            .load(&path)
            .expect("asset source lookup")
            .expect("embedded logo present");
        assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(
            (20_000..=45_000).contains(&bytes.len()),
            "downscaled 256x256 logo expected in 20-45 KB target range, got {} bytes",
            bytes.len()
        );
        assert!(Assets.load("missing.png").unwrap().is_none());
    }

    #[test]
    fn fonts_and_ofl_licences_are_embedded() {
        assert!(OUTFIT_FONT.len() > 10_000);
        assert!(OXANIUM_FONT.len() > 10_000);
        assert!(OUTFIT_OFL.contains("SIL OPEN FONT LICENSE Version 1.1"));
        assert!(OXANIUM_OFL.contains("SIL OPEN FONT LICENSE Version 1.1"));
        assert!(CATALOGUE_NOTICE.contains("THIRD-PARTY TRADEMARK & CATALOGUE NOTICE"));
        assert!(CATALOGUE_NOTICE.contains("not affiliated with"));
        assert_eq!(Assets.list("").unwrap(), vec![SharedString::from(LOGO_PATH)]);
    }
}
