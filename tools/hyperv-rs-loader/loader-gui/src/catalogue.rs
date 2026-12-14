//! Static read-only Games catalogue metadata and selection helpers.
//!
//! This module is intentionally pure data with zero dependency on `loader-core`,
//! process inspection, filesystem access, or networking. All titles, executable
//! names, and trademarks appear strictly for neutral, nominative identification.

/// Unique identifier for each entry in the static read-only Games catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum GameId {
    #[default]
    ApexLegends,
    DeltaForce,
    ArknightsEndfield,
    Fortnite,
    CounterStrike2,
    PubgBattlegrounds,
    ValorantGlobal,
    ValorantCn,
    TheFinals,
}

/// Three-level neutral classification for static catalogue entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CatalogueTier {
    /// Established Windows x64 PC reference profile.
    Core,
    /// Standard desktop or regional edition reference profile.
    Standard,
    /// Emerging or pre-release desktop client reference profile.
    Preview,
}

impl CatalogueTier {
    /// Human-readable tier name.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Core => "Core",
            Self::Standard => "Standard",
            Self::Preview => "Preview",
        }
    }

    /// Compact uppercase tag label for list rows and detail headers.
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Core => "CORE",
            Self::Standard => "STANDARD",
            Self::Preview => "PREVIEW",
        }
    }
}

/// Read-only static metadata record for one catalogued PC title.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogueEntry {
    pub id: GameId,
    pub slug: &'static str,
    pub title: &'static str,
    pub monogram: &'static str,
    pub tier: CatalogueTier,
    pub region: Option<&'static str>,
    pub edition: &'static str,
    pub scope: &'static str,
    pub process_hint: &'static str,
    pub rights_holder: &'static str,
}

impl CatalogueEntry {
    /// Canonical list of field names present on [`CatalogueEntry`].
    pub const FIELD_NAMES: &'static [&'static str] = &[
        "id",
        "slug",
        "title",
        "monogram",
        "tier",
        "region",
        "edition",
        "scope",
        "process_hint",
        "rights_holder",
    ];
}

/// Static slice containing all nine read-only catalogue entries.
pub const ENTRIES: &[CatalogueEntry] = &[
    CatalogueEntry {
        id: GameId::ApexLegends,
        slug: "apex-legends",
        title: "Apex Legends",
        monogram: "AL",
        tier: CatalogueTier::Core,
        region: None,
        edition: "PC (EA App / Steam)",
        scope: "Windows x64",
        process_hint: "r5apex_dx12.exe",
        rights_holder: "Electronic Arts Inc. / Respawn Entertainment",
    },
    CatalogueEntry {
        id: GameId::DeltaForce,
        slug: "delta-force",
        title: "Delta Force",
        monogram: "DF",
        tier: CatalogueTier::Standard,
        region: None,
        edition: "PC (Global / Steam)",
        scope: "Windows x64",
        process_hint: "DeltaForceClient-Win64-Shipping.exe",
        rights_holder: "TiMi Studio Group / Tencent",
    },
    CatalogueEntry {
        id: GameId::ArknightsEndfield,
        slug: "arknights-endfield",
        title: "Arknights: Endfield",
        monogram: "AE",
        tier: CatalogueTier::Preview,
        region: None,
        edition: "PC Client",
        scope: "Windows x64 · Preview",
        process_hint: "Endfield.exe",
        rights_holder: "GRYPHLINE / Hypergryph",
    },
    CatalogueEntry {
        id: GameId::Fortnite,
        slug: "fortnite",
        title: "Fortnite",
        monogram: "FN",
        tier: CatalogueTier::Core,
        region: None,
        edition: "PC (Epic Games)",
        scope: "Windows x64",
        process_hint: "FortniteClient-Win64-Shipping.exe",
        rights_holder: "Epic Games, Inc.",
    },
    CatalogueEntry {
        id: GameId::CounterStrike2,
        slug: "counter-strike-2",
        title: "Counter-Strike 2",
        monogram: "CS",
        tier: CatalogueTier::Core,
        region: None,
        edition: "PC (Steam)",
        scope: "Windows x64",
        process_hint: "cs2.exe",
        rights_holder: "Valve Corporation",
    },
    CatalogueEntry {
        id: GameId::PubgBattlegrounds,
        slug: "pubg-battlegrounds",
        title: "PUBG: BATTLEGROUNDS",
        monogram: "PB",
        tier: CatalogueTier::Standard,
        region: None,
        edition: "PC (Steam)",
        scope: "Windows x64",
        process_hint: "TslGame.exe",
        rights_holder: "KRAFTON, Inc.",
    },
    CatalogueEntry {
        id: GameId::ValorantGlobal,
        slug: "valorant-global",
        title: "Valorant (Global)",
        monogram: "VG",
        tier: CatalogueTier::Core,
        region: Some("GLOBAL"),
        edition: "PC (Riot Client · Global)",
        scope: "Windows x64 · Regional",
        process_hint: "VALORANT-Win64-Shipping.exe",
        rights_holder: "Riot Games, Inc.",
    },
    CatalogueEntry {
        id: GameId::ValorantCn,
        slug: "valorant-cn",
        title: "Valorant (CN)",
        monogram: "VC",
        tier: CatalogueTier::Standard,
        region: Some("CN"),
        edition: "PC (WeGame · Mainland CN)",
        scope: "Windows x64 · Regional",
        process_hint: "VALORANT-Win64-Shipping.exe",
        rights_holder: "Riot Games, Inc. / Tencent",
    },
    CatalogueEntry {
        id: GameId::TheFinals,
        slug: "the-finals",
        title: "THE FINALS",
        monogram: "TF",
        tier: CatalogueTier::Standard,
        region: None,
        edition: "PC (Steam)",
        scope: "Windows x64",
        process_hint: "Discovery.exe",
        rights_holder: "Embark Studios AB",
    },
];

/// Returns all static read-only catalogue entries in display order.
pub const fn all() -> &'static [CatalogueEntry] {
    ENTRIES
}

/// Returns the zero-based position of `id` in [`ENTRIES`].
pub fn index(id: GameId) -> usize {
    ENTRIES
        .iter()
        .position(|entry| entry.id == id)
        .expect("every GameId variant is present in ENTRIES")
}

/// Looks up the static [`CatalogueEntry`] for `id`.
pub fn by_id(id: GameId) -> &'static CatalogueEntry {
    &ENTRIES[index(id)]
}

/// Returns the next entry id in [`ENTRIES`], wrapping from the last entry back to the first.
pub fn next(id: GameId) -> GameId {
    let next_idx = (index(id) + 1) % ENTRIES.len();
    ENTRIES[next_idx].id
}

/// Returns the previous entry id in [`ENTRIES`], wrapping from the first entry back to the last.
pub fn prev(id: GameId) -> GameId {
    let len = ENTRIES.len();
    let prev_idx = (index(id) + len - 1) % len;
    ENTRIES[prev_idx].id
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::assets::CATALOGUE_NOTICE;

    #[test]
    fn catalogue_contains_nine_expected_titles_in_order() {
        let entries = all();
        assert_eq!(entries.len(), 9);

        let titles: Vec<&str> = entries.iter().map(|e| e.title).collect();
        assert_eq!(
            titles,
            vec![
                "Apex Legends",
                "Delta Force",
                "Arknights: Endfield",
                "Fortnite",
                "Counter-Strike 2",
                "PUBG: BATTLEGROUNDS",
                "Valorant (Global)",
                "Valorant (CN)",
                "THE FINALS",
            ]
        );

        let tiers: HashSet<CatalogueTier> = entries.iter().map(|e| e.tier).collect();
        assert_eq!(tiers.len(), 3);
        for tier in [
            CatalogueTier::Core,
            CatalogueTier::Standard,
            CatalogueTier::Preview,
        ] {
            assert!(tiers.contains(&tier), "tier {tier:?} should be represented");
            assert!(!tier.label().trim().is_empty());
            assert!(!tier.badge().trim().is_empty());
        }
    }

    #[test]
    fn catalogue_ids_slugs_and_monograms_are_unique() {
        let entries = all();
        let mut ids = HashSet::new();
        let mut slugs = HashSet::new();
        let mut monograms = HashSet::new();

        for (expected_idx, entry) in entries.iter().enumerate() {
            assert!(ids.insert(entry.id), "duplicate id: {:?}", entry.id);
            assert!(slugs.insert(entry.slug), "duplicate slug: {}", entry.slug);
            assert!(
                monograms.insert(entry.monogram),
                "duplicate monogram: {}",
                entry.monogram
            );

            assert!(
                entry
                    .slug
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "slug must be lowercase ASCII kebab-case: {}",
                entry.slug
            );
            assert!(
                (2..=3).contains(&entry.monogram.len())
                    && entry
                        .monogram
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()),
                "monogram must be 2-3 uppercase ASCII chars: {}",
                entry.monogram
            );

            assert_eq!(index(entry.id), expected_idx);
            assert_eq!(by_id(entry.id), entry);
        }
    }

    #[test]
    fn catalogue_metadata_and_rights_holders_are_non_empty_and_neutral() {
        let disallowed_feature_terms = [
            "overlay",
            "radar",
            "aimbot",
            "aim assist",
            "wallhack",
            "esp ",
            "triggerbot",
            "spoof",
            "cheat",
        ];

        for entry in all() {
            for (field, value) in [
                ("slug", entry.slug),
                ("title", entry.title),
                ("monogram", entry.monogram),
                ("edition", entry.edition),
                ("scope", entry.scope),
                ("process_hint", entry.process_hint),
                ("rights_holder", entry.rights_holder),
            ] {
                assert!(
                    !value.trim().is_empty(),
                    "entry {:?} field `{field}` must not be empty",
                    entry.id
                );
                let lower = value.to_ascii_lowercase();
                for forbidden in disallowed_feature_terms {
                    assert!(
                        !lower.contains(forbidden),
                        "entry {:?} field `{field}` must not contain disallowed wording `{forbidden}`: {value}",
                        entry.id
                    );
                }
            }

            if let Some(region) = entry.region {
                assert!(!region.trim().is_empty());
            }
        }

        assert_eq!(by_id(GameId::ValorantGlobal).region, Some("GLOBAL"));
        assert_eq!(by_id(GameId::ValorantCn).region, Some("CN"));
    }

    #[test]
    fn catalogue_selection_cycles_forward_and_backward_with_wraparound() {
        let entries = all();
        let first = entries.first().expect("non-empty catalogue").id;
        let last = entries.last().expect("non-empty catalogue").id;

        assert_eq!(next(last), first);
        assert_eq!(prev(first), last);

        let mut cursor = first;
        for expected in entries {
            assert_eq!(cursor, expected.id);
            assert_eq!(prev(next(cursor)), cursor);
            assert_eq!(next(prev(cursor)), cursor);
            cursor = next(cursor);
        }
        assert_eq!(cursor, first);

        let mut back = last;
        for expected in entries.iter().rev() {
            assert_eq!(back, expected.id);
            back = prev(back);
        }
        assert_eq!(back, last);
    }

    #[test]
    fn catalogue_notice_covers_all_titles_and_rights_holders() {
        assert!(CATALOGUE_NOTICE.contains("THIRD-PARTY TRADEMARK & CATALOGUE NOTICE"));
        assert!(CATALOGUE_NOTICE.contains("not affiliated with"));
        assert!(CATALOGUE_NOTICE.contains("native typographic monogram tiles only"));

        for entry in all() {
            assert!(
                CATALOGUE_NOTICE.contains(entry.title),
                "NOTICE.txt missing title {}",
                entry.title
            );
            assert!(
                CATALOGUE_NOTICE.contains(entry.rights_holder),
                "NOTICE.txt missing rights holder {} for {}",
                entry.rights_holder,
                entry.title
            );
        }
    }

    #[test]
    fn catalogue_has_no_auth_account_licence_key_or_hwid_fields() {
        // Exhaustive destructuring guarantees at compile time that no hidden
        // fields exist beyond this neutral, read-only metadata schema.
        let sample = by_id(GameId::default());
        let CatalogueEntry {
            id: _,
            slug: _,
            title: _,
            monogram: _,
            tier: _,
            region: _,
            edition: _,
            scope: _,
            process_hint: _,
            rights_holder: _,
        } = *sample;

        assert_eq!(CatalogueEntry::FIELD_NAMES.len(), 10);
        assert!(!CatalogueEntry::FIELD_NAMES.contains(&"summary"));
        assert!(!CatalogueEntry::FIELD_NAMES.contains(&"notes"));

        let forbidden_schema_tokens = [
            "auth",
            "token",
            "session",
            "account",
            "login",
            "password",
            "email",
            "licence",
            "license",
            "key",
            "serial",
            "hwid",
            "hardware",
            "machine_id",
            "device_id",
            "fingerprint",
            "mac_address",
            "spoof",
        ];

        for &field_name in CatalogueEntry::FIELD_NAMES {
            let lower = field_name.to_ascii_lowercase();
            for token in forbidden_schema_tokens {
                assert!(
                    !lower.contains(token),
                    "CatalogueEntry field `{field_name}` must not include `{token}`"
                );
            }
        }

        // Verify the module source above #[cfg(test)] has no forbidden dependencies or fields.
        let source = include_str!("catalogue.rs");
        let prod_source = source
            .split("#[cfg(test)]")
            .next()
            .expect("production section");
        for forbidden_dep in [
            "loader_core",
            "std::process",
            "std::fs",
            "std::net",
            "Command::new",
        ] {
            assert!(
                !prod_source.contains(forbidden_dep),
                "catalogue.rs must not depend on `{forbidden_dep}`"
            );
        }
        let prod_lower = prod_source.to_ascii_lowercase();
        for token in forbidden_schema_tokens {
            assert!(
                !prod_lower.contains(token),
                "catalogue.rs production code must not introduce `{token}`"
            );
        }
    }
}
