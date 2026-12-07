//! Identity-map virtual base constants shared between `uefi-boot` and `hyperv-attachment`.
//!
//! Reference source: `reference-hyper-reV/shared/identity_map.hpp`.

pub const HVA_IDENTITY_MAP_PML4E: usize = 255;

pub const fn hva_identity_map_base() -> usize {
    const PML4E_SHIFT: u32 = 39;

    HVA_IDENTITY_MAP_PML4E << PML4E_SHIFT
}

const _: () = assert!(HVA_IDENTITY_MAP_PML4E == 255);
const _: () = assert!(hva_identity_map_base() == 0x0000_7F80_0000_0000);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_map_constants() {
        assert_eq!(HVA_IDENTITY_MAP_PML4E, 255);
        assert_eq!(hva_identity_map_base(), 0x0000_7F80_0000_0000);
    }
}
