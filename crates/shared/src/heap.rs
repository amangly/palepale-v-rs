//! Hypervisor attachment heap constants.
//!
//! Reference source: `reference-hyper-reV/shared/heap.hpp`.

pub const HVA_HEAP_PAGE_COUNT: usize = 8192;

const _: () = assert!(HVA_HEAP_PAGE_COUNT == 8192);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heap_page_count_constant() {
        assert_eq!(HVA_HEAP_PAGE_COUNT, 8192);
    }
}
