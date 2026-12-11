//! Normalized VM-exit reasons from `arch/exit_reason.hpp`.

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitReason {
    Cpuid = 0,
    SlatViolation = 1,
    Nmi = 2,
    Unknown = 3,
}

impl TryFrom<u32> for ExitReason {
    type Error = u32;
    fn try_from(raw: u32) -> Result<Self, Self::Error> {
        match raw {
            0 => Ok(Self::Cpuid),
            1 => Ok(Self::SlatViolation),
            2 => Ok(Self::Nmi),
            3 => Ok(Self::Unknown),
            _ => Err(raw),
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<ExitReason>() == 4);
    assert!(core::mem::align_of::<ExitReason>() == 4);
};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_values_and_unknown_input() {
        for (raw, value) in [
            (0, ExitReason::Cpuid),
            (1, ExitReason::SlatViolation),
            (2, ExitReason::Nmi),
            (3, ExitReason::Unknown),
        ] {
            assert_eq!(value as u32, raw);
            assert_eq!(ExitReason::try_from(raw), Ok(value));
        }
        for raw in [4, 0x61, 0x72, 0x400, u32::MAX] {
            assert_eq!(ExitReason::try_from(raw), Err(raw));
        }
    }
}
