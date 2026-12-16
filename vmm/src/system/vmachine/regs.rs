//! Register constants and Segment Attribute bitflags
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::pub_underscore_fields)]
use bitflags::bitflags;

// State Masks
pub const STATE_SEGS: u64 = 0x01;
pub const STATE_GPRS: u64 = 0x02;
pub const STATE_CRS: u64 = 0x04;
pub const STATE_DRS: u64 = 0x08;
pub const STATE_MSRS: u64 = 0x10;
pub const STATE_INTR: u64 = 0x20;
pub const STATE_FPU: u64 = 0x40;
pub const STATE_ALL: u64 = 0x7F;

// GPR Indices
pub const GPR_RAX: usize = 0;
pub const GPR_RCX: usize = 1;
pub const GPR_RDX: usize = 2;
pub const GPR_RBX: usize = 3;
pub const GPR_RSP: usize = 4;
pub const GPR_RBP: usize = 5;
pub const GPR_RSI: usize = 6;
pub const GPR_RDI: usize = 7;
pub const GPR_R8: usize = 8;
pub const GPR_R9: usize = 9;
pub const GPR_R10: usize = 10;
pub const GPR_R11: usize = 11;
pub const GPR_R12: usize = 12;
pub const GPR_R13: usize = 13;
pub const GPR_R14: usize = 14;
pub const GPR_R15: usize = 15;
pub const GPR_RIP: usize = 16;
pub const GPR_RFLAGS: usize = 17;

/// Map iced-x86 Register to NVMM GPR index.
#[must_use]
pub fn reg_to_gpr(reg: iced_x86::Register) -> usize {
    use iced_x86::Register;
    match reg {
        Register::RCX | Register::ECX | Register::CX | Register::CL | Register::CH => GPR_RCX,
        Register::RDX | Register::EDX | Register::DX | Register::DL | Register::DH => GPR_RDX,
        Register::RBX | Register::EBX | Register::BX | Register::BL | Register::BH => GPR_RBX,
        Register::RSP | Register::ESP | Register::SP | Register::SPL => GPR_RSP,
        Register::RBP | Register::EBP | Register::BP | Register::BPL => GPR_RBP,
        Register::RSI | Register::ESI | Register::SI | Register::SIL => GPR_RSI,
        Register::RDI | Register::EDI | Register::DI | Register::DIL => GPR_RDI,
        Register::R8 | Register::R8D | Register::R8W | Register::R8L => GPR_R8,
        Register::R9 | Register::R9D | Register::R9W | Register::R9L => GPR_R9,
        Register::R10 | Register::R10D | Register::R10W | Register::R10L => GPR_R10,
        Register::R11 | Register::R11D | Register::R11W | Register::R11L => GPR_R11,
        Register::R12 | Register::R12D | Register::R12W | Register::R12L => GPR_R12,
        Register::R13 | Register::R13D | Register::R13W | Register::R13L => GPR_R13,
        Register::R14 | Register::R14D | Register::R14W | Register::R14L => GPR_R14,
        Register::R15 | Register::R15D | Register::R15W | Register::R15L => GPR_R15,
        _ => GPR_RAX,
    }
}

/// Return `(gpr_index, bitmask, bit_shift)` for writing a value into `reg`.
/// High-byte registers (`AH`/`CH`/`DH`/`BH`) use mask `0xFF00` and shift `8`.
/// 32-bit and 64-bit registers use `u64::MAX` (x86-64 zero-extends 32-bit writes).
#[must_use]
pub fn reg_write_mask_and_shift(reg: iced_x86::Register) -> (usize, u64, u32) {
    use iced_x86::Register;
    let gpr = reg_to_gpr(reg);
    match reg {
        Register::AH | Register::CH | Register::DH | Register::BH => (gpr, 0xFF00, 8),
        Register::AL
        | Register::CL
        | Register::DL
        | Register::BL
        | Register::SPL
        | Register::BPL
        | Register::SIL
        | Register::DIL
        | Register::R8L
        | Register::R9L
        | Register::R10L
        | Register::R11L
        | Register::R12L
        | Register::R13L
        | Register::R14L
        | Register::R15L => (gpr, 0xFF, 0),
        Register::AX
        | Register::CX
        | Register::DX
        | Register::BX
        | Register::SP
        | Register::BP
        | Register::SI
        | Register::DI
        | Register::R8W
        | Register::R9W
        | Register::R10W
        | Register::R11W
        | Register::R12W
        | Register::R13W
        | Register::R14W
        | Register::R15W => (gpr, 0xFFFF, 0),
        _ => (gpr, u64::MAX, 0),
    }
}

/// Extract the value of an x86 GPR (including `AH`/`CH`/`DH`/`BH`, 8/16/32/64-bit sub-registers).
#[must_use]
pub fn read_gpr_reg(gprs: &[u64; 18], reg: iced_x86::Register) -> u64 {
    use iced_x86::Register;
    let raw = gprs[reg_to_gpr(reg)];
    match reg {
        Register::AH | Register::CH | Register::DH | Register::BH => (raw >> 8) & 0xFF,
        Register::AL
        | Register::CL
        | Register::DL
        | Register::BL
        | Register::SPL
        | Register::BPL
        | Register::SIL
        | Register::DIL
        | Register::R8L
        | Register::R9L
        | Register::R10L
        | Register::R11L
        | Register::R12L
        | Register::R13L
        | Register::R14L
        | Register::R15L => raw & 0xFF,
        Register::AX
        | Register::CX
        | Register::DX
        | Register::BX
        | Register::SP
        | Register::BP
        | Register::SI
        | Register::DI
        | Register::R8W
        | Register::R9W
        | Register::R10W
        | Register::R11W
        | Register::R12W
        | Register::R13W
        | Register::R14W
        | Register::R15W => raw & 0xFFFF,
        Register::EAX
        | Register::ECX
        | Register::EDX
        | Register::EBX
        | Register::ESP
        | Register::EBP
        | Register::ESI
        | Register::EDI
        | Register::R8D
        | Register::R9D
        | Register::R10D
        | Register::R11D
        | Register::R12D
        | Register::R13D
        | Register::R14D
        | Register::R15D => raw & 0xFFFF_FFFF,
        _ => raw,
    }
}

/// Sign-extend an MMIO read value when the decoded instruction is `MOVSX` / `MOVSXD`.
#[must_use]
pub fn extend_mmio_read(instruction: Option<iced_x86::Instruction>, raw: u64, size: usize) -> u64 {
    let is_sign_ext = instruction.is_some_and(|i| {
        matches!(
            i.mnemonic(),
            iced_x86::Mnemonic::Movsx | iced_x86::Mnemonic::Movsxd
        )
    });
    if !is_sign_ext {
        return raw;
    }
    match size {
        1 => (raw as i8) as i64 as u64,
        2 => (raw as i16) as i64 as u64,
        4 => (raw as i32) as i64 as u64,
        _ => raw,
    }
}

// Segment Indices (NVMM ABI)
pub const SEG_ES: usize = 0;
pub const SEG_CS: usize = 1;
pub const SEG_SS: usize = 2;
pub const SEG_DS: usize = 3;
pub const SEG_FS: usize = 4;
pub const SEG_GS: usize = 5;
pub const SEG_GDT: usize = 6;
pub const SEG_IDT: usize = 7;
pub const SEG_LDT: usize = 8;
pub const SEG_TR: usize = 9;

// CR Indices (NVMM ABI)
pub const CR0: usize = 0;
pub const CR2: usize = 1;
pub const CR3: usize = 2;
pub const CR4: usize = 3;
pub const CR8: usize = 4;
pub const XCR0: usize = 5;

// DR Indices (NVMM ABI)
pub const DR6: usize = 4;
pub const DR7: usize = 5;

// MSR Indices (RenkuOS/NetBSD NVMM convention)
pub const MSR_EFER: usize = 0;
pub const MSR_STAR: usize = 1;
pub const MSR_LSTAR: usize = 2;
pub const MSR_CSTAR: usize = 3;
pub const MSR_SFMASK: usize = 4;
pub const MSR_KERNEL_GS_BASE: usize = 5;
pub const MSR_PAT: usize = 9;

// CR0 Bits
pub const CR0_PE: u64 = 1 << 0;
pub const CR0_MP: u64 = 1 << 1;
pub const CR0_EM: u64 = 1 << 2;
pub const CR0_TS: u64 = 1 << 3;
pub const CR0_ET: u64 = 1 << 4;
pub const CR0_NE: u64 = 1 << 5;
pub const CR0_WP: u64 = 1 << 16;
pub const CR0_AM: u64 = 1 << 18;
pub const CR0_NW: u64 = 1 << 29;
pub const CR0_CD: u64 = 1 << 30;
pub const CR0_PG: u64 = 1 << 31;

// CR4 Bits
pub const CR4_PAE: u64 = 1 << 5;

// EFER Bits
pub const EFER_LME: u64 = 1 << 8;
pub const EFER_LMA: u64 = 1 << 10;
pub const EFER_NXE: u64 = 1 << 11;

bitflags! {
    /// x86 Segment Attributes for GDT/LDT entries
    pub struct SegmentAttributes: u16 {
        const ACCESSED      = 1 << 0;
        const RW            = 1 << 1;
        const DC            = 1 << 2;
        const EXECUTABLE    = 1 << 3;
        const DESC_TYPE     = 1 << 4;
        const DPL0          = 0;
        const DPL3          = (1 << 5) | (1 << 6);
        const PRESENT       = 1 << 7;
        const LONG_MODE     = 1 << 13;
        const DB            = 1 << 14;
        const GRANULARITY   = 1 << 15;
    }
}

impl SegmentAttributes {
    pub const REAL_MODE_CODE: Self = Self::from_bits_truncate(
        Self::PRESENT.bits() | Self::DESC_TYPE.bits() | Self::EXECUTABLE.bits() | Self::RW.bits(),
    );
    pub const REAL_MODE_DATA: Self =
        Self::from_bits_truncate(Self::PRESENT.bits() | Self::DESC_TYPE.bits() | Self::RW.bits());
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::Register;

    #[test]
    fn test_reg_to_gpr() {
        assert_eq!(reg_to_gpr(Register::RAX), GPR_RAX);
        assert_eq!(reg_to_gpr(Register::EAX), GPR_RAX);
        assert_eq!(reg_to_gpr(Register::AX), GPR_RAX);
        assert_eq!(reg_to_gpr(Register::AL), GPR_RAX);

        assert_eq!(reg_to_gpr(Register::RSP), GPR_RSP);
        assert_eq!(reg_to_gpr(Register::ESP), GPR_RSP);

        assert_eq!(reg_to_gpr(Register::R15), GPR_R15);
        assert_eq!(reg_to_gpr(Register::R15L), GPR_R15);

        assert_eq!(reg_to_gpr(Register::AH), GPR_RAX);
        assert_eq!(reg_to_gpr(Register::BH), GPR_RBX);
        assert_eq!(reg_to_gpr(Register::CH), GPR_RCX);
        assert_eq!(reg_to_gpr(Register::DH), GPR_RDX);

        let mut gprs = [0u64; 18];
        gprs[GPR_RCX] = 0x1122_3344_5566_7788;
        assert_eq!(read_gpr_reg(&gprs, Register::CL), 0x88);
        assert_eq!(read_gpr_reg(&gprs, Register::CH), 0x77);
        assert_eq!(read_gpr_reg(&gprs, Register::CX), 0x7788);
        assert_eq!(read_gpr_reg(&gprs, Register::ECX), 0x5566_7788);
        assert_eq!(read_gpr_reg(&gprs, Register::RCX), 0x1122_3344_5566_7788);

        assert_eq!(reg_write_mask_and_shift(Register::CH), (GPR_RCX, 0xFF00, 8));
        assert_eq!(reg_write_mask_and_shift(Register::CL), (GPR_RCX, 0xFF, 0));
        assert_eq!(reg_write_mask_and_shift(Register::CX), (GPR_RCX, 0xFFFF, 0));
        assert_eq!(
            reg_write_mask_and_shift(Register::ECX),
            (GPR_RCX, u64::MAX, 0)
        );

        let mut dec = iced_x86::Decoder::with_ip(64, &[0x48, 0x0F, 0xBE, 0x03], 0, 0);
        let movsx = dec.iter().next(); // movsx rax, byte ptr [rbx]
        assert_eq!(extend_mmio_read(movsx, 0x80, 1), u64::MAX - 0x7F);
        assert_eq!(extend_mmio_read(movsx, 0x7F, 1), 0x7F);

        // RIP is not a GPR in reg_to_gpr match
        assert_eq!(reg_to_gpr(Register::RIP), GPR_RAX); // Default case
    }

    #[test]
    fn test_segment_attributes() {
        let code = SegmentAttributes::REAL_MODE_CODE;
        assert!(code.contains(SegmentAttributes::PRESENT));
        assert!(code.contains(SegmentAttributes::EXECUTABLE));
        assert!(code.contains(SegmentAttributes::RW));

        let data = SegmentAttributes::REAL_MODE_DATA;
        assert!(data.contains(SegmentAttributes::PRESENT));
        assert!(!data.contains(SegmentAttributes::EXECUTABLE));
        assert!(data.contains(SegmentAttributes::RW));
    }
}
