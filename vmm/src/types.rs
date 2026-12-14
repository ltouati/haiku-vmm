#[derive(Debug, Clone)]
pub enum VmExit {
    Io {
        port: u16,
        is_in: bool,
        data: [u8; 8],
        op_size: u8,
        npc: u64,
    },
    Memory {
        gpa: u64,
        is_write: bool,
        inst_len: u8,
        inst_bytes: [u8; 15],
        value: u64,
    },
    RdMsr {
        msr: u32,
        npc: u64,
    },
    WrMsr {
        msr: u32,
        val: u64,
        npc: u64,
    },
    Interrupted,
    Halted {
        /// True when `RFLAGS.IF == 0` (permanent halt: `cli; hlt` in Linux `halt` / `panic`).
        interrupts_disabled: bool,
    },
    Monitor {
        npc: u64,
    },
    Mwait {
        npc: u64,
    },
    InterruptWindow,
    Shutdown,
    Unknown(u64),
}

impl VmExit {
    /// Return a static, allocation-free discriminant name for stats/metrics.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Io { .. } => "Io",
            Self::Memory { .. } => "Memory",
            Self::RdMsr { .. } => "RdMsr",
            Self::WrMsr { .. } => "WrMsr",
            Self::Interrupted => "Interrupted",
            Self::Halted { .. } => "Halted",
            Self::Monitor { .. } => "Monitor",
            Self::Mwait { .. } => "Mwait",
            Self::InterruptWindow => "InterruptWindow",
            Self::Shutdown => "Shutdown",
            Self::Unknown(_) => "Unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub enum VmAction {
    Continue,
    AdvanceRip(u64),
    WriteRegAndContinue {
        reg: usize,
        val: u64,
        mask: u64,
        advance_rip: u64,
    },
    SetRip(u64),
    /// Write RDMSR result into EAX/EDX and set RIP to `next_rip` in a single GPRS round-trip.
    WriteRdmsr {
        val: u64,
        next_rip: u64,
    },
    WriteRegMasked {
        reg: usize,
        val: u64,
        mask: u64,
        next_rip: u64,
    },
    WaitForInterrupt {
        inst_len: u64,
    },
    Shutdown,
    /// Request immediate interrupt injection (used by `INT_READY` handler)
    InjectInterrupt(Vec<u8>),
    Return(VmExit),
}
