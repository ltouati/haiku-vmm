use vm_memory::ByteValued;

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PvClockVcpuTimeInfo {
    pub version: u32,
    pub pad0: u32,
    pub tsc_timestamp: u64,
    pub system_time: u64,
    pub tsc_to_system_mul: u32,
    pub tsc_shift: i8,
    pub flags: u8,
    pub pad: [u8; 2],
}

// Implement ByteValued to allow writing to GuestMemory
unsafe impl ByteValued for PvClockVcpuTimeInfo {}

impl PvClockVcpuTimeInfo {
    #[must_use]
    pub fn new(tsc_timestamp: u64, system_time_ns: u64) -> Self {
        // Calculate frequency parameters dynamically like Crosvm
        // Target: NSEC_PER_SEC (1_000_000_000)
        // Base: 3.0 GHz (3_000_000_000) - Hardcoded for now matches earlier logic
        let (mul, shift) = freq_scale_shift(1_000_000_000, 3_000_000_000);

        Self {
            version: 0,
            pad0: 0,
            tsc_timestamp,
            system_time: system_time_ns,
            tsc_to_system_mul: mul,
            tsc_shift: shift,
            flags: 1, // PVCLOCK_TSC_STABLE_BIT
            pad: [0; 2],
        }
    }
}

/// Calculate a (multiplier, shift) pair for scaled math of clocks.
/// Adapted from Crosvm.
fn freq_scale_shift(scaled_hz: u64, base_hz: u64) -> (u32, i8) {
    if scaled_hz == 0 || base_hz == 0 {
        // Fallback to avoid panic, though valid freq strictly required
        return (0, 0);
    }
    let mut shift = 0;
    let mut scaled_hz = u128::from(scaled_hz);
    let mut base_hz = u128::from(base_hz);
    if scaled_hz >= base_hz {
        while scaled_hz >= base_hz {
            base_hz <<= 1;
            shift += 1;
        }
    } else {
        while base_hz > 2 * scaled_hz {
            scaled_hz <<= 1;
            shift -= 1;
        }
    }
    assert!(base_hz < (1u128 << 65) && scaled_hz < (1u128 << 65));
    // The loop ensures:
    // If original scaled >= base, loop increases base until base > scaled.
    // Wait, crosvm comment: "scaled_hz < (1u128 << 65)".
    // The division:
    let mult: u32 = ((scaled_hz << 32) / base_hz)
        .try_into()
        .expect("should not overflow");
    (mult, shift)
}
