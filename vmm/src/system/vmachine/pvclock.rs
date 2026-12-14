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

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PvClockWallClock {
    pub version: u32,
    pub sec: u32,
    pub nsec: u32,
}

unsafe impl ByteValued for PvClockWallClock {}

pub const PVCLOCK_TSC_FREQ_HZ: u64 = 4_291_928_000;

/// Measure the host TSC frequency in Hz using serialized `rdtsc` against `Instant::now()`.
/// Takes the median of 3 short samples to filter out host scheduler preemption jitter.
/// Falls back to `PVCLOCK_TSC_FREQ_HZ` if the measurement looks invalid.
#[must_use]
pub fn measure_host_tsc_hz() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::{_mm_lfence, _rdtsc};
        use std::time::{Duration, Instant};

        let mut samples = [0u64; 3];
        let mut count = 0usize;

        for _ in 0..samples.len() {
            unsafe { _mm_lfence() };
            let t0 = Instant::now();
            let tsc0 = unsafe { _rdtsc() };
            unsafe { _mm_lfence() };

            std::thread::sleep(Duration::from_millis(10));

            unsafe { _mm_lfence() };
            let tsc1 = unsafe { _rdtsc() };
            let dt_ns = t0.elapsed().as_nanos();
            unsafe { _mm_lfence() };

            if dt_ns >= 1_000_000 && tsc1 > tsc0 {
                let hz = (u128::from(tsc1 - tsc0) * 1_000_000_000u128 / dt_ns) as u64;
                // Plausible x86_64 TSC range: 100 MHz .. 20 GHz
                if (100_000_000..=20_000_000_000).contains(&hz) {
                    samples[count] = hz;
                    count += 1;
                }
            }
        }

        if count > 0 {
            let valid = &mut samples[..count];
            valid.sort_unstable();
            return valid[count / 2];
        }
    }
    PVCLOCK_TSC_FREQ_HZ
}

impl PvClockVcpuTimeInfo {
    #[must_use]
    pub fn new(tsc_timestamp: u64, system_time_ns: u64) -> Self {
        Self::new_with_freq(tsc_timestamp, system_time_ns, PVCLOCK_TSC_FREQ_HZ)
    }

    #[must_use]
    pub fn new_with_freq(tsc_timestamp: u64, system_time_ns: u64, tsc_freq_hz: u64) -> Self {
        // Calculate frequency parameters dynamically like Crosvm
        // Target: NSEC_PER_SEC (1_000_000_000)
        let (mul, shift) = freq_scale_shift(1_000_000_000, tsc_freq_hz);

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
