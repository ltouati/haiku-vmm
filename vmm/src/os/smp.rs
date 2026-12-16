// SPDX-License-Identifier: MIT
//! Multi-vCPU SMP coordination: AP INIT/SIPI startup state machine, ICR target
//! resolution, real-mode AP SIPI register state, and coordinated VM shutdown.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};

use crate::system::backend::HypervisorBackend;
use crate::system::nvmm::sys::{NvmmX64State, NvmmX64StateSeg};
use crate::system::vmachine::regs;
use crate::system::vmachine::vcpu::VcpuInjector;

/// Maximum supported vCPUs (`0..=14`), leaving APIC ID `15` (`0xF`) free for the 4-bit IOAPIC ID.
pub const MAX_VCPUS: u8 = 15;

/// APIC ICR delivery modes (Intel SDM Vol. 3A §10.6.1).
pub const ICR_DELIVERY_FIXED: u32 = 0;
pub const ICR_DELIVERY_LOWEST: u32 = 1;
pub const ICR_DELIVERY_INIT: u32 = 5;
pub const ICR_DELIVERY_STARTUP: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApRunState {
    /// Parked at 0% CPU awaiting INIT + SIPI.
    WaitForSipi,
    /// SIPI received with 4 KiB page vector; AP thread must load real-mode state and run.
    StartAtVector(u8),
    /// Actively executing guest code.
    Running,
}

struct ApSlot<B: HypervisorBackend> {
    state: Mutex<ApRunState>,
    cv: Condvar,
    injector: OnceLock<VcpuInjector<B>>,
}

impl<B: HypervisorBackend> ApSlot<B> {
    fn new(initial: ApRunState) -> Self {
        Self {
            state: Mutex::new(initial),
            cv: Condvar::new(),
            injector: OnceLock::new(),
        }
    }
}

/// Shared coordinator for all vCPUs (`0 = BSP`, `1..num_cpus = APs`).
pub struct SmpCoordinator<B: HypervisorBackend> {
    num_cpus: u8,
    slots: Vec<ApSlot<B>>,
}

impl<B: HypervisorBackend> SmpCoordinator<B> {
    #[must_use]
    pub fn new(num_cpus: u8) -> Self {
        let count = num_cpus.clamp(1, MAX_VCPUS);
        let mut slots = Vec::with_capacity(usize::from(count));
        for id in 0..count {
            let initial = if id == 0 {
                ApRunState::Running
            } else {
                ApRunState::WaitForSipi
            };
            slots.push(ApSlot::new(initial));
        }
        Self {
            num_cpus: count,
            slots,
        }
    }

    #[must_use]
    pub fn num_cpus(&self) -> u8 {
        self.num_cpus
    }

    pub fn register_injector(&self, vcpu_id: u32, injector: VcpuInjector<B>) {
        if let Some(slot) = self.slots.get(vcpu_id as usize) {
            let _ = slot.injector.set(injector);
        }
    }

    /// Resolve destination vCPU IDs for a LAPIC ICR write.
    #[must_use]
    pub fn resolve_icr_targets(src_id: u32, num_cpus: u8, icr_low: u32, icr_high: u32) -> Vec<u32> {
        let shorthand = (icr_low >> 18) & 0x3;
        let dest_mode = (icr_low >> 11) & 0x1;
        let dest = (icr_high >> 24) & 0xFF;
        let count = u32::from(num_cpus);
        let mut targets = Vec::new();

        match shorthand {
            0 => {
                if dest_mode == 0 {
                    // Physical destination mode
                    if dest == 0xFF {
                        targets.extend(0..count);
                    } else if dest < count {
                        targets.push(dest);
                    }
                } else {
                    // Logical flat destination mode: bit i corresponds to APIC ID i (0..8)
                    for id in 0..count.min(8) {
                        if (dest & (1 << id)) != 0 {
                            targets.push(id);
                        }
                    }
                }
            }
            1 => {
                if src_id < count {
                    targets.push(src_id);
                }
            }
            2 => targets.extend(0..count),
            3 => {
                for id in 0..count {
                    if id != src_id {
                        targets.push(id);
                    }
                }
            }
            _ => {}
        }
        targets
    }

    /// Handle an INIT IPI (`delivery_mode == 5`) written to `APIC_ICR_LOW`.
    pub fn handle_init(&self, src_id: u32, icr_low: u32, icr_high: u32) {
        let level_assert = (icr_low & (1 << 14)) != 0;
        let trigger_level = (icr_low & (1 << 15)) != 0;
        // Intel SDM: INIT level de-assert (level=0, trigger=1) is a legacy bus sync no-op.
        if !level_assert && trigger_level {
            return;
        }

        let targets = Self::resolve_icr_targets(src_id, self.num_cpus, icr_low, icr_high);
        for target_id in targets {
            if target_id == 0 {
                continue; // Never reset BSP via INIT
            }
            let Some(slot) = self.slots.get(target_id as usize) else {
                continue;
            };
            let was_running = {
                let mut st = slot.state.lock().expect("Poisoned SMP state lock");
                let prev = *st;
                *st = ApRunState::WaitForSipi;
                slot.cv.notify_all();
                prev == ApRunState::Running
            };
            log::debug!("SMP: INIT delivered from vCPU {src_id} -> vCPU {target_id}");
            if was_running
                && let Some(inj) = slot.injector.get()
            {
                let _ = inj.kick();
            }
        }
    }

    /// Handle a Startup IPI (`delivery_mode == 6`) written to `APIC_ICR_LOW`.
    pub fn handle_sipi(&self, src_id: u32, icr_low: u32, icr_high: u32) {
        let vector = (icr_low & 0xFF) as u8;
        let targets = Self::resolve_icr_targets(src_id, self.num_cpus, icr_low, icr_high);
        for target_id in targets {
            if target_id == 0 {
                continue;
            }
            let Some(slot) = self.slots.get(target_id as usize) else {
                continue;
            };
            let mut st = slot.state.lock().expect("Poisoned SMP state lock");
            // Per Intel SDM Vol 3A §10.4.7.3: ignore duplicate SIPI once AP has left WaitForSipi.
            if *st == ApRunState::WaitForSipi {
                *st = ApRunState::StartAtVector(vector);
                slot.cv.notify_all();
                log::info!(
                    "SMP: SIPI(vector={vector:#04x}, entry={:#x}) from vCPU {src_id} -> vCPU {target_id}",
                    u64::from(vector) << 12
                );
            }
        }
    }

    /// Check whether an AP has been reset back to `WaitForSipi` (e.g. via INIT).
    #[must_use]
    pub fn is_waiting_for_sipi(&self, vcpu_id: u32) -> bool {
        let Some(slot) = self.slots.get(vcpu_id as usize) else {
            return false;
        };
        *slot.state.lock().expect("Poisoned SMP state lock") == ApRunState::WaitForSipi
    }

    /// Check whether an AP is currently in `Running` state (returns `false` on both
    /// `WaitForSipi` and hot-reset `StartAtVector` so immediate INIT+SIPI never misses reset).
    #[must_use]
    pub fn is_running(&self, vcpu_id: u32) -> bool {
        let Some(slot) = self.slots.get(vcpu_id as usize) else {
            return false;
        };
        *slot.state.lock().expect("Poisoned SMP state lock") == ApRunState::Running
    }

    /// Transition an AP back to `WaitForSipi` (e.g. after `cli; hlt` on CPU offline/poweroff).
    pub fn park_ap(&self, vcpu_id: u32) {
        if vcpu_id == 0 {
            return;
        }
        if let Some(slot) = self.slots.get(vcpu_id as usize) {
            let mut st = slot.state.lock().expect("Poisoned SMP state lock");
            *st = ApRunState::WaitForSipi;
        }
    }

    /// Park an AP thread at 0% CPU until it receives a SIPI vector or `shutdown` is signaled.
    pub fn wait_for_sipi(&self, vcpu_id: u32, shutdown: &AtomicBool) -> Option<u8> {
        let slot = self.slots.get(vcpu_id as usize)?;
        let mut st = slot.state.lock().expect("Poisoned SMP state lock");
        loop {
            if shutdown.load(Ordering::SeqCst) {
                return None;
            }
            match *st {
                ApRunState::StartAtVector(vec) => {
                    *st = ApRunState::Running;
                    return Some(vec);
                }
                ApRunState::WaitForSipi | ApRunState::Running => {
                    st = slot.cv.wait(st).expect("Poisoned SMP condvar");
                }
            }
        }
    }

    /// Kick target vCPUs (used after Fixed/LowestPrio IPIs to wake any userspace-halted vCPUs).
    pub fn kick_targets(&self, src_id: u32, icr_low: u32, icr_high: u32) {
        let targets = Self::resolve_icr_targets(src_id, self.num_cpus, icr_low, icr_high);
        for target_id in targets {
            if target_id == src_id {
                continue;
            }
            if let Some(slot) = self.slots.get(target_id as usize)
                && let Some(inj) = slot.injector.get()
            {
                let _ = inj.kick();
            }
        }
    }

    /// Resolve destination vCPU IDs for an x86 MSI/MSI-X message address (Intel SDM Vol. 3A §10.11.1).
    ///
    /// Bits `[19:12]` hold the 8-bit Destination ID; bit `2` selects Logical (1) vs. Physical (0) mode.
    #[must_use]
    pub fn resolve_msi_targets(num_cpus: u8, msi_addr: u64) -> Vec<u32> {
        let dest = ((msi_addr >> 12) & 0xFF) as u32;
        let dest_mode_logical = (msi_addr & (1 << 2)) != 0;
        let count = u32::from(num_cpus);
        let mut targets = Vec::new();

        if !dest_mode_logical {
            if dest == 0xFF {
                targets.extend(0..count);
            } else if dest < count {
                targets.push(dest);
            }
        } else {
            for id in 0..count.min(8) {
                if (dest & (1 << id)) != 0 {
                    targets.push(id);
                }
            }
        }
        targets
    }

    /// Kick the exact target vCPU(s) encoded in an MSI/MSI-X message address so halted APs wake
    /// immediately instead of waiting for `VcpuRunner::wait_for_interrupt()`'s timeout.
    pub fn kick_msi_target(&self, msi_addr: u64) {
        let dest = ((msi_addr >> 12) & 0xFF) as u32;
        let dest_mode_logical = (msi_addr & (1 << 2)) != 0;
        let count = u32::from(self.num_cpus);

        if !dest_mode_logical && dest < count {
            // Fast lock-free, allocation-free path for the 99.9% physical unicast MSI-X case.
            if let Some(slot) = self.slots.get(dest as usize)
                && let Some(inj) = slot.injector.get()
            {
                let _ = inj.kick();
            }
            return;
        }

        for target_id in Self::resolve_msi_targets(self.num_cpus, msi_addr) {
            if let Some(slot) = self.slots.get(target_id as usize)
                && let Some(inj) = slot.injector.get()
            {
                let _ = inj.kick();
            }
        }
    }

    /// Wake every parked or running vCPU so all threads observe `shutdown_flag` and exit cleanly.
    pub fn wake_all_for_shutdown(&self) {
        for slot in &self.slots {
            {
                let _st = slot.state.lock().expect("Poisoned SMP state lock");
                slot.cv.notify_all();
            }
            if let Some(inj) = slot.injector.get() {
                let _ = inj.kick();
            }
        }
    }
}

/// Construct the architectural x86 16-bit real-mode startup `NvmmX64State` loaded into an AP
/// upon receiving a SIPI with page `vector` (`CS = vector << 8`, `CS.base = vector << 12`, `RIP = 0`).
///
/// Segment attributes match `nvmm_x86_resetstate` so both AMD SVM and Intel VMX Unrestricted
/// Guest accept VMENTRY cleanly.
#[must_use]
pub fn build_ap_sipi_state(vector: u8) -> NvmmX64State {
    let mut state = NvmmX64State::default();

    let cs = NvmmX64StateSeg {
        selector: u16::from(vector) << 8,
        base: u64::from(vector) << 12,
        limit: 0xFFFF,
        attrib: 0x009B, // Code, exec/read/accessed, S=1, DPL=0, P=1, 16-bit
    };
    let data = NvmmX64StateSeg {
        selector: 0,
        base: 0,
        limit: 0xFFFF,
        attrib: 0x0093, // Data, read/write/accessed, S=1, DPL=0, P=1, 16-bit
    };
    let tbl = NvmmX64StateSeg {
        selector: 0,
        base: 0,
        limit: 0xFFFF,
        attrib: 0x0092,
    };
    let ldt = NvmmX64StateSeg {
        selector: 0,
        base: 0,
        limit: 0xFFFF,
        attrib: 0x0082, // System LDT, S=0, P=1
    };
    let tr = NvmmX64StateSeg {
        selector: 0,
        base: 0,
        limit: 0xFFFF,
        // 32/64-bit busy TSS (type=11, S=0, P=1): valid in real mode, 32-bit
        // protected mode, and IA-32e 64-bit long mode. On Intel VMX hardware,
        // a 16-bit busy TSS (type=3 / 0x0083) causes #GP / VM-entry failure
        // when Linux trampoline_64.S enables CR0.PG + EFER.LME before LTR.
        attrib: 0x008B,
    };

    state.segs[regs::SEG_CS] = cs;
    state.segs[regs::SEG_DS] = data;
    state.segs[regs::SEG_ES] = data;
    state.segs[regs::SEG_FS] = data;
    state.segs[regs::SEG_GS] = data;
    state.segs[regs::SEG_SS] = data;
    state.segs[regs::SEG_GDT] = tbl;
    state.segs[regs::SEG_IDT] = tbl;
    state.segs[regs::SEG_LDT] = ldt;
    state.segs[regs::SEG_TR] = tr;

    state.gprs[regs::GPR_RDX] = 0x0000_0600;
    state.gprs[regs::GPR_RIP] = 0;
    state.gprs[regs::GPR_RFLAGS] = 0x2;

    state.crs[regs::CR0] = 0x6000_0010; // CD | NW | ET (real mode: PE=0, PG=0)
    state.crs[regs::CR2] = 0;
    state.crs[regs::CR3] = 0;
    state.crs[regs::CR4] = 0;
    state.crs[regs::CR8] = 0;
    state.crs[regs::XCR0] = 1;

    state.drs[regs::DR6] = 0xFFFF_0FF0;
    state.drs[regs::DR7] = 0x0000_0400;

    state.msrs[regs::MSR_EFER] = 0;
    state.msrs[regs::MSR_PAT] = 0x0007_0406_0007_0406;
    state.fpu.fx_cw = 0x037F;
    state.fpu.fx_mxcsr = 0x1F80;

    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::backend::MockBackend;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn test_smp_msi_target_resolution() {
        // Physical unicast to APIC ID 3 (0xFEE0_3000)
        assert_eq!(
            SmpCoordinator::<MockBackend>::resolve_msi_targets(4, 0xFEE0_3000),
            vec![3]
        );
        // Physical broadcast (0xFEEF_F000)
        assert_eq!(
            SmpCoordinator::<MockBackend>::resolve_msi_targets(4, 0xFEEF_F000),
            vec![0, 1, 2, 3]
        );
        // Logical flat mask 0b1010 -> CPUs 1 and 3 (bit 2 = DM=1)
        assert_eq!(
            SmpCoordinator::<MockBackend>::resolve_msi_targets(4, 0xFEE0_A004),
            vec![1, 3]
        );
        // Out-of-range physical ID ignored
        assert!(SmpCoordinator::<MockBackend>::resolve_msi_targets(4, 0xFEE0_9000).is_empty());
    }

    #[test]
    fn test_smp_icr_target_resolution_shorthands_and_physical() {
        // Physical unicast dest=2
        assert_eq!(
            SmpCoordinator::<MockBackend>::resolve_icr_targets(0, 4, 0x0000_4608, 2 << 24),
            vec![2]
        );
        // Physical broadcast dest=0xFF
        assert_eq!(
            SmpCoordinator::<MockBackend>::resolve_icr_targets(0, 4, 0x0000_4040, 0xFF << 24),
            vec![0, 1, 2, 3]
        );
        // Logical flat mode: bitmask 0b1010 -> vCPUs 1 and 3
        assert_eq!(
            SmpCoordinator::<MockBackend>::resolve_icr_targets(0, 4, 0x0000_0840, 0b1010 << 24),
            vec![1, 3]
        );
        // Shorthand 1 (self)
        assert_eq!(
            SmpCoordinator::<MockBackend>::resolve_icr_targets(2, 4, 1 << 18, 0),
            vec![2]
        );
        // Shorthand 2 (all including self)
        assert_eq!(
            SmpCoordinator::<MockBackend>::resolve_icr_targets(1, 4, 2 << 18, 0),
            vec![0, 1, 2, 3]
        );
        // Shorthand 3 (all excluding self)
        assert_eq!(
            SmpCoordinator::<MockBackend>::resolve_icr_targets(1, 4, 3 << 18, 0),
            vec![0, 2, 3]
        );
    }

    #[test]
    fn test_smp_init_sipi_state_machine_and_duplicate_sipi_ignored() {
        let smp = Arc::new(SmpCoordinator::<MockBackend>::new(4));
        let shutdown = Arc::new(AtomicBool::new(false));
        assert!(smp.is_waiting_for_sipi(1));
        assert!(!smp.is_waiting_for_sipi(0));

        // INIT assert then INIT de-assert on AP 1
        smp.handle_init(0, (ICR_DELIVERY_INIT << 8) | (1 << 14), 1 << 24);
        smp.handle_init(0, (ICR_DELIVERY_INIT << 8) | (1 << 15), 1 << 24);
        assert!(smp.is_waiting_for_sipi(1));

        // First SIPI(0x99) transitions AP 1 to StartAtVector(0x99); second SIPI(0xAA) is ignored!
        smp.handle_sipi(0, (ICR_DELIVERY_STARTUP << 8) | 0x99, 1 << 24);
        smp.handle_sipi(0, (ICR_DELIVERY_STARTUP << 8) | 0xAA, 1 << 24);
        assert_eq!(smp.wait_for_sipi(1, &shutdown), Some(0x99));
        assert!(!smp.is_waiting_for_sipi(1));

        // Subsequent SIPI while Running is ignored
        smp.handle_sipi(0, (ICR_DELIVERY_STARTUP << 8) | 0xBB, 1 << 24);
        assert!(!smp.is_waiting_for_sipi(1));
    }

    #[test]
    fn test_smp_shutdown_wakes_parked_ap() {
        let smp = Arc::new(SmpCoordinator::<MockBackend>::new(2));
        let shutdown = Arc::new(AtomicBool::new(false));

        let smp_t = Arc::clone(&smp);
        let sh_t = Arc::clone(&shutdown);
        let handle = thread::spawn(move || smp_t.wait_for_sipi(1, &sh_t));

        thread::sleep(Duration::from_millis(20));
        shutdown.store(true, Ordering::SeqCst);
        smp.wake_all_for_shutdown();

        assert_eq!(handle.join().unwrap(), None);
    }

    #[test]
    fn test_build_ap_sipi_state_real_mode_registers() {
        let st = build_ap_sipi_state(0x99);
        assert_eq!(st.segs[regs::SEG_CS].selector, 0x9900);
        assert_eq!(st.segs[regs::SEG_CS].base, 0x99000);
        assert_eq!(st.segs[regs::SEG_CS].limit, 0xFFFF);
        assert_eq!(st.segs[regs::SEG_CS].attrib, 0x009B);
        assert_eq!(st.segs[regs::SEG_DS].attrib, 0x0093);
        // Intel VMX requires 32/64-bit busy TSS (type=11 -> 0x008B) so APs can
        // enable CR0.PG + EFER.LME into IA-32e mode before loading a TSS via LTR.
        assert_eq!(st.segs[regs::SEG_TR].attrib, 0x008B);
        assert_eq!(st.gprs[regs::GPR_RIP], 0);
        assert_eq!(st.gprs[regs::GPR_RFLAGS], 0x2);
        assert_eq!(st.crs[regs::CR0], 0x6000_0010);
        assert_eq!(st.crs[regs::CR3], 0);
        assert_eq!(st.crs[regs::CR4], 0);
        assert_eq!(st.crs[regs::XCR0], 1);
        assert_eq!(st.drs[regs::DR6], 0xFFFF_0FF0);
        assert_eq!(st.drs[regs::DR7], 0x0000_0400);
        assert_eq!(st.msrs[regs::MSR_EFER], 0);
        assert_eq!(st.msrs[regs::MSR_PAT], 0x0007_0406_0007_0406);
    }
}
