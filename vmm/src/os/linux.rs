#![allow(clippy::too_many_lines)]
#![allow(clippy::missing_panics_doc)]
use anyhow::{Context, anyhow};
use gdbstub::stub::state_machine::GdbStubStateMachine;
use gdbstub::target::ext::base::singlethread::SingleThreadResume;

use iced_x86::{Decoder, DecoderOptions};
use linux_loader::{
    bootparam::{boot_params, setup_header},
    configurator::{BootConfigurator, BootParams, linux::LinuxBootConfigurator},
    loader::{KernelLoader, KernelLoaderResult, bzimage::BzImage, elf::Elf},
};
use log::{debug, error, info, warn};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[cfg(target_os = "linux")]
use libc::{CLOCK_MONOTONIC, itimerspec, timer_create, timer_settime, timer_t};

#[cfg(target_os = "haiku")]
mod haiku_timers {
    #![allow(non_camel_case_types)]

    pub type timer_t = *mut libc::c_void;

    #[repr(C)]
    pub struct itimerspec {
        pub it_interval: libc::timespec,
        pub it_value: libc::timespec,
    }

    unsafe extern "C" {
        pub fn timer_create(
            clockid: libc::clockid_t,
            sevp: *mut libc::sigevent,
            timerid: *mut timer_t,
        ) -> libc::c_int;

        pub fn timer_settime(
            timerid: timer_t,
            flags: libc::c_int,
            new_value: *const itimerspec,
            old_value: *mut itimerspec,
        ) -> libc::c_int;
    }
}
#[cfg(target_os = "haiku")]
use self::haiku_timers::{itimerspec, timer_create, timer_settime, timer_t};
#[cfg(target_os = "haiku")]
use libc::CLOCK_MONOTONIC;
use vm_device::MutDevicePio;
use vm_device::bus::{MmioAddress, MmioRange, PioAddress, PioRange};
use vm_device::device_manager::{MmioManager, PioManager};
use vm_memory::{Address, Bytes, GuestAddress, GuestMemory, GuestMemoryMmap};

// VMM heartbeat timer constants - shared between timer thread and pre_run handler
static VMM_TIMER_VECTOR: u8 = 0xEF; // 239
static mut VMM_TIMER_LAST: Option<std::time::Instant> = None;
const VMM_TIMER_INTERVAL_US: u64 = 1000; // 1ms = 1000 ticks/sec

use crate::devices::cmos::Cmos;
use crate::devices::i8042::I8042Wrapper;
use crate::devices::lapic::{self, Lapic};
use crate::devices::pci::PciHost;
use crate::devices::pic::Pic;
use crate::devices::pit::Pit;
use crate::devices::serial::SerialConsole;
use crate::devices::virtio::virtio_blk::BlockDevice;

// use crate::utils::translate_gva; // Moved to local definition or unused

use crate::devices::virtio::virtio_pci::VirtioPciDevice;

use crate::system::Machine;
use crate::system::backend::HypervisorBackend;
use crate::system::nvmm::sys::{self, NvmmX64State};
use crate::system::vmachine::pvclock::PvClockVcpuTimeInfo;
use crate::system::vmachine::regs;
use crate::system::vmachine::runner::VcpuRunner;
use crate::system::vmachine::vcpu::Vcpu;
use crate::types::{VmAction, VmExit};

// CPU / Boot Constants
const HIMEM_START: u64 = 0x100000;
const BOOT_CMD_START: u64 = 0x20000;
const BOOT_STACK_POINTER: u64 = 0x8ff0;
const ZERO_PAGE_START: u64 = 0x7000;
const BOOT_GDT_OFFSET: u64 = 0x1000;
const TSS_START: u64 = 0x600;
const _PAGE_TABLE_START: u64 = 0xa000;
const INITRD_START: u64 = 0x4000000; // 64MB

// VirtIO Block Defaults
#[allow(dead_code)]
const VIRTIO_BLK_ADDR: u64 = 0xC0000000;
#[allow(dead_code)]
const VIRTIO_BLK_SIZE: u64 = 0x1000;
#[allow(dead_code)]
const VIRTIO_BLK_IRQ: u32 = 9;

// VirtIO RNG Defaults
#[allow(dead_code)]
const VIRTIO_RNG_IRQ: u32 = 11; // Swapped with Console

// VirtIO Console Defaults
#[allow(dead_code)]
const VIRTIO_CONSOLE_IRQ: u32 = 5; // PIRQ B

pub struct Linux64Guest {
    pub kernel_path: PathBuf,
    pub cmdline: String,
    pub memory_size_mib: u64,
    pub disk_path: Option<PathBuf>,
    pub initrd_path: Option<PathBuf>,
}

// Helper to translate GVA to GPA
fn translate_gva<M: GuestMemory>(mem: &M, cr3: u64, gva: u64) -> Option<u64> {
    let pml4_idx = (gva >> 39) & 0x1ff;
    let pdpt_idx = (gva >> 30) & 0x1ff;
    let pd_idx = (gva >> 21) & 0x1ff;
    let pt_idx = (gva >> 12) & 0x1ff;
    let offset = gva & 0xfff;

    let pml4_base = cr3 & !0xfff;
    let pml4_entry: u64 = mem.read_obj(GuestAddress(pml4_base + pml4_idx * 8)).ok()?;
    if pml4_entry & 1 == 0 {
        return None;
    }

    let pdpt_base = pml4_entry & 0x000f_ffff_ffff_f000;
    let pdpt_entry: u64 = mem.read_obj(GuestAddress(pdpt_base + pdpt_idx * 8)).ok()?;
    if pdpt_entry & 1 == 0 {
        return None;
    }

    if pdpt_entry & 0x80 != 0 {
        let phys = (pdpt_entry & 0x000f_ffff_c000_0000) + (gva & 0x3fff_ffff);
        return Some(phys);
    }

    let pd_base = pdpt_entry & 0x000f_ffff_ffff_f000;
    let pd_entry: u64 = mem.read_obj(GuestAddress(pd_base + pd_idx * 8)).ok()?;
    if pd_entry & 1 == 0 {
        return None;
    }

    if pd_entry & 0x80 != 0 {
        let phys = (pd_entry & 0x000f_ffff_ffe0_0000) + (gva & 0x1f_ffff);
        return Some(phys);
    }

    let pt_base = pd_entry & 0x000f_ffff_ffff_f000;
    let pt_entry: u64 = mem.read_obj(GuestAddress(pt_base + pt_idx * 8)).ok()?;
    if pt_entry & 1 == 0 {
        return None;
    }

    let phys = (pt_entry & 0x000f_ffff_ffff_f000) + offset;
    Some(phys)
}

impl Linux64Guest {
    #[must_use]
    pub fn new(
        kernel_path: PathBuf,
        cmdline: String,
        memory_size_mib: u64,
        disk_path: Option<PathBuf>,
        initrd_path: Option<PathBuf>,
    ) -> Self {
        Self {
            kernel_path,
            cmdline,
            memory_size_mib,
            disk_path,
            initrd_path,
        }
    }

    pub fn load<'a, B: HypervisorBackend>(
        &self,
        machine: &'a mut Machine<B>,
    ) -> anyhow::Result<(GuestMemoryMmap, Vcpu<'a, B>)> {
        // 1. Setup Memory
        let guest_mem = self.setup_memory(machine)?;

        // 2. Load Kernel
        let (loader_result, _is_long_mode) = self.load_kernel(&guest_mem)?;
        let entry_point = loader_result.kernel_load.raw_value();

        // 2a. Load Initrd
        let initrd_info = self.load_initrd(&guest_mem)?;

        // 3. Configure Boot Params
        self.configure_boot_params(&guest_mem, initrd_info, loader_result.setup_header)?;

        // 4. Setup VCPU
        let vcpu = self.setup_vcpu_state(machine, &guest_mem, entry_point)?;

        Ok((guest_mem, vcpu))
    }

    fn setup_memory<B: HypervisorBackend>(
        &self,
        machine: &mut Machine<B>,
    ) -> anyhow::Result<GuestMemoryMmap> {
        let mem_size = self.memory_size_mib * 1024 * 1024;
        let guest_mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), mem_size as usize)])
            .map_err(|e| io::Error::other(format!("{e:?}")))?;
        machine.map_guest_memory(&guest_mem)?;
        Ok(guest_mem)
    }

    fn load_kernel(
        &self,
        guest_mem: &GuestMemoryMmap,
    ) -> anyhow::Result<(KernelLoaderResult, bool)> {
        info!("Loading kernel from {:?}", self.kernel_path);
        let mut kernel_file = File::open(&self.kernel_path)?;

        // Try ELF
        if let Ok(res) = Elf::load(
            guest_mem,
            None,
            &mut kernel_file,
            Some(GuestAddress(HIMEM_START)),
        ) {
            info!(
                "Detected ELF Kernel. Entry: 0x{:x}",
                res.kernel_load.raw_value()
            );
            // DEBUG: Check for memory corruption at known crash site
            let crash_addr = GuestAddress(0x03231b7d);
            let mut buf = [0u8; 16];
            if guest_mem.read_slice(&mut buf, crash_addr).is_ok() {
                info!("DEBUG: Memory at 0x3231b7d post-load: {buf:02x?}");
            } else {
                error!("DEBUG: Failed to read memory at 0x3231b7d");
            }
            Ok((res, true))
        } else {
            kernel_file.seek(SeekFrom::Start(0))?;
            let res = BzImage::load(
                guest_mem,
                None,
                &mut kernel_file,
                Some(GuestAddress(HIMEM_START)),
            )?;
            info!(
                "Detected BzImage Kernel. Entry: 0x{:x}",
                res.kernel_load.raw_value()
            );
            Ok((res, false))
        }
    }

    fn load_initrd(&self, guest_mem: &GuestMemoryMmap) -> anyhow::Result<Option<(u64, u64)>> {
        if let Some(path) = &self.initrd_path {
            info!("Loading initrd from {path:?}");
            let mut f = File::open(path)?;
            let size = f.metadata()?.len();

            let addr = GuestAddress(INITRD_START);
            guest_mem.read_volatile_from(addr, &mut f, size as usize)?;
            Ok(Some((INITRD_START, size)))
        } else {
            Ok(None)
        }
    }

    fn configure_boot_params(
        &self,
        guest_mem: &GuestMemoryMmap,
        initrd: Option<(u64, u64)>,
        setup_header: Option<setup_header>,
    ) -> anyhow::Result<()> {
        let mem_size = self.memory_size_mib * 1024 * 1024;
        let mut params = boot_params::default();

        if let Some(header) = setup_header {
            params.hdr = header;
        }

        params.hdr.type_of_loader = 0xFF;
        params.hdr.boot_flag = 0xAA55;
        params.hdr.header = 0x5372_6448;
        let mut cmdline = "console=ttyS0 earlyprintk=serial i8042.nopnp i8042.noaux reboot=k panic=1 pci=conf1 root=/dev/vda rw acpi=off no_timer_check lpj=1000000 tsc=reliable tsc_early_khz=3000000 ignore_loglevel mitigations=off rcu_nocbs=0-63 rcupdate.rcu_cpu_stall_timeout=60 initcall_debug virtio_blk.dyndbg=+p keep_bootcon clocksource=jiffies".to_string();

        // 1. Dynamic VirtIO MMIO Arguments

        // 2. Other Required Flags
        if self.disk_path.is_some() {
            let required_flags = ["root=/dev/vda", "rw", "pci=conf1", "acpi=off"];

            for flag in required_flags {
                if !cmdline.contains(flag) {
                    if !cmdline.is_empty() && !cmdline.ends_with(' ') {
                        cmdline.push(' ');
                    }
                    cmdline.push_str(flag);
                }
            }
        }
        params.hdr.cmd_line_ptr = BOOT_CMD_START as u32;
        params.hdr.cmdline_size = cmdline.len() as u32 + 1;
        params.hdr.kernel_alignment = 0x01000000; // 16MB Alignment

        if let Some((addr, size)) = initrd {
            params.hdr.ramdisk_image = addr as u32;
            params.hdr.ramdisk_size = size as u32;
        }

        add_e820_entry(&mut params, 0, 0x9fc00, 1);
        add_e820_entry(&mut params, 0xE0000, 0x20000, 2); // BIOS/ACPI Area
        add_e820_entry(&mut params, HIMEM_START, mem_size - HIMEM_START, 1);

        // Write MP Table at 0x9FC00 (Top of base memory)
        // Disabled to prevent MMIO APIC Access crash in Nested Virt (Kernel lacks x2APIC support)
        // MP Table is written later in the setup process.

        LinuxBootConfigurator::write_bootparams(
            &BootParams::new(&params, GuestAddress(ZERO_PAGE_START)),
            guest_mem,
        )
        .map_err(|e| io::Error::other(format!("Failed to write boot params: {e:?}")))?;
        info!("Final cmdline: {cmdline}");
        let mut cmdline_bytes = cmdline.as_bytes().to_vec();
        cmdline_bytes.push(0); // Null terminator
        guest_mem.write_slice(&cmdline_bytes, GuestAddress(BOOT_CMD_START))?;
        Ok(())
    }

    fn setup_vcpu_state<'a, B: HypervisorBackend>(
        &self,
        machine: &'a mut Machine<B>,
        guest_mem: &GuestMemoryMmap,
        entry_point: u64,
    ) -> anyhow::Result<Vcpu<'a, B>> {
        let mut vcpu = machine.create_vcpu(0)?;

        // Create TSS (Required for NVMM)
        guest_mem.write_slice(&[0u8; 104], GuestAddress(TSS_START))?;

        // Registers
        let mut state = NvmmX64State::default();

        state.gprs[regs::GPR_RIP] = entry_point;
        state.gprs[regs::GPR_RSP] = BOOT_STACK_POINTER;
        state.gprs[regs::GPR_RSI] = ZERO_PAGE_START;
        state.gprs[regs::GPR_RFLAGS] = 0x2;

        // Segments (64-bit Long Mode)
        // UNIVERSAL ATTRIBUTES: Setting G and L/D bits in both Intel (15, 13) and AMD (11, 9) positions
        // to handle inconsistent NVMM/Hardware bitfield interpretation on Haiku.
        // 0xAA9B = G:1, L:1 in both spots | Access: 0x9B
        // 0xCC93 = G:1, D:1 in both spots | Access: 0x93
        let code_seg = sys::NvmmX64StateSeg {
            selector: 0x8,
            base: 0,
            limit: 0x000fffff,
            attrib: 0xAA9B,
        };

        let data_seg = sys::NvmmX64StateSeg {
            selector: 0x10,
            base: 0,
            limit: 0x000fffff,
            attrib: 0xCC93,
        };

        let tss_seg = sys::NvmmX64StateSeg {
            selector: 0x18,
            base: TSS_START,
            limit: 103,
            attrib: 0x008b,
        };

        let mut null_data = data_seg;
        null_data.selector = 0x0;

        state.segs[regs::SEG_CS] = code_seg;
        state.segs[regs::SEG_DS] = data_seg;
        state.segs[regs::SEG_ES] = data_seg;
        state.segs[regs::SEG_SS] = data_seg;
        state.segs[regs::SEG_FS] = null_data;
        state.segs[regs::SEG_GS] = null_data;
        state.segs[regs::SEG_TR] = tss_seg;

        // GDT Table (Long Mode)
        let mut gdt_table = [0u64; 5];
        gdt_table[0] = 0;
        // Code 64-bit: Flags 0xA (L=1). Access 0x9B.
        gdt_table[1] = make_gdt_entry(0, 0x000fffff, 0x9B, 0xA);
        // Data: Flags 0xC (Big). Access 0x93.
        gdt_table[2] = make_gdt_entry(0, 0x000fffff, 0x93, 0xC);

        gdt_table[3] = make_gdt_entry(TSS_START, 103, 0x8B, 0x0);
        gdt_table[4] = TSS_START >> 32;

        guest_mem.write_slice(
            unsafe { std::slice::from_raw_parts(gdt_table.as_ptr().cast::<u8>(), 40) },
            GuestAddress(BOOT_GDT_OFFSET),
        )?;

        state.segs[regs::SEG_GDT] = sys::NvmmX64StateSeg {
            base: BOOT_GDT_OFFSET,
            limit: 0xffff,
            ..Default::default()
        };

        // Setup Page Tables
        use_long_mode_pagetables(guest_mem)?;

        // CR0 PE | PG | ET. (Matches KVM approx, no NE, no CD/NW yet)
        let cr0 = regs::CR0_PE | regs::CR0_PG | regs::CR0_ET;
        let cr4 = regs::CR4_PAE; // PAE only, no SSE yet (Matches KVM 0x20)
        let efer = regs::EFER_LME | regs::EFER_LMA;

        state.crs[regs::CR0] = cr0;
        state.crs[regs::CR4] = cr4;
        state.crs[regs::CR3] = 0xa000;
        state.msrs[regs::MSR_EFER] = efer;

        state.fpu.fx_cw = 0x037F;
        state.fpu.fx_mxcsr = 0x1F80;

        // Flags for set_state
        let flags = regs::STATE_GPRS
            | regs::STATE_SEGS
            | regs::STATE_CRS
            | regs::STATE_MSRS
            | regs::STATE_FPU
            | regs::STATE_INTR;

        vcpu.set_state(&state, flags)?;

        Ok(vcpu)
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::needless_pass_by_value)]
    pub fn run<B: HypervisorBackend + 'static>(
        &self,
        vcpu: &mut Vcpu<'_, B>,
        guest_mem: &GuestMemoryMmap,
        stats_cb: Option<Box<dyn FnMut(crate::system::vmachine::runner::VmStatsEvent)>>,
        console_out: Option<Box<dyn std::io::Write + Send>>,
        input_source: Option<Receiver<Vec<u8>>>,
        gdb_listener: Option<std::net::TcpListener>,
        wait_for_gdb: bool,
    ) -> anyhow::Result<()> {
        info!("Starting VCPU...");

        // BLOCK SIGUSR1 in Main Thread so child threads inherit mask
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&raw mut set);
            libc::sigaddset(&raw mut set, libc::SIGUSR1);
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
        }

        // ... (CPUID config omitted as it is earlier in function) ...
        // We will assume the replacement content starts AFTER the CPUID config if possible,
        // OR I have to include the whole function.
        // The instruction says "Update run signature".
        // I will replace the signature and the body.
        // Wait, the body is HUGE.
        // I should use `replace_file_content` targeting the function start and end carefully,
        // or just the part I change.
        // But `run` creates `runner` at the end?
        // Ah, `run` creates `runner` then calls `runner.run()`.
        // Let's look at `linux.rs` provided earlier.
        // `run` starts at line 404.
        // CPUID config ends around line 521.
        // Initialization of devices continues...
        // Runner creation is where? It's not in the snippet provided!
        // The snippet ended at line 800 with `virtio_console_pci`.
        // I actually DID NOT SEE where `runner` is created in `linux.rs`.
        // I need to read the end of `linux.rs` 'run' function.

        // I'll read the rest of `linux.rs` first to be safe.

        // Configure CPUID from Host with filters
        vcpu.configure_from_host(|entry| {
            match entry.leaf {
                0x6 => {
                    // Disable Thermal/Power Management (ARAT)
                    // NVMM doesn't handle MSR 0x6E0 (TSC Deadline) implied by ARAT.
                    entry.eax = 0;
                    entry.ebx = 0;
                    entry.ecx = 0;
                    entry.edx = 0;
                }
                0x1 => {
                    // Filter MONITOR/MWAIT (Bit 3), x2APIC (Bit 21) and TSC Deadline (Bit 24)
                    // XSAVE (Bit 26) filtered to prevent GPF.
                    entry.ecx &= !((1 << 3) | (1 << 21) | (1 << 24) | (1 << 26));

                    // Filter MCE (Bit 7) and MCA (Bit 14) to prevent usage of unimplemented MSRs
                    entry.edx &= !((1 << 7) | (1 << 14));

                    // Ensure APIC (Bit 9) is advertised (required for Linux)
                    entry.edx |= 1 << 9;

                    // Set Hypervisor Present Bit (31)
                    entry.ecx |= 1 << 31;

                    // Report only 1 logical processor in this package (EBX bits 16-23)
                    // AND Force Initial APIC ID to 0 (EBX bits 24-31)
                    entry.ebx = (entry.ebx & !0xFFFF0000) | (1 << 16);
                }
                0x4 => {
                    // Filter Deterministic Cache Parameters
                    // Report 1 core per package (EAX bits 26-31 = 0)
                    entry.eax &= !0xFC000000;
                }
                0x7 => {
                    // Filter Extended Features
                    // Block AVX512, BMI, ERMS to allow safe execution without corruption on this backend.
                    // Allowed: FSGSBASE (0), SMEP (7), SMAP (20).
                    // Allowed Mask: 0x100081
                    entry.ebx &= 0x100081;

                    // Filter ECX:
                    // Block PKU (3) and OSPKE (4) to prevent XSETBV GPF (NVMM likely doesn't support PKRU state).
                    // Block everything else (AVX512, VAES, CET) for stability.
                    entry.ecx = 0;

                    // Filter EDX:
                    // Block everything (AVX512, AMX, etc.).
                    entry.edx = 0;
                }
                0x8000_0001 => {
                    // Filter RDTSCP (Bit 27) to avoid #UD if not supported/intercepted correctly.
                    entry.edx &= !(1 << 27);
                    // Filter SVM (Bit 2) to avoid nested virt confusion
                    entry.ecx &= !(1 << 2);
                }
                0x8000_0008 => {
                    // Filter Long Mode Attributes / Topology
                    // ECX bits 0-7: Number of threads - 1. Set to 0.
                    entry.ecx &= !0xFF;
                }
                0x8000_001e => {
                    // Filter AMD Topology
                    // VMWare/Host might report 4 CPUs here. Zero it out to force single CPU.
                    entry.eax = 0;
                    entry.ebx = 0;
                    entry.ecx = 0;
                    entry.edx = 0;
                }
                _ => {}
            }
        })?;

        // Advertise KVM Signature (Leaf 0x40000000)
        let kvm_sig_ebx = 0x4b4d_564b;
        let kvm_sig_ecx = 0x564b_4d56;
        let kvm_sig_edx = 0x0000_004d;

        vcpu.configure_cpuid(
            0x4000_0000,
            0x4000_0001, // EAX for leaf 0x40000000
            kvm_sig_ebx,
            kvm_sig_ecx,
            kvm_sig_edx,
            !0x4000_0001, // Del EAX
            !kvm_sig_ebx, // Del EBX
            !kvm_sig_ecx, // Del ECX
            !kvm_sig_edx, // Del EDX
        )?;

        // Advertise KVM Features (Leaf 0x40000001)
        // Bit 0: KVM_FEATURE_CLOCKSOURCE
        // Bit 3: KVM_FEATURE_CLOCKSOURCE2
        // Bit 24: KVM_FEATURE_CLOCKSOURCE_STABLE_BIT
        // Haiku NVMM does not intercept MSR exits, so we manually decode them in userspace.
        let kvm_features_eax = (1 << 0) | (1 << 3) | (1 << 24);
        debug!("VMM: Configuring KVM CPUID Leaf 0x40000001 with EAX={kvm_features_eax:#x}");
        vcpu.configure_cpuid(
            0x4000_0001,
            kvm_features_eax,
            0,
            0,
            0,
            !kvm_features_eax,
            !0,
            !0,
            !0,
        )?;

        // Force TSC/Frequency Leaves (0x15/0x16) because:
        // 1. AMD Hosts generally don't provide Leaf 0x15 (Intel TSC).
        // 2. We need to provide a known frequency to avoid flaky PIT calibration (which is failing).
        // 3. This ensures "tsc: Refined TSC clocksource" works immediately.

        // CPUID Leaf 0x15: Time Stamp Counter and Core Crystal Clock Information
        // Force values: EAX=1, EBX=1, ECX=3000000000 (3.0 GHz)
        let tsc_eax = 1;
        let tsc_ebx = 1;
        let tsc_ecx = 3_000_000_000;

        vcpu.configure_cpuid(
            0x15, tsc_eax, tsc_ebx, tsc_ecx, 0, !tsc_eax, !tsc_ebx, !tsc_ecx, !0,
        )?;

        // CPUID Leaf 0x16: Processor Frequency Information
        // Force values: EAX=3000, EBX=3000, ECX=100
        let freq_eax = 3000;
        let freq_ebx = 3000;
        let freq_ecx = 100;

        vcpu.configure_cpuid(
            0x16, freq_eax, freq_ebx, freq_ecx, 0, !freq_eax, !freq_ebx, !freq_ecx, !0,
        )?;

        // CPUID Leaf 0x1: Processor Info and Features
        // We MUST mask TSC-Deadline (Bit 24 in ECX) because we don't handle MSR 0x6E0.
        // If we don't, Linux tries to use it and the timer never fires.
        let leaf1_ecx_mask = !(1 << 24);
        vcpu.configure_cpuid(
            0x1,
            0,
            0,
            0,
            0,
            0,              // Don't override EAX
            0,              // Don't override EBX
            leaf1_ecx_mask, // Override ECX (AND mask)
            0,              // Don't override EDX
        )?;

        // Initialize IRQ Chips (Kernel-backed)
        let mach_ptr = &raw mut vcpu.machine.raw;
        let ioapic = Arc::new(Mutex::new(crate::devices::ioapic::Ioapic::new(
            mach_ptr,
            vcpu.machine.backend.clone(),
        )));
        ioapic.lock().expect("Poisoned").set_id(2); // Match MP Table ID
        let pic = Arc::new(Mutex::new(Pic::new(mach_ptr, vcpu.machine.backend.clone())));

        // Initialize Devices (Thread-Safe)
        let pit = Arc::new(Mutex::new(Pit::new()));

        // Setup Shared Console Writer
        let use_stdio = console_out.is_none();
        let shared_out = SharedWriter::new(console_out.unwrap_or_else(|| Box::new(io::stdout())));

        let serial = Arc::new(Mutex::new(SerialConsole::new(
            Some(pic.clone()),
            Some(Box::new(shared_out.clone()) as Box<dyn Write + Send>),
        )));

        // CMOS/RTC with real time and memory size info
        let mem_below_4g = 512 * 1024 * 1024; // 512 MB
        let mem_above_4g = 0;
        let cmos = Arc::new(Mutex::new(Cmos::new(mem_below_4g, mem_above_4g)));
        let lapic = Arc::new(Mutex::new(Lapic::new(
            mach_ptr,
            &raw mut vcpu.raw,
            vcpu.machine.backend.clone(),
            Some(ioapic.clone()),
        )));

        let debug_port = Arc::new(Mutex::new(DebugPort));
        let reset_evt = Arc::new(AtomicBool::new(false));
        let i8042 = Arc::new(Mutex::new(I8042Wrapper::new(
            reset_evt.clone(),
            Some(pic.clone()),
            1,
        )));

        // Initialize VirtIO Console (PCI) - Placeholder for Scope
        // let virtio_console_pci: Arc<Mutex<VirtioPciDevice<ConsoleDevice<B>>>>; // Declare type for scope

        {
            let mut device_mgr = vcpu
                .machine
                .device_mgr
                .lock()
                .map_err(|_| anyhow!("Failed to lock device manager"))?;

            // Capture a clone for the handler

            // Register PIO Devices
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0x40), 4)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    pit.clone(),
                )
                .context("PIT")?;
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0x61), 1)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    pit.clone(),
                )
                .context("Speaker")?;
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0x3F8), 8)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    serial.clone(),
                )
                .context("Serial")?;
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0x70), 2)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    cmos.clone(),
                )
                .context("CMOS")?;
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0x80), 0x10)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    debug_port,
                )
                .context("DebugPort")?;
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0x60), 1)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    i8042.clone(),
                )
                .context("I8042 Data")?;
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0x64), 1)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    i8042.clone(),
                )
                .context("I8042 Cmd")?;
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0x20), 2)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    pic.clone(),
                )
                .context("Master PIC")?;
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0xA0), 2)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    pic.clone(),
                )
                .context("Slave PIC")?;

            // Register ELCR Ports
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0x4D0), 1)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    pic.clone(),
                )
                .context("ELCR1")?;
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0x4D1), 1)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    pic.clone(),
                )
                .context("ELCR2")?;

            let pci_host = Arc::new(Mutex::new(PciHost::new(vcpu.machine.device_mgr.clone())));
            device_mgr
                .register_pio(
                    PioRange::new(PioAddress(0xCF8), 8)
                        .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                    pci_host.clone(),
                )
                .context("PCI Host")?;

            // Register MMIO Devices
            // LAPIC: 0xFEE00000 - 0xFEE00FFF
            device_mgr
                .register_mmio(
                    MmioRange::new(MmioAddress(0xFEE00000), 0x1000)
                        .map_err(|e| anyhow!("Invalid MMIO Range: {e:?}"))?,
                    lapic.clone(),
                )
                .context("Failed to register LAPIC")?;

            // Initialize VirtIO Block
            if self.disk_path.is_some() {
                let disk_path = self.disk_path.as_ref().unwrap();
                info!(
                    "Initializing VirtIO Block (PCI Legacy) with {}",
                    disk_path.display()
                );
                let disk_file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(disk_path)
                    .context("Failed to open disk image")?;

                // Create Block Device
                let mut block_dev = BlockDevice::<B>::new(disk_file)?;
                {
                    // Configure Device Internals
                    block_dev.set_memory(guest_mem.clone());
                    block_dev.set_injector(vcpu.injector(), pic.clone(), VIRTIO_BLK_IRQ as u8); // IRQ 9
                    block_dev.set_level_trigger(true); // PCI uses Level Triggering
                }

                // Wrap in PCI Device
                // Address 0xC000 is chosen arbitrarily for BAR0
                let pic_clone = pic.clone();
                let params_irq = VIRTIO_BLK_IRQ as u8;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (Block)");
                    pic_clone
                        .lock()
                        .expect("Poisoned PIC lock")
                        .set_irq(params_irq, false);
                });

                let virtio_pci_blk = Arc::new(Mutex::new(VirtioPciDevice::new(
                    block_dev,
                    VIRTIO_BLK_IRQ as u8,
                    0xC000,
                    ack_handler,
                )));

                // Add to PCI Bus (Device 4)
                pci_host
                    .lock()
                    .expect("Poisoned lock")
                    .add_device(4, virtio_pci_blk.clone());

                // Register IO BAR (Pre-mapped)
                device_mgr
                    .register_pio(
                        PioRange::new(PioAddress(0xC000), 0x100)
                            .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                        virtio_pci_blk.clone(),
                    )
                    .context("VirtIO Block PCI IO")?;
            }

            /*
            // Initialize VirtIO RNG (PCI)
            {
                info!("Initializing VirtIO RNG (PCI)");
                // Create RNG Device
                let mut rng_dev = RngDevice::<B>::new()?;
                {
                    rng_dev.set_memory(guest_mem.clone());
                    rng_dev.set_injector(vcpu.injector(), pic.clone(), VIRTIO_RNG_IRQ as u8); // IRQ 10
                    rng_dev.set_level_trigger(true);
                }

                // Wrap in PCI
                let pic_clone = pic.clone();
                let params_irq = VIRTIO_RNG_IRQ as u8;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (RNG)");
                    pic_clone
                        .lock()
                        .expect("Poisoned PIC")
                        .set_irq(params_irq, false);
                });

                let virtio_pci_rng = Arc::new(Mutex::new(VirtioPciDevice::new(
                    rng_dev,
                    VIRTIO_RNG_IRQ as u8, // IRQ
                    0xC100,               // IO BAR
                    ack_handler,
                )));

                // Add to PCI Bus (Device 3)
                pci_host
                    .lock()
                    .expect("Poisoned lock")
                    .add_device(3, virtio_pci_rng.clone());

                // Register IO BAR
                device_mgr
                    .register_pio(
                        PioRange::new(PioAddress(0xC100), 0x100)
                            .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                        virtio_pci_rng.clone(),
                    )
                    .context("VirtIO RNG PCI IO")?;
            }
            */

            /*
            // Initialize VirtIO Console (PCI)
            {
                info!("Initializing VirtIO Console (PCI)");
                // Create Console Device
                let mut console_dev = ConsoleDevice::<B>::new(Some(
                    Box::new(shared_out.clone()) as Box<dyn Write + Send>
                ))?;
                {
                    console_dev.set_memory(guest_mem.clone());
                    console_dev.set_injector(
                        vcpu.injector(),
                        pic.clone(),
                        VIRTIO_CONSOLE_IRQ as u8,
                    ); // IRQ 5
                    console_dev.set_level_trigger(true);
                }

                // Wrap in PCI
                let pic_clone = pic.clone();
                let params_irq = VIRTIO_CONSOLE_IRQ as u8;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (Console)");
                    pic_clone
                        .lock()
                        .expect("Poisoned PIC")
                        .set_irq(params_irq, false);
                });

                // virtio_console_pci = Arc::new(Mutex::new(VirtioPciDevice::new(
                let _virtio_console_pci_dummy = Arc::new(Mutex::new(VirtioPciDevice::new(
                    console_dev,
                    VIRTIO_CONSOLE_IRQ as u8, // IRQ
                    0xC200,                   // IO BAR
                    ack_handler,
                )));

                // Add to PCI Bus (Device 2)

                pci_host
                    .lock()
                    .expect("Poisoned lock")
                    .add_device(2, _virtio_console_pci_dummy.clone());

                // Register IO BAR

                device_mgr
                    .register_pio(
                        PioRange::new(PioAddress(0xC200), 0x100)
                            .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                        _virtio_console_pci_dummy.clone(),
                    )
                    .context("VirtIO Console PCI IO")?;
            }
            */

            // Add IOAPIC (Always)
            // ioapic initialized earlier
            device_mgr
                .register_mmio(
                    MmioRange::new(
                        MmioAddress(crate::devices::ioapic::IOAPIC_BASE_ADDRESS),
                        crate::devices::ioapic::IOAPIC_MEM_LENGTH_BYTES,
                    )
                    .unwrap(),
                    ioapic.clone(),
                )
                .context("Backing IOAPIC")?;

            // Write MP Table (Disabled to prevent MMIO APIC Access crash in Nested Virt)
            crate::os::mptable::write_mp_table(guest_mem, 0x9FC00, 1)
                .context("Failed to write MP Table")?;
        }

        // Spawn Timer Thread - REPLACED BY POSIX TIMER
        // We use timer_create with SIGEV_SIGNAL to deliver SIGUSR1 to the process.
        // Because we blocked SIGUSR1 in main thread (and thus all children),
        // we will unblock it ONLY in the VCPU loop below.
        // This ensures the signal interrupts the VCPU thread specifically.
        let mut timerid: timer_t = std::ptr::null_mut();
        let mut sigevent: libc::sigevent = unsafe { std::mem::zeroed() };
        sigevent.sigev_notify = libc::SIGEV_SIGNAL;
        sigevent.sigev_signo = libc::SIGUSR1;
        sigevent.sigev_value.sival_ptr = std::ptr::null_mut();

        unsafe {
            if timer_create(libc::CLOCK_MONOTONIC, &raw mut sigevent, &raw mut timerid) != 0 {
                return Err(io::Error::last_os_error().into());
            }
        }

        // Arm Timer (500us interval)
        let initial_delay_ns = 500_000;
        let interval_ns = 500_000;

        let mut itimerspec: itimerspec = unsafe { std::mem::zeroed() };
        itimerspec.it_value.tv_sec = 0;
        itimerspec.it_value.tv_nsec = initial_delay_ns;
        itimerspec.it_interval.tv_sec = 0;
        itimerspec.it_interval.tv_nsec = interval_ns;

        unsafe {
            if timer_settime(timerid, 0, &raw const itimerspec, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error().into());
            }
        }

        let serial_in = serial.clone();
        // let console_in = virtio_console_pci.clone();

        // Handle External Input (e.g. from TUI)
        if let Some(rx) = input_source {
            let serial_in = serial.clone();
            // let console_in = virtio_console_pci.clone();
            let injector_debug = vcpu.injector(); // Clone injector
            let guest_mem_debug = guest_mem.clone();
            let injector_input = vcpu.injector(); // Clone for input kick

            thread::Builder::new()
                .name("vmm-input-loop".to_string())
                .spawn(move || {
                    while let Ok(data) = rx.recv() {
                        if data.is_empty() {
                            continue;
                        }

                        // Check for Debug Magic
                        if data.len() == 1 && data[0] == 0x1D {
                            if let Err(e) = injector_debug.dump_debug_state(
                                &guest_mem_debug,
                                Some(std::path::Path::new("../../kernels/vmlinux")),
                            ) {
                                error!("Failed to debug dump: {e}");
                            }
                            continue;
                        }

                        debug!("Queueing Input: {data:?}");
                        serial_in.lock().expect("Poisoned lock").queue_input(&data);
                        /*
                        console_in
                            .lock()
                            .expect("Poisoned lock")
                            .device_mut()
                            .queue_input(&data);
                        */
                        let _ = injector_input.kick();
                    }
                })
                .expect("failed to spawn vmm-input-loop");
        }
        // Synchronization for Debug Dump
        let pause_req = Arc::new(AtomicBool::new(false));
        let paused_ack = Arc::new(AtomicBool::new(false));

        if use_stdio {
            let injector_sig = vcpu.injector();
            let guest_mem_sig = guest_mem.clone();
            let kernel_path_sig = self.kernel_path.clone();
            let pause_req = pause_req.clone();
            let paused_ack = paused_ack.clone();

            thread::Builder::new()
                .name("vmm-signal-handler".to_string())
                .spawn(move || {
                    let mut signals = signal_hook::iterator::Signals::new([
                        signal_hook::consts::SIGINT,
                        signal_hook::consts::SIGHUP,
                        signal_hook::consts::SIGTERM,
                    ])
                    .expect("Failed to create signals iterator");
                    if let Some(sig) = signals.forever().next() {
                        info!("Received signal {sig}, requesting VCPU stop...");
                        pause_req.store(true, Ordering::SeqCst);
                        let _ = injector_sig.kick();

                        // Wait for Paused Ack
                        let start = std::time::Instant::now();
                        while !paused_ack.load(Ordering::SeqCst) {
                            if start.elapsed().as_secs() > 2 {
                                error!("Timeout waiting for VCPU pause, dumping anyway...");
                                break;
                            }
                            std::thread::yield_now();
                        }

                        info!("VCPU Paused (or timeout), dumping state...");
                        if let Err(e) =
                            injector_sig.dump_debug_state(&guest_mem_sig, Some(&kernel_path_sig))
                        {
                            error!("Failed to debug dump: {e}");
                        }
                        std::process::exit(0);
                    }
                })
                .expect("failed to spawn vmm-signal-handler");
        }

        if use_stdio {
            thread::spawn(move || {
                let mut buffer = [0; 1];
                loop {
                    match io::stdin().read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            serial_in
                                .lock()
                                .expect("Poisoned lock")
                                .queue_input(&buffer);

                            /*
                            console_in
                                .lock()
                                .expect("Poisoned lock")
                                .device_mut()
                                .queue_input(&buffer);
                            */

                            // Local echo
                            let _ = io::stdout().write(&buffer);
                            let _ = io::stdout().flush();
                        }
                    }
                }
            });
        }

        // Prepare handlers
        let apic_base = Arc::new(Mutex::new(lapic::APIC_BASE | 0x800)); // Base + Enable bit (No x2APIC)
        let apic_base_msr = apic_base.clone();

        let guest_mem_handler = guest_mem.clone();
        let injector_handler = vcpu.injector();
        let injector_msr = vcpu.injector();
        // device_mgr is locked inside machine, need to access via clone on demand or before
        let device_mgr_mem = vcpu.machine.device_mgr.clone();
        let device_mgr_io = vcpu.machine.device_mgr.clone();
        let reset_evt_clone = reset_evt.clone();

        let injector = vcpu.injector();
        let lapic_msr_handle = lapic.clone();

        let ioapic_for_intwindow = ioapic.clone();
        let pic_for_intwindow = pic.clone();
        let lapic_for_intwindow = lapic.clone();

        // Track whether we've already requested an interrupt window to avoid repeated calls
        let int_window_pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let int_window_pending_prerun = int_window_pending.clone();
        let int_window_pending_intwin = int_window_pending.clone();
        let lapic_pre_run = lapic.clone();

        // Initialize IRQ count for HLT detection
        // Install a no-op SIGUSR1 handler so that kick() -> pthread_kill(SIGUSR1)
        // causes nvmm_vcpu_run() to return EINTR instead of terminating the process.
        // IMPORTANT: SIG_IGN does NOT interrupt system calls. We need a real handler.
        // We do NOT set SA_RESTART so the ioctl returns EINTR.
        unsafe {
            extern "C" fn sigusr1_nop(_sig: libc::c_int) {
                // No-op to allow EINTR
            }
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = sigusr1_nop as usize;
            sa.sa_flags = 0; // No SA_RESTART — we WANT EINTR
            libc::sigemptyset(&raw mut sa.sa_mask);
            libc::sigaction(libc::SIGUSR1, &raw const sa, std::ptr::null_mut());
        }

        // UNBLOCK SIGUSR1 in Main VCPU Thread
        unsafe {
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const set, std::ptr::null_mut());
        }

        // Initialize Host Timer for VCPU Wakeup (LAPIC Timer)
        let mut host_timer: timer_t = std::ptr::null_mut();
        unsafe {
            let mut sevp: libc::sigevent = std::mem::zeroed();
            sevp.sigev_signo = libc::SIGUSR1;
            sevp.sigev_notify = libc::SIGEV_SIGNAL;

            let res = timer_create(CLOCK_MONOTONIC, &raw mut sevp, &raw mut host_timer);
            if res != 0 {
                return Err(anyhow!(
                    "Failed to create host timer: {:?}",
                    std::io::Error::last_os_error()
                ));
            }
        }

        let mut runner = VcpuRunner::new(vcpu)
            .on_msr(move |msr, is_write, val, npc| {
                let guest_mem = &guest_mem;

                if is_write && (msr == 0x4b564d01 || msr == 0x4b564d00) {
                     debug!("VMM: MSR Handler Intercept PVClock {msr:#x} val={val:#x}");
                     if let Err(e) = handle_pvclock_msr(val, guest_mem) {
                        error!("Failed to handle PVClock MSR: {e}");
                     }
                     return Ok(VmAction::SetRip(npc));
                }

                // Handle Long Mode MSRs (GS_BASE, KERNEL_GS_BASE, STAR, LSTAR, CSTAR, SFMASK)
                match msr {
                    // MSR_IA32_SPEC_CTRL (0x48) - Stub
                    0x48 => {
                         if !is_write {
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = 0;
                            gprs.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }
                    // MSR_IA32_PRED_CMD (0x49) - Stub (Write Only)
                    0x49 => {
                        // Ignore writes
                        return Ok(VmAction::SetRip(npc));
                    }
                    // MSR_IA32_ARCH_CAPABILITIES (0x10A) - Stub
                    0x10A => {
                         if !is_write {
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = 0;
                            gprs.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }
                    // MSR_AMD_SYSCFG (0xC0010010) - Stub
                    0xC0010010 => {
                         if !is_write {
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = 0;
                            gprs.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }
                    // MSR_GS_BASE (0xC0000101) -> Mapped to Segment GS Base
                    0xC0000101 => {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_SEGS)
                            .map_err(|e| anyhow!("Failed to get segs: {e}"))?;
                        if is_write {
                            state.segs[sys::NVMM_X64_SEG_GS].base = val;
                            debug!("VMM: WRMSR GS_BASE val={val:#x}");
                            injector.set_state(&state, sys::NVMM_X64_STATE_SEGS)
                                .map_err(|e| anyhow!("Failed to set GS base: {e}"))?;
                        } else {
                            let val = state.segs[sys::NVMM_X64_SEG_GS].base;
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = val & 0xFFFFFFFF;
                            gprs.gprs[regs::GPR_RDX] = val >> 32;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }
                    // MSR_FS_BASE (0xC0000100) -> Mapped to Segment FS Base
                    0xC0000100 => {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_SEGS)
                            .map_err(|e| anyhow!("Failed to get segs: {e}"))?;
                        if is_write {
                            state.segs[sys::NVMM_X64_SEG_FS].base = val;
                            injector.set_state(&state, sys::NVMM_X64_STATE_SEGS)
                                .map_err(|e| anyhow!("Failed to set FS base: {e}"))?;
                        } else {
                            let val = state.segs[sys::NVMM_X64_SEG_FS].base;
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = val & 0xFFFFFFFF;
                            gprs.gprs[regs::GPR_RDX] = val >> 32;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }
                    // MSR_KERNEL_GS_BASE (0xC0000102) -> NVMM State MSR
                    0xC0000102 => {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                            .map_err(|e| anyhow!("Failed to get msrs: {e}"))?;
                        if is_write {
                            state.msrs[sys::NVMM_X64_MSR_KERNELGSBASE] = val;
                            debug!("VMM: WRMSR KERNEL_GS_BASE val={val:#x}");
                            injector.set_state(&state, sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to set KERNEL_GS_BASE: {e}"))?;
                        } else {
                            let val = state.msrs[sys::NVMM_X64_MSR_KERNELGSBASE];
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = val & 0xFFFFFFFF;
                            gprs.gprs[regs::GPR_RDX] = val >> 32;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }
                    // MSR_EFER (0xC0000080)
                    0xC0000080 => {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                            .map_err(|e| anyhow!("Failed to get msrs: {e}"))?;
                        if is_write {
                            state.msrs[sys::NVMM_X64_MSR_EFER] = val;
                            injector.set_state(&state, sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to set EFER: {e}"))?;
                        } else {
                            let val = state.msrs[sys::NVMM_X64_MSR_EFER];
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = val & 0xFFFFFFFF;
                            gprs.gprs[regs::GPR_RDX] = val >> 32;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }
                    // MTRR Ranges (0x200..0x2FF) - Stub
                    0x200..=0x2FF | 0x40..=0x4F | 0x390..=0x3BF => {
                        if !is_write {
                            // Return 0 for Reads
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = 0;
                            gprs.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        // Ignore Writes (Success)
                        return Ok(VmAction::SetRip(npc));
                    }
                    // OSVW (0xC0010140..0xC0010141) - Stub
                    0xC0010140 | 0xC0010141 => {
                         if !is_write {
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = 0;
                            gprs.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }
                    // MSR_STAR (0xC0000081)
                    0xC0000081 => {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                            .map_err(|e| anyhow!("Failed to get msrs: {e}"))?;
                        if is_write {
                            state.msrs[sys::NVMM_X64_MSR_STAR] = val;
                            injector.set_state(&state, sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to set STAR: {e}"))?;
                        } else {
                            let val = state.msrs[sys::NVMM_X64_MSR_STAR];
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = val & 0xFFFFFFFF;
                            gprs.gprs[regs::GPR_RDX] = val >> 32;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }
                    // MSR_LSTAR (0xC0000082)
                    0xC0000082 => {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                            .map_err(|e| anyhow!("Failed to get msrs: {e}"))?;
                        if is_write {
                            state.msrs[sys::NVMM_X64_MSR_LSTAR] = val;
                            injector.set_state(&state, sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to set LSTAR: {e}"))?;
                        } else {
                            let val = state.msrs[sys::NVMM_X64_MSR_LSTAR];
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = val & 0xFFFFFFFF;
                            gprs.gprs[regs::GPR_RDX] = val >> 32;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }
                    // MSR_CSTAR (0xC0000083)
                    0xC0000083 => {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                            .map_err(|e| anyhow!("Failed to get msrs: {e}"))?;
                        if is_write {
                            state.msrs[sys::NVMM_X64_MSR_CSTAR] = val;
                            injector.set_state(&state, sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to set CSTAR: {e}"))?;
                        } else {
                            let val = state.msrs[sys::NVMM_X64_MSR_CSTAR];
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = val & 0xFFFFFFFF;
                            gprs.gprs[regs::GPR_RDX] = val >> 32;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }
                    // MSR_SFMASK (0xC0000084)
                    0xC0000084 => {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                            .map_err(|e| anyhow!("Failed to get msrs: {e}"))?;
                        if is_write {
                            state.msrs[sys::NVMM_X64_MSR_SFMASK] = val;
                            injector.set_state(&state, sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to set SFMASK: {e}"))?;
                        } else {
                            let val = state.msrs[sys::NVMM_X64_MSR_SFMASK];
                            let mut gprs = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get gprs: {e}"))?;
                            gprs.gprs[regs::GPR_RAX] = val & 0xFFFFFFFF;
                            gprs.gprs[regs::GPR_RDX] = val >> 32;
                            injector.set_state(&gprs, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set RAX/RDX: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }
                    _ => {}
                }

                if let Some(offset) = is_x2apic_msr(msr) {
                    let mut lapic = lapic_msr_handle.lock().expect("Poisoned");
                    if is_write {
                        // Handle ICR (0x300) Special Case for 64-bit Write
                        if offset == 0x300 {
                            let low = (val & 0xFFFFFFFF) as u32;
                            let high = (val >> 32) as u32;
                            lapic.write_reg(0x310, high);
                            lapic.write_reg(0x300, low);
                        } else {
                            lapic.write_reg(offset, val as u32);
                        }
                    } else {
                        // Handle Read (Combine High/Low for ICR, else 32-bit)
                        let val64 = if offset == 0x300 {
                            let low = lapic.read_reg(0x300);
                            let high = lapic.read_reg(0x310);
                            (u64::from(high) << 32) | u64::from(low)
                        } else {
                            u64::from(lapic.read_reg(offset))
                        };

                        // Update RAX/RDX manually
                        let mut state = injector
                            .get_state(crate::system::vmachine::regs::STATE_GPRS)
                            .map_err(|e| anyhow!("Failed to get regs: {e}"))?;

                        state.gprs[crate::system::vmachine::regs::GPR_RAX] = val64 & 0xFFFFFFFF;
                        state.gprs[crate::system::vmachine::regs::GPR_RDX] = val64 >> 32;

                        injector
                            .set_state(&state, crate::system::vmachine::regs::STATE_GPRS)
                            .map_err(|e| anyhow!("Failed to set regs: {e}"))?;

                        return Ok(VmAction::SetRip(npc));
                    }
                    return Ok(VmAction::SetRip(npc));
                }

                let apic_base = apic_base_msr.clone();
                let injector = injector_msr.clone();
                if msr == 0x1B {
                        if is_write {
                            // Enable x2APIC if requested.
                            // let filtered_val = val & !(1 << 11);
                            *apic_base.lock().expect("Poisoned lock") = val;
                        } else {
                             let val = *apic_base.lock().expect("Poisoned lock");
                             let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                             state.gprs[regs::GPR_RAX] = val & 0xFFFFFFFF;
                             state.gprs[regs::GPR_RDX] = val >> 32;
                             injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // KVM Clock MSRs
                    if msr == 0x11 || msr == 0x12 || msr == 0x4b564d00 || msr == 0x4b564d01 {
                        debug!("KVM Clock MSR Access: msr={msr:#x}, is_write={is_write}, val={val:#x}");
                        // For now, return 0 on read and ignore write.
                        // Real implementation would track GPA and update wallclock/system time.
                        if !is_write {
                            let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            state.gprs[regs::GPR_RAX] = 0;
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // x2APIC MSRs (0x800 - 0x8FF)
                    if (0x800..=0x8FF).contains(&msr) {
                        let offset = (u64::from(msr) - 0x800) << 4;
                        let lapic = lapic_msr_handle.clone(); // Capture LAPIC for closure

                        if is_write {
                            log::debug!("LAPIC via x2APIC MSR: write offset={offset:#x} val={val:#x}");
                            lapic.lock().expect("Poisoned").write_reg(offset, val as u32);
                        } else {
                            let val = lapic.lock().expect("Poisoned").read_reg(offset);
                             let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            state.gprs[regs::GPR_RAX] = u64::from(val);
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // IA32_ARCH_CAPABILITIES
                    if msr == 0x10a {
                         if !is_write {
                            let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            state.gprs[regs::GPR_RAX] = 0; // No special capabilities
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                         }
                         return Ok(VmAction::SetRip(npc));
                    }

                    // FS_BASE (0xC0000100)
                    if msr == 0xC0000100 {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_SEGS)
                            .map_err(|e| anyhow!("Failed to get SEGS: {e}"))?;
                        if is_write {
                            info!("Setting FS_BASE to {val:#x}");
                            state.segs[sys::NVMM_X64_SEG_FS].base = val;
                            injector.set_state(&state, sys::NVMM_X64_STATE_SEGS)
                                .map_err(|e| anyhow!("Failed to set SEGS: {e}"))?;
                        } else {
                            let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get GPRS: {e}"))?;
                            state.gprs[regs::GPR_RAX] = state.segs[sys::NVMM_X64_SEG_FS].base;
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set GPRS: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // GS_BASE (0xC0000101)
                    if msr == 0xC0000101 {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_SEGS)
                            .map_err(|e| anyhow!("Failed to get SEGS: {e}"))?;
                        if is_write {
                            info!("Setting GS_BASE to {val:#x}");
                            state.segs[sys::NVMM_X64_SEG_GS].base = val;
                            injector.set_state(&state, sys::NVMM_X64_STATE_SEGS)
                                .map_err(|e| anyhow!("Failed to set SEGS: {e}"))?;
                        } else {
                            let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get GPRS: {e}"))?;
                            state.gprs[regs::GPR_RAX] = state.segs[sys::NVMM_X64_SEG_GS].base;
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set GPRS: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // EFER (0xC0000080)
                    if msr == 0xC0000080 {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                            .map_err(|e| anyhow!("Failed to get MSRS: {e}"))?;
                        if is_write {
                            info!("Setting EFER to {val:#x}");
                            state.msrs[regs::MSR_EFER] = val;
                            injector.set_state(&state, sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to set MSRS: {e}"))?;
                        } else {
                            let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get GPRS: {e}"))?;
                            let msr_state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to get MSRS: {e}"))?;
                            state.gprs[regs::GPR_RAX] = msr_state.msrs[regs::MSR_EFER];
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set GPRS: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // SYSCALL_STAR (0xC0000081)
                    if msr == 0xC0000081 {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                            .map_err(|e| anyhow!("Failed to get MSRS: {e}"))?;
                        if is_write {
                            info!("Setting SYSCALL_STAR to {val:#x}");
                            state.msrs[regs::MSR_STAR] = val;
                            injector.set_state(&state, sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to set MSRS: {e}"))?;
                        } else {
                            // Read path simplified (stub)
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // LSTAR (0xC0000082)
                    if msr == 0xC0000082 {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                            .map_err(|e| anyhow!("Failed to get MSRS: {e}"))?;
                        if is_write {
                            info!("Setting LSTAR to {val:#x}");
                            state.msrs[regs::MSR_LSTAR] = val;
                            injector.set_state(&state, sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to set MSRS: {e}"))?;
                        }
                         return Ok(VmAction::SetRip(npc));
                    }

                    // CSTAR (0xC0000083)
                    if msr == 0xC0000083 {
                         let mut state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                            .map_err(|e| anyhow!("Failed to get MSRS: {e}"))?;
                        if is_write {
                             state.msrs[regs::MSR_CSTAR] = val;
                             injector.set_state(&state, sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to set MSRS: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // SFMASK (0xC0000084)
                    if msr == 0xC0000084 {
                         let mut state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                            .map_err(|e| anyhow!("Failed to get MSRS: {e}"))?;
                        if is_write {
                             state.msrs[regs::MSR_SFMASK] = val;
                             injector.set_state(&state, sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to set MSRS: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // KERNEL_GS_BASE (0xC0000102)
                    if msr == 0xC0000102 {
                        let mut state = injector.get_state(sys::NVMM_X64_STATE_MSRS)
                            .map_err(|e| anyhow!("Failed to get MSRS: {e}"))?;
                        if is_write {
                            state.msrs[regs::MSR_KERNEL_GS_BASE] = val;
                            injector.set_state(&state, sys::NVMM_X64_STATE_MSRS)
                                .map_err(|e| anyhow!("Failed to set MSRS: {e}"))?;
                        }
                         return Ok(VmAction::SetRip(npc));
                    }

                    /* TSC_AUX (0xC0000103) - Unknown Index
                    if msr == 0xC0000103 { ... } */


                    // SMI Count (0x34)
                    if msr == 0x34 {
                        if !is_write {
                             let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            state.gprs[regs::GPR_RAX] = 0;
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // IA32_MCG_CAP (0x179)
                    if msr == 0x179 {
                        if !is_write {
                             let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            state.gprs[regs::GPR_RAX] = 0; // No capabilities
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // RAPL / Power MSRs (0x6xx)
                    // 0x606, 0x611, 0x619, 0x639, 0x641
                    if (0x600..=0x650).contains(&msr) {
                        debug!("Ignored Power/RAPL MSR access: msr={msr:#x}");
                         if !is_write {
                             let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            state.gprs[regs::GPR_RAX] = 0;
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }


                    // PMU / Perf Counters (0x300..0x400)
                    if (0x300..=0x400).contains(&msr) {
                        // Debug log for PMU but suppress warning
                        // debug!("Ignored PMU MSR access: msr={msr:#x}");
                         if !is_write {
                             let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            state.gprs[regs::GPR_RAX] = 0;
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // MTRR DefType (0x2FF)
                    if msr == 0x2FF {
                        if !is_write {
                             let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            state.gprs[regs::GPR_RAX] = 0x806; // MTRR_ENABLE | MTRR_MEMTYPE_WB
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // IA32_MISC_ENABLE (0x1A0)
                    if msr == 0x1A0 {
                        if !is_write {
                             let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            // Bit 0: Fast Strings
                            // Bit 7: Performance Monitoring Available
                            // Bit 11: BTS
                            // Bit 12: PEBS
                            // Bit 16: SpeedStep
                            // Bit 18: ENABLE MONITOR FSM
                            state.gprs[regs::GPR_RAX] = 1 | (1 << 7) | (1 << 11) | (1 << 12) | (1 << 16) | (1 << 18);
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // MSR_PLATFORM_INFO (0xCE)
                    if msr == 0xCE {
                        if !is_write {
                             let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            // 30:0 - Max Non-Turbo Ratio (e.g. 0x10 = 16 * 100 MHz = 1.6GHz)
                            // We return 30 (3.0GHz) to match CPUID.
                            state.gprs[regs::GPR_RAX] = 30 << 8;
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // TSC Deadline (0x6E0) - Log explicitly if accessed despite CPUID masking
                    if msr == 0x6E0 {
                        log::warn!("VMM: Guest accessed TSC-Deadline MSR 0x6E0! (Should be masked)");
                        return Ok(VmAction::SetRip(npc));
                    }




                    // IA32_FEATURE_CONTROL (0x3A)
                    if msr == 0x3A {
                         if !is_write {
                             let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            state.gprs[regs::GPR_RAX] = 1; // Locked
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }



                if msr == 0x4b564d01 { // MSR_KVM_SYSTEM_TIME_NEW
                    #[allow(clippy::collapsible_if)]
                    if is_write {
                        if let Err(e) = handle_pvclock_msr(val, guest_mem) {
                             debug!("PVClock MSR logic failed: {e:?}");
                        }
                    }
                    return Ok(VmAction::SetRip(npc));
                }

                // MSR_IA32_MCG_STATUS (0x17A)
                    if msr == 0x17A {
                         if !is_write {
                             let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            state.gprs[regs::GPR_RAX] = 0;
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                     // MSR_MISC_FEATURES_ENABLES (0x140)
                    if msr == 0x140 {
                         if !is_write {
                             let mut state = injector.get_state(sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to get state: {e}"))?;
                            state.gprs[regs::GPR_RAX] = 0;
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
                        return Ok(VmAction::SetRip(npc));
                    }

                    // Unhandled MSR
                    // Unhandled MSR
                    warn!("Unhandled MSR access: msr={msr:#x}, is_write={is_write}, val={val:#x}");
                    Ok(VmAction::SetRip(npc))
            })
            .on_io(move |port, is_in, data, op_size, npc| {
                let device_mgr = device_mgr_io.clone();
                let data = data.to_vec();
                let reset_evt = reset_evt_clone.clone();

                // Check Reset First? No, usually after IO or during.
                // But here the IO *causes* the reset.

                if is_in {
                    // Read
                    // Default to 0xFF (Unmapped)
                    let mut read_data = vec![0xffu8; op_size as usize];
                    // Attempt read, ignore errors
                    let _ = device_mgr
                        .lock()
                        .map_err(|_| anyhow!("Failed to lock device manager"))?
                        .pio_read(vm_device::bus::PioAddress(port), &mut read_data);

                    let _log_val = if read_data.len() == 1 { u32::from(read_data[0]) } else { 0 };
                    // println!("PIO READ: port={:#x} size={} val={:#x}", port, op_size, log_val);

                    let mut val = 0u64;
                    for (i, byte) in read_data.iter().enumerate() {
                        val |= u64::from(*byte) << (i * 8);
                    }

                    let mask = if op_size >= 8 {
                        0xffff_ffff_ffff_ffff
                    } else {
                        (1u64 << (op_size * 8)) - 1
                    };

                    Ok(VmAction::WriteRegMasked {
                        reg: regs::GPR_RAX,
                        val,
                        mask,
                        next_rip: npc,
                    })
                } else {
                // println!("PIO WRITE: port={:#x} size={} val={:#x}", port, op_size, data[0]);
                let _ = device_mgr
                    .lock()
                    .map_err(|_| anyhow!("Failed to lock device manager"))?
                    .pio_write(vm_device::bus::PioAddress(port), &data);
                // CHECK RESET SIGNAL
                if reset_evt.load(Ordering::SeqCst) {
                    info!("Reset Signal Detected!");
                    return Ok(VmAction::Shutdown);
                }

                    Ok(VmAction::SetRip(npc))
                }
            })
            // Robust Memory Handler (LAPIC Fix)
            .on_memory(move |gpa, is_write, inst_len, inst_bytes, value| {
                let device_mgr = device_mgr_mem.clone();
                let guest_mem = guest_mem_handler.clone();
                let injector = injector_handler.clone();

                let (final_len, reg, size, fallback_val) = if inst_len > 0 {
                        log::debug!("MMIO Provided: len={}, bytes={:?}", inst_len, &inst_bytes[..inst_len as usize]);
                        let inst_slice = &inst_bytes[..inst_len as usize];
                        let mut decoder = Decoder::with_ip(64, inst_slice, 0, DecoderOptions::NONE);
                        let instruction = decoder.iter().next();
                        if let Some(i) = instruction {
                             log::debug!("MMIO Instr: {:?} {} (len={})", i.code(), i, i.len());
                        }
                        let (real_len, size) = instruction.map_or((u64::from(inst_len), 4), |i| (i.len() as u64, i.memory_size().size()));
                        let reg = instruction.and_then(|i| {
                            if is_write { None } else { Some(regs::reg_to_gpr(i.op0_register())) }
                        }).unwrap_or(regs::GPR_RAX);
                        (real_len, reg, size, None)
                    } else {
                        // Manual fetch fallback
                        if let Ok(state) = injector.get_state(sys::NVMM_X64_STATE_ALL) {
                            let rip = state.gprs[regs::GPR_RIP];
                            let cr3 = state.crs[regs::CR3];
                            let mut code_bytes = [0u8; 15];
                            let mut valid_bytes = 0;

                            // Simple fetch loop
                            for (i, byte) in code_bytes.iter_mut().enumerate() {
                                let gva = rip + i as u64;
                                if let Some(gpa_fe) = translate_gva(&guest_mem, cr3, gva) {
                                    if let Ok(b) = guest_mem.read_obj::<u8>(GuestAddress(gpa_fe)) {
                                        *byte = b;
                                        valid_bytes += 1;
                                    } else {
                                        log::error!("VMM-FETCH: Failed to read RAM at GPA {gpa_fe:#x} (GVA {gva:#x})");
                                        break;
                                    }
                                } else {
                                    log::error!("VMM-FETCH: Failed to translate GVA {gva:#x} (CR3 {cr3:#x})");
                                    break;
                                }
                            }

                            if valid_bytes > 0 {
                                let mut decoder = Decoder::with_ip(64, &code_bytes[..valid_bytes], rip, DecoderOptions::NONE);
                                if let Some(instruction) = decoder.iter().next() {
                                    let size = instruction.memory_size().size();
                                    let len = instruction.len() as u64;
                                    let (reg, val) = if is_write {
                                        let op1 = instruction.op1_register();
                                        if op1 == iced_x86::Register::None {
                                            if instruction.op1_kind() == iced_x86::OpKind::Immediate8 {
                                                 (regs::GPR_RAX, Some(u64::from(instruction.immediate8())))
                                            } else if instruction.op1_kind() == iced_x86::OpKind::Immediate32 {
                                                 (regs::GPR_RAX, Some(u64::from(instruction.immediate32())))
                                            } else {
                                                 (regs::GPR_RAX, None)
                                            }
                                        } else {
                                            let r = regs::reg_to_gpr(op1);
                                            (r, Some(state.gprs[r]))
                                        }
                                    } else {
                                        (regs::reg_to_gpr(instruction.op0_register()), None)
                                    };

                                    if len > 0 {
                                        log::debug!("VMM-FETCH: Manually decoded MMIO at {rip:#x}: {instruction} (len={len}, reg={reg}, size={size})");
                                        (len, reg, size, val)
                                    } else {
                                        (0, regs::GPR_RAX, 4, None)
                                    }
                                } else {
                                    (0, regs::GPR_RAX, 4, None)
                                }
                            } else {
                                (0, regs::GPR_RAX, 4, None)
                            }
                        } else {
                            (0, regs::GPR_RAX, 4, None)
                        }
                    };

                    if final_len == 0 {
                        let rip = injector.get_state(sys::NVMM_X64_STATE_GPRS).map(|s| s.gprs[regs::GPR_RIP]).unwrap_or(0);
                        return Err(anyhow!("MMIO Fatal: Failed to decode instruction at RIP {rip:#x}. Hardware provided 0-len, manual fetch failed (likely translation error)."));
                    }

                    if is_write {
                        let val_to_write = fallback_val.unwrap_or(value);
                        let val_bytes = val_to_write.to_le_bytes();
                        device_mgr.lock().expect("Poisoned lock")
                            .mmio_write(MmioAddress(gpa), &val_bytes[..size])
                            .map_err(|e| anyhow!("MMIO Write Error at {gpa:#x}: {e:?}"))?;
                        Ok(VmAction::AdvanceRip(final_len))
                    } else {
                        let mut data = [0u8; 8];
                        device_mgr.lock().expect("Poisoned lock")
                            .mmio_read(MmioAddress(gpa), &mut data[..size])
                            .map_err(|e| anyhow!("MMIO Read Error at {gpa:#x}: {e:?}"))?;

                        let val = u64::from_le_bytes(data);
                        let mask = match size {
                            1 => 0xFF,
                            2 => 0xFFFF,
                            _ => 0xFFFF_FFFF_FFFF_FFFF,
                        };
                        Ok(VmAction::WriteRegAndContinue {
                            reg,
                            val,
                            mask,
                            advance_rip: final_len,
                        })
                    }
            })
            .on_pre_run(move |mut injector| {
                // Diagnostic counter to track on_pre_run call frequency
                static PRE_RUN_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let count = PRE_RUN_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if count % 100_000 == 0 {
                    log::debug!("on_pre_run called {count} times");
                }

                let lapic = lapic_pre_run.clone();
                let pic = pic.clone();
                let ioapic = ioapic.clone();

                // Check IF status BEFORE PIT update so we can log it in PIT diagnostics
                let if_enabled = injector.interrupts_enabled().unwrap_or(false);

                // PIT timer update - check if PIT counter has elapsed and fire IRQs
                // This was previously in the timer thread but is now synchronous.
                {
                    let mut p = pit.lock().expect("Poisoned");
                    let pit_ticks = p.update_irq();
                    if pit_ticks > 0 {
                        static PIT_LOG_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                        let pit_count = PIT_LOG_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

                        // PIC IRQ 0
                        pic.lock().expect("Poisoned").set_irq(0, true);
                        pic.lock().expect("Poisoned").set_irq(0, false);

                        // IOAPIC IRQ 2 (GSI 2 override for ISA IRQ 0)
                        // Coalesce: only queue a new edge if the previous one was consumed.
                        // Without this, edge interrupts pile up faster than the guest can
                        // service them (each injection costs a VM exit), starving the guest.
                        {
                            let mut io = ioapic.lock().expect("Poisoned");
                            if !io.has_pending_edge(2) {
                                io.set_irq(2, true);
                                io.set_irq(2, false);
                            }
                        }

                        if pit_count < 10 || pit_count % 100 == 0 {
                            let io = ioapic.lock().expect("Poisoned");
                            let _has_pending = io.has_pending_interrupts();
                            let pin2 = io.get_pin_state(2);
                            drop(io);
                            let mut p = pic.lock().expect("Poisoned");
                            let pic_peek = p.peek_external_interrupt();
                            let pic_state = p.get_master_state();
                            drop(p);
                            log::debug!("PIT fired #{pit_count}: IF={if_enabled}, IOAPIC Pin2={pin2}, PIC peek={pic_peek:?}, PIC={pic_state}");
                        }
                    }
                }

                // Optimized Injection: Only check state if pending interrupts exist
                // NOTE: These must be evaluated AFTER the PIT update above, because
                // PIT fires pic.set_irq(0, ...) which sets PIC pending state.
                let timer_peek = lapic.lock().expect("Poisoned").peek_timer();
                let pic_pending = pic.lock().expect("Poisoned").peek_external_interrupt();

                // if_enabled was already evaluated above (before PIT update)


                // Track if any interrupt source has pending when IF=0
                // Consolidated Interrupt Injection & Window Management
                let mut int_window_needed = false;
                let mut injected_any = false;

                if if_enabled {
                    let mut lapic_lock = lapic.lock().expect("Poisoned");

                    // 1. Check PIC (Legacy)
                    if pic_pending.is_some() {
                        let mut p = pic.lock().expect("Poisoned");
                        if let Some(vector) = p.get_external_interrupt() {
                            if vector >= 32 && lapic_lock.can_inject(vector) {
                                match injector.inject_interrupt(vector) {
                                    Ok(()) => {
                                        log::debug!("VMM: PIC injected vector {vector}");
                                        injected_any = true;
                                    }
                                    Err(e) => log::debug!("VMM: PIC inject FAILED {vector}: {e}"),
                                }
                            } else if vector >= 32 {
                                int_window_needed = true; // Blocked by TPR/PPR
                            }
                        }
                    }

                    // 2. Check LAPIC Timer
                    if !injected_any && timer_peek.is_some() {
                        // log::error!("VMM: Checking LAPIC Timer...");
                        if let Some(vector) = lapic_lock.check_timer() {
                            if vector >= 32 && lapic_lock.can_inject(vector) {
                                match injector.inject_interrupt(vector) {
                                    Ok(()) => {
                                        log::debug!("VMM: LAPIC Timer injected vector {vector}");
                                        injected_any = true;
                                    }
                                    Err(e) => log::debug!("VMM: Timer inject FAILED {vector}: {e}"),
                                }
                            } else if vector >= 32 {
                                int_window_needed = true; // Blocked by TPR/PPR
                            }
                        }
                    }

                    // 3. Check IOAPIC (PIT, VirtIO)
                    if !injected_any {
                        let mut io = ioapic.lock().expect("Poisoned");
                        let pending = io.get_pending_interrupts();
                        for vector in pending {
                            if vector >= 32 && lapic_lock.can_inject(vector) {
                                match injector.inject_interrupt(vector) {
                                    Ok(()) => {
                                        log::debug!("VMM: IOAPIC injected vector {vector}");
                                        injected_any = true;
                                        break; // Injected one, return to run
                                    }
                                    Err(e) => log::debug!("VMM: IOAPIC inject FAILED {vector}: {e}"),
                                }
                            } else if vector >= 32 {
                                // Re-queued internally or will be retried on next pre_run
                                int_window_needed = true;
                            }
                        }
                    }

                    // 4. VMM Heartbeat (Internal)
                    if !injected_any {
                        let now = std::time::Instant::now();
                        let should_inject_heartbeat = unsafe {
                            match VMM_TIMER_LAST {
                                Some(last) => now.duration_since(last).as_micros() >= VMM_TIMER_INTERVAL_US.into(),
                                None => true,
                            }
                        };
                        if should_inject_heartbeat && injector.inject_interrupt(VMM_TIMER_VECTOR).is_ok() {
                            unsafe {
                                VMM_TIMER_LAST = Some(now);
                            }
                            // CRITICAL FIX: DO NOT set ISR for internal heartbeat.
                            // lapic_lock.set_in_service(VMM_TIMER_VECTOR);
                        }
                    }
                } else {
                    // IF=0: Cannot inject external interrupts. Request window if any pending.
                    let timer_expired = lapic.lock().expect("Poisoned").is_timer_expired();
                    if pic_pending.is_some() || timer_expired || ioapic.lock().expect("Poisoned").has_pending_interrupts() {
                        int_window_needed = true;
                    }
                }

                // Consolidated Window Request
                if int_window_needed && !int_window_pending_prerun.load(std::sync::atomic::Ordering::Relaxed) {
                    log::debug!(
                        "VMM: Requesting INT_READY window (IF={if_enabled}, PIC={pic_pending:?}, TimerExpired={}, IOAPICPending={})",
                        lapic.lock().expect("Poisoned").is_timer_expired(),
                        ioapic.lock().expect("Poisoned").has_pending_interrupts()
                    );
                    int_window_pending_prerun.store(true, std::sync::atomic::Ordering::Relaxed);
                    let _ = injector.request_interrupt_window();
                }

                // ARM HOST TIMER based on LAPIC
                // We do this in on_pre_run so it updates even if VcpuRunner loops on MMIO intercepts
                unsafe {
                    let lapic = lapic.lock().expect("Poisoned");
                    if let Some(deadline) = lapic.peek_timer() {
                         let now = std::time::Instant::now();
                         let mut its: itimerspec = std::mem::zeroed();

                         if deadline > now {
                             let duration = deadline.duration_since(now);
                             its.it_value.tv_sec =
                                 i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
                             its.it_value.tv_nsec = i64::from(duration.subsec_nanos());
                         } else {
                             // Expired already - fire immediately (1ns)
                             its.it_value.tv_sec = 0;
                             its.it_value.tv_nsec = 1;
                         }
                         // timer_settime(timerid, 0 (rel), &new, NULL)
                         let res = timer_settime(host_timer, 0, &raw const its, std::ptr::null_mut());
                         if res != 0 {
                             error!("Failed to set timer: {:?}", std::io::Error::last_os_error());
                         } else {
                             log::debug!(
                                 "Armed host timer: sec={} nsec={}",
                                 its.it_value.tv_sec,
                                 its.it_value.tv_nsec
                             );
                         }
                    } else {
                        // Disarm
                        let its: itimerspec = std::mem::zeroed();
                        timer_settime(host_timer, 0, &raw const its, std::ptr::null_mut());
                        log::debug!("Disarmed host timer (No LAPIC deadline)");
                    }
                }

                Ok(())
            })
            .on_monitor(move |_npc| {
                // MONITOR instruction is typically 3 bytes (0F 01 C8)
                // We treat it as a NOP (just advance RIP).
                Ok(VmAction::AdvanceRip(3))
            })
            .on_mwait(move |_npc| {
                // MWAIT instruction is typically 3 bytes (0F 01 C9)
                // We instruct the runner to Wait for Interrupts, then advance RIP.
                Ok(VmAction::WaitForInterrupt { inst_len: 3 })
            })
            .on_interrupt_window({
                let ioapic = ioapic_for_intwindow.clone();
                let pic = pic_for_intwindow.clone();
                let lapic = lapic_for_intwindow.clone();
                let int_window_pending = int_window_pending_intwin.clone();
                move || {
                    // INT_READY exit: Guest just enabled IF (executed STI)
                    // Clear the pending flag so pre_run can request again for future pending
                    int_window_pending.store(false, std::sync::atomic::Ordering::Relaxed);

                    log::debug!("VMM: INT_READY exit - draining pending interrupts");

                    // Drain pending IOAPIC and PIC interrupts and inject them NOW

                    let mut pending = Vec::new();

                    // Check IOAPIC first
                    {
                        let mut io = ioapic.lock().expect("Poisoned");
                        pending.extend(io.get_pending_interrupts());
                    }

                    // Check PIC
                    {
                        let mut p = pic.lock().expect("Poisoned");
                        if let Some(vector) = p.get_external_interrupt() && vector >= 32 {
                                pending.push(vector);
                        }
                    }

                    // Check LAPIC Timer (CRITICAL FIX: Ensure timer interrupts are injected!)
                    {
                        let mut l = lapic.lock().expect("Poisoned");
                        if let Some(vector) = l.check_timer() {
                            log::debug!("VMM: Injecting LAPIC Timer Vector {vector}");
                            l.set_in_service(vector);
                            pending.push(vector);
                        }
                    }

                     if pending.is_empty() {
                        log::debug!("VMM: INT_READY - no pending vectors found");
                         Ok(VmAction::Continue)
                    } else {
                        log::debug!("VMM: INT_READY injecting {} vectors: {:?}", pending.len(), pending);
                         Ok(VmAction::InjectInterrupt(pending))
                    }
                }
            })
            .on_unknown(|reason| {
                if reason == 0xffff_ffff_ffff_ffff {
                    log::error!("VMM: Critical hardware error or unhandled exit (0xFFFFFFFF_FFFFFFFF), stopping loop");
                    return Ok(VmAction::Return(VmExit::Unknown(reason)));
                }
                debug!("Unknown Exit {reason:#x}");
                Ok(VmAction::Continue)
            });

        if let Some(cb) = stats_cb {
            runner = runner.on_stats(cb);
        }

        macro_rules! handle_gdb {
            ($stream:expr) => {{
                info!("Starting GDB Session...");
                let stream_gdb = $stream
                    .try_clone()
                    .context("Failed to clone GDB stream for writer")?;
                let stream_kick = $stream
                    .try_clone()
                    .context("Failed to clone GDB stream for kick thread")?;

                let gdb_interrupt = Arc::new(AtomicBool::new(false));
                let gdb_interrupt_kick = gdb_interrupt.clone();
                let injector_kick = runner.vcpu.injector();

                // Spawn Kick Thread for async interruption
                std::thread::Builder::new().name("vmm-pause-loop".to_string()).spawn(move || {
                    let mut buf = [0u8; 1];
                    loop {
                        match stream_kick.peek(&mut buf) {
                            Ok(0) => break, // EOF
                            Ok(_) => {
                                gdb_interrupt_kick.store(true, Ordering::SeqCst);
                                let _ = injector_kick.kick();
                                std::thread::sleep(Duration::from_millis(50));
                            }
                            Err(_) => {
                                std::thread::sleep(Duration::from_millis(100));
                            }
                        }
                    }
                }).expect("failed to spawn vmm-pause-loop");

                let mut reader = $stream.try_clone().context("Failed to clone scanner")?;
                let (tx, rx) = std::sync::mpsc::channel();
                let interrupt_injector = runner.vcpu.injector();
                let interrupt_flag = gdb_interrupt.clone(); // Clone ARC before moving it into target

                std::thread::spawn(move || {
                    let mut byte = [0u8; 1];
                    loop {
                        if let Err(e) = reader.read_exact(&mut byte) {
                            error!("GDB Reader Failed: {e}");
                            break;
                        }
                        if byte[0] == 0x03 {
                            debug!("GDB: Received Interrupt (Ctrl-C)");
                            interrupt_flag.store(true, Ordering::SeqCst);
                            if let Err(e) = interrupt_injector.stop() {
                                error!("Failed to kick VCPU: {e}");
                            }
                        }
                        if tx.send(byte[0]).is_err() {
                            break;
                        }
                    }
                });

                let gdb = gdbstub::stub::GdbStub::new(stream_gdb);
                let mut target = crate::system::gdb::VmmGdbTarget {
                    runner: &mut runner,
                    guest_mem,
                    gdb_interrupt: gdb_interrupt.clone(), // Clone here for target ownership
                };

                let mut sm = gdb
                    .run_state_machine(&mut target)
                    .expect("Failed to start state machine");
                loop {
                    sm = match sm {
                        GdbStubStateMachine::Idle(conn) => {
                            let byte = match rx.recv() {
                                Ok(b) => b,
                                Err(e) => {
                                    error!("GDB Read Error (Channel): {e}");
                                    break;
                                }
                            };
                            match conn.incoming_data(&mut target, byte) {
                                Ok(s) => s,
                                Err(e) => {
                                    error!("GDB Data Error: {e}");
                                    break;
                                }
                            }
                        }
                        GdbStubStateMachine::Running(inner) => {
                            // Run the VCPU until it exits or is interrupted
                            match target.resume(None) {
                                Ok(_) => {}
                                Err(e) => {
                                    error!("Target Resume Error: {e}");
                                    break;
                                }
                            }
                            // Report stop
                            // Assuming generic signal SIGTRAP for now
                            let reason = gdbstub::stub::SingleThreadStopReason::Signal(
                                gdbstub::common::Signal::SIGTRAP,
                            );
                            match inner.report_stop(&mut target, reason) {
                                Ok(s) => s,
                                Err(e) => {
                                    error!("GDB Report Stop Error: {e}");
                                    break;
                                }
                            }
                        }
                        GdbStubStateMachine::Disconnected(_) => {
                            info!("GDB Disconnected");
                            break;
                        }
                        _ => {
                            error!("GDB Unknown State");
                            break;
                        }
                    }
                }
            }};
        }

        if let Some(listener) = &gdb_listener {
            if wait_for_gdb {
                info!("Waiting for GDB connection (Blocking)...");
                match listener.accept() {
                    Ok((stream, addr)) => {
                        info!("GDB Connected from {addr}");
                        handle_gdb!(stream);
                    }
                    Err(e) => error!("Failed to accept GDB connection: {e}"),
                }
            }
            listener
                .set_nonblocking(true)
                .context("Failed to set nonblocking GDB listener")?;
        }

        // Initialize IRQ count for HLT detection
        let mut last_irq_count = runner.vcpu.interrupt_request_count.load(Ordering::Relaxed);

        loop {
            // Poll for GDB connection
            if let Some(listener) = &gdb_listener {
                match listener.accept() {
                    Ok((stream, addr)) => {
                        info!("GDB Connected (Async) from {addr}");
                        handle_gdb!(stream);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => debug!("GDB Accept Error: {e}"),
                }
            }

            if pause_req.load(Ordering::SeqCst) {
                info!("VCPU Pausing for Debug Dump");
                paused_ack.store(true, Ordering::SeqCst);
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(3600));
                }
            }

            // log::info!("VMM: VCPU thread entering runner.run()");
            let exit_res = runner.run();
            log::debug!("VMM: VCPU thread returned from runner.run(): {exit_res:?}");

            match exit_res {
                Ok(exit) => {
                    let rip = runner.vcpu.get_rip().unwrap_or(0);
                    // Log almost all exits to see what's happening
                    if let VmExit::Memory { gpa, .. } = &exit {
                        if (*gpa & !0xFFF) != 0xFEE00000 && (*gpa & !0xFFF) != 0xFEC00000 {
                            log::debug!("VCPU Exit: {exit:?} at RIP {rip:#x}");
                        }
                    } else if !matches!(exit, VmExit::Interrupted) {
                        log::debug!("VCPU Exit: {exit:?} at RIP {rip:#x}");
                    }

                    match exit {
                        VmExit::Unknown(0) => {
                            // NVMM returned NONE (0).
                        }
                        VmExit::Unknown(reason) => {
                            log::debug!("Unknown Exit {reason:#x}");
                        }
                        VmExit::Shutdown => break,
                        VmExit::Halted => {
                            // Get current count
                            let current_count =
                                runner.vcpu.interrupt_request_count.load(Ordering::Relaxed);
                            if current_count != last_irq_count {
                                last_irq_count = current_count;
                                continue;
                            }

                            let mut halted = runner.vcpu.halted.lock().unwrap();
                            // Re-check under lock
                            if runner.vcpu.interrupt_request_count.load(Ordering::Relaxed)
                                != last_irq_count
                            {
                                last_irq_count =
                                    runner.vcpu.interrupt_request_count.load(Ordering::Relaxed);
                                continue;
                            }

                            *halted = true;
                            // Wait for interrupt (max 10ms for safety)
                            let _ = runner
                                .vcpu
                                .condvar
                                .wait_timeout(halted, std::time::Duration::from_millis(10))
                                .unwrap();

                            last_irq_count =
                                runner.vcpu.interrupt_request_count.load(Ordering::Relaxed);
                        }
                        _ => {}
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn make_gdt_entry(base: u64, limit: u64, access: u8, flags: u8) -> u64 {
    let flags = u64::from(flags);
    let access = u64::from(access);

    ((base & 0xff00_0000u64) << 32)
        | ((base & 0x00ff_ffffu64) << 16)
        | (limit & 0x0000_ffffu64)
        | ((limit & 0x000f_0000u64) << 32)
        | (flags << 52)
        | (access << 40)
}

// Helper for shared console output
#[derive(Clone)]
pub struct SharedWriter {
    inner: Arc<Mutex<Box<dyn Write + Send>>>,
}

impl SharedWriter {
    #[must_use]
    pub fn new(writer: Box<dyn Write + Send>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(writer)),
        }
    }
}

impl Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.lock().unwrap().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.lock().unwrap().flush()
    }
}

fn add_e820_entry(params: &mut boot_params, addr: u64, size: u64, mem_type: u32) {
    let entries = params.e820_entries as usize;
    if entries < params.e820_table.len() {
        params.e820_table[entries].addr = addr;
        params.e820_table[entries].size = size;
        params.e820_table[entries].type_ = mem_type;
        params.e820_entries = (entries + 1) as u8;
    }
}

fn use_long_mode_pagetables(mem: &GuestMemoryMmap) -> anyhow::Result<()> {
    let pml4_addr = GuestAddress(0xa000);
    let pdpte_addr = GuestAddress(0xb000);
    let pde_addr = GuestAddress(0xc000);

    mem.write_slice(&[0u8; 4096], pml4_addr).ok();
    mem.write_slice(&[0u8; 4096], pdpte_addr).ok();
    mem.write_slice(&[0u8; 4096], pde_addr).ok();

    // Low Mapping (0-512GB) -> PDPTE (0xb000)
    // PML4[0] -> PDPTE | 0x3 (P|RW)
    mem.write_obj(pdpte_addr.raw_value() | 0x3, pml4_addr)
        .map_err(|e| anyhow!("Failed to write PML4: {e:?}"))?;

    // Low Mapping (0-1GB) -> PDE (0xc000)
    // PDPTE[0] -> PDE | 0x3
    mem.write_obj(pde_addr.raw_value() | 0x3, pdpte_addr)
        .map_err(|e| anyhow!("Failed to write PDPTE: {e:?}"))?;

    // High Memory / Kernel Space Mapping (-2GB)
    // Virtual 0xffffffff80000000 -> Physical 0
    // PML4[511] -> PDPTE | 0x3 (Reuse 0xb000)
    mem.write_obj(
        pdpte_addr.raw_value() | 0x3,
        pml4_addr
            .checked_add(511 * 8)
            .ok_or(anyhow!("PML4 Address Overflow"))?,
    )
    .map_err(|e| anyhow!("Failed to write PML4 high: {e:?}"))?;

    // PDPTE[510] -> PDE | 0x3 (Reuse 0xc000)
    mem.write_obj(
        pde_addr.raw_value() | 0x3,
        pdpte_addr
            .checked_add(510 * 8)
            .ok_or(anyhow!("PDPTE Address Overflow"))?,
    )
    .map_err(|e| anyhow!("Failed to write PDPTE high: {e:?}"))?;

    // PDE[0..512] -> 2MB Pages | 0x83 (P|RW|PS) -> 0b10000011
    for i in 0..512 {
        let entry = i << 21 | 0x83;
        mem.write_obj(
            entry,
            pde_addr
                .checked_add(i * 8)
                .ok_or(anyhow!("PDE Address Overflow"))?,
        )
        .map_err(|e| anyhow!("Failed to write PDE: {e:?}"))?;
    }

    Ok(())
}

struct DebugPort;
impl MutDevicePio for DebugPort {
    fn pio_read(&mut self, _base: PioAddress, _offset: u16, data: &mut [u8]) {
        if data.len() == 1 {
            data[0] = 0;
        }
    }
    fn pio_write(&mut self, _base: PioAddress, _offset: u16, _data: &[u8]) {}
}

fn is_x2apic_msr(msr: u32) -> Option<u64> {
    if (0x800..=0x8FF).contains(&msr) {
        // x2APIC MSRs are mapped to LAPIC offsets:
        // Offset = (MSR - 0x800) << 4
        // e.g. ID (0x802) -> (2) << 4 = 32 (0x20)
        Some(u64::from(msr - 0x800) << 4)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_make_gdt_entry() {
        let entry = make_gdt_entry(0, 0xfffff, 0x9b, 0xa);
        // Base 0, Limit 0xfffff, Access 0x9b, Flags 0xa
        // Expected: ((0 & 0xff000000) << 32) (0) | ((0 & 0x00ffffff) << 16) (0) | (0xfffff & 0xffff) (0xffff) | ((0xfffff & 0xf0000) << 32) (0xf0000_00000000)
        // Access 0x9b << 40, Flags 0xa << 52
        assert_eq!(entry, 0x00af9b000000ffff);
    }

    #[test]
    fn test_add_e820_entry() {
        use linux_loader::bootparam::boot_params;
        let mut params = boot_params::default();
        add_e820_entry(&mut params, 0x1000, 0x2000, 1);
        assert_eq!(params.e820_entries, 1);
        let addr = params.e820_table[0].addr;
        let size = params.e820_table[0].size;
        let type_ = params.e820_table[0].type_;
        assert_eq!(addr, 0x1000);
        assert_eq!(size, 0x2000);
        assert_eq!(type_, 1);
    }

    #[test]
    fn test_debug_port() {
        let mut debug_port = DebugPort;
        let mut data = [0u8; 1];
        debug_port.pio_read(PioAddress(0), 0, &mut data);
        assert_eq!(data[0], 0x00);
    }

    #[test]
    fn test_translate_gva() {
        let mem: GuestMemoryMmap<()> =
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1024 * 1024)])
                .expect("Failed to create memory");

        // Setup Page Tables for identity mapping 0->0
        // CR3 = 0x1000
        let cr3 = 0x1000;
        let pml4_addr = 0x1000;
        let pdpt_addr = 0x2000;
        let pd_addr = 0x3000;
        let pt_addr = 0x4000;

        // PML4 Entry 0 points to PDPT
        let pml4e = pdpt_addr | 0x3; // P, RW
        mem.write_obj(pml4e, GuestAddress(pml4_addr))
            .expect("Failed to write PML4");

        // PDPT Entry 0 points to PD
        let pdpte = pd_addr | 0x3;
        mem.write_obj(pdpte, GuestAddress(pdpt_addr))
            .expect("Failed to write PDPTE");

        // PD Entry 0 points to PT
        let pde = pt_addr | 0x3;
        mem.write_obj(pde, GuestAddress(pd_addr))
            .expect("Failed to write PDE");

        // PT Entry 0 points to Page 0
        let pte = 0x3;
        mem.write_obj(pte, GuestAddress(pt_addr))
            .expect("Failed to write PTE");

        // Test Translation
        // GVA 0 -> Phys 0
        let res = translate_gva(&mem, cr3, 0);
        assert_eq!(res, Some(0));

        // Test Offset
        let res = translate_gva(&mem, cr3, 0x123);
        assert_eq!(res, Some(0x123));

        // Test Unmapped
        // PML4 Entry 1 is empty (0)
        let res = translate_gva(&mem, cr3, 1 << 39); // Index 1 in PML4
        assert_eq!(res, None);
    }
    #[test]
    fn test_pvclock_msr() {
        use std::mem;
        // Verify Struct Layout
        assert_eq!(mem::size_of::<super::PvClockVcpuTimeInfo>(), 32);
        assert_eq!(
            mem::offset_of!(super::PvClockVcpuTimeInfo, tsc_to_system_mul),
            24
        );

        // Create a small GuestMemory
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 4096)]).unwrap();
        let gpa = 0x100;
        let val = gpa | 1; // Enable + Address 0x100

        // Call the helper
        super::handle_pvclock_msr(val, &mem).expect("MSR usage failed");

        // Verify write
        let pvclock: super::PvClockVcpuTimeInfo = mem.read_obj(GuestAddress(gpa)).unwrap();
        let mul = pvclock.tsc_to_system_mul;
        let shift = pvclock.tsc_shift;
        let flags = pvclock.flags;

        debug!("Test PVClock: mul={}", mul);
        assert_eq!(mul, 2863311530);
        assert_eq!(shift, -1);
        assert_eq!(flags, 1);
    }
}

// Helper for PVClock MSR handling to support unit testing
// Not pub because only used in this file.
fn handle_pvclock_msr(val: u64, guest_mem: &GuestMemoryMmap) -> anyhow::Result<()> {
    let gpa = val & !1;
    let enabled = (val & 1) != 0;

    debug!("VMM: MSR_KVM_SYSTEM_TIME_NEW write: val={val:#x} enabled={enabled}");

    if enabled {
        debug!("Enable KVM System Time at {gpa:#x}");

        // For simplicity, let's use rdtsc() for timestamp
        let tsc = unsafe { std::arch::x86_64::_rdtsc() };

        // System Time in ns:
        // We set system_time to 0 to anchor the guest clock to "now".
        // This avoids large offsets derived from Host uptime which can confuse the scheduler.
        let sys_ns = 0;

        let pvclock = PvClockVcpuTimeInfo::new(tsc, sys_ns);
        let mul = pvclock.tsc_to_system_mul;
        let shift = pvclock.tsc_shift;
        debug!("VMM: PVClock Mul={mul} Shift={shift}");

        // Write to Guest Memory
        guest_mem
            .write_obj(pvclock, vm_memory::GuestAddress(gpa))
            .map_err(|e| anyhow::anyhow!("Failed to write PVClock: {e:?}"))?;

        debug!("VMM: Wrote PVClock to {gpa:#x} successfully");
    }
    Ok(())
}
