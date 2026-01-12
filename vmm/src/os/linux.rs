#![allow(clippy::too_many_lines)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
#[allow(unused_imports)]
use anyhow::{Context, anyhow};

use iced_x86::{Decoder, DecoderOptions};
use linux_loader::{
    bootparam::{boot_params, setup_header},
    configurator::{BootConfigurator, BootParams, linux::LinuxBootConfigurator},
    loader::{KernelLoader, KernelLoaderResult, bzimage::BzImage, elf::Elf},
};
use log::{debug, error, info};
use signal_hook::consts::SIGUSR1;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use vm_device::MutDevicePio;
use vm_device::bus::{MmioAddress, MmioRange, PioAddress, PioRange};
use vm_device::device_manager::{MmioManager, PioManager};
use vm_memory::{Address, Bytes, GuestAddress, GuestMemory, GuestMemoryMmap};

use crate::devices::cmos::Cmos;
use crate::devices::i8042::I8042Wrapper;
use crate::devices::lapic::{self, Lapic};
use crate::devices::pci::PciHost;
use crate::devices::pic::Pic;
use crate::devices::pit::Pit;
use crate::devices::serial::SerialConsole;
use crate::devices::virtio::virtio_blk::BlockDevice;
use crate::devices::virtio::virtio_console::ConsoleDevice;
use crate::devices::virtio::virtio_rng::RngDevice;

use crate::devices::acpi::AcpiDevice;
use crate::devices::virtio::virtio_pci::VirtioPciDevice;
use crate::os::acpi_tables::{
    MpBusEntry, MpConfigTableHeader, MpFloatingPointer, MpIoApicEntry, MpIoInterruptEntry,
    MpProcessorEntry,
};
use zerocopy::AsBytes;

use crate::system::Machine;
use crate::system::backend::HypervisorBackend;
use crate::system::nvmm::sys::{self, NvmmX64State};
use crate::system::vmachine::regs;
use crate::system::vmachine::runner::VcpuRunner;
use crate::system::vmachine::vcpu::Vcpu;
use crate::types::VmAction;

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
const VIRTIO_BLK_IRQ: u32 = 5;

// VirtIO RNG Defaults
#[allow(dead_code)]
const VIRTIO_RNG_IRQ: u32 = 11; // Swapped with Console

// VirtIO Console Defaults
#[allow(dead_code)]
const VIRTIO_CONSOLE_IRQ: u32 = 10; // Swapped with RNG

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

    pub fn register_signal_handler() {
        // Register a no-op handler for SIGUSR1 to prevent process termination
        // when kicking the VCPU.
        let _ = unsafe { signal_hook::low_level::register(SIGUSR1, || {}) };
    }

    pub fn load<'a, B: HypervisorBackend>(
        &self,
        machine: &'a mut Machine<B>,
    ) -> anyhow::Result<(GuestMemoryMmap, Vcpu<'a, B>)> {
        // 1. Setup Memory
        let guest_mem = self.setup_memory(machine)?;

        // Register Signal Handler for VCPU Kick
        Self::register_signal_handler();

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
        let mut cmdline = self.cmdline.clone();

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

        // Setup ACPI Tables
        setup_acpi(guest_mem).map_err(|e| io::Error::other(format!("ACPI error: {e:?}")))?;

        // Write MP Table at 0x9FC00 (Top of base memory)
        // Disabled to prevent MMIO APIC Access crash in Nested Virt (Kernel lacks x2APIC support)
        // crate::os::mptable::write_mp_table(guest_mem, 0x9FC00, 1)
        //    .map_err(|e| io::Error::other(format!("Failed to write MP Table: {e:?}")))?;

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
        let code_seg = sys::NvmmX64StateSeg {
            selector: 0x8,
            base: 0,
            limit: 0xffffffff,
            attrib: 0x0a9b,
        };

        let data_seg = sys::NvmmX64StateSeg {
            selector: 0x10,
            base: 0,
            limit: 0xffffffff,
            attrib: 0x0c93,
        };

        let tss_seg = sys::NvmmX64StateSeg {
            selector: 0x18,
            base: TSS_START,
            limit: 103,
            attrib: 0x008b,
        };

        state.segs[regs::SEG_CS] = code_seg;
        state.segs[regs::SEG_DS] = data_seg;
        state.segs[regs::SEG_ES] = data_seg;
        state.segs[regs::SEG_SS] = data_seg;
        state.segs[regs::SEG_FS] = sys::NvmmX64StateSeg::default();
        state.segs[regs::SEG_GS] = sys::NvmmX64StateSeg::default();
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

    pub fn run<B: HypervisorBackend + 'static>(
        &self,
        vcpu: &mut Vcpu<'_, B>,
        guest_mem: &GuestMemoryMmap,
        stats_cb: Option<Box<dyn FnMut(crate::system::vmachine::runner::VmStatsEvent)>>,
        console_out: Option<Box<dyn std::io::Write + Send>>,
        input_source: Option<Receiver<Vec<u8>>>,
    ) -> anyhow::Result<()> {
        info!("Starting VCPU...");

        // CPUID Leaf 0x0: Vendor Information
        // EAX: Maximum Input Value for Basic CPUID Information (set to 0x16 for our 0x15/0x16 leaves)
        // EBX: "Genu"
        // ECX: "ntel"
        // EDX: "ineI"
        // Force "GenuineIntel" to ensure kernel uses Intel TSC calibration paths (CPUID 0x15)
        let leaf0_eax = 0x16;
        let leaf0_ebx = 0x756e6547; // "Genu"
        let leaf0_edx = 0x49656e69; // "ineI"
        let leaf0_ecx = 0x6c65746e; // "ntel"

        vcpu.configure_cpuid(
            0, leaf0_eax, leaf0_ebx, leaf0_ecx, leaf0_edx, !leaf0_eax, !leaf0_ebx, !leaf0_ecx,
            !leaf0_edx,
        )?;

        // CPUID Leaf 0x1: Version and Features
        // We restore the "Haswell" fake values but with correct MASKS.
        // Set:  Value we want.
        // Del:  !Value (Anything we don't set to 1, we force to 0).
        let leaf1_eax = 0x000306C3;
        let leaf1_ebx = 0x00000800; // Brand 0, CLFLUSH 8, APIC 0
        // ECX: Disable x2APIC (Bit 21) to force MMIO usage (0xFEE00000).
        // Old: 0x80202001 -> New: 0x80002001 (Clear Bit 21)
        let leaf1_ecx = 0x80002001;
        let leaf1_edx = 0x078BFBFD;

        vcpu.configure_cpuid(
            1, leaf1_eax, leaf1_ebx, leaf1_ecx, leaf1_edx, !leaf1_eax, !leaf1_ebx, !leaf1_ecx,
            !leaf1_edx,
        )?;

        // CPUID Leaf 0x6: Thermal/Power Management
        // We REMOVE this because enabling ARAT (Bit 2) implies TSC Deadline support
        // which NVMM does not implement (MSR 0x6E0 is not handled).
        // This likely caused the hang after TSC calibration.
        // We force EAX=0 to disable ARAT.
        vcpu.configure_cpuid(
            6, 0, 0, 0, 0, !0, !0, !0, !0, // Force clear all
        )?;

        // Disable FSGSBASE (Leaf 7, Subleaf 0, EBX Bit 0)
        vcpu.configure_cpuid(
            7, 0, 0, 0, 0, 0, 1, // Del EBX bit 0
            0, 0,
        )?;

        // Advertise KVM Signature
        // Leaf 0x40000000
        let kvm_sig_ebx = 0x4b4d_564b;
        let kvm_sig_ecx = 0x564b_4d56;
        let kvm_sig_edx = 0x0000_004d;

        vcpu.configure_cpuid(
            0x4000_0000,
            0x4000_0001,
            kvm_sig_ebx,
            kvm_sig_ecx,
            kvm_sig_edx,
            !0x4000_0001, // Del EAX
            !kvm_sig_ebx, // Del EBX
            !kvm_sig_ecx, // Del ECX
            !kvm_sig_edx, // Del EDX
        )?;

        // Disable KVM Features (Leaf 0x40000001)
        // Force all to 0. Set=0, Del=!0 (0xFFFFFFFF)
        vcpu.configure_cpuid(0x4000_0001, 0, 0, 0, 0, !0, !0, !0, !0)?;

        // CPUID Leaf 0x15: Time Stamp Counter and Core Crystal Clock Information
        // Force values: EAX=1, EBX=1, ECX=3000000000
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

        // Initialize PICs (Moved up for Serial Dependency)
        // Initialize PIC (Unified)
        let pic = Arc::new(Mutex::new(Pic::new()));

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
        let lapic = Arc::new(Mutex::new(Lapic::new()));

        let debug_port = Arc::new(Mutex::new(DebugPort));
        let reset_evt = Arc::new(AtomicBool::new(false));
        let i8042 = Arc::new(Mutex::new(I8042Wrapper::new(
            reset_evt.clone(),
            Some(pic.clone()),
            1,
        )));

        // Initialize VirtIO Console (PCI) - Placeholder for Scope
        let virtio_console_pci: Arc<Mutex<VirtioPciDevice<ConsoleDevice<B>>>>; // Declare type for scope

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
                    block_dev.set_injector(vcpu.injector(), pic.clone(), 11); // IRQ 11 (Shared)
                    block_dev.set_level_trigger(true); // PCI uses Level Triggering
                }

                // Wrap in PCI Device
                // Address 0xC000 is chosen arbitrarily for BAR0
                let pic_clone = pic.clone();
                let params_irq = 11;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (Block)");
                    pic_clone
                        .lock()
                        .expect("Poisoned PIC lock")
                        .set_irq(params_irq, false);
                });

                let virtio_pci_blk = Arc::new(Mutex::new(VirtioPciDevice::new(
                    block_dev,
                    11,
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

            // Initialize VirtIO RNG (PCI)
            {
                info!("Initializing VirtIO RNG (PCI)");
                // Create RNG Device
                let mut rng_dev = RngDevice::<B>::new()?;
                {
                    rng_dev.set_memory(guest_mem.clone());
                    rng_dev.set_injector(vcpu.injector(), pic.clone(), 10); // IRQ 10
                    rng_dev.set_level_trigger(true);
                }

                // Wrap in PCI
                let pic_clone = pic.clone();
                let params_irq = 10;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (RNG)");
                    pic_clone
                        .lock()
                        .expect("Poisoned PIC")
                        .set_irq(params_irq, false);
                });

                let virtio_pci_rng = Arc::new(Mutex::new(VirtioPciDevice::new(
                    rng_dev,
                    10,     // IRQ
                    0xC100, // IO BAR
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

            // Initialize VirtIO Console (PCI)
            {
                info!("Initializing VirtIO Console (PCI)");
                // Create Console Device
                let mut console_dev = ConsoleDevice::<B>::new(Some(
                    Box::new(shared_out.clone()) as Box<dyn Write + Send>
                ))?;
                {
                    console_dev.set_memory(guest_mem.clone());
                    console_dev.set_injector(vcpu.injector(), pic.clone(), 11); // Shared IRQ 11
                    console_dev.set_level_trigger(true);
                }

                // Wrap in PCI
                let pic_clone = pic.clone();
                let params_irq = 11;
                let ack_handler = Box::new(move || {
                    debug!("Acking IRQ {params_irq} (Console)");
                    pic_clone
                        .lock()
                        .expect("Poisoned PIC")
                        .set_irq(params_irq, false);
                });

                virtio_console_pci = Arc::new(Mutex::new(VirtioPciDevice::new(
                    console_dev,
                    11,     // IRQ
                    0xC200, // IO BAR
                    ack_handler,
                )));

                // Add to PCI Bus (Device 2)
                pci_host
                    .lock()
                    .expect("Poisoned lock")
                    .add_device(2, virtio_console_pci.clone());

                // Add IOAPIC
                let ioapic = Arc::new(Mutex::new(crate::devices::ioapic::Ioapic::new()));
                device_mgr
                    .register_mmio(
                        MmioRange::new(
                            MmioAddress(crate::devices::ioapic::IOAPIC_BASE_ADDRESS),
                            crate::devices::ioapic::IOAPIC_MEM_LENGTH_BYTES,
                        )
                        .unwrap(),
                        ioapic.clone(),
                    )
                    .unwrap();

                // Add ACPI Device at ID 7
                let acpi_dev = Arc::new(Mutex::new(AcpiDevice::new()));
                pci_host
                    .lock()
                    .expect("Poisoned lock")
                    .add_device(7, acpi_dev.clone());

                device_mgr
                    .register_pio(
                        PioRange::new(PioAddress(0xB000), 12).unwrap(),
                        acpi_dev.clone(),
                    )
                    .unwrap();

                device_mgr
                    .register_pio(
                        PioRange::new(PioAddress(0xAFE0), 4).unwrap(),
                        acpi_dev.clone(),
                    )
                    .unwrap();

                // Register IO BAR
                device_mgr
                    .register_pio(
                        PioRange::new(PioAddress(0xC200), 0x100)
                            .map_err(|e| anyhow!("Invalid PIO Range: {e:?}"))?,
                        virtio_console_pci.clone(),
                    )
                    .context("VirtIO Console PCI IO")?;
            }
        }

        // Spawn Timer Thread
        {
            let pit = pit.clone();
            let pic = pic.clone();

            let injector = vcpu.injector();

            thread::spawn(move || {
                loop {
                    thread::sleep(Duration::from_millis(1));

                    // PIT (Legacy) - Always update source state
                    let mut p = pit.lock().expect("Poisoned lock");
                    if p.update_irq() > 0 {
                        let mut m = pic.lock().expect("Poisoned lock");

                        m.set_irq(0, true);
                        m.set_irq(0, false);
                    }

                    // Injection
                    let _ = injector.kick();
                }
            });
        }

        let serial_in = serial.clone();
        let console_in = virtio_console_pci.clone();

        // Handle External Input (e.g. from TUI)
        if let Some(rx) = input_source {
            let serial_in = serial.clone();
            let console_in = virtio_console_pci.clone();
            let injector_debug = vcpu.injector(); // Clone injector
            let guest_mem_debug = guest_mem.clone();
            let injector_input = vcpu.injector(); // Clone for input kick

            thread::spawn(move || {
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
                    console_in
                        .lock()
                        .expect("Poisoned lock")
                        .device_mut()
                        .queue_input(&data);
                    let _ = injector_input.kick();
                }
            });
        }
        if use_stdio {
            thread::spawn(move || {
                let mut signals =
                    signal_hook::iterator::Signals::new([signal_hook::consts::SIGINT])
                        .expect("Failed to create signals iterator");
                if let Some(_sig) = signals.forever().next() {
                    info!("Received SIGINT, shutting down...");
                    std::process::exit(0);
                }
            });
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

                            console_in
                                .lock()
                                .expect("Poisoned lock")
                                .device_mut()
                                .queue_input(&buffer);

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

        let mut runner = VcpuRunner::new(vcpu)
            .on_msr(move |msr, is_write, val, npc| {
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
                            state.gprs[regs::GPR_RAX] = 0x1; // FAST_STRING
                            state.gprs[regs::GPR_RDX] = 0;
                            injector.set_state(&state, sys::NVMM_X64_STATE_GPRS)
                                .map_err(|e| anyhow!("Failed to set state: {e}"))?;
                        }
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

                     // MSR_PLATFORM_INFO (0xCE)
                    if msr == 0xCE {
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
                    debug!("Unhandled MSR access: msr={msr:#x}, is_write={is_write}, val={val:#x}");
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
                            let cr3 = state.crs[2];
                            let mut code_bytes = [0u8; 15];
                            let mut valid_bytes = 0;
                            // Simple fetch loop
                            for (i, byte) in code_bytes.iter_mut().enumerate() {
                                let gva = rip + i as u64;
                                if let Some(gpa_fe) = translate_gva(&guest_mem, cr3, gva) {
                                    if let Ok(b) = guest_mem.read_obj::<u8>(GuestAddress(gpa_fe)) {
                                        *byte = b;
                                        valid_bytes += 1;
                                    } else { break; }
                                } else { break; }
                            }

                            if valid_bytes > 0 {
                                let mut decoder = Decoder::with_ip(64, &code_bytes, rip, DecoderOptions::NONE);
                                if let Some(instruction) = decoder.iter().next() {
                                    let size = instruction.memory_size().size();
                                    let len = instruction.len() as u64;
                                    let (reg, val) = if is_write {
                                        // For Write: Op0 is destination (Memory), Op1 is Source (Register or Immediate)
                                        // But wait, for MOV [mem], reg -> Op0=Mem, Op1=Reg.
                                        // We need the Register from Op1.
                                        let op1 = instruction.op1_register();
                                        if op1 == iced_x86::Register::None {
                                            // Handle Immediate?
                                            if instruction.op1_kind() == iced_x86::OpKind::Immediate8 {
                                                 (regs::GPR_RAX, Some(u64::from(instruction.immediate8())))
                                            } else if instruction.op1_kind() == iced_x86::OpKind::Immediate32 {
                                                 (regs::GPR_RAX, Some(u64::from(instruction.immediate32())))
                                            } else {
                                                 (regs::GPR_RAX, None) // Unknown
                                            }
                                        } else {
                                            let r = regs::reg_to_gpr(op1);
                                            (r, Some(state.gprs[r]))
                                        }
                                    } else {
                                        (regs::reg_to_gpr(instruction.op0_register()), None)
                                    };

                                    if len > 0 {
                                        debug!("Manually decoded MMIO instr at {rip:#x}: len={len}, reg={reg}, size={size}, val={val:?}");
                                        (len, reg, size, val)
                                    } else { (0, regs::GPR_RAX, 4, None) }
                                } else { (0, regs::GPR_RAX, 4, None) }
                            } else { (0, regs::GPR_RAX, 4, None) }
                        } else { (0, regs::GPR_RAX, 4, None) }
                    };

                    if final_len == 0 && inst_len == 0 {
                        return Err(anyhow!("Failed to decode instruction"));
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
                let lapic = lapic.clone();
                let pic = pic.clone();
                    // Optimized Injection: Only check state if pending interrupts exist
                    let timer_peek = lapic.lock().expect("Poisoned").peek_timer();
                    let pic_pending = pic.lock().expect("Poisoned").peek_external_interrupt();

                    if timer_peek.is_some() || pic_pending.is_some() {
                        if let Ok(true) = injector.interrupts_enabled() {
                            // Priority: PIC (I/O) > Timer to ensure responsiveness.
                            // We must NOT inject two interrupts in one cycle as the second overwrites the first.
                            // 1. Check PIC
                            if pic_pending.is_some() {
                                if let Some(vector) = pic.lock().expect("Poisoned").get_external_interrupt() {
                                    debug!("Injecting PIC Interrupt vector {vector}");
                                    let _ = injector.inject_interrupt(vector);
                                }
                            } else {
                                // 2. Check Timer (Only if PIC didn't inject)
                                #[allow(clippy::collapsible_if)]
                                if timer_peek.is_some() {
                                    if let Some(vector) = lapic.lock().expect("Poisoned").check_timer() {
                                        let _ = injector.inject_interrupt(vector);
                                    }
                                }
                            }
                        } else {
                            // debug!("Skipping Injection: IF=0");
                        }
                    }
                    Ok(())
            })
            .on_unknown(|reason| {
                error!("Unknown Exit {reason:#x}");
                Ok(VmAction::Continue)
            });

        if let Some(cb) = stats_cb {
            runner = runner.on_stats(cb);
        }

        runner.run()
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

fn setup_acpi(mem: &GuestMemoryMmap) -> io::Result<()> {
    // let rsdt_addr: u32 = 0xEB000;
    // let fadt_addr: u32 = 0xEB040;
    // let madt_addr: u32 = 0xEB100;
    // let rsdp_addr: u32 = 0xE0000;

    // let madt = Madt::new();
    // let rsdp = Rsdp::new(rsdt_addr);
    // let rsdt = Rsdt::new(fadt_addr, madt_addr);
    // let fadt = Fadt::new(0xB000);

    // Disable ACPI Tables for now to force MP Table usage
    // mem.write_slice(rsdt.as_bytes(), GuestAddress(u64::from(rsdt_addr)))
    //     .map_err(|e| io::Error::other(format!("Failed to write RSDT: {e:?}")))?;
    // mem.write_slice(fadt.as_bytes(), GuestAddress(u64::from(fadt_addr)))
    //     .map_err(|e| io::Error::other(format!("Failed to write FADT: {e:?}")))?;
    // mem.write_slice(madt.as_bytes(), GuestAddress(u64::from(madt_addr)))
    //     .map_err(|e| io::Error::other(format!("Failed to write MADT: {e:?}")))?;
    // mem.write_slice(rsdp.as_bytes(), GuestAddress(u64::from(rsdp_addr)))
    //     .map_err(|e| io::Error::other(format!("Failed to write RSDP: {e:?}")))?;

    // MP Table Generation
    let mp_fp_addr: u32 = 0xE0200;
    let mp_table_addr: u32 = 0xEB200;

    let mut mp_entries = Vec::new();

    // 1. Processor (BSP)
    let processor = MpProcessorEntry {
        r#type: crate::os::acpi_tables::MP_ENTRY_PROCESSOR,
        lapic_id: 0,
        lapic_ver: 0x14,
        cpu_flags: 3, // Enabled | BSP
        cpu_signature: 0x600,
        feature_flags: 0x200,
        ..Default::default()
    };
    mp_entries.extend_from_slice(processor.as_bytes());

    // 2. Bus 0 (PCI)
    let pci_bus_id = 0;
    let pci_bus = MpBusEntry {
        r#type: crate::os::acpi_tables::MP_ENTRY_BUS,
        bus_id: pci_bus_id,
        bus_type: *b"PCI   ",
    };
    mp_entries.extend_from_slice(pci_bus.as_bytes());

    // 3. Bus 1 (ISA)
    let isa_bus_id = 1;
    let isa_bus = MpBusEntry {
        r#type: crate::os::acpi_tables::MP_ENTRY_BUS,
        bus_id: isa_bus_id,
        bus_type: *b"ISA   ",
    };
    mp_entries.extend_from_slice(isa_bus.as_bytes());

    // 4. IOAPIC
    let ioapic_id = 2;
    let ioapic = MpIoApicEntry {
        r#type: crate::os::acpi_tables::MP_ENTRY_IOAPIC,
        ioapic_id,
        ioapic_ver: 0x11,
        flags: 1, // Enabled
        address: 0xFEC00000,
    };
    mp_entries.extend_from_slice(ioapic.as_bytes());

    // 5. IO Interrupts (ISA Identity 0-15)
    for i in 0..16 {
        mp_entries.extend_from_slice(
            MpIoInterruptEntry {
                r#type: crate::os::acpi_tables::MP_ENTRY_IO_INTERRUPT,
                int_type: 0, // INT
                flags: 0,    // Conforming
                src_bus_id: isa_bus_id,
                src_bus_irq: i,
                dst_ioapic_id: ioapic_id,
                dst_ioapic_intin: i,
            }
            .as_bytes(),
        );
    }

    // 6. IO Interrupts (PCI)
    // Slot 2 (Console) -> IRQ 11
    mp_entries.extend_from_slice(
        MpIoInterruptEntry {
            r#type: crate::os::acpi_tables::MP_ENTRY_IO_INTERRUPT,
            int_type: 0,
            flags: 0, // PCI default
            src_bus_id: pci_bus_id,
            src_bus_irq: (2 << 2), // Slot 2, Pin A (0)
            dst_ioapic_id: ioapic_id,
            dst_ioapic_intin: 11,
        }
        .as_bytes(),
    );

    // Slot 3 (RNG) -> IRQ 10
    mp_entries.extend_from_slice(
        MpIoInterruptEntry {
            r#type: crate::os::acpi_tables::MP_ENTRY_IO_INTERRUPT,
            int_type: 0,
            flags: 0,
            src_bus_id: pci_bus_id,
            src_bus_irq: (3 << 2), // Slot 3, Pin A
            dst_ioapic_id: ioapic_id,
            dst_ioapic_intin: 10,
        }
        .as_bytes(),
    );

    // Slot 4 (Block) -> IRQ 11
    mp_entries.extend_from_slice(
        MpIoInterruptEntry {
            r#type: crate::os::acpi_tables::MP_ENTRY_IO_INTERRUPT,
            int_type: 0,
            flags: 0,
            src_bus_id: pci_bus_id,
            src_bus_irq: (4 << 2), // Slot 4, Pin A
            dst_ioapic_id: ioapic_id,
            dst_ioapic_intin: 11,
        }
        .as_bytes(),
    );

    let entry_count = (1 + 2 + 1 + 16 + 3) as u16;
    let mut mp_header = MpConfigTableHeader::new(
        (std::mem::size_of::<MpConfigTableHeader>() + mp_entries.len()) as u16,
        entry_count,
    );
    mp_header.update_checksum(&mp_entries);

    let mp_fp = MpFloatingPointer::new(mp_table_addr);

    mem.write_slice(mp_fp.as_bytes(), GuestAddress(u64::from(mp_fp_addr)))
        .map_err(|e| io::Error::other(format!("Failed to write MP FP: {e:?}")))?;
    mem.write_slice(mp_header.as_bytes(), GuestAddress(u64::from(mp_table_addr)))
        .map_err(|e| io::Error::other(format!("Failed to write MP Header: {e:?}")))?;
    mem.write_slice(
        &mp_entries,
        GuestAddress(u64::from(mp_table_addr) + std::mem::size_of::<MpConfigTableHeader>() as u64),
    )
    .map_err(|e| io::Error::other(format!("Failed to write MP Entries: {e:?}")))?;

    Ok(())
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
}
